package poller

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/issue/provider/providertest"
)

var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

// memStore keeps followed issues in memory; claims go least recently polled first, as the SQL does.
type memStore struct {
	mu       sync.Mutex
	rows     []*row
	tick     int
	claimErr error
	recErr   error
	claims   [][]string
	minAges  []time.Duration
}

type row struct {
	issue.Tracked
	polled   int
	closedAt time.Time
	reason   string
}

func (m *memStore) add(prov, path, ext string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := int64(len(m.rows) + 1)
	m.rows = append(m.rows, &row{Tracked: issue.Tracked{ID: id, Target: provider.Target{Provider: prov, Path: path}, ExternalID: ext}})
	return id
}

func (m *memStore) get(id int64) row {
	m.mu.Lock()
	defer m.mu.Unlock()
	return *m.rows[id-1]
}

func (m *memStore) ClaimPoll(_ context.Context, limit int, minAge time.Duration, providers []string) ([]issue.Tracked, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.claims = append(m.claims, slices.Sorted(slices.Values(providers)))
	m.minAges = append(m.minAges, minAge)
	if m.claimErr != nil {
		return nil, m.claimErr
	}
	due := slices.Clone(m.rows)
	due = slices.DeleteFunc(due, func(r *row) bool { return !slices.Contains(providers, r.Target.Provider) })
	slices.SortStableFunc(due, func(a, b *row) int { return a.polled - b.polled })
	var out []issue.Tracked
	for _, r := range due[:min(limit, len(due))] {
		m.tick++
		r.polled = m.tick
		out = append(out, r.Tracked)
	}
	return out, nil
}

func (m *memStore) RecordClosed(_ context.Context, id int64, at time.Time, reason string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recErr != nil {
		return false, m.recErr
	}
	r := m.rows[id-1]
	if r.Closed && !r.closedAt.Before(at) {
		return false, nil
	}
	r.Closed, r.closedAt, r.reason = true, at, reason
	r.ClosedAt, r.Reason = at, reason
	return true, nil
}

func (m *memStore) RecordOpen(_ context.Context, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recErr != nil {
		return false, m.recErr
	}
	r := m.rows[id-1]
	if !r.Closed {
		return false, nil
	}
	r.Closed, r.closedAt, r.reason = false, time.Time{}, ""
	r.ClosedAt, r.Reason = time.Time{}, ""
	return true, nil
}

// fakeIncidents answers the ready lists and records the moves.
type fakeIncidents struct {
	fix, close []string
	moveErr    map[string]error
	listErr    error
	moves      []string
	cooldowns  []time.Duration
}

func (f *fakeIncidents) ReadyToFix(context.Context, int) ([]string, error) { return f.fix, f.listErr }

func (f *fakeIncidents) ReadyToClose(_ context.Context, cooldown time.Duration, _ int) ([]string, error) {
	f.cooldowns = append(f.cooldowns, cooldown)
	return f.close, f.listErr
}

func (f *fakeIncidents) move(ref, to string) (incident.View, bool, error) {
	if err := f.moveErr[ref]; err != nil {
		return incident.View{}, false, err
	}
	f.moves = append(f.moves, ref+"->"+to)
	return incident.View{Ref: ref, TriageState: to}, true, nil
}

func (f *fakeIncidents) MarkFixed(_ context.Context, ref string) (incident.View, bool, error) {
	return f.move(ref, incident.TriageFixed)
}

func (f *fakeIncidents) CloseFixed(_ context.Context, ref string, cooldown time.Duration) (incident.View, bool, error) {
	f.cooldowns = append(f.cooldowns, cooldown)
	return f.move(ref, incident.TriageClosed)
}

// plain is a provider that cannot report issue status.
type plain struct{ provider.Provider }

func (plain) Name() string              { return "plain" }
func (plain) BlockedFor() time.Duration { return 0 }

type rig struct {
	p     *Poller
	store *memStore
	inc   *fakeIncidents
	gh    *providertest.Fake
	m     *Metrics
	now   time.Time
}

func newRig(t *testing.T, batch int, extra ...provider.Provider) *rig {
	t.Helper()
	r := &rig{store: &memStore{}, inc: &fakeIncidents{}, now: t0}
	r.gh = providertest.New("github", func() time.Time { return r.now })
	reg, err := provider.NewRegistry(append([]provider.Provider{r.gh}, extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	r.m = NewMetrics(prometheus.NewRegistry())
	r.p, err = New(Options{Store: r.store, Incidents: r.inc, Providers: reg, Interval: time.Minute, Cooldown: 45 * time.Minute,
		BatchSize: batch, Metrics: r.m, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRecordsClosesAndReopens(t *testing.T) {
	r := newRig(t, 10)
	open := r.store.add("github", "o/r", "1")
	closed := r.store.add("github", "o/r", "2")
	deleted := r.store.add("github", "o/r", "3")
	closedAt := t0.Add(-time.Minute)
	r.gh.SetStatus("o/r", "2", provider.Status{Closed: true, ClosedAt: closedAt, Reason: "completed"})
	r.gh.SetStatus("o/r", "3", provider.Status{Closed: true, ClosedAt: t0, Reason: provider.ReasonDeleted})

	st := r.p.RunOnce(context.Background())
	if st.Polled != 3 || st.Closed != 2 || st.Reopened != 0 || st.Errors != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if got := r.store.get(closed); !got.Closed || !got.closedAt.Equal(closedAt) || got.reason != "completed" {
		t.Fatalf("closed issue = %+v", got)
	}
	if got := r.store.get(deleted); !got.Closed || got.reason != provider.ReasonDeleted {
		t.Fatalf("deleted issue = %+v", got)
	}
	if r.store.get(open).Closed {
		t.Fatal("open issue recorded closed")
	}
	if !reflect.DeepEqual(r.store.minAges, []time.Duration{30 * time.Second}) {
		t.Fatalf("min poll age = %v, want half the interval", r.store.minAges)
	}

	if st := r.p.RunOnce(context.Background()); st.Closed != 0 {
		t.Fatalf("repeat poll recorded the close again: %+v", st)
	}
	r.gh.SetStatus("o/r", "2", provider.Status{})
	if st := r.p.RunOnce(context.Background()); st.Reopened != 1 || r.store.get(closed).Closed {
		t.Fatalf("reopen not recorded: %+v %+v", st, r.store.get(closed))
	}
	if got := testutil.ToFloat64(r.m.closes.WithLabelValues("github")); got != 2 {
		t.Fatalf("closes metric = %v", got)
	}
	if got := testutil.ToFloat64(r.m.polls.WithLabelValues("github")); got != 9 {
		t.Fatalf("polls metric = %v", got)
	}
}

// An issue reopened and closed again between two polls is never seen open; its later close replaces the recorded one so
// the incident's current cycle can count it. A deletion, whose close time is the read time, never moves a recorded close.
func TestRecordsCloseAgainWithoutSeenReopen(t *testing.T) {
	r := newRig(t, 10)
	reclosed := r.store.add("github", "o/r", "1")
	deleted := r.store.add("github", "o/r", "2")
	completedThenDeleted := r.store.add("github", "o/r", "3")
	first := t0.Add(-time.Hour)
	r.gh.SetStatus("o/r", "1", provider.Status{Closed: true, ClosedAt: first, Reason: "completed"})
	r.gh.SetStatus("o/r", "2", provider.Status{Closed: true, ClosedAt: t0, Reason: provider.ReasonDeleted})
	r.gh.SetStatus("o/r", "3", provider.Status{Closed: true, ClosedAt: t0, Reason: "completed"})
	if st := r.p.RunOnce(context.Background()); st.Closed != 3 {
		t.Fatalf("first poll: %+v", st)
	}

	if st := r.p.RunOnce(context.Background()); st.Closed != 0 || st.Reopened != 0 {
		t.Fatalf("unchanged closes recorded again: %+v", st)
	}

	second := t0.Add(-time.Minute)
	r.gh.SetStatus("o/r", "1", provider.Status{Closed: true, ClosedAt: second, Reason: "not_planned"})
	r.gh.SetStatus("o/r", "2", provider.Status{Closed: true, ClosedAt: t0.Add(time.Minute), Reason: provider.ReasonDeleted})
	r.gh.SetStatus("o/r", "3", provider.Status{Closed: true, ClosedAt: t0.Add(time.Minute), Reason: provider.ReasonDeleted})
	st := r.p.RunOnce(context.Background())
	if st.Closed != 1 || st.Reopened != 0 || st.Errors != 0 {
		t.Fatalf("close again: %+v", st)
	}
	if got := r.store.get(reclosed); !got.Closed || !got.closedAt.Equal(second) || got.reason != "not_planned" {
		t.Fatalf("reclosed issue = %+v, want the later close", got)
	}
	if got := r.store.get(deleted); !got.closedAt.Equal(t0) {
		t.Fatalf("deleted issue close moved to %v", got.closedAt)
	}
	if got := r.store.get(completedThenDeleted); !got.Closed || !got.closedAt.Equal(t0) || got.reason != "completed" {
		t.Fatalf("completed issue deleted later = %+v, want the recorded close kept", got)
	}
}

// A close made by autosre's own App is not a person's decision, so it is never recorded and cannot fix an incident.
func TestIgnoresClosesBySelf(t *testing.T) {
	r := newRig(t, 10)
	id := r.store.add("github", "o/r", "1")
	r.gh.SetStatus("o/r", "1", provider.Status{Closed: true, ClosedAt: t0, Reason: "completed", BySelf: true})
	st := r.p.RunOnce(context.Background())
	if st.Ignored != 1 || st.Closed != 0 || r.store.get(id).Closed {
		t.Fatalf("self close recorded: %+v %+v", st, r.store.get(id))
	}
	if got := testutil.ToFloat64(r.m.ignored.WithLabelValues("github")); got != 1 {
		t.Fatalf("ignored metric = %v", got)
	}
}

// Like the writer, a rate-limited provider gets no further calls for the rest of the pass, nor while it stays blocked.
func TestRespectsRateLimits(t *testing.T) {
	r := newRig(t, 10)
	for i := range 4 {
		r.store.add("github", "o/r", strconv.Itoa(i+1))
	}
	r.gh.OnPoll(func(n int) *providertest.Result {
		if n == 2 {
			return &providertest.Result{Err: &provider.Error{Stage: provider.StagePoll, Status: 429, RetryAfter: 10 * time.Minute}}
		}
		return nil
	})
	st := r.p.RunOnce(context.Background())
	if r.gh.Polls() != 2 || st.Errors != 1 {
		t.Fatalf("polls after a rate limit = %d, stats %+v", r.gh.Polls(), st)
	}
	r.p.RunOnce(context.Background())
	if r.gh.Polls() != 2 || len(r.store.claims) != 1 {
		t.Fatalf("blocked provider claimed or called: polls=%d claims=%v", r.gh.Polls(), r.store.claims)
	}
	r.now = r.now.Add(11 * time.Minute)
	r.p.RunOnce(context.Background())
	if r.gh.Polls() != 6 {
		t.Fatalf("polls after the limit lifted = %d", r.gh.Polls())
	}
}

// A missing issue (404) or any other read error is not a close: it is counted, logged with its status, and read again next pass.
func TestReadErrorsAreRetriedAndVisible(t *testing.T) {
	r := newRig(t, 10)
	var logs bytes.Buffer
	r.p.o.Log = slog.New(slog.NewTextHandler(&logs, nil))
	id := r.store.add("github", "o/r", "1")
	r.gh.OnPoll(func(n int) *providertest.Result {
		if n == 1 {
			return &providertest.Result{Err: &provider.Error{Stage: provider.StagePoll, Status: 404}}
		}
		return nil
	})
	st := r.p.RunOnce(context.Background())
	if st.Errors != 1 || st.Closed != 0 || r.store.get(id).Closed {
		t.Fatalf("404 stats %+v, issue %+v", st, r.store.get(id))
	}
	if got := testutil.ToFloat64(r.m.errors.WithLabelValues(StagePoll)); got != 1 {
		t.Fatalf("poll errors = %v", got)
	}
	if !strings.Contains(logs.String(), "status=404") {
		t.Fatalf("404 not logged with its status: %s", logs.String())
	}
	r.gh.SetStatus("o/r", "1", provider.Status{Closed: true, ClosedAt: t0, Reason: "completed"})
	if st := r.p.RunOnce(context.Background()); st.Closed != 1 || st.Errors != 0 {
		t.Fatalf("issue not read again after a 404: %+v", st)
	}
}

// A provider without issue status is never asked for, and its rows are not claimed.
func TestPollsOnlyStatusReaders(t *testing.T) {
	r := newRig(t, 10, plain{})
	r.store.add("plain", "o/r", "1")
	r.store.add("github", "o/r", "1")
	r.p.RunOnce(context.Background())
	if !reflect.DeepEqual(r.store.claims, [][]string{{"github"}}) || r.gh.Polls() != 1 {
		t.Fatalf("claims = %v polls = %d", r.store.claims, r.gh.Polls())
	}
}

// Each pass takes the next batch, so every followed issue is read in turn.
func TestBatchWalksAllIssues(t *testing.T) {
	r := newRig(t, 2)
	for i := range 5 {
		r.store.add("github", "o/r", strconv.Itoa(i+1))
	}
	for range 3 {
		r.p.RunOnce(context.Background())
	}
	for i := range 5 {
		if r.store.get(int64(i+1)).polled == 0 {
			t.Fatalf("issue %d never polled", i+1)
		}
	}
	if r.gh.Polls() != 6 {
		t.Fatalf("polls = %d, want 3 passes of 2", r.gh.Polls())
	}
}

func TestSweepsMoveIncidents(t *testing.T) {
	r := newRig(t, 10)
	r.inc.fix = []string{"inc-a", "inc-b", "inc-c"}
	r.inc.close = []string{"inc-d"}
	r.inc.moveErr = map[string]error{"inc-b": incident.ErrNotReady, "inc-c": incident.ErrStale}
	st := r.p.RunOnce(context.Background())
	if st.Fixed != 1 || st.ClosedIncidents != 1 || st.Errors != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if !reflect.DeepEqual(r.inc.moves, []string{"inc-a->fixed", "inc-d->closed"}) {
		t.Fatalf("moves = %v", r.inc.moves)
	}
	if !reflect.DeepEqual(r.inc.cooldowns, []time.Duration{45 * time.Minute, 45 * time.Minute}) {
		t.Fatalf("cooldowns = %v", r.inc.cooldowns)
	}
	if got := testutil.ToFloat64(r.m.transitions.WithLabelValues(incident.TriageFixed)); got != 1 {
		t.Fatalf("fixed transitions = %v", got)
	}

	r.inc.moveErr = map[string]error{"inc-a": errors.New("db down"), "inc-b": incident.ErrNotReady, "inc-c": incident.ErrStale}
	r.inc.moves = nil
	if st := r.p.RunOnce(context.Background()); st.Errors != 1 || st.Fixed != 0 || st.ClosedIncidents != 1 {
		t.Fatalf("one failed move stopped the sweep: %+v", st)
	}
	if got := testutil.ToFloat64(r.m.errors.WithLabelValues(StageFix)); got != 1 {
		t.Fatalf("fix errors = %v", got)
	}
}

// Store failures are counted and the pass carries on to the incident sweeps.
func TestStoreErrors(t *testing.T) {
	r := newRig(t, 10)
	r.store.add("github", "o/r", "1")
	r.gh.SetStatus("o/r", "1", provider.Status{Closed: true, ClosedAt: t0})
	r.store.recErr = errors.New("db down")
	r.inc.fix = []string{"inc-a"}
	st := r.p.RunOnce(context.Background())
	if st.Errors != 1 || st.Closed != 0 || st.Fixed != 1 {
		t.Fatalf("stats = %+v", st)
	}
	r.store.claimErr = errors.New("db down")
	if st := r.p.RunOnce(context.Background()); st.Errors != 1 || st.Polled != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if got := testutil.ToFloat64(r.m.errors.WithLabelValues(StageRecord)); got != 1 {
		t.Fatalf("record errors = %v", got)
	}
}

// With no provider configured the poller still closes fixed incidents a person set.
func TestNoProviders(t *testing.T) {
	inc := &fakeIncidents{close: []string{"inc-a"}}
	p, err := New(Options{Store: &memStore{}, Incidents: inc, Interval: time.Minute, Metrics: NewMetrics(prometheus.NewRegistry()),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if st := p.RunOnce(context.Background()); st.ClosedIncidents != 1 || st.Polled != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestNewValidates(t *testing.T) {
	m := NewMetrics(prometheus.NewRegistry())
	for name, o := range map[string]Options{
		"no store":          {Incidents: &fakeIncidents{}, Interval: time.Minute, Metrics: m},
		"no incidents":      {Store: &memStore{}, Interval: time.Minute, Metrics: m},
		"no metrics":        {Store: &memStore{}, Incidents: &fakeIncidents{}, Interval: time.Minute},
		"no interval":       {Store: &memStore{}, Incidents: &fakeIncidents{}, Metrics: m},
		"negative cooldown": {Store: &memStore{}, Incidents: &fakeIncidents{}, Interval: time.Minute, Cooldown: -time.Second, Metrics: m},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	r := newRig(t, 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.p.Run(ctx)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestRecordContextOutlivesCancelOnlyForGrace(t *testing.T) {
	old := recordGrace
	recordGrace = 50 * time.Millisecond
	t.Cleanup(func() { recordGrace = old })

	ctx, cancel := context.WithCancel(context.Background())
	dctx, dcancel := recordContext(ctx)
	defer dcancel()
	if _, ok := dctx.Deadline(); !ok {
		t.Fatal("record context has no deadline")
	}
	cancel()
	if dctx.Err() != nil {
		t.Fatal("record context cancelled with its parent, before the grace")
	}
	select {
	case <-dctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("record context outlived the grace after cancellation")
	}

	live, lcancel := recordContext(context.Background())
	lcancel()
	if live.Err() == nil {
		t.Fatal("cancel func did not end the record context")
	}
}
