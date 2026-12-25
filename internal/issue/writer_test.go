package issue

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/issue/provider/providertest"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type memRow struct {
	Job
	state      string
	externalID string
	token      string
	leaseUntil time.Time
	next       time.Time
	stage      string
}

// memStore models the issues table, including lease expiry, token fencing and the provider exclusion.
type memStore struct {
	mu          sync.Mutex
	clock       *clock
	rows        []*memRow
	failCreated int
	claims      int
	excluded    [][]string
}

func (m *memStore) add(target provider.Target, title string) *memRow {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := int64(len(m.rows) + 1)
	ref := fmt.Sprintf("iss-%016x", id*0x9e3779b9)
	r := &memRow{Job: Job{ID: id, Ref: ref, Target: target, Title: title, Body: RenderBody(ref, []Section{{Heading: "Need", Text: title}})}, state: "pending", next: m.clock.Now()}
	m.rows = append(m.rows, r)
	return r
}

func (m *memStore) Claim(_ context.Context, limit int, lease time.Duration, token string, exclude []string) ([]Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.claims++
	m.excluded = append(m.excluded, exclude)
	now := m.clock.Now()
	var out []Job
	for _, r := range m.rows {
		if len(out) == limit {
			break
		}
		if r.state != "pending" || r.next.After(now) || (r.token != "" && !r.leaseUntil.Before(now)) || slices.Contains(exclude, r.Target.Provider) {
			continue
		}
		r.token, r.leaseUntil = token, now.Add(lease)
		r.Attempts++
		if r.FirstAttemptAt.IsZero() {
			r.FirstAttemptAt = now
		}
		out = append(out, r.Job)
	}
	return out, nil
}

func (m *memStore) fenced(id int64, token string) *memRow {
	r := m.rows[id-1]
	if r.token != token || r.state != "pending" {
		return nil
	}
	return r
}

func (m *memStore) Created(_ context.Context, id int64, token, externalID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failCreated > 0 {
		m.failCreated--
		return false, errors.New("connection reset")
	}
	r := m.fenced(id, token)
	if r == nil {
		return false, nil
	}
	r.state, r.externalID, r.token = "created", externalID, ""
	return true, nil
}

func (m *memStore) Failed(_ context.Context, id int64, token, stage string, retryIn time.Duration, refund bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.fenced(id, token); r != nil {
		r.token, r.stage, r.next = "", stage, m.clock.Now().Add(retryIn)
		if refund {
			r.Attempts--
		}
	}
	return nil
}

func (m *memStore) Abandon(_ context.Context, id int64, token, stage string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.fenced(id, token)
	if r == nil {
		return false, nil
	}
	r.state, r.stage, r.token = "failed", stage, ""
	return true, nil
}

func (m *memStore) Pending(context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, r := range m.rows {
		if r.state == "pending" {
			n++
		}
	}
	return n, nil
}

func (m *memStore) row(id int64) memRow {
	m.mu.Lock()
	defer m.mu.Unlock()
	return *m.rows[id-1]
}

var (
	ghTarget   = provider.Target{Provider: "github", Path: "IUCLabs/argocd-apps"}
	wikiTarget = provider.Target{Provider: "wiki", Path: "sre/incidents"}
)

type harness struct {
	clock *clock
	store *memStore
	gh    *providertest.Fake
	wiki  *providertest.Fake
}

func newHarness() *harness {
	c := newClock()
	gh := providertest.New("github", c.Now)
	gh.Caps.Labels = true
	wiki := providertest.New("wiki", c.Now)
	wiki.Caps.Private = true
	return &harness{clock: c, store: &memStore{clock: c}, gh: gh, wiki: wiki}
}

func (h *harness) writer(t *testing.T, mod func(*Options)) (*Writer, *Metrics) {
	t.Helper()
	reg, err := provider.NewRegistry(h.gh, h.wiki)
	if err != nil {
		t.Fatal(err)
	}
	m := NewMetrics(prometheus.NewRegistry())
	o := Options{Store: h.store, Providers: reg, Label: "sre", Interval: time.Hour, Metrics: m, Log: quietLog(), Now: h.clock.Now}
	if mod != nil {
		mod(&o)
	}
	w, err := NewWriter(o)
	if err != nil {
		t.Fatal(err)
	}
	return w, m
}

func TestWriterCreatesOneIssuePerRow(t *testing.T) {
	h := newHarness()
	w, m := h.writer(t, nil)
	row := h.store.add(ghTarget, "bug: thing")
	h.store.mu.Lock()
	row.Labels = []string{"bug", "sre"}
	h.store.mu.Unlock()
	if n := w.RunOnce(context.Background()); n != 1 {
		t.Fatalf("handled %d rows, want 1", n)
	}
	got := h.gh.All(ghTarget.Path)
	if len(got) != 1 {
		t.Fatalf("issues = %d, want 1", len(got))
	}
	r := h.store.row(1)
	if r.state != "created" || r.externalID != got[0].ID {
		t.Fatalf("row = %+v", r)
	}
	if got[0].Title != "bug: thing" || got[0].Body != r.Body || !slices.Equal(got[0].Labels, []string{"sre", "bug"}) {
		t.Fatalf("issue = %+v", got[0])
	}
	h.clock.Advance(24 * time.Hour)
	if n := w.RunOnce(context.Background()); n != 0 || h.gh.Total() != 1 {
		t.Fatalf("second pass handled %d rows and left %d issues", n, h.gh.Total())
	}
	if testutil.ToFloat64(m.created.WithLabelValues("github")) != 1 {
		t.Fatal("created not counted")
	}
}

// Two providers registered at once: each row goes to its own provider, and labels only to the one that supports them.
func TestWriterRoutesRowsToTheirProvider(t *testing.T) {
	h := newHarness()
	w, m := h.writer(t, nil)
	h.store.add(ghTarget, "feat: a")
	h.store.add(wikiTarget, "bug: b")
	h.store.add(ghTarget, "feat: c")
	w.RunOnce(context.Background())
	if len(h.gh.All(ghTarget.Path)) != 2 || len(h.wiki.All(wikiTarget.Path)) != 1 {
		t.Fatalf("github=%d wiki=%d", h.gh.Total(), h.wiki.Total())
	}
	if is := h.wiki.All(wikiTarget.Path)[0]; is.Title != "bug: b" || len(is.Labels) != 0 {
		t.Fatalf("wiki issue = %+v", is)
	}
	if testutil.ToFloat64(m.created.WithLabelValues("wiki")) != 1 || testutil.ToFloat64(m.created.WithLabelValues("github")) != 2 {
		t.Fatal("per-provider created not counted")
	}
}

// The provider wrote the issue but answered with an error: the next attempt must adopt it, not create a twin.
func TestWriterRecoversAmbiguousCreate(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(func(n int) *providertest.Result {
		if n == 1 {
			return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 502}, Created: true}
		}
		return nil
	})
	w, m := h.writer(t, nil)
	h.store.add(ghTarget, "t")
	w.RunOnce(context.Background())
	if r := h.store.row(1); r.state != "pending" || r.stage != provider.StageCreate || !r.next.After(h.clock.Now()) {
		t.Fatalf("row after ambiguous create = %+v", r)
	}
	h.clock.Advance(Backoff(1))
	w.RunOnce(context.Background())
	if h.gh.Total() != 1 || h.gh.Creates() != 1 || h.gh.Searches() != 1 {
		t.Fatalf("issues=%d creates=%d searches=%d, want the first issue adopted", h.gh.Total(), h.gh.Creates(), h.gh.Searches())
	}
	if r := h.store.row(1); r.state != "created" || r.externalID != "1" {
		t.Fatalf("row = %+v", r)
	}
	if testutil.ToFloat64(m.recovered.WithLabelValues("github")) != 1 || testutil.ToFloat64(m.created.WithLabelValues("github")) != 0 {
		t.Fatal("recovery not counted")
	}
}

// The DB write failed between the create and recording it; after the lease lapses another writer adopts the issue.
func TestWriterRecoversCrashBeforeRecord(t *testing.T) {
	h := newHarness()
	h.store.failCreated = 1
	a, ma := h.writer(t, nil)
	b, mb := h.writer(t, nil)
	h.store.add(wikiTarget, "t")
	a.RunOnce(context.Background())
	if testutil.ToFloat64(ma.errors.WithLabelValues(provider.StageRecord)) != 1 {
		t.Fatal("record failure not counted")
	}
	if n := b.RunOnce(context.Background()); n != 0 {
		t.Fatal("a live lease was stolen")
	}
	h.clock.Advance(leaseDuration + time.Second)
	b.RunOnce(context.Background())
	if h.wiki.Total() != 1 {
		t.Fatalf("issues = %d, want 1", h.wiki.Total())
	}
	if r := h.store.row(1); r.state != "created" || r.Attempts != 2 {
		t.Fatalf("row = %+v", r)
	}
	if testutil.ToFloat64(mb.recovered.WithLabelValues("wiki")) != 1 {
		t.Fatal("recovery not counted")
	}
}

func TestWriterTwoReplicasWriteEachIssueOnce(t *testing.T) {
	h := newHarness()
	var writers []*Writer
	for range 2 {
		w, _ := h.writer(t, func(o *Options) { o.BatchSize = 100 })
		writers = append(writers, w)
	}
	for i := range 40 {
		target := ghTarget
		if i%3 == 0 {
			target = wikiTarget
		}
		h.store.add(target, fmt.Sprintf("Issue%d", i))
	}
	var wg sync.WaitGroup
	for _, w := range writers {
		wg.Go(func() { w.RunOnce(context.Background()) })
	}
	wg.Wait()
	all := append(h.gh.All(ghTarget.Path), h.wiki.All(wikiTarget.Path)...)
	if len(all) != 40 {
		t.Fatalf("issues = %d, want 40", len(all))
	}
	seen := map[string]bool{}
	for _, is := range all {
		if seen[is.Title] {
			t.Fatalf("duplicate issue %q", is.Title)
		}
		seen[is.Title] = true
	}
}

func TestWriterHonoursLongRetryAfter(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(func(int) *providertest.Result {
		return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 429, RetryAfter: 900 * time.Second}}
	})
	w, m := h.writer(t, nil)
	h.store.add(ghTarget, "t")
	w.RunOnce(context.Background())
	r := h.store.row(1)
	if r.state != "pending" || r.next.Sub(h.clock.Now()) != 900*time.Second {
		t.Fatalf("next attempt in %s, want 900s", r.next.Sub(h.clock.Now()))
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(provider.StageCreate)) != 1 {
		t.Fatal("error not counted")
	}
}

// A rate limit on one provider stops its rows for the pass; the other provider's rows are still written.
func TestWriterRateLimitIsPerProvider(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(func(n int) *providertest.Result {
		if n == 1 {
			return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 429, RetryAfter: 900 * time.Second}}
		}
		return nil
	})
	w, _ := h.writer(t, nil)
	h.store.add(ghTarget, "A")
	h.store.add(ghTarget, "B")
	h.store.add(wikiTarget, "C")
	if n := w.RunOnce(context.Background()); n != 2 {
		t.Fatalf("handled %d rows, want the first github row and the wiki row", n)
	}
	if h.gh.Creates() != 1 || h.store.row(2).Attempts != 0 || h.wiki.Total() != 1 {
		t.Fatalf("creates=%d row2=%+v wiki=%d", h.gh.Creates(), h.store.row(2), h.wiki.Total())
	}
	if last := h.store.excluded[len(h.store.excluded)-1]; !slices.Equal(last, []string{"github"}) {
		t.Fatalf("claim excluded %v, want github", last)
	}
	h.clock.Advance(time.Minute)
	if n := w.RunOnce(context.Background()); n != 0 || h.store.row(2).Attempts != 0 {
		t.Fatalf("handled=%d: a blocked provider's row was claimed", n)
	}
	h.clock.Advance(15 * time.Minute)
	w.RunOnce(context.Background())
	if h.gh.Total() != 2 {
		t.Fatalf("issues = %d after the limit lifted, want 2", h.gh.Total())
	}
}

func TestWriterClaimsNothingWhileAllBlocked(t *testing.T) {
	h := newHarness()
	w, _ := h.writer(t, nil)
	h.gh.Block(time.Minute)
	h.wiki.Block(time.Minute)
	h.store.add(ghTarget, "A")
	if n := w.RunOnce(context.Background()); n != 0 || h.store.claims != 0 {
		t.Fatalf("handled=%d claims=%d while blocked", n, h.store.claims)
	}
}

func TestWriterAbandonsPermanentErrors(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(func(int) *providertest.Result {
		return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 422, Permanent: true}}
	})
	w, m := h.writer(t, nil)
	h.store.add(ghTarget, "A")
	bad := h.store.add(wikiTarget, "B")
	h.store.mu.Lock()
	bad.Body = ""
	h.store.mu.Unlock()
	w.RunOnce(context.Background())
	if r := h.store.row(1); r.state != "failed" || r.stage != provider.StageCreate {
		t.Fatalf("row = %+v", r)
	}
	if r := h.store.row(2); r.state != "failed" || h.wiki.Creates() != 0 {
		t.Fatalf("row without a body = %+v", r)
	}
	if testutil.ToFloat64(m.failed.WithLabelValues("github")) != 1 || testutil.ToFloat64(m.failed.WithLabelValues("wiki")) != 1 {
		t.Fatal("failed not counted")
	}
	h.clock.Advance(24 * time.Hour)
	if n := w.RunOnce(context.Background()); n != 0 || h.gh.Creates() != 1 {
		t.Fatal("a failed row was retried")
	}
}

// A row whose provider was unconfigured is retried, not failed, so restoring the provider recovers it.
func TestWriterRetriesUnconfiguredProvider(t *testing.T) {
	h := newHarness()
	w, m := h.writer(t, nil)
	h.store.add(provider.Target{Provider: "gitlab", Path: "o/r"}, "A")
	w.RunOnce(context.Background())
	if r := h.store.row(1); r.state != "pending" || r.stage != provider.StageProvider || r.Attempts != 0 {
		t.Fatalf("row = %+v", r)
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(provider.StageProvider)) != 1 {
		t.Fatal("provider error not counted")
	}
}

func TestWriterBacksOffUnconfiguredProvider(t *testing.T) {
	h := newHarness()
	w, m := h.writer(t, nil)
	h.store.add(provider.Target{Provider: "gitlab", Path: "o/r"}, "A")
	for i := range 3 {
		if n := w.RunOnce(context.Background()); n != 1 {
			t.Fatalf("pass %d handled %d rows", i, n)
		}
		if r := h.store.row(1); r.next.Sub(h.clock.Now()) != retryMax || r.Attempts != 0 {
			t.Fatalf("pass %d: retry in %s attempts=%d, want %s", i, r.next.Sub(h.clock.Now()), r.Attempts, retryMax)
		}
		h.clock.Advance(retryMax / 2)
		if n := w.RunOnce(context.Background()); n != 0 {
			t.Fatalf("pass %d: row retried before retryMax", i)
		}
		h.clock.Advance(retryMax / 2)
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(provider.StageProvider)) != 3 {
		t.Fatal("provider errors not counted once per retry")
	}
}

func TestWriterFailsRowPastMaxAttempts(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(func(int) *providertest.Result {
		return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 422}}
	})
	w, m := h.writer(t, func(o *Options) { o.MaxAttempts = 3 })
	h.store.add(ghTarget, "A")
	for range 5 {
		w.RunOnce(context.Background())
		h.clock.Advance(retryMax)
	}
	if r := h.store.row(1); r.state != "failed" || r.stage != StageAttempts || r.Attempts != 4 {
		t.Fatalf("row = %+v", r)
	}
	if h.gh.Creates() != 3 || testutil.ToFloat64(m.failed.WithLabelValues("github")) != 1 {
		t.Fatalf("creates=%d failed=%v", h.gh.Creates(), testutil.ToFloat64(m.failed.WithLabelValues("github")))
	}
}

// The capped claim still searches, so an issue an earlier attempt created is adopted rather than orphaned.
func TestWriterAdoptsPastMaxAttempts(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(func(int) *providertest.Result {
		return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 502}, Created: true}
	})
	w, _ := h.writer(t, func(o *Options) { o.MaxAttempts = 1 })
	h.store.add(ghTarget, "A")
	w.RunOnce(context.Background())
	h.clock.Advance(retryMax)
	w.RunOnce(context.Background())
	if r := h.store.row(1); r.state != "created" || h.gh.Total() != 1 {
		t.Fatalf("row = %+v issues=%d", r, h.gh.Total())
	}
}

func TestWriterFailsRowPastMaxAttemptsWhenSearchFails(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(func(int) *providertest.Result {
		return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 502}}
	})
	h.gh.OnSearch(func(int) *providertest.Result {
		return &providertest.Result{Err: &provider.Error{Stage: provider.StageSearch, Status: 500}}
	})
	w, m := h.writer(t, func(o *Options) { o.MaxAttempts = 1 })
	h.store.add(ghTarget, "A")
	w.RunOnce(context.Background())
	h.clock.Advance(retryMax)
	w.RunOnce(context.Background())
	if r := h.store.row(1); r.state != "failed" || r.stage != StageAttempts {
		t.Fatalf("row = %+v", r)
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(provider.StageSearch)) != 1 {
		t.Fatal("search error not counted")
	}
}

// A capped claim whose search is cut short never really searched, so the row is retried rather than failed.
func TestWriterKeepsCappedRowWhenSearchInterrupted(t *testing.T) {
	for name, tc := range map[string]struct {
		err     error
		timeout time.Duration
		cancel  bool
	}{
		"cancelled": {err: context.Canceled, timeout: workTimeout, cancel: true},
		"timed out": {err: context.DeadlineExceeded, timeout: time.Nanosecond},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness()
			h.gh.OnCreate(func(int) *providertest.Result {
				return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 502}}
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.gh.OnSearch(func(int) *providertest.Result {
				if tc.cancel {
					cancel()
				}
				return &providertest.Result{Err: tc.err}
			})
			w, m := h.writer(t, func(o *Options) { o.MaxAttempts = 1 })
			h.store.add(ghTarget, "A")
			w.RunOnce(ctx)
			h.clock.Advance(retryMax)
			w.workTimeout = tc.timeout
			w.RunOnce(ctx)
			if h.gh.Searches() != 1 {
				t.Fatalf("searches = %d, want 1", h.gh.Searches())
			}
			if r := h.store.row(1); r.state != "pending" || r.stage != provider.StageSearch || r.token != "" {
				t.Fatalf("row = %+v", r)
			}
			if testutil.ToFloat64(m.failed.WithLabelValues("github")) != 0 {
				t.Fatal("an interrupted search failed the row")
			}
		})
	}
}

func TestWriterRateLimitsDoNotCountAsAttempts(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(func(n int) *providertest.Result {
		if n <= 4 {
			return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 429, RetryAfter: time.Minute}}
		}
		return nil
	})
	w, _ := h.writer(t, func(o *Options) { o.MaxAttempts = 1 })
	h.store.add(ghTarget, "A")
	for i := range 4 {
		w.RunOnce(context.Background())
		if r := h.store.row(1); r.state != "pending" || r.Attempts != 0 {
			t.Fatalf("after rate limit %d: row = %+v", i+1, r)
		}
		h.clock.Advance(retryMax)
	}
	w.RunOnce(context.Background())
	if r := h.store.row(1); r.state != "created" || r.Attempts != 1 || h.gh.Creates() != 5 {
		t.Fatalf("row = %+v creates=%d", r, h.gh.Creates())
	}
}

func TestBackoff(t *testing.T) {
	for attempts, want := range map[int]time.Duration{0: retryBase, 1: retryBase, 2: 2 * retryBase, 4: 8 * retryBase, 50: retryMax} {
		if got := Backoff(attempts); got != want {
			t.Errorf("Backoff(%d) = %s, want %s", attempts, got, want)
		}
	}
}

func TestNewWriterValidates(t *testing.T) {
	h := newHarness()
	reg, _ := provider.NewRegistry(h.gh)
	empty, _ := provider.NewRegistry()
	m := NewMetrics(prometheus.NewRegistry())
	for name, o := range map[string]Options{
		"no store":     {Providers: reg, Metrics: m, Label: "l", Interval: time.Second},
		"no providers": {Store: h.store, Metrics: m, Label: "l", Interval: time.Second},
		"empty":        {Store: h.store, Providers: empty, Metrics: m, Label: "l", Interval: time.Second},
		"no metrics":   {Store: h.store, Providers: reg, Label: "l", Interval: time.Second},
		"no interval":  {Store: h.store, Providers: reg, Metrics: m, Label: "l"},
		"no label":     {Store: h.store, Providers: reg, Metrics: m, Interval: time.Second},
	} {
		if _, err := NewWriter(o); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if workTimeout >= leaseDuration {
		t.Fatal("a row's provider calls must finish inside its lease")
	}
}
