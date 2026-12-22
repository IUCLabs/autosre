package issue

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type memRow struct {
	Job
	state      string
	number     int
	token      string
	leaseUntil time.Time
	next       time.Time
	stage      string
	skip       string
}

// memStore models the issues table, including lease expiry and token fencing.
type memStore struct {
	mu          sync.Mutex
	clock       *clock
	rows        []*memRow
	failCreated int
	claims      int
	beforeSkip  func()
}

func (m *memStore) add(fired bool, labels, ann map[string]string) *memRow {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := int64(len(m.rows) + 1)
	r := &memRow{Job: Job{IncidentID: id, Ref: fmt.Sprintf("inc-%016x", id*0x9e3779b9), Fired: fired, Labels: labels, Annotations: ann}, state: "pending", next: m.clock.Now()}
	m.rows = append(m.rows, r)
	return r
}

func (m *memStore) Claim(_ context.Context, limit int, lease time.Duration, token string) ([]Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.claims++
	now := m.clock.Now()
	var out []Job
	for _, r := range m.rows {
		if len(out) == limit {
			break
		}
		if r.state != "pending" || r.next.After(now) || (r.token != "" && !r.leaseUntil.Before(now)) {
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

func (m *memStore) SetRepo(_ context.Context, id int64, token, repo string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.fenced(id, token)
	if r == nil || r.Repo != "" {
		return false, nil
	}
	r.Repo = repo
	return true, nil
}

func (m *memStore) Created(_ context.Context, id int64, token, repo string, number int) (bool, error) {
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
	r.state, r.Repo, r.number, r.token = "created", repo, number, ""
	return true, nil
}

func (m *memStore) Failed(_ context.Context, id int64, token, stage string, retryIn time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.fenced(id, token); r != nil {
		r.token, r.stage, r.next = "", stage, m.clock.Now().Add(retryIn)
	}
	return nil
}

func (m *memStore) Skipped(_ context.Context, id int64, token, reason string) (bool, error) {
	if m.beforeSkip != nil {
		m.beforeSkip()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.fenced(id, token)
	if r == nil || r.Fired {
		return false, nil
	}
	r.state, r.skip, r.token = "skipped", reason, ""
	return true, nil
}

// fire mirrors incident.fireIssueSQL: a pending row keeps its lease and schedule, a skipped one is re-armed now.
func (m *memStore) fire(id int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.rows[id-1]
	if r.Fired || (r.state != "pending" && r.state != "skipped") {
		return
	}
	if r.state == "skipped" {
		r.next = m.clock.Now()
	}
	r.Fired, r.state, r.skip = true, "pending", ""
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

type harness struct {
	clock  *clock
	store  *memStore
	gh     *fakeGitHub
	sleeps []time.Duration
}

func newHarness(t *testing.T) *harness {
	c := newClock()
	return &harness{clock: c, store: &memStore{clock: c}, gh: newFakeGitHub(t, c)}
}

func (h *harness) writer(t *testing.T, mod func(*Options)) (*Writer, *Metrics) {
	t.Helper()
	router, err := NewRouter("sre_issue_repo", "IUCLabs/argocd-apps", []string{"IUCLabs/vmalerts"})
	if err != nil {
		t.Fatal(err)
	}
	m := NewMetrics(prometheus.NewRegistry())
	o := Options{Store: h.store, GitHub: h.gh.client(t, &h.sleeps), Router: router, Label: "sre-incident", SummaryAnnotation: "sre_public_summary", Interval: time.Hour, Metrics: m, Log: quietLog()}
	if mod != nil {
		mod(&o)
	}
	w, err := NewWriter(o)
	if err != nil {
		t.Fatal(err)
	}
	return w, m
}

func alert(name string) map[string]string {
	return map[string]string{"alertname": name, "severity": "critical", "instance": "prodnxsr0011.main.unkin.net:9100"}
}

func TestWriterCreatesOneIssuePerIncident(t *testing.T) {
	h := newHarness(t)
	w, m := h.writer(t, nil)
	h.store.add(true, alert("CNPGUnhealthy"), nil)
	if n := w.RunOnce(context.Background()); n != 1 {
		t.Fatalf("handled %d rows, want 1", n)
	}
	got := h.gh.all("IUCLabs/argocd-apps")
	if len(got) != 1 {
		t.Fatalf("issues = %d, want 1", len(got))
	}
	r := h.store.row(1)
	if r.state != "created" || r.number != got[0].Number || r.Repo != "IUCLabs/argocd-apps" {
		t.Fatalf("row = %+v", r)
	}
	if !strings.Contains(got[0].Body, Marker(r.Ref)) || len(got[0].Labels) != 1 || got[0].Labels[0] != "sre-incident" || got[0].Title != "Alert: CNPGUnhealthy" {
		t.Fatalf("issue = %+v", got[0])
	}
	if strings.Contains(got[0].Body, "prodnxsr0011") {
		t.Fatal("label value leaked into the issue")
	}
	h.clock.Advance(24 * time.Hour)
	if n := w.RunOnce(context.Background()); n != 0 || h.gh.total() != 1 {
		t.Fatalf("second pass handled %d rows and left %d issues", n, h.gh.total())
	}
	if testutil.ToFloat64(m.created) != 1 || testutil.ToFloat64(m.fallback.WithLabelValues(FallbackMissing)) != 1 {
		t.Fatal("created or fallback not counted")
	}
	if h.gh.perms()[0]["issues"] != "write" || len(h.gh.perms()[0]) != 1 {
		t.Fatalf("installation token not narrowed to issues:write: %v", h.gh.perms())
	}
}

// GitHub wrote the issue but the reply was a 502: the next attempt must adopt it, not create a twin.
func TestWriterRecoversAmbiguousCreate(t *testing.T) {
	h := newHarness(t)
	h.gh.createHook = func(n int) *fakeResponse {
		if n == 1 {
			return &fakeResponse{status: 502, created: true}
		}
		return nil
	}
	w, m := h.writer(t, nil)
	h.store.add(true, alert("X"), nil)
	w.RunOnce(context.Background())
	if r := h.store.row(1); r.state != "pending" || r.stage != StageCreate || !r.next.After(h.clock.Now()) {
		t.Fatalf("row after ambiguous create = %+v", r)
	}
	if h.gh.count(&h.gh.creates) != 1 {
		t.Fatalf("create retried in-call %d times after a 5xx", h.gh.count(&h.gh.creates))
	}
	h.clock.Advance(Backoff(1))
	w.RunOnce(context.Background())
	if h.gh.total() != 1 || h.gh.count(&h.gh.creates) != 1 {
		t.Fatalf("issues=%d creates=%d, want the first issue adopted", h.gh.total(), h.gh.count(&h.gh.creates))
	}
	if r := h.store.row(1); r.state != "created" || r.number != 1 {
		t.Fatalf("row = %+v", r)
	}
	if testutil.ToFloat64(m.recovered) != 1 || testutil.ToFloat64(m.created) != 0 || testutil.ToFloat64(m.errors.WithLabelValues(StageCreate)) != 1 {
		t.Fatal("recovery not counted")
	}
}

// The process died (here: the DB write failed) between the create and recording it; after the lease lapses another writer adopts the issue.
func TestWriterRecoversCrashBeforeRecord(t *testing.T) {
	h := newHarness(t)
	h.store.failCreated = 1
	a, ma := h.writer(t, nil)
	b, mb := h.writer(t, nil)
	h.store.add(true, alert("X"), nil)
	a.RunOnce(context.Background())
	if testutil.ToFloat64(ma.errors.WithLabelValues(StageRecord)) != 1 {
		t.Fatal("record failure not counted")
	}
	if n := b.RunOnce(context.Background()); n != 0 {
		t.Fatal("a live lease was stolen")
	}
	h.clock.Advance(leaseDuration + time.Second)
	b.RunOnce(context.Background())
	if h.gh.total() != 1 {
		t.Fatalf("issues = %d, want 1", h.gh.total())
	}
	if r := h.store.row(1); r.state != "created" || r.Attempts != 2 {
		t.Fatalf("row = %+v", r)
	}
	if testutil.ToFloat64(mb.recovered) != 1 {
		t.Fatal("recovery not counted")
	}
}

// A recovery search that finds nothing (only a PR and an older issue) creates the issue.
func TestWriterSearchMissThenCreates(t *testing.T) {
	h := newHarness(t)
	h.gh.issues["IUCLabs/argocd-apps"] = []*fakeIssue{
		{Number: 1, Body: "old", CreatedAt: h.clock.Now().Add(-48 * time.Hour)},
	}
	h.gh.tokenHook = func(n int) *fakeResponse {
		if n == 1 {
			return &fakeResponse{status: 503}
		}
		return nil
	}
	w, m := h.writer(t, nil)
	row := h.store.add(true, alert("X"), nil)
	h.gh.issues["IUCLabs/argocd-apps"] = append(h.gh.issues["IUCLabs/argocd-apps"], &fakeIssue{Number: 2, Body: Marker(row.Ref), CreatedAt: h.clock.Now(), PR: true})
	w.RunOnce(context.Background())
	if h.gh.count(&h.gh.tokenCalls) < 2 {
		t.Fatalf("token 503 not retried: %d calls", h.gh.count(&h.gh.tokenCalls))
	}
	if h.gh.count(&h.gh.lists) != 0 || h.gh.count(&h.gh.creates) != 1 {
		t.Fatalf("first attempt listed %d times and created %d", h.gh.count(&h.gh.lists), h.gh.count(&h.gh.creates))
	}
	h.store.mu.Lock()
	h.store.rows[0].state, h.store.rows[0].Attempts = "pending", 1
	h.store.mu.Unlock()
	h.gh.issues["IUCLabs/argocd-apps"] = h.gh.issues["IUCLabs/argocd-apps"][:2]
	w.RunOnce(context.Background())
	if h.gh.count(&h.gh.lists) != 1 || h.gh.count(&h.gh.creates) != 2 {
		t.Fatalf("lists=%d creates=%d; a PR carrying the marker must not count", h.gh.count(&h.gh.lists), h.gh.count(&h.gh.creates))
	}
	if testutil.ToFloat64(m.created) != 2 {
		t.Fatal("created not counted")
	}
}

func TestWriterTwoReplicasWriteEachIssueOnce(t *testing.T) {
	h := newHarness(t)
	var writers []*Writer
	for range 2 {
		w, _ := h.writer(t, func(o *Options) { o.BatchSize = 100 })
		writers = append(writers, w)
	}
	for i := range 40 {
		h.store.add(true, alert(fmt.Sprintf("Alert%d", i)), nil)
	}
	var wg sync.WaitGroup
	for _, w := range writers {
		wg.Go(func() { w.RunOnce(context.Background()) })
	}
	wg.Wait()
	got := h.gh.all("IUCLabs/argocd-apps")
	if len(got) != 40 {
		t.Fatalf("issues = %d, want 40", len(got))
	}
	seen := map[string]bool{}
	for _, is := range got {
		if seen[is.Title] {
			t.Fatalf("duplicate issue %q", is.Title)
		}
		seen[is.Title] = true
	}
}

func TestWriterOpenedResolvedPolicy(t *testing.T) {
	h := newHarness(t)
	w, m := h.writer(t, nil)
	h.store.add(false, alert("X"), nil)
	w.RunOnce(context.Background())
	if r := h.store.row(1); r.state != "skipped" || r.skip != SkipOpenedResolved || h.gh.total() != 0 {
		t.Fatalf("row = %+v, issues = %d", r, h.gh.total())
	}
	if testutil.ToFloat64(m.skipped.WithLabelValues(SkipOpenedResolved)) != 1 {
		t.Fatal("skip not counted")
	}
	on, _ := h.writer(t, func(o *Options) { o.OpenedResolved = true })
	h.store.add(false, alert("Y"), nil)
	on.RunOnce(context.Background())
	if h.gh.total() != 1 {
		t.Fatal("opened_resolved enabled but no issue written")
	}
}

func TestWriterRoutesByAnnotation(t *testing.T) {
	h := newHarness(t)
	w, m := h.writer(t, nil)
	h.store.add(true, alert("A"), map[string]string{"sre_issue_repo": "iuclabs/VMALERTS"})
	h.store.add(true, alert("B"), map[string]string{"sre_issue_repo": "IUCLabs/secret-repo"})
	h.store.add(true, alert("C"), map[string]string{"sre_issue_repo": "https://evil.example/x"})
	w.RunOnce(context.Background())
	if n := len(h.gh.all("IUCLabs/vmalerts")); n != 1 {
		t.Fatalf("vmalerts issues = %d", n)
	}
	if n := len(h.gh.all("IUCLabs/argocd-apps")); n != 2 || len(h.gh.all("IUCLabs/secret-repo")) != 0 {
		t.Fatalf("fallback issues = %d", n)
	}
	if testutil.ToFloat64(m.fallback.WithLabelValues(FallbackNotAllowed)) != 1 || testutil.ToFloat64(m.fallback.WithLabelValues(FallbackInvalid)) != 1 {
		t.Fatal("fallback reasons not counted")
	}
}

// The repo is pinned at the first attempt, so changing the annotation later cannot send the recovery search to another repo.
func TestWriterPinsRepoAcrossAttempts(t *testing.T) {
	h := newHarness(t)
	h.gh.createHook = func(n int) *fakeResponse {
		if n == 1 {
			return &fakeResponse{status: 500, created: true}
		}
		return nil
	}
	w, _ := h.writer(t, nil)
	row := h.store.add(true, alert("A"), map[string]string{"sre_issue_repo": "IUCLabs/vmalerts"})
	w.RunOnce(context.Background())
	h.store.mu.Lock()
	row.Annotations = map[string]string{}
	h.store.mu.Unlock()
	h.clock.Advance(time.Hour)
	w.RunOnce(context.Background())
	if h.gh.total() != 1 || h.store.row(1).Repo != "IUCLabs/vmalerts" {
		t.Fatalf("issues=%d repo=%q", h.gh.total(), h.store.row(1).Repo)
	}
}

func TestWriterHonoursLongRetryAfter(t *testing.T) {
	h := newHarness(t)
	h.gh.createHook = func(int) *fakeResponse {
		return &fakeResponse{status: 429, header: map[string]string{"Retry-After": "900"}}
	}
	w, m := h.writer(t, nil)
	h.store.add(true, alert("A"), nil)
	w.RunOnce(context.Background())
	r := h.store.row(1)
	if r.state != "pending" || r.next.Sub(h.clock.Now()) != 900*time.Second {
		t.Fatalf("next attempt in %s, want 900s", r.next.Sub(h.clock.Now()))
	}
	if h.gh.count(&h.gh.creates) != 1 || len(h.sleeps) != 0 {
		t.Fatalf("creates=%d sleeps=%v: a long Retry-After must not be slept inline", h.gh.count(&h.gh.creates), h.sleeps)
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(StageCreate)) != 1 {
		t.Fatal("error not counted")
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
	h := newHarness(t)
	router, _ := NewRouter("a", "o/r", nil)
	m := NewMetrics(prometheus.NewRegistry())
	gh := h.gh.client(t, nil)
	for name, o := range map[string]Options{
		"no store":    {GitHub: gh, Metrics: m, Router: router, Label: "l", Interval: time.Second},
		"no github":   {Store: h.store, Metrics: m, Router: router, Label: "l", Interval: time.Second},
		"no metrics":  {Store: h.store, GitHub: gh, Router: router, Label: "l", Interval: time.Second},
		"no interval": {Store: h.store, GitHub: gh, Metrics: m, Router: router, Label: "l"},
		"no label":    {Store: h.store, GitHub: gh, Metrics: m, Router: router, Interval: time.Second},
		"no router":   {Store: h.store, GitHub: gh, Metrics: m, Label: "l", Interval: time.Second},
	} {
		if _, err := NewWriter(o); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if workTimeout >= leaseDuration {
		t.Fatal("a row's GitHub calls must finish inside its lease")
	}
}

func TestWriterStopsPassAtRateLimit(t *testing.T) {
	h := newHarness(t)
	h.gh.createHook = func(n int) *fakeResponse {
		if n == 1 {
			return &fakeResponse{status: 429, header: map[string]string{"Retry-After": "900"}}
		}
		return nil
	}
	w, _ := h.writer(t, nil)
	for _, name := range []string{"A", "B", "C"} {
		h.store.add(true, alert(name), nil)
	}
	if n := w.RunOnce(context.Background()); n != 1 {
		t.Fatalf("handled %d rows, want the pass to end at the rate limit", n)
	}
	if h.gh.count(&h.gh.creates) != 1 || h.store.row(2).Attempts != 0 || h.store.row(3).Attempts != 0 {
		t.Fatalf("creates=%d: rows after the rate limit were claimed", h.gh.count(&h.gh.creates))
	}
	h.clock.Advance(time.Minute)
	if n := w.RunOnce(context.Background()); n != 0 || h.gh.count(&h.gh.creates) != 1 {
		t.Fatalf("handled=%d creates=%d: nothing may be claimed while the client is blocked", n, h.gh.count(&h.gh.creates))
	}
	if r := h.store.row(2); r.state != "pending" || r.Attempts != 0 || !r.FirstAttemptAt.IsZero() {
		t.Fatalf("row claimed while blocked: %+v", r)
	}
	h.clock.Advance(15 * time.Minute)
	w.RunOnce(context.Background())
	if h.gh.total() != 3 {
		t.Fatalf("issues = %d after the limit lifted, want 3", h.gh.total())
	}
}

type blockedGitHub struct{ GitHub }

func (blockedGitHub) BlockedFor() time.Duration { return time.Minute }

func TestWriterClaimsNothingWhileBlocked(t *testing.T) {
	h := newHarness(t)
	w, _ := h.writer(t, func(o *Options) { o.GitHub = blockedGitHub{o.GitHub} })
	h.store.add(true, alert("A"), nil)
	if n := w.RunOnce(context.Background()); n != 0 || h.store.claims != 0 {
		t.Fatalf("handled=%d claims=%d while blocked", n, h.store.claims)
	}
	if r := h.store.row(1); r.Attempts != 0 || !r.FirstAttemptAt.IsZero() {
		t.Fatalf("row = %+v", r)
	}
}

// A refire landing while a writer creates the issue must not free the row for a second replica to create a twin.
func TestWriterRefireDuringCreateKeepsLease(t *testing.T) {
	h := newHarness(t)
	var stolen []Job
	h.gh.createHook = func(n int) *fakeResponse {
		h.store.fire(1)
		h.clock.Advance(time.Minute)
		stolen, _ = h.store.Claim(context.Background(), 1, leaseDuration, "other")
		return nil
	}
	w, _ := h.writer(t, func(o *Options) { o.OpenedResolved = true })
	h.store.add(false, alert("A"), nil)
	w.RunOnce(context.Background())
	if len(stolen) != 0 {
		t.Fatalf("refired row claimed by another replica mid-create: %+v", stolen)
	}
	if r := h.store.row(1); r.state != "created" || !r.Fired || h.gh.total() != 1 {
		t.Fatalf("row=%+v issues=%d", r, h.gh.total())
	}
}

// A skip that loses the race to a refire matches no row; the row is written once its lease lapses, without an error alarm.
func TestWriterSkipRacingRefire(t *testing.T) {
	h := newHarness(t)
	h.store.beforeSkip = func() { h.store.fire(1) }
	w, m := h.writer(t, nil)
	h.store.add(false, alert("A"), nil)
	w.RunOnce(context.Background())
	r := h.store.row(1)
	if r.state != "pending" || !r.Fired || r.token == "" || h.gh.total() != 0 {
		t.Fatalf("row=%+v issues=%d", r, h.gh.total())
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(StageRecord)) != 0 || testutil.ToFloat64(m.skipped.WithLabelValues(SkipOpenedResolved)) != 0 {
		t.Fatal("a skip fenced by a refire was counted as an error or a skip")
	}
	h.store.beforeSkip = nil
	if n := w.RunOnce(context.Background()); n != 0 {
		t.Fatalf("handled %d rows inside the lease", n)
	}
	h.clock.Advance(leaseDuration + time.Second)
	w.RunOnce(context.Background())
	if r := h.store.row(1); r.state != "created" || h.gh.total() != 1 {
		t.Fatalf("row=%+v issues=%d after the lease lapsed", r, h.gh.total())
	}
}
