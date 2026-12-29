package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/oidc"
	"github.com/IUCLabs/autosre/internal/oidc/oidctest"
)

const (
	thirdRef  = "inc-00000000000000cc"
	queueAge  = 6 * time.Hour
	queueRuns = 4
)

// memQueue keeps a waiting list with pins and a version, moving as the Postgres store does for the cases tested here.
type memQueue struct {
	mu      sync.Mutex
	q       incident.AgentQueue
	moves   []incident.QueueMove
	maxAges []time.Duration
	limits  []int
	err     error
	readErr error
}

func newMemQueue() *memQueue {
	return &memQueue{q: incident.AgentQueue{
		Version: 7,
		Waiting: []incident.QueuedIncident{
			{Ref: ref, Labels: map[string]string{"alertname": "DiskFull", "severity": "critical"}, CreatedAt: clock.Add(-time.Hour), Position: 1},
			{Ref: otherRef, Labels: map[string]string{"alertname": "PodCrashLooping"}, CreatedAt: clock},
			{Ref: thirdRef, Labels: map[string]string{"alertname": "NodeDown", "severity": "warning"}, CreatedAt: clock.Add(-2 * time.Hour)},
		},
		Running: []incident.QueueRun{
			{Ref: "inc-00000000000000dd", RunID: "auto-1", Status: incident.RunRunning, Actor: "autosre-agent", JobStarted: true, CreatedAt: clock},
			{Ref: "inc-00000000000000ee", RunID: "auto-2", Status: incident.RunQueued, Actor: "autosre-agent", CreatedAt: clock},
		},
		Recent: []incident.QueueRun{
			{Ref: "inc-00000000000000ff", RunID: "auto-0", Status: incident.RunFailed, Error: "turn budget exhausted", UpdatedAt: clock},
		},
	}}
}

func (m *memQueue) Queue(_ context.Context, maxAge time.Duration, limit int) (incident.AgentQueue, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxAges, m.limits = append(m.maxAges, maxAge), append(m.limits, limit)
	if m.readErr != nil {
		return incident.AgentQueue{}, m.readErr
	}
	q := m.q
	q.Waiting = slices.Clone(m.q.Waiting)
	return q, nil
}

func (m *memQueue) change(mv incident.QueueMove, plan func(at int) bool) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.moves = append(m.moves, mv)
	if !incident.MayOrderQueue(mv.Actor) {
		return 0, incident.ErrQueueForbidden
	}
	if m.err != nil {
		return 0, m.err
	}
	if mv.Version != m.q.Version {
		return 0, incident.ErrQueueChanged
	}
	at := slices.IndexFunc(m.q.Waiting, func(w incident.QueuedIncident) bool { return w.Ref == mv.Ref })
	if at < 0 {
		return 0, incident.ErrQueueChanged
	}
	if plan(at) {
		m.q.Version++
	}
	return m.q.Version, nil
}

func (m *memQueue) MoveInQueue(_ context.Context, mv incident.QueueMove) (int64, error) {
	return m.change(mv, func(at int) bool {
		w := m.q.Waiting[at]
		rest := slices.Delete(slices.Clone(m.q.Waiting), at, at+1)
		to := len(rest)
		if mv.Before != "" {
			to = slices.IndexFunc(rest, func(e incident.QueuedIncident) bool { return e.Ref == mv.Before })
		}
		m.q.Waiting = slices.Insert(rest, to, w)
		for i := range m.q.Waiting[:to+1] {
			m.q.Waiting[i].Position = int64(i + 1)
		}
		return true
	})
}

func (m *memQueue) UnpinFromQueue(_ context.Context, mv incident.QueueMove) (int64, error) {
	return m.change(mv, func(at int) bool {
		if m.q.Waiting[at].Position == 0 {
			return false
		}
		m.q.Waiting[at].Position = 0
		return true
	})
}

func queueFixture(t *testing.T, q *memQueue) *fixture {
	t.Helper()
	return newFixtureOpts(t, incident.TriageNew, nil, withQueue(q))
}

func withQueue(q *memQueue) func(*Options) {
	return func(o *Options) {
		if q != nil {
			o.Queue = q
		}
		o.AgentMaxIncidentAge, o.AgentMaxConcurrent = queueAge, queueRuns
	}
}

func decodeQueue(t *testing.T, r reply) QueueResponse {
	t.Helper()
	var q QueueResponse
	if err := json.Unmarshal(r.body, &q); err != nil {
		t.Fatalf("queue body %s: %v", r.body, err)
	}
	return q
}

func decodeMove(t *testing.T, r reply) QueueMoveResponse {
	t.Helper()
	var m QueueMoveResponse
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("move body %s: %v", r.body, err)
	}
	return m
}

func move(ref, before string, version int64) map[string]any {
	return map[string]any{"ref": ref, "before": before, "expected_version": version}
}

func TestQueueRead(t *testing.T) {
	q := newMemQueue()
	f := queueFixture(t, q)
	for tok, reorder := range map[string]bool{approverTok: true, humanTok: false, llmTok: false} {
		r := f.do(t, http.MethodGet, QueuePath, tok, nil)
		if r.code != http.StatusOK {
			t.Fatalf("%s: %d %s", tok, r.code, r.body)
		}
		if got := decodeQueue(t, r); got.CanReorder != reorder {
			t.Fatalf("%s: can_reorder %v, want %v", tok, got.CanReorder, reorder)
		}
	}
	got := decodeQueue(t, f.do(t, http.MethodGet, QueuePath, approverTok, nil))
	want := QueueResponse{
		Version: 7, CanReorder: true, MaxConcurrent: queueRuns,
		Waiting: []QueueWaiting{
			{Ref: ref, Alertname: "DiskFull", Severity: "critical", CreatedAt: clock.Add(-time.Hour), Pinned: true, Position: 1},
			{Ref: otherRef, Alertname: "PodCrashLooping", CreatedAt: clock},
			{Ref: thirdRef, Alertname: "NodeDown", Severity: "warning", CreatedAt: clock.Add(-2 * time.Hour)},
		},
		Running: []QueueRunning{
			{Ref: "inc-00000000000000dd", RunID: "auto-1", Status: incident.RunRunning, CreatedAt: clock, JobStarted: true, Job: "autosre-auto-1"},
			{Ref: "inc-00000000000000ee", RunID: "auto-2", Status: incident.RunQueued, CreatedAt: clock},
		},
		Recent: []QueueRecent{{Ref: "inc-00000000000000ff", RunID: "auto-0", Status: incident.RunFailed, Error: "turn budget exhausted", UpdatedAt: clock}},
	}
	gj, _ := json.Marshal(got)
	wj, _ := json.Marshal(want)
	if string(gj) != string(wj) {
		t.Fatalf("queue:\n got %s\nwant %s", gj, wj)
	}
	if q.maxAges[0] != queueAge || q.limits[0] != QueueWaitingLimit {
		t.Fatalf("read with age %s limit %d", q.maxAges[0], q.limits[0])
	}
	if n := testutil.ToFloat64(f.metrics.queue.WithLabelValues(endpointQueueRead, OutcomeOK)); n != 4 {
		t.Fatalf("read ok counted %v, want 4", n)
	}
	if r := f.do(t, http.MethodGet, QueuePath, "", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.code)
	}

	empty := &memQueue{}
	if r := queueFixture(t, empty).do(t, http.MethodGet, QueuePath, llmTok, nil); r.code != http.StatusOK ||
		!strings.Contains(string(r.body), `"waiting":[]`) || !strings.Contains(string(r.body), `"running":[]`) || !strings.Contains(string(r.body), `"recent":[]`) {
		t.Fatalf("empty queue: %d %s", r.code, r.body)
	}

	q.readErr = errors.New("db down")
	if r := f.do(t, http.MethodGet, QueuePath, llmTok, nil); r.code != http.StatusServiceUnavailable {
		t.Fatalf("read failure: %d %s", r.code, r.body)
	}
}

func TestQueueDisabled(t *testing.T) {
	f := newFixtureOpts(t, incident.TriageNew, nil, withQueue(nil))
	if r := f.do(t, http.MethodGet, QueuePath, approverTok, nil); r.code != http.StatusNotFound {
		t.Fatalf("read: %d %s", r.code, r.body)
	}
	if r := f.do(t, http.MethodPost, QueueMovesPath, approverTok, move(ref, "", 7)); r.code != http.StatusNotFound {
		t.Fatalf("move: %d %s", r.code, r.body)
	}
	if r := f.do(t, http.MethodGet, QueuePath, "", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("disabled read without token: %d", r.code)
	}
}

func TestQueueNeedsLimits(t *testing.T) {
	tokens, err := auth.NewTokens(map[string]auth.Actor{approverTok: {Name: "ben", Class: auth.ClassHuman, Approver: true}})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Tokens: tokens, Store: &memStore{}, Issues: &memIssues{}, Metrics: NewMetrics(prometheus.NewRegistry()), Queue: newMemQueue()}
	if _, err := NewHandler(o); err == nil {
		t.Fatal("queue without limits accepted")
	}
	o.AgentMaxIncidentAge, o.AgentMaxConcurrent = queueAge, queueRuns
	if _, err := NewHandler(o); err != nil {
		t.Fatal(err)
	}
}

func TestQueueMoveAuth(t *testing.T) {
	q := newMemQueue()
	f := queueFixture(t, q)
	for name, c := range map[string]struct {
		tok  string
		code int
	}{
		"no token":     {"", http.StatusUnauthorized},
		"bad token":    {"0123456789abcdef-bad", http.StatusUnauthorized},
		"non-approver": {humanTok, http.StatusForbidden},
		"llm":          {llmTok, http.StatusForbidden},
		"delegate":     {wikiTok, http.StatusForbidden},
	} {
		if r := f.do(t, http.MethodPost, QueueMovesPath, c.tok, move(otherRef, ref, 7)); r.code != c.code {
			t.Errorf("%s: %d %s, want %d", name, r.code, r.body, c.code)
		}
	}
	if len(q.moves) != 0 {
		t.Fatalf("refused moves reached the store: %+v", q.moves)
	}
	if n := testutil.ToFloat64(f.metrics.queue.WithLabelValues(endpointQueueMove, OutcomeForbidden)); n != 3 {
		t.Fatalf("forbidden counted %v, want 3", n)
	}

	is := oidctest.New(t)
	v, err := oidc.New(oidc.Config{IssuerURL: is.URL, Audience: oidctest.Audience, UserGroup: oidctest.UserGroup, ApproverGroup: oidctest.ApproverGroup})
	if err != nil {
		t.Fatal(err)
	}
	d := newFixtureOpts(t, incident.TriageNew, v, withQueue(newMemQueue()))
	for name, c := range map[string]struct {
		user string
		code int
	}{
		"non-approver user": {is.Token(t, "carl", oidctest.UserGroup), http.StatusForbidden},
		"approver user":     {is.Token(t, "carl", oidctest.UserGroup, oidctest.ApproverGroup), http.StatusOK},
	} {
		if r := d.doAs(t, http.MethodPost, QueueMovesPath, wikiTok, c.user, move(otherRef, ref, 7)); r.code != c.code {
			t.Errorf("delegate %s: %d %s, want %d", name, r.code, r.body, c.code)
		}
	}
	r := d.doAs(t, http.MethodGet, QueuePath, wikiTok, is.Token(t, "carl", oidctest.UserGroup, oidctest.ApproverGroup), nil)
	if r.code != http.StatusOK || !decodeQueue(t, r).CanReorder {
		t.Fatalf("delegated approver read: %d %s", r.code, r.body)
	}
	if r := d.do(t, http.MethodGet, QueuePath, wikiTok, nil); r.code != http.StatusUnauthorized {
		t.Fatalf("delegate read without user: %d", r.code)
	}
}

func TestQueueMove(t *testing.T) {
	q := newMemQueue()
	f := queueFixture(t, q)
	r := f.do(t, http.MethodPost, QueueMovesPath, approverTok, move(thirdRef, otherRef, 7))
	if r.code != http.StatusOK {
		t.Fatalf("move: %d %s", r.code, r.body)
	}
	m := decodeMove(t, r)
	if !m.Changed || m.Version != 8 || m.Queue == nil || m.Queue.Version != 8 {
		t.Fatalf("move response: %s", r.body)
	}
	var order []string
	for _, w := range m.Queue.Waiting {
		order = append(order, w.Ref)
	}
	if !slices.Equal(order, []string{ref, thirdRef, otherRef}) || !m.Queue.Waiting[1].Pinned || m.Queue.Waiting[1].Position != 2 {
		t.Fatalf("queue after move: %+v", m.Queue.Waiting)
	}
	got := q.moves[0]
	if got.Ref != thirdRef || got.Before != otherRef || got.Version != 7 || got.MaxAge != queueAge || got.Actor.Name != "ben" {
		t.Fatalf("store got %+v", got)
	}

	if r := f.do(t, http.MethodPost, QueueMovesPath, approverTok, move(otherRef, "", 7)); r.code != http.StatusConflict ||
		!strings.Contains(string(r.body), `"field":"expected_version"`) {
		t.Fatalf("stale move: %d %s", r.code, r.body)
	}
	if r := f.do(t, http.MethodPost, QueueMovesPath, approverTok, move("inc-0000000000000099", "", 8)); r.code != http.StatusConflict {
		t.Fatalf("move of an incident not waiting: %d %s", r.code, r.body)
	}
	if n := testutil.ToFloat64(f.metrics.queue.WithLabelValues(endpointQueueMove, OutcomeConflict)); n != 2 {
		t.Fatalf("conflicts counted %v, want 2", n)
	}
	if n := testutil.ToFloat64(f.metrics.queue.WithLabelValues(endpointQueueMove, OutcomeChanged)); n != 1 {
		t.Fatalf("changes counted %v, want 1", n)
	}

	q.readErr = errors.New("db down")
	r = f.do(t, http.MethodPost, QueueMovesPath, approverTok, move(otherRef, "", 8))
	if m := decodeMove(t, r); r.code != http.StatusOK || !m.Changed || m.Version != 9 || m.Queue != nil {
		t.Fatalf("move with failed reread: %d %s", r.code, r.body)
	}
	q.readErr, q.err = nil, errors.New("db down")
	if r := f.do(t, http.MethodPost, QueueMovesPath, approverTok, move(otherRef, "", 9)); r.code != http.StatusServiceUnavailable {
		t.Fatalf("store failure: %d %s", r.code, r.body)
	}
}

func TestQueueUnpin(t *testing.T) {
	q := newMemQueue()
	f := queueFixture(t, q)
	unpin := func(r string, v int64) map[string]any {
		return map[string]any{"ref": r, "unpin": true, "expected_version": v}
	}
	r := f.do(t, http.MethodPost, QueueMovesPath, approverTok, unpin(ref, 7))
	m := decodeMove(t, r)
	if r.code != http.StatusOK || !m.Changed || m.Version != 8 || m.Queue.Waiting[0].Pinned {
		t.Fatalf("unpin: %d %s", r.code, r.body)
	}
	r = f.do(t, http.MethodPost, QueueMovesPath, approverTok, unpin(otherRef, 8))
	if m := decodeMove(t, r); r.code != http.StatusOK || m.Changed || m.Version != 8 {
		t.Fatalf("unpin of an unpinned incident: %d %s", r.code, r.body)
	}
	if n := testutil.ToFloat64(f.metrics.queue.WithLabelValues(endpointQueueUnpin, OutcomeChanged)); n != 1 {
		t.Fatalf("unpin changes counted %v", n)
	}
	if n := testutil.ToFloat64(f.metrics.queue.WithLabelValues(endpointQueueUnpin, OutcomeUnchanged)); n != 1 {
		t.Fatalf("unpin no-ops counted %v", n)
	}
	if r := f.do(t, http.MethodPost, QueueMovesPath, approverTok, unpin(ref, 7)); r.code != http.StatusConflict {
		t.Fatalf("stale unpin: %d %s", r.code, r.body)
	}
	if n := len(q.moves); n != 3 {
		t.Fatalf("store saw %d changes, want 3", n)
	}
}

func TestQueueMoveBadBody(t *testing.T) {
	q := newMemQueue()
	f := queueFixture(t, q)
	for name, c := range map[string]struct {
		body  any
		code  int
		field string
	}{
		"bad ref":          {move("INC-1", "", 7), http.StatusBadRequest, "ref"},
		"missing ref":      {map[string]any{"expected_version": 7}, http.StatusBadRequest, "ref"},
		"bad before":       {move(ref, "nope", 7), http.StatusBadRequest, "before"},
		"unpin and before": {map[string]any{"ref": ref, "before": otherRef, "unpin": true, "expected_version": 7}, http.StatusBadRequest, "before"},
		"no version":       {map[string]any{"ref": ref}, http.StatusBadRequest, "expected_version"},
		"negative version": {move(ref, "", -1), http.StatusBadRequest, "expected_version"},
		"string version":   {map[string]any{"ref": ref, "expected_version": "7"}, http.StatusBadRequest, "expected_version"},
		"unknown field":    {map[string]any{"ref": ref, "expected_version": 7, "after": otherRef}, http.StatusBadRequest, "after"},
		"trailing data":    {`{"ref":"` + ref + `","expected_version":7} {}`, http.StatusBadRequest, "body"},
		"not an object":    {`[]`, http.StatusBadRequest, "body"},
		"too large":        {`{"ref":"` + ref + `","before":"` + strings.Repeat(" ", maxBody) + `","expected_version":7}`, http.StatusBadRequest, "body"},
	} {
		r := f.do(t, http.MethodPost, QueueMovesPath, approverTok, c.body)
		var e errorBody
		_ = json.Unmarshal(r.body, &e)
		if r.code != c.code || e.Field != c.field {
			t.Errorf("%s: %d %s, want %d field %s", name, r.code, r.body, c.code, c.field)
		}
	}
	req, err := http.NewRequest(http.MethodPost, f.srv.URL+QueueMovesPath, strings.NewReader(`{"ref":"`+ref+`","expected_version":7}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+approverTok)
	req.Header.Set("Content-Type", "text/plain")
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: %d", resp.StatusCode)
	}
	if len(q.moves) != 0 {
		t.Fatalf("bad bodies reached the store: %+v", q.moves)
	}
}
