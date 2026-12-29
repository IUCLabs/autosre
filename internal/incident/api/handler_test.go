package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
)

const (
	approverTok = "0123456789abcdef-ben"
	humanTok    = "0123456789abcdef-sam"
	llmTok      = "0123456789abcdef-llm"
	wikiTok     = "0123456789abcdef-wiki"
	ref         = "inc-00000000000000aa"
	otherRef    = "inc-00000000000000bb"
)

var clock = time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)

type event struct {
	from, to, actor, class, reason string
}

// memStore applies the real transition rules to in-memory incidents, as the Postgres store does.
type memStore struct {
	mu      sync.Mutex
	byRef   map[string]*incident.View
	events  []event
	filters []incident.Filter
	err     error
	// held is how many held issues each incident has for a will_fix, wont_fix or duplicate move to settle.
	held        int64
	inv         memInvestigation
	transcripts []memTranscript
}

func (m *memStore) List(_ context.Context, f incident.Filter) ([]incident.View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.filters = append(m.filters, f)
	if m.err != nil {
		return nil, m.err
	}
	if _, ok := m.byRef[f.Before]; f.Before != "" && !ok {
		return nil, incident.ErrUnknownCursor
	}
	out := []incident.View{}
	for _, v := range m.byRef {
		out = append(out, *v)
	}
	return out, nil
}

func (m *memStore) Triage(_ context.Context, t incident.Transition) (incident.View, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return incident.View{}, false, m.err
	}
	v, ok := m.byRef[t.Ref]
	if !ok {
		return incident.View{}, false, incident.ErrNotFound
	}
	if t.Expect != "" && t.Expect != v.TriageState {
		return incident.View{}, false, incident.ErrStale
	}
	if v.TriageState == t.To {
		if !incident.MaySet(t.Actor, t.To) {
			return incident.View{}, false, incident.ErrForbidden
		}
		return *v, false, nil
	}
	if err := incident.CheckTransition(v.TriageState, t.To, t.Actor, t.Reason); err != nil {
		return incident.View{}, false, err
	}
	m.events = append(m.events, event{v.TriageState, t.To, t.Actor.Name, string(t.Actor.Class), t.Reason})
	v.TriageState, v.TriageReason, v.TriageActor, v.TriageActorClass, v.TriageAt = t.To, t.Reason, t.Actor.Name, string(t.Actor.Class), clock
	if t.To == incident.TriageDuplicate {
		v.Links = []incident.Link{{Kind: incident.LinkDuplicateOf, Direction: incident.LinkOutbound, Ref: t.DuplicateOf, Actor: t.Actor.Name, ActorClass: string(t.Actor.Class), CreatedAt: clock}}
	}
	v.TriageVia, v.TriageSubject = t.Actor.Via, t.Actor.Subject
	out := *v
	switch t.To {
	case incident.TriageWillFix:
		out.IssuesReleased, m.held = m.held, 0
	case incident.TriageWontFix, incident.TriageDuplicate:
		out.IssuesCancelled, m.held = m.held, 0
	}
	return out, true, nil
}

type fixture struct {
	store   *memStore
	issues  *memIssues
	metrics *Metrics
	srv     *httptest.Server
}

func newFixture(t *testing.T, state string) *fixture {
	t.Helper()
	return newFixtureWith(t, state, nil)
}

func newFixtureWith(t *testing.T, state string, users auth.UserVerifier) *fixture {
	t.Helper()
	return newFixtureOpts(t, state, users, nil)
}

func newFixtureOpts(t *testing.T, state string, users auth.UserVerifier, opts func(*Options)) *fixture {
	t.Helper()
	tokens, err := auth.NewTokens(map[string]auth.Actor{
		approverTok: {Name: "ben", Class: auth.ClassHuman, Approver: true},
		humanTok:    {Name: "sam", Class: auth.ClassHuman},
		llmTok:      {Name: "investigator", Class: auth.ClassLLM},
		wikiTok:     {Name: "wiki", Class: auth.ClassDelegate},
	})
	if err != nil {
		t.Fatal(err)
	}
	if users != nil {
		tokens.SetUserVerifier(users)
	}
	f := &fixture{
		store:   &memStore{byRef: map[string]*incident.View{ref: {Ref: ref, AlertStatus: "firing", TriageState: state, TriageActor: "autosre", TriageActorClass: "system"}}},
		issues:  &memIssues{},
		metrics: NewMetrics(prometheus.NewRegistry()),
	}
	o := Options{Tokens: tokens, Store: f.store, Issues: f.issues, Targets: testTargets(t), Metrics: f.metrics, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return clock }}
	if opts != nil {
		opts(&o)
	}
	h, err := NewHandler(o)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux.Handle)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.srv = &httptest.Server{Listener: ln, Config: &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}}
	f.srv.Start()
	t.Cleanup(f.srv.Close)
	return f
}

type reply struct {
	code int
	body []byte
}

func (f *fixture) do(t *testing.T, method, path, token string, body any) reply {
	t.Helper()
	return f.doAs(t, method, path, token, "", body)
}

func (f *fixture) doAs(t *testing.T, method, path, token, userTok string, body any) reply {
	t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequest(method, f.srv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if userTok != "" {
		req.Header.Set(auth.UserTokenHeader, userTok)
	}
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return reply{code: resp.StatusCode, body: b}
}

func (f *fixture) triage(t *testing.T, token string, req TriageRequest) (reply, TriageResponse) {
	t.Helper()
	return f.triageAs(t, token, "", req)
}

func (f *fixture) triageAs(t *testing.T, token, userTok string, req TriageRequest) (reply, TriageResponse) {
	t.Helper()
	r := f.doAs(t, http.MethodPost, "/api/v1/incidents/"+ref+"/triage", token, userTok, req)
	var tr TriageResponse
	if r.code == http.StatusOK {
		if err := json.Unmarshal(r.body, &tr); err != nil {
			t.Fatal(err)
		}
	}
	return r, tr
}

// The phase 2 check: an llm token is refused when it tries to set will_fix; an approver is not.
func TestWillFixNeedsApprover(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	for _, tok := range []string{llmTok, humanTok} {
		if r, _ := f.triage(t, tok, TriageRequest{State: incident.TriageWillFix}); r.code != http.StatusForbidden {
			t.Fatalf("will_fix by non-approver: %d %s", r.code, r.body)
		}
	}
	if len(f.store.events) != 0 {
		t.Fatalf("refused call recorded %v", f.store.events)
	}
	r, tr := f.triage(t, approverTok, TriageRequest{State: incident.TriageWillFix, ExpectedState: incident.TriageInvestigating})
	if r.code != http.StatusOK || !tr.Changed || tr.Incident.TriageState != incident.TriageWillFix || tr.Incident.TriageActor != "ben" || tr.Incident.TriageActorClass != "human" {
		t.Fatalf("approver will_fix: %d %s", r.code, r.body)
	}
	r, tr = f.triage(t, approverTok, TriageRequest{State: incident.TriageWillFix})
	if r.code != http.StatusOK || tr.Changed {
		t.Fatalf("repeat will_fix: %d %s", r.code, r.body)
	}
	if want := []event{{incident.TriageInvestigating, incident.TriageWillFix, "ben", "human", ""}}; len(f.store.events) != 1 || f.store.events[0] != want[0] {
		t.Fatalf("events = %v", f.store.events)
	}
	if testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeForbidden)) != 2 ||
		testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeChanged)) != 1 ||
		testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeUnchanged)) != 1 ||
		testutil.ToFloat64(f.metrics.transitions.WithLabelValues(incident.TriageWillFix, "human")) != 1 {
		t.Fatal("metrics not recorded")
	}
}

// The response says how many held issues the move released or cancelled; the counts never appear on the incident itself.
func TestTriageReportsSettledIssues(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	f.store.held = 2
	r, tr := f.triage(t, approverTok, TriageRequest{State: incident.TriageWillFix})
	if r.code != http.StatusOK || tr.IssuesReleased != 2 || tr.IssuesCancelled != 0 {
		t.Fatalf("will_fix: %d %s", r.code, r.body)
	}
	if strings.Contains(string(r.body), "issues_cancelled") || strings.Count(string(r.body), "issues_released") != 1 {
		t.Fatalf("counts leaked onto the incident or zero count shown: %s", r.body)
	}
	if r, tr = f.triage(t, approverTok, TriageRequest{State: incident.TriageWillFix}); tr.IssuesReleased != 0 || strings.Contains(string(r.body), "issues_released") {
		t.Fatalf("repeat will_fix reported a release: %s", r.body)
	}

	f = newFixture(t, incident.TriageNew)
	f.store.held = 1
	if r, tr := f.triage(t, approverTok, TriageRequest{State: incident.TriageWontFix, Reason: "noise"}); r.code != http.StatusOK || tr.IssuesCancelled != 1 || tr.IssuesReleased != 0 {
		t.Fatalf("wont_fix: %d %s", r.code, r.body)
	}
}

func TestTriageResponses(t *testing.T) {
	cases := []struct {
		name  string
		state string
		token string
		body  any
		ctype string
		path  string
		want  int
		field string
	}{
		{name: "llm investigates", state: incident.TriageNew, token: llmTok, body: TriageRequest{State: "investigating"}, want: http.StatusOK},
		{name: "llm marks duplicate with reason", state: incident.TriageNew, token: llmTok, body: TriageRequest{State: "duplicate", Reason: "same as inc-1", DuplicateOf: otherRef}, want: http.StatusOK},
		{name: "duplicate without reason", state: incident.TriageNew, token: llmTok, body: TriageRequest{State: "duplicate", DuplicateOf: otherRef}, want: http.StatusBadRequest, field: "reason"},
		{name: "duplicate without target", state: incident.TriageNew, token: llmTok, body: TriageRequest{State: "duplicate", Reason: "same"}, want: http.StatusBadRequest, field: "duplicate_of"},
		{name: "duplicate of itself", state: incident.TriageNew, token: llmTok, body: TriageRequest{State: "duplicate", Reason: "same", DuplicateOf: ref}, want: http.StatusBadRequest, field: "duplicate_of"},
		{name: "duplicate of a malformed ref", state: incident.TriageNew, token: llmTok, body: TriageRequest{State: "duplicate", Reason: "same", DuplicateOf: "42"}, want: http.StatusBadRequest, field: "duplicate_of"},
		{name: "target on another state", state: incident.TriageNew, token: llmTok, body: TriageRequest{State: "investigating", DuplicateOf: otherRef}, want: http.StatusBadRequest, field: "duplicate_of"},
		{name: "wont_fix without reason", state: incident.TriageNew, token: approverTok, body: TriageRequest{State: "wont_fix", Reason: "  "}, want: http.StatusBadRequest, field: "reason"},
		{name: "llm reopens wont_fix", state: incident.TriageWontFix, token: llmTok, body: TriageRequest{State: "investigating"}, want: http.StatusForbidden, field: "state"},
		{name: "plain human reopens wont_fix", state: incident.TriageWontFix, token: humanTok, body: TriageRequest{State: "investigating"}, want: http.StatusForbidden, field: "state"},
		{name: "approver reopens wont_fix", state: incident.TriageWontFix, token: approverTok, body: TriageRequest{State: "investigating"}, want: http.StatusOK},
		{name: "llm closes", state: incident.TriageFixed, token: llmTok, body: TriageRequest{State: "closed"}, want: http.StatusForbidden, field: "state"},
		{name: "human closes fixed", state: incident.TriageFixed, token: humanTok, body: TriageRequest{State: "closed"}, want: http.StatusOK},
		{name: "invalid source", state: incident.TriageNew, token: approverTok, body: TriageRequest{State: "fixed"}, want: http.StatusConflict, field: "state"},
		{name: "plain human leaves will_fix", state: incident.TriageWillFix, token: humanTok, body: TriageRequest{State: "fixed"}, want: http.StatusForbidden, field: "state"},
		{name: "stale expectation", state: incident.TriageNeedsInfo, token: llmTok, body: TriageRequest{State: "investigating", ExpectedState: "new"}, want: http.StatusConflict, field: "expected_state"},
		{name: "unknown state", state: incident.TriageNew, token: approverTok, body: TriageRequest{State: "done"}, want: http.StatusBadRequest, field: "state"},
		{name: "unknown expected state", state: incident.TriageNew, token: approverTok, body: TriageRequest{State: "investigating", ExpectedState: "open"}, want: http.StatusBadRequest, field: "expected_state"},
		{name: "missing state", state: incident.TriageNew, token: approverTok, body: `{}`, want: http.StatusBadRequest, field: "state"},
		{name: "unknown field", state: incident.TriageNew, token: approverTok, body: `{"state":"investigating","actor":"ben"}`, want: http.StatusBadRequest, field: "body"},
		{name: "trailing data", state: incident.TriageNew, token: approverTok, body: `{"state":"investigating"} {}`, want: http.StatusBadRequest, field: "body"},
		{name: "trailing brace", state: incident.TriageNew, token: approverTok, body: `{"state":"investigating"}}`, want: http.StatusBadRequest, field: "body"},
		{name: "control characters in reason", state: incident.TriageNew, token: approverTok, body: TriageRequest{State: "wont_fix", Reason: "a\x1bb"}, want: http.StatusBadRequest, field: "reason"},
		{name: "reason too long", state: incident.TriageNew, token: approverTok, body: TriageRequest{State: "wont_fix", Reason: strings.Repeat("a", MaxReason+1)}, want: http.StatusBadRequest, field: "reason"},
		{name: "body too large", state: incident.TriageNew, token: approverTok, body: `{"state":"investigating","reason":"` + strings.Repeat("a", maxBody) + `"}`, want: http.StatusBadRequest, field: "body"},
		{name: "wrong content type", state: incident.TriageNew, token: approverTok, body: TriageRequest{State: "investigating"}, ctype: "text/plain", want: http.StatusUnsupportedMediaType},
		{name: "unknown incident", state: incident.TriageNew, token: approverTok, body: TriageRequest{State: "investigating"}, path: "/api/v1/incidents/inc-00000000000000bb/triage", want: http.StatusNotFound},
		{name: "malformed ref", state: incident.TriageNew, token: approverTok, body: TriageRequest{State: "investigating"}, path: "/api/v1/incidents/42/triage", want: http.StatusNotFound},
		{name: "no token", state: incident.TriageNew, body: TriageRequest{State: "investigating"}, want: http.StatusUnauthorized},
		{name: "bad token", state: incident.TriageNew, token: approverTok + "x", body: TriageRequest{State: "investigating"}, want: http.StatusUnauthorized},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, c.state)
			path := c.path
			if path == "" {
				path = "/api/v1/incidents/" + ref + "/triage"
			}
			var r reply
			if c.ctype != "" {
				j, _ := json.Marshal(c.body)
				req, _ := http.NewRequest(http.MethodPost, f.srv.URL+path, bytes.NewReader(j))
				req.Header.Set("Content-Type", c.ctype)
				req.Header.Set("Authorization", "Bearer "+c.token)
				resp, err := f.srv.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				r.code = resp.StatusCode
			} else {
				r = f.do(t, http.MethodPost, path, c.token, c.body)
			}
			if r.code != c.want {
				t.Fatalf("status %d, want %d: %s", r.code, c.want, r.body)
			}
			if c.field != "" {
				var e errorBody
				if err := json.Unmarshal(r.body, &e); err != nil || e.Field != c.field {
					t.Fatalf("error field = %q, want %q (%s)", e.Field, c.field, r.body)
				}
			}
			if c.want != http.StatusOK && len(f.store.events) != 0 {
				t.Fatalf("refused call recorded %v", f.store.events)
			}
		})
	}
}

func TestTriageStoreFailures(t *testing.T) {
	for err, want := range map[error]int{
		incident.ErrConflict:       http.StatusConflict,
		incident.ErrTargetNotFound: http.StatusBadRequest,
		incident.ErrTargetCycle:    http.StatusConflict,
		incident.ErrTargetChanged:  http.StatusConflict,
		errors.New("db down"):      http.StatusServiceUnavailable,
	} {
		f := newFixture(t, incident.TriageClosed)
		f.store.err = err
		if r, _ := f.triage(t, humanTok, TriageRequest{State: incident.TriageInvestigating}); r.code != want {
			t.Errorf("%v: status %d, want %d", err, r.code, want)
		}
		if strings.Contains(f.do(t, http.MethodGet, ListPath, humanTok, nil).string(), "db down") {
			t.Error("store error leaked to the caller")
		}
	}
}

func (r reply) string() string { return string(r.body) }

// The duplicate_of target reaches the store, and the incident's links come back on the triage response and the list.
func TestDuplicateLinkShown(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	r, tr := f.triage(t, llmTok, TriageRequest{State: incident.TriageDuplicate, Reason: "same disk", DuplicateOf: " " + otherRef + " "})
	if r.code != http.StatusOK || !tr.Changed {
		t.Fatalf("duplicate: %d %s", r.code, r.body)
	}
	want := incident.Link{Kind: "duplicate_of", Direction: "outbound", Ref: otherRef, Actor: "investigator", ActorClass: "llm", CreatedAt: clock}
	if len(tr.Incident.Links) != 1 || tr.Incident.Links[0] != want {
		t.Fatalf("links = %+v", tr.Incident.Links)
	}
	l := f.do(t, http.MethodGet, ListPath, humanTok, nil)
	if !strings.Contains(l.string(), `"links":[{"kind":"duplicate_of","direction":"outbound","ref":"`+otherRef+`"`) {
		t.Fatalf("list lacks the link: %s", l.body)
	}
}

func TestList(t *testing.T) {
	f := newFixture(t, incident.TriageWontFix)
	r := f.do(t, http.MethodGet, ListPath+"?state=wont_fix,new&state=closed&open=true&alert_status=firing&stale_wont_fix=true&before="+ref+"&limit=1", llmTok, nil)
	if r.code != http.StatusOK {
		t.Fatalf("list: %d %s", r.code, r.body)
	}
	var lr ListResponse
	if err := json.Unmarshal(r.body, &lr); err != nil {
		t.Fatal(err)
	}
	if len(lr.Incidents) != 1 || lr.Incidents[0].Ref != ref || lr.Next != ref {
		t.Fatalf("list = %+v", lr)
	}
	got := f.store.filters[0]
	if strings.Join(got.States, ",") != "wont_fix,new,closed" || got.Open == nil || !*got.Open || got.AlertStatus != "firing" ||
		!got.StaleWontFix || got.Before != ref || got.Limit != 1 || !got.Now.Equal(clock) {
		t.Fatalf("filter = %+v", got)
	}

	r = f.do(t, http.MethodGet, ListPath, humanTok, nil)
	lr = ListResponse{}
	if err := json.Unmarshal(r.body, &lr); err != nil || r.code != http.StatusOK || lr.Next != "" {
		t.Fatalf("default list: %d %s", r.code, r.body)
	}
	if d := f.store.filters[1]; d.Limit != DefaultLimit || d.States != nil || d.Open != nil || d.StaleWontFix || d.AlertStatus != "" {
		t.Fatalf("default filter = %+v", d)
	}

	for _, q := range []string{"state=open", "open=maybe", "alert_status=open", "stale_wont_fix=1x", "before=42", "before=iss-00000000000000aa", "before=inc-00000000000000ff", "limit=0", "limit=501", "sort=id", "open=true&open=false"} {
		if r := f.do(t, http.MethodGet, ListPath+"?"+q, humanTok, nil); r.code != http.StatusBadRequest {
			t.Errorf("%s: status %d", q, r.code)
		}
	}
	if r := f.do(t, http.MethodGet, ListPath, "", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("list without token: %d", r.code)
	}
	f.store.err = errors.New("db down")
	if r := f.do(t, http.MethodGet, ListPath, humanTok, nil); r.code != http.StatusServiceUnavailable {
		t.Fatalf("store failure: %d", r.code)
	}
}

func TestNewHandlerValidates(t *testing.T) {
	tokens, _ := auth.NewTokens(map[string]auth.Actor{llmTok: {Name: "investigator", Class: auth.ClassLLM}})
	m := NewMetrics(prometheus.NewRegistry())
	for name, o := range map[string]Options{
		"no tokens":  {Store: &memStore{}, Issues: &memIssues{}, Metrics: m},
		"no store":   {Tokens: tokens, Issues: &memIssues{}, Metrics: m},
		"no issues":  {Tokens: tokens, Store: &memStore{}, Metrics: m},
		"no metrics": {Tokens: tokens, Store: &memStore{}, Issues: &memIssues{}},
	} {
		if _, err := NewHandler(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
