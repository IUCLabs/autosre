package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/issue/provider/providertest"
)

const (
	testToken         = "0123456789abcdef-api"
	wikiToken         = "0123456789abcdef-wiki"
	acceptedIncident  = "inc-00000000000000aa"
	undecidedIncident = "inc-00000000000000cc"
)

func testTokens(t *testing.T) *auth.Tokens {
	t.Helper()
	tok, err := auth.NewTokens(map[string]auth.Actor{testToken: {Name: "investigator", Class: auth.ClassLLM}, wikiToken: {Name: "wiki", Class: auth.ClassDelegate}})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// memDB stores requests and issue rows together, serving both the API and the writer, as the two tables do.
type memDB struct {
	mu    sync.Mutex
	now   func() time.Time
	rows  []*memIssue
	byKey map[string]*memIssue
	// incidents maps an incident ref to its triage state.
	incidents map[string]string
	// filters records List calls; listed and listErr answer them.
	filters []issue.ListFilter
	listed  []issue.Summary
	listErr error
}

type memIssue struct {
	issue.Job
	key, hash, state, externalID, token string
	incidentRef                         string
	leaseUntil                          time.Time
}

func newMemDB(now func() time.Time) *memDB {
	return &memDB{now: now, byKey: map[string]*memIssue{}, incidents: map[string]string{
		acceptedIncident: "will_fix", undecidedIncident: "investigating",
	}}
}

func (m *memDB) Submit(_ context.Context, s Submission) (Status, Outcome, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.byKey[s.Key]; ok {
		if r.hash != s.Hash {
			return Status{}, Conflict, nil
		}
		return r.status(), Duplicate, nil
	}
	state := StatePending
	if s.IncidentRef != "" {
		triage, ok := m.incidents[s.IncidentRef]
		if !ok {
			return Status{}, 0, ErrUnknownIncidentRef
		}
		if triage != "will_fix" {
			state = StateHeld
		}
	}
	r := &memIssue{Job: issue.Job{ID: int64(len(m.rows) + 1), Ref: s.Ref, Target: s.Target, Title: s.Title, Body: s.Body, Labels: s.Labels},
		key: s.Key, hash: s.Hash, state: state, incidentRef: s.IncidentRef}
	m.rows = append(m.rows, r)
	m.byKey[s.Key] = r
	return r.status(), Accepted, nil
}

func (m *memDB) find(ref string) *memIssue {
	for _, r := range m.rows {
		if r.Ref == ref {
			return r
		}
	}
	return nil
}

func (r *memIssue) status() Status {
	var ext *string
	if r.externalID != "" {
		ext = &r.externalID
	}
	return newStatus(r.Ref, r.state, &r.Target.Provider, &r.Target.Path, ext)
}

func (m *memDB) Lookup(_ context.Context, ref string) (Status, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.find(ref); r != nil {
		return r.status(), true, nil
	}
	return Status{}, false, nil
}

func (m *memDB) Claim(_ context.Context, limit int, lease time.Duration, token string, exclude []string) ([]issue.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []issue.Job
	for _, r := range m.rows {
		if len(out) < limit && r.state == "pending" && r.token == "" && !slices.Contains(exclude, r.Target.Provider) {
			r.token, r.leaseUntil = token, m.now().Add(lease)
			r.Attempts++
			r.FirstAttemptAt = m.now()
			out = append(out, r.Job)
		}
	}
	return out, nil
}

func (m *memDB) Created(_ context.Context, id int64, token, ext string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.rows[id-1]
	if r.token != token {
		return false, nil
	}
	r.state, r.externalID, r.token = "created", ext, ""
	return true, nil
}

func (m *memDB) Failed(_ context.Context, id int64, token, _ string, _ time.Duration, _ bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.rows[id-1]; r.token == token {
		r.token = ""
	}
	return nil
}

func (m *memDB) Abandon(_ context.Context, id int64, token, _ string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.rows[id-1]
	if r.token != token {
		return false, nil
	}
	r.state, r.token = "failed", ""
	return true, nil
}

func (m *memDB) Pending(context.Context) (int64, error) { return 0, nil }

type fixture struct {
	t       *testing.T
	srv     *httptest.Server
	db      *memDB
	gh      *providertest.Fake
	wiki    *providertest.Fake
	reg     *provider.Registry
	metrics *Metrics
	refs    int
	// userTok is sent as the user token header on every request when set.
	userTok string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, nil)
}

func newFixtureWith(t *testing.T, users auth.UserVerifier) *fixture {
	t.Helper()
	tokens := testTokens(t)
	if users != nil {
		tokens.SetUserVerifier(users)
	}
	now := func() time.Time { return time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC) }
	f := &fixture{t: t, db: newMemDB(now), gh: providertest.New("github", now), wiki: providertest.New("wiki", now)}
	f.gh.Caps.Labels = true
	f.wiki.Caps.Private = true
	reg, err := provider.NewRegistry(f.gh, f.wiki)
	if err != nil {
		t.Fatal(err)
	}
	f.reg = reg
	tg := func(p, path string) provider.Target { return provider.Target{Provider: p, Path: path} }
	targets, err := issue.NewTargets(reg,
		[]provider.Target{tg("github", "IUCLabs/autosre"), tg("github", "IUCLabs/puppet-prod"), tg("wiki", "sre/incidents")},
		[]provider.Target{tg("github", "IUCLabs/puppet-prod")})
	if err != nil {
		t.Fatal(err)
	}
	f.metrics = NewMetrics(prometheus.NewRegistry())
	h, err := NewHandler(Options{
		Tokens: tokens, Targets: targets, Labels: []string{"bug", "Enhancement", "priority/high"}, Store: f.db, Metrics: f.metrics,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		NewRef: func() (string, error) {
			f.refs++
			return fmt.Sprintf("iss-%016x", f.refs), nil
		},
	})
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
	code   int
	status Status
	err    errorBody
	raw    string
}

func (f *fixture) do(method, path, token, ctype string, body []byte) reply {
	f.t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if f.userTok != "" {
		req.Header.Set(auth.UserTokenHeader, f.userTok)
	}
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	r := reply{code: resp.StatusCode, raw: string(b)}
	_ = json.Unmarshal(b, &r.status)
	_ = json.Unmarshal(b, &r.err)
	return r
}

func (f *fixture) post(body map[string]any) reply {
	f.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.do(http.MethodPost, CreatePath, testToken, "application/json", b)
}

func bug() map[string]any {
	return map[string]any{
		"kind":            "bug",
		"target":          "github:IUCLabs/autosre",
		"title":           "Writer retries a permanent error forever",
		"idempotency_key": "inc-1:bug:1",
		"incident_ref":    acceptedIncident,
		"problem":         "A request GitHub rejects as malformed is retried every hour.",
		"expected":        "The row is marked failed.",
		"actual":          "The row stays pending.",
		"reproduce":       []string{"Queue an issue with an invalid label", "Run the writer twice"},
		"acceptance":      []string{"Rows that fail with a validation error end in state failed"},
	}
}

func feat() map[string]any {
	return map[string]any{
		"kind":            "feat",
		"target":          map[string]any{"provider": "github", "repo": "IUCLabs/autosre"},
		"title":           "Expose issue state in the API",
		"idempotency_key": "feat-2",
		"need":            "Callers cannot tell whether their issue was written.",
		"proposal":        []string{"Add a status endpoint"},
		"acceptance":      []string{"A caller can read the state by reference"},
	}
}

func with(m map[string]any, kv ...any) map[string]any {
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(m, kv[i].(string))
			continue
		}
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func fieldNames(r reply) []string {
	var out []string
	for _, f := range r.err.Fields {
		out = append(out, f.Field)
	}
	return out
}

func TestAuth(t *testing.T) {
	f := newFixture(t)
	body, _ := json.Marshal(bug())
	for name, c := range map[string]struct {
		header string
		want   int
	}{
		"missing":      {"", http.StatusUnauthorized},
		"wrong scheme": {"Basic " + testToken, http.StatusUnauthorized},
		"wrong token":  {"Bearer " + testToken + "x", http.StatusUnauthorized},
		"prefix only":  {"Bearer " + testToken[:8], http.StatusUnauthorized},
		"empty bearer": {"Bearer ", http.StatusUnauthorized},
		"padded":       {"Bearer  " + testToken + " ", http.StatusAccepted},
	} {
		req, _ := http.NewRequest(http.MethodPost, f.srv.URL+CreatePath, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if c.header != "" {
			req.Header.Set("Authorization", c.header)
		}
		resp, err := f.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, c.want)
		}
		if c.want == http.StatusUnauthorized && resp.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: no WWW-Authenticate", name)
		}
	}
	if r := f.do(http.MethodGet, "/api/v1/issues/iss-0000000000000001", "nope", "", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("GET without token: %d", r.code)
	}
	if got := testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeUnauthorized)); got != 6 {
		t.Fatalf("unauthorized = %v, want 6", got)
	}
	if NewHandlerErr := func() error { _, err := NewHandler(Options{}); return err }(); NewHandlerErr == nil {
		t.Fatal("handler built without a token")
	}
}

func TestValidation(t *testing.T) {
	long := strings.Repeat("a", MaxText+1)
	many := make([]string, MaxItems+1)
	for i := range many {
		many[i] = "step"
	}
	for _, c := range []struct {
		name   string
		body   map[string]any
		fields []string
	}{
		{"missing kind", with(bug(), "kind", nil), []string{"kind", "problem", "expected", "actual", "reproduce", "acceptance"}},
		{"bad kind", with(bug(), "kind", "chore"), []string{"kind", "problem", "expected", "actual", "reproduce", "acceptance"}},
		{"missing target", with(bug(), "target", nil), []string{"target"}},
		{"null target", with(bug(), "target", json.RawMessage("null")), []string{"target"}},
		{"target shape", with(bug(), "target", "github:../x"), []string{"target"}},
		{"target object extra", with(bug(), "target", map[string]any{"provider": "github", "repo": "IUCLabs/autosre", "x": 1}), []string{"target"}},
		{"target not allowed", with(bug(), "target", "IUCLabs/golib"), []string{"target"}},
		{"target invalid repo", with(bug(), "target", "github:IUCLabs"), []string{"target"}},
		{"unknown provider", with(bug(), "target", "gitlab:o/r"), []string{"target"}},
		{"missing title", with(bug(), "title", "  "), []string{"title"}},
		{"long title", with(bug(), "title", strings.Repeat("x", MaxTitle+1)), []string{"title"}},
		{"multiline title", with(bug(), "title", "a\nb"), []string{"title"}},
		{"control title", with(bug(), "title", "a\x07b"), []string{"title"}},
		{"bidi title", with(bug(), "title", "a\u202eb"), []string{"title"}},
		{"missing key", with(bug(), "idempotency_key", nil), []string{"idempotency_key"}},
		{"bad key", with(bug(), "idempotency_key", "a b"), []string{"idempotency_key"}},
		{"long key", with(bug(), "idempotency_key", strings.Repeat("k", MaxKey+1)), []string{"idempotency_key"}},
		{"missing problem", with(bug(), "problem", nil), []string{"problem"}},
		{"long problem", with(bug(), "problem", long), []string{"problem"}},
		{"empty reproduce", with(bug(), "reproduce", []string{}), []string{"reproduce"}},
		{"too many reproduce", with(bug(), "reproduce", many), []string{"reproduce"}},
		{"long item", with(bug(), "acceptance", []string{strings.Repeat("a", MaxItem+1)}), []string{"acceptance[0]"}},
		{"multiline item", with(bug(), "reproduce", []string{"ok", "a\nb"}), []string{"reproduce[1]"}},
		{"blank item", with(bug(), "reproduce", []string{" "}), []string{"reproduce[0]"}},
		{"feat field on bug", with(bug(), "need", "x"), []string{"need"}},
		{"bug field on feat", with(feat(), "problem", "x", "reproduce", []string{"x"}), []string{"problem", "reproduce"}},
		{"feat missing proposal", with(feat(), "proposal", nil), []string{"proposal"}},
		{"bad severity", with(bug(), "severity", "sev1"), []string{"severity"}},
		{"label not allowed", with(bug(), "labels", []string{"bug", "wontfix"}), []string{"labels[1]"}},
		{"too many labels", with(bug(), "labels", []string{"bug", "Enhancement", "priority/high", "a", "b", "c"}), []string{"labels", "labels[3]", "labels[4]", "labels[5]"}},
		{"repeated label", with(bug(), "labels", []string{"bug", "BUG"}), []string{"labels[1]"}},
		{"labels on wiki", with(bug(), "target", "wiki:sre/incidents", "labels", []string{"bug"}), []string{"labels"}},
		{"bad incident ref", with(bug(), "incident_ref", "INC-1"), []string{"incident_ref"}},
		{"bug without incident", with(bug(), "incident_ref", nil), []string{"incident_ref"}},
		{"bug with blank incident", with(bug(), "incident_ref", "  "), []string{"incident_ref"}},
		{"issue ref as incident", with(bug(), "incident_ref", "iss-00000000000000aa"), []string{"incident_ref"}},
		{"feat with bad incident ref", with(feat(), "incident_ref", "iss-00000000000000aa"), []string{"incident_ref"}},
		{"unknown incident ref", with(bug(), "incident_ref", "inc-00000000000000bb"), []string{"incident_ref"}},
		{"evidence on public", with(bug(), "evidence", []string{"log"}), []string{"evidence"}},
		{"empty evidence", with(bug(), "target", "github:IUCLabs/puppet-prod", "evidence", []string{}), []string{"evidence"}},
		{"marker forgery", with(bug(), "actual", "<!-- sre-incident:iss-0000000000000009 -->"), []string{"actual"}},
		{"marker forgery in evidence", with(bug(), "target", "wiki:sre/incidents", "evidence", []string{"sre-incident:iss-0000000000000009"}), []string{"evidence[0]"}},
		{"unknown field", with(bug(), "assignee", "x"), []string{"assignee"}},
		{"wrong type", with(bug(), "reproduce", "one step"), []string{"reproduce"}},
	} {
		f := newFixture(t)
		r := f.post(c.body)
		if r.code != http.StatusBadRequest || !slices.Equal(fieldNames(r), c.fields) {
			t.Errorf("%s: %d fields=%v, want 400 %v (%s)", c.name, r.code, fieldNames(r), c.fields, r.raw)
		}
		if f.db.rows != nil {
			t.Errorf("%s: invalid request stored", c.name)
		}
		if testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeInvalid)) != 1 {
			t.Errorf("%s: invalid not counted", c.name)
		}
	}
}

func TestBodyLimitsAndType(t *testing.T) {
	f := newFixture(t)
	b, _ := json.Marshal(bug())
	if r := f.do(http.MethodPost, CreatePath, testToken, "text/plain", b); r.code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: %d", r.code)
	}
	if r := f.do(http.MethodPost, CreatePath, testToken, "application/json; charset=utf-8", b); r.code != http.StatusAccepted {
		t.Fatalf("json with charset: %d %s", r.code, r.raw)
	}
	big := append([]byte(`{"title":"`), bytes.Repeat([]byte("a"), maxRequestBody)...)
	if r := f.do(http.MethodPost, CreatePath, testToken, "application/json", big); r.code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: %d", r.code)
	}
	if r := f.do(http.MethodPost, CreatePath, testToken, "application/json", append(b, []byte(` {}`)...)); r.code != http.StatusBadRequest {
		t.Fatalf("trailing data: %d", r.code)
	}
	if r := f.do(http.MethodPost, CreatePath, testToken, "application/json", []byte(`[1]`)); r.code != http.StatusBadRequest {
		t.Fatalf("array body: %d", r.code)
	}
}

// Hostile values in any public text field fail closed with a 422 naming the field, and nothing is stored.
func TestSanitiserFailsClosedOnPublicTargets(t *testing.T) {
	hostile := []string{
		"prodnxsr0011.main.unkin.net is down",
		"peer 10.10.12.34 refused",
		"peer fd00::1234 refused",
		"see https://grafana.k8s.syd1.au.unkin.net/d/abc",
		"ask @benvin",
		"mail ops@unkin.net",
		"token ghp_0123456789abcdefghij0123456789",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
		"db[.]internal refused",
		"<img src=x>",
		"host:2001:db8::1 refused",
		"address 2001:db8::1: connection refused",
		"fixed by owner/repo#12",
		"see #45",
	}
	for _, field := range []string{"title", "problem", "expected", "actual", "reproduce", "acceptance"} {
		for _, v := range hostile {
			f := newFixture(t)
			var val any = v
			name := field
			if field == "reproduce" || field == "acceptance" {
				val, name = []string{"fine step", v}, field+"[1]"
			}
			r := f.post(with(bug(), field, val))
			if r.code != http.StatusUnprocessableEntity || !slices.Equal(fieldNames(r), []string{name}) {
				t.Errorf("%s=%q: %d %v", field, v, r.code, fieldNames(r))
				continue
			}
			if strings.Contains(r.raw, v) || len(f.db.rows) != 0 {
				t.Errorf("%s: value echoed or stored", field)
			}
		}
	}
	for _, field := range []string{"need", "proposal"} {
		f := newFixture(t)
		var val any = hostile[0]
		if field == "proposal" {
			val = []string{hostile[0]}
		}
		if r := f.post(with(feat(), field, val)); r.code != http.StatusUnprocessableEntity {
			t.Errorf("feat %s: %d", field, r.code)
		}
	}
	f := newFixture(t)
	f.post(with(bug(), "title", hostile[0]))
	if testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeRejectedSanitiser)) != 1 {
		t.Fatal("sanitiser rejection not counted")
	}
}

func TestPrivateTargetsTakeEvidenceAndSkipScrub(t *testing.T) {
	for _, target := range []string{"github:IUCLabs/puppet-prod", "wiki:sre/incidents"} {
		f := newFixture(t)
		r := f.post(with(bug(), "target", target, "problem", "prodnxsr0011.main.unkin.net is down",
			"evidence", []string{"10.10.12.34 refused ``` connection", "@oncall see https://grafana.example/d/x"}))
		if r.code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", target, r.code, r.raw)
		}
		body := f.db.rows[0].Body
		for _, want := range []string{"## Evidence", "````text\n10.10.12.34 refused ``` connection\n````", "```text\n@oncall see https://grafana.example/d/x\n```", "prodnxsr0011"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: body lacks %q:\n%s", target, want, body)
			}
		}
	}
}

func TestRenderedBodyLimit(t *testing.T) {
	full := func(item string, size int) map[string]any {
		fill := func(n, size int, r string) []string {
			out := make([]string, n)
			for i := range out {
				out[i] = strings.Repeat(r, size)
			}
			return out
		}
		return with(bug(), "target", "wiki:sre/incidents", "problem", strings.Repeat("p", MaxText), "expected", strings.Repeat("e", MaxText),
			"actual", strings.Repeat("a", MaxText), "reproduce", fill(MaxItems, MaxItem, "r"), "acceptance", fill(MaxItems, MaxItem, "c"),
			"evidence", fill(MaxItems, size, item))
	}
	const maxBody = 65536
	capped := func(t *testing.T) *fixture {
		f := newFixture(t)
		f.wiki.Caps.MaxBody = maxBody
		return f
	}
	f := capped(t)
	if r := f.post(full("é", MaxEvidence/2)); r.code != http.StatusAccepted {
		t.Fatalf("multibyte body under the rune limit: %d %s", r.code, r.raw)
	}
	if n := utf8.RuneCountInString(f.db.rows[0].Body); n > maxBody || len(f.db.rows[0].Body) <= maxBody {
		t.Fatalf("fixture body is %d runes, %d bytes; want bytes over and runes under %d", n, len(f.db.rows[0].Body), maxBody)
	}
	f = capped(t)
	r := f.post(full("x", MaxEvidence))
	if r.code != http.StatusBadRequest || !slices.Equal(fieldNames(r), []string{"evidence"}) || len(f.db.rows) != 0 {
		t.Fatalf("over-long body: %d %v %s", r.code, fieldNames(r), r.raw)
	}
	if !strings.Contains(r.raw, "longer than 65536 characters") {
		t.Fatalf("cap not named: %s", r.raw)
	}
	f = newFixture(t)
	if r := f.post(full("x", MaxEvidence)); r.code != http.StatusAccepted || utf8.RuneCountInString(f.db.rows[0].Body) <= maxBody {
		t.Fatalf("uncapped provider refused a long body: %d %s", r.code, r.raw)
	}
}

func TestRenderedLayout(t *testing.T) {
	f := newFixture(t)
	r := f.post(with(bug(), "severity", "high", "labels", []string{"BUG"}, "incident_ref", "inc-00000000000000aa"))
	if r.code != http.StatusAccepted || r.status.Ref != "iss-0000000000000001" || r.status.State != "pending" || r.status.Target != "github:IUCLabs/autosre" {
		t.Fatalf("%d %+v", r.code, r.status)
	}
	row := f.db.rows[0]
	want := issue.Marker("iss-0000000000000001") + "\n" +
		"\n**Severity:** high  \n**Related:** `inc-00000000000000aa`  \n**Reference:** `iss-0000000000000001`\n" +
		"\n## Problem\n\nA request GitHub rejects as malformed is retried every hour.\n" +
		"\n## Expected\n\nThe row is marked failed.\n" +
		"\n## Actual\n\nThe row stays pending.\n" +
		"\n## Reproduce\n\n1. Queue an issue with an invalid label\n2. Run the writer twice\n" +
		"\n## Acceptance\n\n- [ ] Rows that fail with a validation error end in state failed\n"
	if row.Title != "bug: Writer retries a permanent error forever" || row.Body != want || !slices.Equal(row.Labels, []string{"bug"}) {
		t.Fatalf("title=%q labels=%v body:\n%s", row.Title, row.Labels, row.Body)
	}
	r = f.post(feat())
	row = f.db.rows[1]
	if r.code != http.StatusAccepted || row.Title != "feat: Expose issue state in the API" {
		t.Fatalf("%d %q", r.code, row.Title)
	}
	for _, want := range []string{"## Need\n\nCallers cannot", "## Proposal\n\n- Add a status endpoint\n", "## Acceptance\n\n- [ ] A caller"} {
		if !strings.Contains(row.Body, want) {
			t.Errorf("feat body lacks %q:\n%s", want, row.Body)
		}
	}
	if strings.Contains(row.Body, "## Problem") || strings.Contains(row.Body, "Severity") {
		t.Fatalf("feat body has bug sections:\n%s", row.Body)
	}
}

func TestIdempotency(t *testing.T) {
	f := newFixture(t)
	first := f.post(bug())
	if first.code != http.StatusAccepted {
		t.Fatalf("first: %d", first.code)
	}
	replay := f.post(with(bug(), "title", "  Writer retries a permanent error forever "))
	if replay.code != http.StatusOK || replay.status.Ref != first.status.Ref || replay.status.State != "pending" {
		t.Fatalf("replay: %d %+v", replay.code, replay.status)
	}
	short := f.post(with(bug(), "target", "IUCLabs/autosre"))
	if short.code != http.StatusOK || short.status.Ref != first.status.Ref {
		t.Fatalf("bare repo and github: target must hash the same: %d %+v", short.code, short.status)
	}
	conflict := f.post(with(bug(), "actual", "Something else"))
	if conflict.code != http.StatusConflict || conflict.status.Ref != "" {
		t.Fatalf("conflict: %d %s", conflict.code, conflict.raw)
	}
	if len(f.db.rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(f.db.rows))
	}
	for outcome, want := range map[string]float64{OutcomeAccepted: 1, OutcomeDuplicate: 2, OutcomeConflict: 1} {
		if got := testutil.ToFloat64(f.metrics.requests.WithLabelValues(outcome)); got != want {
			t.Errorf("%s = %v, want %v", outcome, got, want)
		}
	}
}

// API to writer to provider: the API only queues; the shared writer creates the issue, and GET reads its state back.
func TestSharedWriterPath(t *testing.T) {
	f := newFixture(t)
	gh := f.post(with(bug(), "labels", []string{"Enhancement"}))
	wiki := f.post(with(feat(), "target", "wiki:sre/incidents", "idempotency_key", "feat-wiki"))
	if gh.code != http.StatusAccepted || wiki.code != http.StatusAccepted {
		t.Fatalf("%d %d", gh.code, wiki.code)
	}
	if f.gh.Total()+f.wiki.Total() != 0 {
		t.Fatal("the API created an issue itself")
	}
	if r := f.do(http.MethodGet, "/api/v1/issues/"+gh.status.Ref, testToken, "", nil); r.code != http.StatusOK || r.status.State != "pending" || r.status.ExternalID != "" {
		t.Fatalf("pending GET: %d %+v", r.code, r.status)
	}
	w, err := issue.NewWriter(issue.Options{Store: f.db, Providers: f.reg, Label: "sre", Interval: time.Hour, Metrics: issue.NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if n := w.RunOnce(context.Background()); n != 2 {
		t.Fatalf("writer handled %d rows", n)
	}
	got := f.gh.All("IUCLabs/autosre")
	if len(got) != 1 || got[0].Title != "bug: Writer retries a permanent error forever" || !slices.Equal(got[0].Labels, []string{"sre", "Enhancement"}) ||
		!strings.HasPrefix(got[0].Body, issue.Marker(gh.status.Ref)) {
		t.Fatalf("github issue = %+v", got)
	}
	if w := f.wiki.All("sre/incidents"); len(w) != 1 || w[0].Title != "feat: Expose issue state in the API" || len(w[0].Labels) != 0 {
		t.Fatalf("wiki issue = %+v", w)
	}
	r := f.do(http.MethodGet, "/api/v1/issues/"+gh.status.Ref, testToken, "", nil)
	if r.code != http.StatusOK || r.status.State != "created" || r.status.Number != 1 || r.status.ExternalID != "1" || r.status.Provider != "github" || r.status.Repo != "IUCLabs/autosre" {
		t.Fatalf("created GET: %d %+v", r.code, r.status)
	}
	if strings.Contains(r.raw, "Problem") || strings.Contains(r.raw, "retried every hour") {
		t.Fatalf("GET returned the body: %s", r.raw)
	}
	if r := f.do(http.MethodGet, "/api/v1/issues/"+wiki.status.Ref, testToken, "", nil); r.status.Provider != "wiki" || r.status.State != "created" {
		t.Fatalf("wiki GET: %+v", r.status)
	}
	if r := f.do(http.MethodGet, "/api/v1/issues/iss-00000000000000ff", testToken, "", nil); r.code != http.StatusNotFound {
		t.Fatalf("unknown ref: %d", r.code)
	}
	if r := f.do(http.MethodGet, "/api/v1/issues/..%2fetc", testToken, "", nil); r.code != http.StatusNotFound {
		t.Fatalf("malformed ref: %d", r.code)
	}
	again := f.post(with(bug(), "labels", []string{"Enhancement"}))
	if again.code != http.StatusOK || again.status.State != "created" || again.status.Number != 1 {
		t.Fatalf("replay after create: %d %+v", again.code, again.status)
	}
}

// The will_fix gate: an issue for an incident nobody accepted is held and never reaches the writer; a feat may stand alone or join an incident.
func TestWillFixGate(t *testing.T) {
	f := newFixture(t)
	held := f.post(with(bug(), "incident_ref", undecidedIncident, "idempotency_key", "held-bug"))
	heldFeat := f.post(with(feat(), "incident_ref", undecidedIncident, "idempotency_key", "held-feat"))
	queued := f.post(with(bug(), "idempotency_key", "queued-bug"))
	alone := f.post(feat())
	for name, c := range map[string]struct {
		r     reply
		state string
	}{"held bug": {held, StateHeld}, "held feat": {heldFeat, StateHeld}, "will_fix bug": {queued, StatePending}, "standalone feat": {alone, StatePending}} {
		if c.r.code != http.StatusAccepted || c.r.status.State != c.state {
			t.Errorf("%s: %d %+v, want 202 %s", name, c.r.code, c.r.status, c.state)
		}
	}
	if r := f.post(with(bug(), "incident_ref", undecidedIncident, "idempotency_key", "held-bug")); r.code != http.StatusOK || r.status.State != StateHeld || r.status.Ref != held.status.Ref {
		t.Fatalf("replayed held request: %d %+v", r.code, r.status)
	}
	if r := f.do(http.MethodGet, "/api/v1/issues/"+held.status.Ref, testToken, "", nil); r.code != http.StatusOK || r.status.State != StateHeld {
		t.Fatalf("held GET: %d %+v", r.code, r.status)
	}
	w, err := issue.NewWriter(issue.Options{Store: f.db, Providers: f.reg, Label: "sre", Interval: time.Hour, Metrics: issue.NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if n := w.RunOnce(context.Background()); n != 2 || f.gh.Total() != 2 {
		t.Fatalf("writer handled %d rows and created %d issues, want only the two not held", n, f.gh.Total())
	}
	for _, ref := range []string{held.status.Ref, heldFeat.status.Ref} {
		if r := f.do(http.MethodGet, "/api/v1/issues/"+ref, testToken, "", nil); r.status.State != StateHeld {
			t.Fatalf("%s after the writer ran: %+v", ref, r.status)
		}
	}
}

func TestSanitiserMessageNamesRule(t *testing.T) {
	for in, want := range map[string]string{
		"see https://grafana.example/d/abc":        "contains a URL;",
		"peer 10.10.12.34 refused":                 "contains an IP address;",
		"mail ops@unkin.net":                       "contains an email address;",
		"ask @benvin":                              "contains a mention;",
		"<img src=x>":                              "contains an HTML tag;",
		"fixed by owner/repo#12":                   "contains an issue reference;",
		"db.internal refused":                      "contains a hostname;",
		"token ghp_0123456789abcdefghij0123456789": "contains a token;",
	} {
		f := newFixture(t)
		r := f.post(with(bug(), "title", in))
		if r.code != http.StatusUnprocessableEntity || len(r.err.Fields) != 1 || !strings.Contains(r.err.Fields[0].Message, want) {
			t.Errorf("%q: %d %s", in, r.code, r.raw)
		}
	}
	for rule := range map[string]bool{issue.RuleURL: true, issue.RuleEmail: true, issue.RuleMention: true, issue.RuleIP: true, issue.RuleHostname: true, issue.RuleToken: true, issue.RuleHTML: true, issue.RuleIssueRef: true} {
		if _, ok := rulePhrases[rule]; !ok {
			t.Errorf("no phrase for rule %s", rule)
		}
	}
}
