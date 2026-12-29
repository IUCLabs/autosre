package wiki

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
	"github.com/IUCLabs/autosre/internal/issue"
	issueapi "github.com/IUCLabs/autosre/internal/issue/api"
)

const (
	delegateTok = "0123456789abcdef-wiki"
	userTok     = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2ln"
	ref         = "inc-00000000000000aa"
	otherRef    = "inc-00000000000000bb"
	evil        = `<script>alert("x")</script>`
	csrfKey     = "0123456789abcdef0123456789abcdef-test"
)

var t0 = time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)

// fakeAPI stands in for autosre: it records each call and answers with reply.
type fakeAPI struct {
	mu     sync.Mutex
	calls  []*http.Request
	bodies [][]byte
	reply  func(w http.ResponseWriter, r *http.Request)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(b))
	f.mu.Lock()
	f.calls = append(f.calls, r.Clone(r.Context()))
	f.bodies = append(f.bodies, b)
	f.mu.Unlock()
	f.reply(w, r)
}

func (f *fakeAPI) last(t *testing.T) *http.Request {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("the api was not called")
	}
	return f.calls[len(f.calls)-1]
}

func (f *fakeAPI) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func jsonReply(status int, v any) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
}

type fixture struct {
	api     *fakeAPI
	wiki    http.Handler
	metrics *Metrics
	csrf    *CSRF
	now     time.Time
}

func newFixture(t *testing.T, timeout time.Duration, reply func(http.ResponseWriter, *http.Request)) *fixture {
	t.Helper()
	f := &fixture{api: &fakeAPI{reply: reply}, metrics: NewMetrics(prometheus.NewRegistry()), now: t0}
	csrf, err := NewCSRF([]byte(csrfKey), func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	f.csrf = csrf
	srv := httptest.NewServer(f.api)
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL+"/", delegateTok, timeout)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(Options{Client: c, CSRF: f.csrf, Metrics: f.metrics, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux.Handle)
	f.wiki = mux
	return f
}

func (f *fixture) get(t *testing.T, target, token string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, target, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.wiki.ServeHTTP(w, r)
	return w
}

func checkSecurityHeaders(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	checkHeaders(t, w, "no-store")
}

func checkHeaders(t *testing.T, w *httptest.ResponseRecorder, cache string) {
	t.Helper()
	for k, v := range SecurityHeaders {
		if k == "Cache-Control" {
			v = cache
		}
		if got := w.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "script-src 'self';") || strings.Contains(csp, "unsafe") {
		t.Errorf("csp = %q", csp)
	}
}

// The only script the wiki may run is its own files: no inline script, eval, other origins or data: URLs.
func TestCSPAllowsOnlySelfScripts(t *testing.T) {
	var found []string
	for _, d := range strings.Split(SecurityHeaders["Content-Security-Policy"], ";") {
		d = strings.TrimSpace(d)
		if name, _, _ := strings.Cut(d, " "); name == "script-src" || strings.HasPrefix(name, "script-src-") {
			found = append(found, d)
		}
	}
	if !slices.Equal(found, []string{"script-src 'self'"}) {
		t.Fatalf("script directives = %q", found)
	}
	if !strings.HasPrefix(SecurityHeaders["Content-Security-Policy"], "default-src 'none';") {
		t.Fatal("default-src is no longer 'none'")
	}
}

func assetScript(t *testing.T, name, attrs string) string {
	t.Helper()
	sum := sha256.Sum256(mustRead(t, "static/"+name))
	return `<script src="/static/` + name + `?v=` + hex.EncodeToString(sum[:6]) + `"` + attrs + `></script>`
}

var inlineHandler = regexp.MustCompile(`(?i)\son[a-z]+="`)

// checkOnlyOwnScripts asserts a page carries only the wiki's own files at their current version: theme.js loaded
// synchronously in <head> before any stylesheet, so the colour mode is set before the first paint, then the deferred
// Bootstrap bundle and the deferred wiki.js, in that order, plus each extra page script deferred in <head>.
func checkOnlyOwnScripts(t *testing.T, body string, extra ...string) {
	t.Helper()
	theme := assetScript(t, "theme.js", "")
	bundle := assetScript(t, "vendor/bootstrap-5.3.9.bundle.min.js", " defer")
	wiki := assetScript(t, "wiki.js", " defer")
	tags := []string{theme, bundle, wiki}
	head, _, _ := strings.Cut(body, "</head>")
	for _, name := range extra {
		tag := assetScript(t, name, " defer")
		if !strings.Contains(head, tag) {
			t.Errorf("%s must load in <head>", name)
		}
		tags = append(tags, tag)
	}
	for _, tag := range tags {
		if strings.Count(body, tag) != 1 {
			t.Fatalf("page lacks %s once", tag)
		}
	}
	if strings.Index(body, bundle) > strings.Index(body, wiki) {
		t.Error("wiki.js must load after the Bootstrap bundle")
	}
	rest := body
	for _, tag := range tags {
		rest = strings.Replace(rest, tag, "", 1)
	}
	if strings.Contains(rest, "<script") {
		t.Errorf("page carries a script other than theme.js, the bundle, wiki.js and %q", extra)
	}
	if i := strings.Index(head, theme); i < 0 || i > strings.Index(head, "<link rel=\"stylesheet\"") {
		t.Errorf("theme.js must load in <head> before the stylesheets")
	}
	if m := inlineHandler.FindString(body); m != "" {
		t.Errorf("page carries inline handler %q", m)
	}
}

func TestCSPAllowsDataOnlyForImages(t *testing.T) {
	for _, d := range strings.Split(SecurityHeaders["Content-Security-Policy"], ";") {
		d = strings.TrimSpace(d)
		name, _, _ := strings.Cut(d, " ")
		switch {
		case name == "img-src":
			if d != "img-src 'self' data:" {
				t.Errorf("img-src = %q", d)
			}
		case strings.Contains(d, "data:"):
			t.Errorf("%s allows data:", d)
		}
	}
}

// vendoredCSS and vendoredJS pin the files make vendor-bootstrap extracts; refresh them only with that target.
const (
	vendoredCSS = "9caac977a0af0c2229abd397eee3345899c4020da2a1a0b711c1cc543fe3719d"
	vendoredJS  = "4ad2ad30a7df1fa0a615c4cfeb1aeffbe92019a8dff0262c99464acbd56dca5c"
)

func TestVendoredBootstrapIsPinned(t *testing.T) {
	b, err := staticFS.ReadFile("static/vendor/bootstrap-5.3.9.min.css")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != vendoredCSS {
		t.Fatalf("vendored bootstrap css sha256 = %x", sum)
	}
	b, err = staticFS.ReadFile("static/vendor/bootstrap-5.3.9.bundle.min.js")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != vendoredJS {
		t.Fatalf("vendored bootstrap js sha256 = %x", sum)
	}
	if l, err := staticFS.ReadFile("static/vendor/bootstrap-LICENSE"); err != nil || !bytes.Contains(l, []byte("The MIT License")) {
		t.Fatalf("bootstrap license missing: %v", err)
	}
	if l, err := staticFS.ReadFile("static/vendor/popper-LICENSE"); err != nil || !bytes.Contains(l, []byte("The MIT License")) || !bytes.Contains(l, []byte("Copyright (c) 2019 Federico Zivolo")) {
		t.Fatalf("popper license missing: %v", err)
	}
}

func TestStaticAssetsAreVersionedAndCached(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.ListResponse{}))
	page := f.get(t, "/incidents", userTok)
	checkSecurityHeaders(t, page)
	for name, ctype := range map[string]string{
		"queue.js":                             "text/javascript; charset=utf-8",
		"style.css":                            "text/css; charset=utf-8",
		"theme.js":                             "text/javascript; charset=utf-8",
		"vendor/bootstrap-5.3.9.min.css":       "text/css; charset=utf-8",
		"vendor/bootstrap-5.3.9.bundle.min.js": "text/javascript; charset=utf-8",
		"wiki.js":                              "text/javascript; charset=utf-8",
	} {
		want := mustRead(t, "static/"+name)
		sum := sha256.Sum256(want)
		versioned := "/static/" + name + "?v=" + hex.EncodeToString(sum[:6])
		w := f.get(t, versioned, "")
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != ctype || !bytes.Equal(w.Body.Bytes(), want) {
			t.Fatalf("%s: %d %q", versioned, w.Code, w.Header().Get("Content-Type"))
		}
		checkHeaders(t, w, "public, max-age=31536000, immutable")
		for _, other := range []string{"/static/" + name, "/static/" + name + "?v=000000000000"} {
			w := f.get(t, other, "")
			if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), want) {
				t.Fatalf("%s: %d", other, w.Code)
			}
			checkSecurityHeaders(t, w)
		}
	}
	body := page.Body.String()
	for _, name := range []string{"vendor/bootstrap-5.3.9.min.css", "style.css"} {
		sum := sha256.Sum256(mustRead(t, "static/"+name))
		if link := `<link rel="stylesheet" href="/static/` + name + `?v=` + hex.EncodeToString(sum[:6]) + `">`; !strings.Contains(body, link) {
			t.Fatalf("page lacks %s", link)
		}
	}
	if strings.Index(body, "bootstrap-5.3.9.min.css") > strings.Index(body, "style.css") {
		t.Fatal("style.css must load after bootstrap to override it")
	}
	checkOnlyOwnScripts(t, body)
}

func TestAssetURLRefusesUnknownAssets(t *testing.T) {
	assets, err := loadAssets()
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{assets: assets}
	if _, err := h.assetURL("vendor/bootstrap-LICENSE"); err == nil {
		t.Fatal("named an asset outside the allowlist")
	}
	for _, name := range []string{"queue.js", "style.css", "theme.js", "vendor/bootstrap-5.3.9.min.css", "vendor/bootstrap-5.3.9.bundle.min.js", "wiki.js"} {
		sum := sha256.Sum256(mustRead(t, "static/"+name))
		got, err := h.assetURL(name)
		if want := "/static/" + name + "?v=" + hex.EncodeToString(sum[:6]); err != nil || got != want {
			t.Fatalf("%s: %q, %v; want %q", name, got, err, want)
		}
	}
}

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := staticFS.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func view(r string) incident.View {
	return incident.View{
		Ref: r, AlertStatus: "firing", TriageState: "investigating", TriageActor: "sam", TriageActorClass: "human",
		Labels: map[string]string{"alertname": "PodCrashLooping", "pod": evil}, Annotations: map[string]string{"runbook_url": "javascript:alert(1)"},
		FirstStartsAt: t0, EpisodeStartsAt: t0, TriageAt: t0, CreatedAt: t0,
	}
}

func TestIncidentListRendersAndForwardsIdentity(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.ListResponse{Incidents: []incident.View{view(ref)}, Next: ref}))
	w := f.get(t, "/incidents?q=disk+full&state=new&state=will_fix&alert_status=&open=true&open=false&bogus=1&limit=500", userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	checkSecurityHeaders(t, w)
	got := f.api.last(t)
	if got.URL.Path != incidentapi.ListPath || got.Header.Get("Authorization") != "Bearer "+delegateTok || got.Header.Get(auth.UserTokenHeader) != userTok {
		t.Fatalf("api call %s auth=%q user=%q", got.URL, got.Header.Get("Authorization"), got.Header.Get(auth.UserTokenHeader))
	}
	want := url.Values{"q": {"disk full"}, "state": {"new", "will_fix"}, "open": {"true"}, "limit": {pageSize}}
	if q := got.URL.Query(); !equalValues(q, want) {
		t.Fatalf("api query = %v, want %v", q, want)
	}
	body := w.Body.String()
	for _, s := range []string{`href="/incidents/` + ref + `"`, "PodCrashLooping", `value="disk full"`, `value="will_fix" checked`, `<option value="true" selected>`} {
		if !strings.Contains(body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
	if !strings.Contains(body, `href="/incidents?before=`+ref+`&amp;open=true&amp;q=disk&#43;full&amp;state=new&amp;state=will_fix"`) {
		t.Errorf("pager link wrong:\n%s", body)
	}
}

func equalValues(a, b url.Values) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

func TestIncidentPageRendersEverythingEscaped(t *testing.T) {
	v := view(ref)
	v.TriageReason = evil
	v.TriageVia = "wiki"
	v.Links = []incident.Link{
		{Kind: incident.LinkRecurrenceOf, Direction: incident.LinkOutbound, Ref: otherRef, Actor: "autosre", ActorClass: "system", CreatedAt: t0},
		{Kind: incident.LinkDuplicateOf, Direction: incident.LinkInbound, Ref: "inc-00000000000000cc", Actor: "investigator", ActorClass: "llm", CreatedAt: t0},
	}
	closed := t0.Add(time.Hour)
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.DetailResponse{
		Incident: v,
		Events: []incident.TimelineEvent{
			{To: "new", Actor: "autosre", ActorClass: "system", CreatedAt: t0},
			{From: "new", To: "investigating", Actor: "sam", ActorClass: "human", Reason: "looking <b>now</b>", CreatedAt: t0.Add(time.Minute)},
			{From: "investigating", To: "needs_info", Actor: "alice", ActorClass: "human", Via: "wiki-<i>", Subject: "sub-alice", CreatedAt: t0.Add(2 * time.Minute)},
		},
		Issues: []issue.Summary{
			{Ref: "iss-00000000000000a1", State: "created", Provider: "github", Repo: "IUCLabs/argocd-apps", Target: "github:IUCLabs/argocd-apps", Number: 42, Title: "bug: " + evil, IncidentRef: ref, ClosedAt: &closed, CloseReason: "completed", CreatedAt: t0, UpdatedAt: t0},
			{Ref: "iss-00000000000000a2", State: "held", Provider: "github", Target: "github:IUCLabs/vmalerts", Title: "feat: more rules", CreatedAt: t0, UpdatedAt: t0},
		},
		IssuesTruncated: true,
		Suggested:       incidentapi.Suggestion{Target: "github:IUCLabs/argocd-apps", TargetAllowed: true, Summary: "Pods " + evil},
	}))
	w := f.get(t, "/incidents/"+ref, userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	checkSecurityHeaders(t, w)
	if p := f.api.last(t).URL.Path; p != incidentapi.ListPath+"/"+ref {
		t.Fatalf("api path %s", p)
	}
	body := w.Body.String()
	if strings.Contains(body, "<script>") || strings.Contains(body, "<b>now</b>") || strings.Contains(body, `href="javascript:`) {
		t.Fatalf("unescaped content:\n%s", body)
	}
	for _, s := range []string{
		"&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;",
		"looking &lt;b&gt;now&lt;/b&gt;",
		`This incident is <strong>recurrence_of</strong> <a href="/incidents/` + otherRef + `">`,
		`<a href="/incidents/inc-00000000000000cc">inc-00000000000000cc</a> is <strong>duplicate_of</strong> this incident`,
		`href="https://github.com/IUCLabs/argocd-apps/issues/42"`,
		`<span class="badge issue-held">held</span>`,
		`<span class="badge ok">allowed</span>`,
		`href="/issues?incident=` + ref + `"`,
		"via wiki",
		"alice (human via wiki-&lt;i&gt;)",
		"2026-12-25 10:00:00 UTC (completed)",
		"javascript:alert(1)",
	} {
		if !strings.Contains(body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
	first, second := strings.Index(body, `<span class="when">2026-12-25 09:00:00 UTC</span>`), strings.Index(body, `<span class="when">2026-12-25 09:01:00 UTC</span>`)
	if first < 0 || second < first {
		t.Errorf("timeline not oldest first: %d %d", first, second)
	}
}

// Investigation results show escaped, evidence as text only, and their timeline events by kind rather than as a move.
func TestIncidentPageShowsInvestigation(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.DetailResponse{
		Incident: view(ref),
		Events: []incident.TimelineEvent{
			{Kind: incident.EventFinding, From: "investigating", To: "investigating", Actor: "investigator", ActorClass: "llm", Reason: "cause finding", CreatedAt: t0},
		},
		Runs: []incident.Run{{RunID: "inv-1", Status: incident.RunFailed, Error: "budget " + evil, Actor: "investigator", ActorClass: "llm", CreatedAt: t0, UpdatedAt: t0}},
		Findings: []incident.Finding{{RunID: "inv-1", Kind: "cause", Text: "disk " + evil, Evidence: []incident.Evidence{{Type: "link", Ref: "javascript:alert(2)"}},
			Actor: "investigator", ActorClass: "llm", CreatedAt: t0}},
		Recommendations: []incident.Recommendation{{RunID: "inv-1", State: "duplicate", DuplicateOf: otherRef, Rationale: "same <b>disk</b>", Confidence: "high",
			Actor: "carl", ActorClass: "human", Via: "wiki", CreatedAt: t0}},
	}))
	w := f.get(t, "/incidents/"+ref, userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if strings.Contains(body, "<script>") || strings.Contains(body, "<b>disk</b>") || strings.Contains(body, `href="javascript:`) {
		t.Fatalf("unescaped content:\n%s", body)
	}
	for _, s := range []string{
		`<span class="badge triage-duplicate">duplicate</span> of <a href="/incidents/` + otherRef + `">`,
		"high confidence",
		"carl (human via wiki) · run inv-1",
		"same &lt;b&gt;disk&lt;/b&gt;",
		`<span class="badge">cause</span>`,
		"<code>javascript:alert(2)</code>",
		`inv-1 <span class="badge">failed</span>`,
		`<span class="badge">finding</span>`,
	} {
		if !strings.Contains(body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
	if strings.Contains(body, `<span class="badge triage-investigating">investigating</span> →`) {
		t.Error("a finding event shows as a transition")
	}
}

func TestIssueListForwardsFilters(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, issueapi.ListResponse{Issues: []issue.Summary{
		{Ref: "iss-00000000000000a1", State: "failed", LastErrorStage: "attempts", Target: "github:IUCLabs/autosre", Title: evil, IncidentRef: ref, CreatedAt: t0, UpdatedAt: t0},
	}}))
	w := f.get(t, "/issues?state=failed&incident="+ref+"&provider=&closed=false&before=", userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	got := f.api.last(t)
	want := url.Values{"state": {"failed"}, "incident": {ref}, "closed": {"false"}, "limit": {pageSize}}
	if got.URL.Path != issueapi.CreatePath || !equalValues(got.URL.Query(), want) || got.Header.Get(auth.UserTokenHeader) != userTok {
		t.Fatalf("api call %s", got.URL)
	}
	body := w.Body.String()
	if strings.Contains(body, evil) || !strings.Contains(body, `href="/incidents/`+ref+`"`) || !strings.Contains(body, "(attempts)") || strings.Contains(body, "Older issues") {
		t.Fatalf("page:\n%s", body)
	}
}

func TestMissingUserTokenNeverCallsTheAPI(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.ListResponse{}))
	for _, tok := range []string{"", "has space", "bad\x7f", strings.Repeat("a", maxUserToken+1)} {
		for _, path := range []string{"/incidents", "/incidents/" + ref, "/issues"} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			if tok != "" {
				r.Header.Set("Authorization", "Bearer "+tok)
			}
			w := httptest.NewRecorder()
			f.wiki.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "Sign-in required") {
				t.Fatalf("%s with %q: %d", path, tok, w.Code)
			}
			checkSecurityHeaders(t, w)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/incidents", nil)
	r.Header.Set("Authorization", "Basic "+userTok)
	w := httptest.NewRecorder()
	f.wiki.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("basic auth: %d", w.Code)
	}
	if n := f.api.count(); n != 0 {
		t.Fatalf("api called %d times without a user token", n)
	}
}

func TestAPIErrorsMapToPages(t *testing.T) {
	cases := []struct {
		name       string
		reply      func(http.ResponseWriter, *http.Request)
		code       int
		retryAfter string
		want       string
	}{
		{"busy", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "3")
			jsonReply(http.StatusServiceUnavailable, map[string]string{"error": "read timed out"})(w, nil)
		}, http.StatusServiceUnavailable, "3", `<meta http-equiv="refresh" content="3">`},
		{"busy with one second", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "1")
			jsonReply(http.StatusServiceUnavailable, map[string]string{"error": "read timed out or too many reads; retry"})(w, nil)
		}, http.StatusServiceUnavailable, "1", "autosre is busy"},
		{"identity provider down", jsonReply(http.StatusServiceUnavailable, map[string]string{"error": auth.ErrUnavailable.Error()}), http.StatusServiceUnavailable, "30", "could not reach the identity provider"},
		{"store failed", jsonReply(http.StatusServiceUnavailable, map[string]string{"error": "store failed"}), http.StatusServiceUnavailable, "30", "autosre unavailable"},
		{"busy with long hint", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "86400")
			w.WriteHeader(http.StatusServiceUnavailable)
		}, http.StatusServiceUnavailable, "60", "Retrying in 60s"},
		{"user or delegate token refused", jsonReply(http.StatusUnauthorized, map[string]string{"error": "unauthorized"}), http.StatusUnauthorized, "", `<a href="/oauth2/sign_out?rd=/">Sign in again</a>`},
		{"user not permitted", jsonReply(http.StatusForbidden, map[string]string{"error": "a verified user token from a permitted user is required"}), http.StatusForbidden, "", "does not permit your account"},
		{"not found", jsonReply(http.StatusNotFound, map[string]string{"error": "not found"}), http.StatusNotFound, "", "no such record"},
		{"bad search", jsonReply(http.StatusBadRequest, map[string]string{"error": "must be 1 to 200 characters " + evil, "field": "q"}), http.StatusBadRequest, "", "q: must be 1 to 200 characters &lt;script&gt;"},
		{"server error", jsonReply(http.StatusInternalServerError, map[string]string{"error": "boom"}), http.StatusBadGateway, "", "autosre error"},
		{"bad json", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{") }, http.StatusBadGateway, "", "autosre unreachable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, time.Second, tc.reply)
			w := f.get(t, "/incidents/"+ref, userTok)
			if w.Code != tc.code || w.Header().Get("Retry-After") != tc.retryAfter || !strings.Contains(w.Body.String(), tc.want) {
				t.Fatalf("code %d retry %q body:\n%s", w.Code, w.Header().Get("Retry-After"), w.Body)
			}
			if strings.Contains(w.Body.String(), "<script>") {
				t.Fatal("error page echoed unescaped api text")
			}
			checkSecurityHeaders(t, w)
		})
	}
}

func TestSlowAPIIsBounded(t *testing.T) {
	release := make(chan struct{})
	f := newFixture(t, 50*time.Millisecond, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	start := time.Now()
	w := f.get(t, "/incidents", userTok)
	if w.Code != http.StatusGatewayTimeout || time.Since(start) > 5*time.Second {
		t.Fatalf("code %d after %s", w.Code, time.Since(start))
	}
}

func TestIssueListUnmountedIsExplained(t *testing.T) {
	f := newFixture(t, time.Second, func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	w := f.get(t, "/issues", userTok)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "no issue provider") {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
}

func TestInvalidRefNeverReachesTheAPI(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.DetailResponse{}))
	for _, p := range []string{"/incidents/inc-1", "/incidents/..%2Fissues", "/incidents/INC-00000000000000AA"} {
		if w := f.get(t, p, userTok); w.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
	if f.api.count() != 0 {
		t.Fatal("api called for an invalid ref")
	}
	if n := testutil.CollectAndCount(f.metrics.calls); n != 0 {
		t.Fatalf("%d api call outcomes counted with no call made", n)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var leaked sync.Mutex
	hit := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		leaked.Lock()
		hit = true
		leaked.Unlock()
	}))
	t.Cleanup(elsewhere.Close)
	f := newFixture(t, time.Second, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/steal", http.StatusFound)
	})
	if w := f.get(t, "/incidents", userTok); w.Code != http.StatusBadGateway {
		t.Fatalf("code %d", w.Code)
	}
	leaked.Lock()
	defer leaked.Unlock()
	if hit {
		t.Fatal("followed a redirect with the user token")
	}
}

func TestStaticRootAndUnknownPaths(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.ListResponse{}))
	if w := f.get(t, "/", userTok); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/incidents" {
		t.Fatalf("root: %d %q", w.Code, w.Header().Get("Location"))
	}
	for _, p := range []string{"/static/", "/static/x.css", "/static/style.css/", "/static/vendor/", "/static/vendor/bootstrap-LICENSE", "/static/vendor/popper-LICENSE", "/static/wiki.js/", "/static/vendor/bootstrap.min.css", "/static/vendor/bootstrap.bundle.min.js"} {
		if w := f.get(t, p, ""); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), `href="style.css"`) {
			t.Fatalf("%s: %d\n%s", p, w.Code, w.Body)
		}
	}
	w := f.get(t, "/nope", userTok)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown: %d", w.Code)
	}
	checkSecurityHeaders(t, w)
	r := httptest.NewRequest(http.MethodPost, "/incidents/"+ref, strings.NewReader("state=will_fix"))
	r.Header.Set("Authorization", "Bearer "+userTok)
	w = httptest.NewRecorder()
	f.wiki.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed || f.api.count() != 0 {
		t.Fatalf("post: %d, api calls %d", w.Code, f.api.count())
	}
	w = f.get(t, "/incidents", userTok)
	if strings.Contains(w.Body.String(), "method=\"post\"") {
		t.Fatal("page carries a mutating form")
	}
	checkOnlyOwnScripts(t, w.Body.String())
}

func TestNewClientRejectsBadSettings(t *testing.T) {
	for _, base := range []string{"", "ftp://x", "http://"} {
		if _, err := NewClient(base, delegateTok, time.Second); err == nil {
			t.Fatalf("accepted %q", base)
		}
	}
	if _, err := NewClient("http://127.0.0.1:1", "", time.Second); err == nil {
		t.Fatal("accepted an empty token")
	}
}

func TestErrorMessageShapes(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":"must be true or false","field":"open"}`:                                                                       "open: must be true or false",
		`{"error":"invalid request","fields":[{"field":"before","message":"names no issue"},{"field":"state","message":"bad"}]}`: "before: names no issue; state: bad",
		`{"error":"store failed"}`: "store failed",
		`not json`:                 "",
	} {
		if got := errorMessage([]byte(body)); got != want {
			t.Errorf("%s: got %q, want %q", body, got, want)
		}
	}
	if got := errorMessage([]byte(`{"error":"` + strings.Repeat("é", 600) + `","field":"q"}`)); len([]rune(got)) != 500 {
		t.Errorf("long message not cut to 500 runes: %d", len([]rune(got)))
	}
}

// Every page shares the sidebar layout: one main nav marking the current section, an offcanvas for narrow
// screens whose toggler still works as a link without JavaScript, a skip link, responsive tables and a
// light/dark/auto theme toggle that stays hidden until theme.js can make it work.
func TestLayoutSidebarAndMobileNav(t *testing.T) {
	incidents := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.ListResponse{Incidents: []incident.View{view(ref)}}))
	detail := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.DetailResponse{Incident: view(ref)}))
	issues := newFixture(t, time.Second, jsonReply(http.StatusOK, issueapi.ListResponse{Issues: []issue.Summary{
		{Ref: "iss-00000000000000a1", State: "held", Target: "github:IUCLabs/autosre", Title: "t", IncidentRef: ref, CreatedAt: t0, UpdatedAt: t0},
	}}))
	queue := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.QueueResponse{Waiting: []incidentapi.QueueWaiting{{Ref: ref, CreatedAt: t0}},
		Running: []incidentapi.QueueRunning{{Ref: otherRef, RunID: "run-1", Status: "running", CreatedAt: t0}}}))
	for _, tc := range []struct {
		name, body, active string
	}{
		{"queue", queue.get(t, "/queue", userTok).Body.String(), "queue"},
		{"incidents", incidents.get(t, "/incidents", userTok).Body.String(), "incidents"},
		{"incident", detail.get(t, "/incidents/"+ref, userTok).Body.String(), "incidents"},
		{"issues", issues.get(t, "/issues", userTok).Body.String(), "issues"},
		{"error", incidents.get(t, "/nope", userTok).Body.String(), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			for _, s := range []string{
				`<meta name="viewport" content="width=device-width, initial-scale=1">`,
				`<a class="skip-link visually-hidden-focusable" href="#main">Skip to content</a>`,
				`<main id="main" class="content flex-grow-1" tabindex="-1">`,
				`<nav aria-label="Main">`,
				`<div class="offcanvas-md offcanvas-start bg-body-tertiary" tabindex="-1" id="sidebar" aria-labelledby="sidebar-title">`,
				`<a class="navbar-toggler" href="#sidebar" data-bs-toggle="offcanvas" data-bs-target="#sidebar" aria-controls="sidebar" aria-label="Open navigation">`,
				`<a class="btn-close" href="#" data-bs-dismiss="offcanvas" data-bs-target="#sidebar" aria-label="Close navigation"></a>`,
				`<form class="sidebar-search" method="get" action="/incidents" role="search" aria-label="Search incidents">`,
				`href="/oauth2/sign_out?rd=/">Sign out</a>`,
				`<div class="theme-toggle" hidden>`,
				`<div class="btn-group btn-group-sm w-100" role="group" aria-labelledby="theme-label">`,
				`<button class="btn btn-outline-secondary" type="button" data-theme-value="light" aria-pressed="false">Light</button>`,
				`<button class="btn btn-outline-secondary" type="button" data-theme-value="dark" aria-pressed="false">Dark</button>`,
				`<button class="btn btn-outline-secondary" type="button" data-theme-value="auto" aria-pressed="false">Auto</button>`,
			} {
				if n := strings.Count(body, s); n != 1 {
					t.Errorf("page has %d of %q", n, s)
				}
			}
			for _, sec := range []struct{ name, text string }{{"incidents", "Incidents"}, {"issues", "Issues"}, {"queue", "Agent queue"}} {
				active := `<a class="nav-link active" href="/` + sec.name + `" aria-current="page">` + sec.text + `</a>`
				plain := `<a class="nav-link" href="/` + sec.name + `">` + sec.text + `</a>`
				want, other := plain, active
				if sec.name == tc.active {
					want, other = active, plain
				}
				if !strings.Contains(body, want) || strings.Contains(body, other) {
					t.Errorf("nav lacks %q", want)
				}
			}
			if n := strings.Count(body, "aria-current="); (tc.active == "" && n != 0) || (tc.active != "" && n != 1) {
				t.Errorf("aria-current appears %d times", n)
			}
			if tables := strings.Count(body, "<table"); tables == 0 && tc.active != "" || tables != strings.Count(body, `<div class="table-responsive">`) {
				t.Errorf("%d tables, not each wrapped in .table-responsive", tables)
			}
			if strings.Contains(body, `role="button"`) {
				t.Error("a link claims role=button, which Space would not activate")
			}
			if n, labelled := strings.Count(body, `role="search"`), strings.Count(body, `role="search" aria-label="`); n != labelled {
				t.Errorf("%d search landmarks, %d labelled", n, labelled)
			}
			if tc.name == "incidents" && !strings.Contains(body, `role="search" aria-label="Filter incidents">`) {
				t.Error("incident filters lack their landmark label")
			}
			checkOnlyOwnScripts(t, body)
		})
	}
}

// theme.js follows the OS colour scheme unless a stored choice overrides it, and builds nothing from strings.
func TestThemeScriptFollowsOSAndStoredChoice(t *testing.T) {
	js := string(mustRead(t, "static/theme.js"))
	for _, s := range []string{
		"setAttribute('data-bs-theme'",
		"matchMedia('(prefers-color-scheme: dark)')",
		"dark.addEventListener('change'",
		"localStorage.getItem(key)",
		"addEventListener('click'",
		"setAttribute('aria-pressed'",
		"addEventListener('pageshow'",
		"event.persisted",
	} {
		if !strings.Contains(js, s) {
			t.Errorf("theme.js lacks %q", s)
		}
	}
	for _, s := range []string{"innerHTML", "eval(", "document.write", "new Function", "setTimeout("} {
		if strings.Contains(js, s) {
			t.Errorf("theme.js uses %q", s)
		}
	}
}

// Bootstrap 5.3's .btn-outline-secondary and .link-secondary use #6c757d: 2.84:1 on the dark sidebar and 4.45:1 on
// the light one, so style.css darkens them to gray-700 (7.76:1) and swaps them to theme-aware colours under
// data-bs-theme=dark. Bootstrap's translucent focus rings fall under 3:1 in both themes, so every focusable control
// gets an opaque primary-text-emphasis outline instead (12.81:1 light, 5.51:1 dark on the sidebar), also on pressed buttons where
// Bootstrap's more specific .active/:active focus rules would otherwise bring the ring back. Inactive sidebar links use
// link-hover-color in light mode (6.11:1; link-color is 4.27:1), and light-mode move notes fade to .85 so the warning
// tone stays at 4.60:1 when hovered (.8 gives 4.12:1). Triage move buttons put tone text
// on the tone border colour when hovered, focused or pressed (3.19:1 for warning), so dark mode keeps the tone
// background there and marks the state with the border and a focus outline instead.
func TestDarkModeSecondaryControlsUseThemeColours(t *testing.T) {
	css := string(mustRead(t, "static/style.css"))
	for _, s := range []string{
		"[data-bs-theme=dark] .btn-outline-secondary { --bs-btn-color: var(--bs-secondary-color); --bs-btn-border-color: var(--bs-border-color);",
		"[data-bs-theme=dark] .link-secondary { color: var(--bs-secondary-color) !important;",
		"[data-bs-theme=dark] .moves .btn { --bs-btn-hover-color: var(--bs-emphasis-color); --bs-btn-hover-bg: var(--tone-bg, var(--bs-tertiary-bg));",
		"--bs-btn-active-color: var(--bs-emphasis-color); --bs-btn-active-bg: var(--tone-bg, var(--bs-tertiary-bg));",
		"[data-bs-theme=dark] .moves .btn:focus-visible { outline: 2px solid var(--tone-fg, var(--bs-emphasis-color));",
		".btn-outline-secondary { --bs-btn-color: var(--bs-gray-700); }",
		".link-secondary { color: var(--bs-gray-700) !important;",
		"a:focus-visible, .btn:focus-visible, .btn-close:focus-visible, .nav-link:focus-visible, .navbar-toggler:focus-visible, .form-control:focus-visible, .form-select:focus-visible, .form-check-input:focus-visible, .btn.active:focus-visible, .btn:first-child:active:focus-visible, :not(.btn-check)+.btn:active:focus-visible { outline: 2px solid var(--bs-primary-text-emphasis); outline-offset: 2px; box-shadow: none; }",
		".sidebar .nav-link:not(.active) { --bs-nav-link-color: var(--bs-link-hover-color); }",
		"[data-bs-theme=dark] .sidebar .nav-link:not(.active) { --bs-nav-link-color: var(--bs-link-color); }",
		".moves .note { font-size: .7rem; opacity: .85; }",
		"[data-bs-theme=dark] .moves .note { opacity: .8; }",
		".table thead th {",
	} {
		if !strings.Contains(css, s) {
			t.Errorf("style.css lacks dark-mode override %q", s)
		}
	}
	for _, line := range strings.Split(css, "\n") {
		if strings.Contains(line, "--bs-secondary-color") && (strings.Contains(line, ".btn-outline-secondary") || strings.Contains(line, ".link-secondary")) && !strings.HasPrefix(line, "[data-bs-theme=dark] ") {
			t.Errorf("secondary-colour override not scoped to dark mode: %s", line)
		}
		if strings.HasPrefix(line, "[data-bs-theme=dark] .moves") && strings.Contains(line, "bg: var(--tone-border") {
			t.Errorf("dark-mode move button state uses the tone border as background: %s", line)
		}
	}
}

// With JavaScript, Bootstrap owns the offcanvas: wiki.js marks html.js and drops a #sidebar hash, and the
// no-JavaScript :target fallback applies only without html.js, so a stale #sidebar cannot pin the menu open.
func TestSidebarTargetFallbackOnlyWithoutJS(t *testing.T) {
	css := string(mustRead(t, "static/style.css"))
	if n := strings.Count(css, ":target {"); n != 1 || !strings.Contains(css, "html:not(.js) .offcanvas-md:target {") {
		t.Fatalf("style.css :target rule not scoped to html:not(.js) (%d :target rules)", n)
	}
	js := string(mustRead(t, "static/wiki.js"))
	for _, s := range []string{`if (window.bootstrap) {`, `document.documentElement.classList.add("js")`, `location.hash === "#sidebar"`, `history.replaceState(`} {
		if !strings.Contains(js, s) {
			t.Errorf("wiki.js lacks %s", s)
		}
	}
	guard := strings.Index(js, `if (window.bootstrap) {`)
	for _, s := range []string{`classList.add("js")`, `location.hash === "#sidebar"`} {
		if i := strings.Index(js, s); guard < 0 || i < guard {
			t.Errorf("wiki.js runs %s outside the window.bootstrap guard", s)
		}
	}
}
