package wiki

import (
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
	"github.com/IUCLabs/autosre/internal/issue"
	issueapi "github.com/IUCLabs/autosre/internal/issue/api"
)

const draftKey = "wiki-0123456789abcdef0123456789abcdef"

func idToken(sub string) string {
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"`+sub+`"}`)) + ".c2ln"
}

func detail(state string) incidentapi.DetailResponse {
	v := view(ref)
	v.TriageState = state
	return incidentapi.DetailResponse{
		Incident: v,
		Events:   []incident.TimelineEvent{{To: "new", Actor: "autosre", ActorClass: "system", CreatedAt: t0}},
		Issues: []issue.Summary{
			{Ref: "iss-00000000000000a2", State: "held", Provider: "github", Target: "github:IUCLabs/vmalerts", Title: "bug: held one", CreatedAt: t0, UpdatedAt: t0},
		},
		Suggested: incidentapi.Suggestion{Target: "github:IUCLabs/argocd-apps", TargetAllowed: true, Summary: "Pods restart in a loop"},
	}
}

// actionAPI answers the detail read with d and every POST with post.
func actionAPI(d incidentapi.DetailResponse, post func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			post(w, r)
			return
		}
		jsonReply(http.StatusOK, d)(w, r)
	}
}

func (f *fixture) post(t *testing.T, path, token string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Authorization", "Bearer "+token)
	for k, v := range hdr {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	f.wiki.ServeHTTP(w, r)
	return w
}

func (f *fakeAPI) posts() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []int
	for i, c := range f.calls {
		if c.Method == http.MethodPost {
			out = append(out, i)
		}
	}
	return out
}

func (f *fakeAPI) onlyPost(t *testing.T) (*http.Request, []byte) {
	t.Helper()
	p := f.posts()
	if len(p) != 1 {
		t.Fatalf("api got %d posts, want 1", len(p))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[p[0]], f.bodies[p[0]]
}

func checkDelegated(t *testing.T, r *http.Request, user string) {
	t.Helper()
	if r.Header.Get("Authorization") != "Bearer "+delegateTok || r.Header.Get(auth.UserTokenHeader) != user || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("api call headers: auth=%q user=%q type=%q", r.Header.Get("Authorization"), r.Header.Get(auth.UserTokenHeader), r.Header.Get("Content-Type"))
	}
}

func TestCSRFTokens(t *testing.T) {
	now := t0
	c, err := NewCSRF([]byte(csrfKey), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	req := func(hdr map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://wiki.example/incidents/"+ref+"/triage", nil)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		return r
	}
	same := map[string]string{"Sec-Fetch-Site": "same-origin"}
	tok := c.Token("alice")
	other, _ := NewCSRF([]byte(csrfKey+"-other"), func() time.Time { return now })
	for name, tc := range map[string]struct {
		r      *http.Request
		sub    string
		tok    string
		reason string
	}{
		"valid":                          {req(same), "alice", tok, ""},
		"valid by origin":                {req(map[string]string{"Origin": "https://wiki.example"}), "alice", tok, ""},
		"missing":                        {req(same), "alice", "", csrfMissing},
		"wrong user":                     {req(same), "bob", tok, csrfInvalid},
		"other key":                      {req(same), "alice", other.Token("alice"), csrfInvalid},
		"tampered expiry":                {req(same), "alice", "9999999999" + tok[strings.Index(tok, "."):], csrfInvalid},
		"no dot":                         {req(same), "alice", "garbage", csrfInvalid},
		"no subject":                     {req(same), "", tok, csrfNoSubject},
		"cross site":                     {req(map[string]string{"Sec-Fetch-Site": "cross-site"}), "alice", tok, csrfCrossOrigin},
		"same site":                      {req(map[string]string{"Sec-Fetch-Site": "same-site"}), "alice", tok, csrfCrossOrigin},
		"foreign origin":                 {req(map[string]string{"Origin": "https://evil.example"}), "alice", tok, csrfCrossOrigin},
		"null origin, no fetch metadata": {req(map[string]string{"Origin": "null"}), "alice", tok, csrfCrossOrigin},
	} {
		t.Run(name, func(t *testing.T) {
			err := c.Check(tc.r, tc.sub, tc.tok)
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			ce, ok := err.(*csrfError)
			if !ok || ce.reason != tc.reason {
				t.Fatalf("err = %v, want %s", err, tc.reason)
			}
		})
	}
	now = t0.Add(CSRFTTL)
	if err := c.Check(req(same), "alice", tok); err == nil || err.(*csrfError).reason != csrfExpired {
		t.Fatalf("expired token: %v", err)
	}
	if c.Token("") != "" {
		t.Fatal("minted a token bound to no user")
	}
	if _, err := NewCSRF([]byte("short"), nil); err == nil {
		t.Fatal("accepted a short key")
	}
}

func TestSubject(t *testing.T) {
	for tok, want := range map[string]string{
		userTok:        "alice",
		idToken("bob"): "bob",
		"a.b":          "",
		"a.!!!.c":      "",
		"a." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":1}`)) + ".c": "",
	} {
		if got := subject(tok); got != want {
			t.Errorf("subject(%q) = %q, want %q", tok, got, want)
		}
	}
}

func TestIncidentPageOffersPersonMoves(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, detail(incident.TriageInvestigating)))
	w := f.get(t, "/incidents/"+ref, userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d", w.Code)
	}
	body := w.Body.String()
	for _, s := range []string{
		`action="/incidents/` + ref + `/triage"`,
		`action="/incidents/` + ref + `/issues"`,
		`name="csrf" value="` + f.csrf.Token("alice") + `"`,
		`name="expected_state" value="investigating"`,
		`value="needs_info"`, `value="duplicate"`, `name="duplicate_of"`,
		`value="will_fix" class="btn triage-will_fix">will_fix <span class="note">approvers</span>`,
		`value="wont_fix" class="btn triage-wont_fix">wont_fix <span class="note">approvers</span>`,
		"iss-00000000000000a2 · github:IUCLabs/vmalerts",
		`name="target" value="github:IUCLabs/argocd-apps"`,
		`name="title" value="Pods restart in a loop"`,
		"held until an approver sets the incident will_fix",
	} {
		if !strings.Contains(body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
	for _, s := range []string{`value="fixed"`, `value="closed"`, `name="state" value="new"`, `name="state" value="investigating"`} {
		if strings.Contains(body, s) {
			t.Errorf("page offers %q", s)
		}
	}
	checkOnlyBundleScript(t, body)
	if !regexp.MustCompile(`name="key" value="wiki-[0-9a-f]{32}"`).MatchString(body) {
		t.Error("draft has no idempotency key")
	}

	f = newFixture(t, time.Second, jsonReply(http.StatusOK, detail(incident.TriageClosed)))
	body = f.get(t, "/incidents/"+ref, userTok).Body.String()
	if !strings.Contains(body, `value="investigating"`) || strings.Contains(body, `action="/incidents/`+ref+`/issues"`) || !strings.Contains(body, "Issues are drafted while") {
		t.Errorf("closed incident page:\n%s", body)
	}

	f = newFixture(t, time.Second, jsonReply(http.StatusOK, detail(incident.TriageNew)))
	body = f.get(t, "/incidents/"+ref, "no.sub.here").Body.String()
	if strings.Contains(body, `method="post"`) || !strings.Contains(body, "names no subject") {
		t.Errorf("page without a sub offers forms:\n%s", body)
	}
}

func TestTriageActionPostsAndRedirects(t *testing.T) {
	f := newFixture(t, time.Second, actionAPI(detail(incident.TriageWillFix),
		jsonReply(http.StatusOK, incidentapi.TriageResponse{Incident: view(ref), Changed: true, IssuesReleased: 2})))
	w := f.post(t, "/incidents/"+ref+"/triage", userTok, url.Values{
		"csrf": {f.csrf.Token("alice")}, "state": {"will_fix"}, "expected_state": {"investigating"},
		"reason": {"  disk fills\r\nevery night  "}, "duplicate_of": {""},
	}, nil)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	checkSecurityHeaders(t, w)
	loc := w.Header().Get("Location")
	if loc != "/incidents/"+ref+"?changed=1&done=triage&released=2&to=will_fix" {
		t.Fatalf("location %q", loc)
	}
	r, b := f.api.onlyPost(t)
	checkDelegated(t, r, userTok)
	if r.URL.Path != "/api/v1/incidents/"+ref+"/triage" {
		t.Fatalf("path %s", r.URL.Path)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"state": "will_fix", "reason": "disk fills\nevery night", "expected_state": "investigating"}
	if !equalJSON(got, want) {
		t.Fatalf("body %s", b)
	}
	page := f.get(t, loc, userTok)
	if !strings.Contains(page.Body.String(), `<p class="flash" role="status">Moved to will_fix. Released 2 held issue(s) to the writer.</p>`) {
		t.Fatalf("no flash:\n%s", page.Body)
	}
	for _, forged := range []string{"?done=triage&to=wont_fix&changed=1&cancelled=5", "?done=issue&issue=iss-00000000000000ff&state=pending"} {
		if body := f.get(t, "/incidents/"+ref+forged, userTok).Body.String(); strings.Contains(body, `class="flash"`) {
			t.Fatalf("%s: flash for what the incident does not show:\n%s", forged, body)
		}
	}
}

func equalJSON(a, b map[string]any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func TestTriageDuplicateSendsTarget(t *testing.T) {
	f := newFixture(t, time.Second, actionAPI(detail(incident.TriageNew),
		jsonReply(http.StatusOK, incidentapi.TriageResponse{Incident: view(ref), Changed: true, IssuesCancelled: 1})))
	w := f.post(t, "/incidents/"+ref+"/triage", userTok, url.Values{
		"csrf": {f.csrf.Token("alice")}, "state": {"duplicate"}, "reason": {"same disk"}, "duplicate_of": {" " + otherRef + " "},
	}, nil)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "cancelled=1") {
		t.Fatalf("code %d location %q", w.Code, w.Header().Get("Location"))
	}
	_, b := f.api.onlyPost(t)
	var got incidentapi.TriageRequest
	if err := json.Unmarshal(b, &got); err != nil || got != (incidentapi.TriageRequest{State: "duplicate", Reason: "same disk", DuplicateOf: otherRef}) {
		t.Fatalf("body %s", b)
	}
}

func TestTriageValidationNeverCallsTheAPI(t *testing.T) {
	cases := map[string]url.Values{
		"no state":                  {"reason": {"x"}},
		"unknown state":             {"state": {"done"}},
		"unknown expected state":    {"state": {"investigating"}, "expected_state": {"nope"}},
		"wont_fix without reason":   {"state": {"wont_fix"}, "reason": {"  "}},
		"needs_info without reason": {"state": {"needs_info"}},
		"duplicate without target":  {"state": {"duplicate"}, "reason": {"x"}},
		"duplicate bad target":      {"state": {"duplicate"}, "reason": {"x"}, "duplicate_of": {"INC-1"}},
		"duplicate of itself":       {"state": {"duplicate"}, "reason": {"x"}, "duplicate_of": {ref}},
		"target with other state":   {"state": {"investigating"}, "duplicate_of": {otherRef}},
		"reason too long":           {"state": {"investigating"}, "reason": {strings.Repeat("é", incidentapi.MaxReason+1)}},
		"reason control char":       {"state": {"investigating"}, "reason": {"bad\x00"}},
		"reason invisible char":     {"state": {"investigating"}, "reason": {"bad\u200b"}},
	}
	for name, form := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, time.Second, actionAPI(detail(incident.TriageInvestigating), jsonReply(http.StatusOK, incidentapi.TriageResponse{})))
			form.Set("csrf", f.csrf.Token("alice"))
			w := f.post(t, "/incidents/"+ref+"/triage", userTok, form, nil)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Triage not sent") {
				t.Fatalf("code %d:\n%s", w.Code, w.Body)
			}
			if len(f.api.posts()) != 0 {
				t.Fatal("api called with an invalid form")
			}
			if r := form.Get("reason"); r != "" && len(r) < 100 && cleanText(r) && !strings.Contains(w.Body.String(), html.EscapeString(strings.TrimSpace(r))) {
				t.Errorf("reason not refilled")
			}
		})
	}
}

func TestFormsRejectedBeforeTheAPI(t *testing.T) {
	cases := []struct {
		name   string
		token  string
		csrf   func(*fixture) string
		hdr    map[string]string
		reason string
	}{
		{"missing", userTok, func(*fixture) string { return "" }, nil, csrfMissing},
		{"other user's token", userTok, func(f *fixture) string { return f.csrf.Token("bob") }, nil, csrfInvalid},
		{"forged", userTok, func(*fixture) string { return "9999999999.AAAA" }, nil, csrfInvalid},
		{"expired", userTok, func(f *fixture) string {
			f.now = t0.Add(-CSRFTTL - time.Second)
			defer func() { f.now = t0 }()
			return f.csrf.Token("alice")
		}, nil, csrfExpired},
		{"cross site", userTok, func(f *fixture) string { return f.csrf.Token("alice") }, map[string]string{"Sec-Fetch-Site": "cross-site"}, csrfCrossOrigin},
		{"foreign origin", userTok, func(f *fixture) string { return f.csrf.Token("alice") },
			map[string]string{"Sec-Fetch-Site": "", "Origin": "https://evil.example"}, csrfCrossOrigin},
		{"no sub", "no.sub.here", func(f *fixture) string { return f.csrf.Token("alice") }, nil, csrfNoSubject},
	}
	for _, tc := range cases {
		for _, path := range []string{"/incidents/" + ref + "/triage", "/incidents/" + ref + "/issues"} {
			t.Run(tc.name+path, func(t *testing.T) {
				f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.TriageResponse{}))
				w := f.post(t, path, tc.token, url.Values{"csrf": {tc.csrf(f)}, "state": {"investigating"}}, tc.hdr)
				if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "Form rejected") || !strings.Contains(w.Body.String(), `href="/incidents/`+ref+`"`) {
					t.Fatalf("code %d:\n%s", w.Code, w.Body)
				}
				checkSecurityHeaders(t, w)
				if f.api.count() != 0 {
					t.Fatal("api called for a rejected form")
				}
				if n := testutil.ToFloat64(f.metrics.csrf.WithLabelValues(tc.reason)); n != 1 {
					t.Fatalf("reason %s counted %v", tc.reason, n)
				}
			})
		}
	}
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.TriageResponse{}))
	r := httptest.NewRequest(http.MethodPost, "/incidents/"+ref+"/triage", strings.NewReader("state=investigating"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if w := httptest.NewRecorder(); func() int { f.wiki.ServeHTTP(w, r); return w.Code }() != http.StatusUnauthorized || f.api.count() != 0 {
		t.Fatal("form with no user token was not refused before the api")
	}
	if w := f.post(t, "/incidents/inc-1/triage", userTok, url.Values{"csrf": {f.csrf.Token("alice")}}, nil); w.Code != http.StatusNotFound || f.api.count() != 0 {
		t.Fatalf("bad ref: %d", w.Code)
	}
	big := url.Values{"csrf": {f.csrf.Token("alice")}, "reason": {strings.Repeat("x", maxForm)}}
	if w := f.post(t, "/incidents/"+ref+"/triage", userTok, big, nil); w.Code != http.StatusRequestEntityTooLarge || f.api.count() != 0 {
		t.Fatalf("big form: %d", w.Code)
	}
}

func TestActionErrorsShowOnTheIncidentPage(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		reply func(http.ResponseWriter, *http.Request)
		code  int
		want  []string
	}{
		{"triage invalid", "triage", jsonReply(http.StatusBadRequest, map[string]string{"error": "must name another incident", "field": "duplicate_of"}),
			http.StatusBadRequest, []string{"autosre did not accept the move.", "duplicate_of: must name another incident"}},
		{"triage forbidden", "triage", jsonReply(http.StatusForbidden, map[string]string{"error": "actor class human may not set will_fix", "field": "state"}),
			http.StatusForbidden, []string{"will_fix, wont_fix and fixed, and reopening wont_fix, need approver rights", "state: actor class human may not set will_fix"}},
		{"triage stale", "triage", jsonReply(http.StatusConflict, map[string]string{"error": "incident is not in expected_state", "field": "expected_state"}),
			http.StatusConflict, []string{"changed since you loaded it"}},
		{"triage conflict", "triage", jsonReply(http.StatusConflict, map[string]string{"error": "cannot move to will_fix from the current state", "field": "state"}),
			http.StatusConflict, []string{"refused the move from the incident&#39;s current state"}},
		{"triage idp down", "triage", jsonReply(http.StatusServiceUnavailable, map[string]string{"error": auth.ErrUnavailable.Error()}),
			http.StatusServiceUnavailable, []string{"could not reach the identity provider"}},
		{"triage store down", "triage", jsonReply(http.StatusServiceUnavailable, map[string]string{"error": "store failed"}),
			http.StatusServiceUnavailable, []string{"could not take the move right now"}},
		{"triage server error", "triage", jsonReply(http.StatusInternalServerError, map[string]string{"error": "boom"}),
			http.StatusBadGateway, []string{"autosre could not answer this request."}},
		{"issue scrub", "issues", jsonReply(http.StatusUnprocessableEntity, map[string]any{"error": "public target", "fields": []map[string]string{{"field": "problem", "message": "contains a hostname"}}}),
			http.StatusUnprocessableEntity, []string{"failed autosre&#39;s scrub", "problem: contains a hostname"}},
		{"issue invalid", "issues", jsonReply(http.StatusBadRequest, map[string]any{"error": "invalid request", "fields": []map[string]string{{"field": "target", "message": "is not in the allowlist"}}}),
			http.StatusBadRequest, []string{"did not accept the issue", "target: is not in the allowlist"}},
		{"issue forbidden", "issues", jsonReply(http.StatusForbidden, map[string]string{"error": "a verified user token"}),
			http.StatusForbidden, []string{"not permit your account to submit issues"}},
		{"issue api unmounted", "issues", func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) },
			http.StatusNotFound, []string{"no issue provider configured"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, time.Second, actionAPI(detail(incident.TriageInvestigating), tc.reply))
			w := f.post(t, "/incidents/"+ref+"/"+tc.path, userTok, actionForm(f, tc.path), nil)
			body := w.Body.String()
			if w.Code != tc.code || !strings.Contains(body, `<div class="problem" role="alert">`) {
				t.Fatalf("code %d:\n%s", w.Code, body)
			}
			for _, s := range append(tc.want, `name="csrf"`) {
				if !strings.Contains(body, s) {
					t.Errorf("page lacks %q", s)
				}
			}
			if tc.path == "triage" && !strings.Contains(body, ">kept reason</textarea>") {
				t.Error("reason not refilled")
			}
			if tc.path == "issues" && !strings.Contains(body, `name="key" value="`+draftKey+`"`) {
				t.Error("draft key not kept for a retry")
			}
			checkSecurityHeaders(t, w)
		})
	}
	for _, tc := range []struct {
		name  string
		reply func(http.ResponseWriter, *http.Request)
		code  int
		want  string
	}{
		{"signed out", jsonReply(http.StatusUnauthorized, map[string]string{"error": "unauthorized"}), http.StatusUnauthorized, `href="/oauth2/sign_out?rd=/"`},
		{"incident gone", jsonReply(http.StatusNotFound, map[string]string{"error": "not found"}), http.StatusNotFound, "no such record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, time.Second, actionAPI(detail(incident.TriageInvestigating), tc.reply))
			w := f.post(t, "/incidents/"+ref+"/triage", userTok, actionForm(f, "triage"), nil)
			if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.want) || f.api.count() != 1 {
				t.Fatalf("code %d, %d calls:\n%s", w.Code, f.api.count(), w.Body)
			}
		})
	}
}

func actionForm(f *fixture, path string) url.Values {
	if path == "triage" {
		return url.Values{"csrf": {f.csrf.Token("alice")}, "state": {"will_fix"}, "reason": {"kept reason"}}
	}
	return url.Values{"csrf": {f.csrf.Token("alice")}, "key": {draftKey}, "kind": {"bug"}, "target": {"github:IUCLabs/argocd-apps"}, "title": {"Pods restart"}}
}

func TestSlowActionSaysItMayHaveHappened(t *testing.T) {
	release := make(chan struct{})
	f := newFixture(t, 50*time.Millisecond, actionAPI(detail(incident.TriageInvestigating), func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer close(release)
	w := f.post(t, "/incidents/"+ref+"/triage", userTok, actionForm(f, "triage"), nil)
	if w.Code != http.StatusGatewayTimeout || !strings.Contains(w.Body.String(), "may or may not have been made") {
		t.Fatalf("code %d:\n%s", w.Code, w.Body)
	}
}

func TestIssueActionPostsTheKindsFields(t *testing.T) {
	d := detail(incident.TriageInvestigating)
	d.Issues = append(d.Issues, issue.Summary{Ref: "iss-00000000000000b1", State: "held", Provider: "github", Target: "github:IUCLabs/argocd-apps", Title: "Pods restart"})
	f := newFixture(t, time.Second, actionAPI(d,
		jsonReply(http.StatusAccepted, issueapi.Status{Ref: "iss-00000000000000b1", State: "held", Target: "github:IUCLabs/argocd-apps"})))
	w := f.post(t, "/incidents/"+ref+"/issues", userTok, url.Values{
		"csrf": {f.csrf.Token("alice")}, "key": {draftKey}, "kind": {"bug"}, "target": {" IUCLabs/argocd-apps "}, "title": {"Pods restart"},
		"severity": {"high"}, "problem": {"They\r\nloop"}, "expected": {"Stay up"}, "actual": {"Loop"},
		"reproduce": {"Deploy\r\n\r\n  Wait  \r\n"}, "acceptance": {"No restarts"}, "need": {"ignored for a bug"}, "proposal": {"ignored"},
	}, nil)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("code %d:\n%s", w.Code, w.Body)
	}
	loc := w.Header().Get("Location")
	if loc != "/incidents/"+ref+"?done=issue&issue=iss-00000000000000b1" {
		t.Fatalf("location %q", loc)
	}
	r, b := f.api.onlyPost(t)
	checkDelegated(t, r, userTok)
	if r.URL.Path != issueapi.CreatePath {
		t.Fatalf("path %s", r.URL.Path)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"kind": "bug", "target": "github:IUCLabs/argocd-apps", "title": "Pods restart", "idempotency_key": draftKey,
		"problem": "They\nloop", "expected": "Stay up", "actual": "Loop", "reproduce": []any{"Deploy", "Wait"}, "acceptance": []any{"No restarts"},
		"severity": "high", "incident_ref": ref,
	}
	if !equalJSON(got, want) {
		t.Fatalf("body %s", b)
	}
	if body := f.get(t, loc, userTok).Body.String(); !strings.Contains(body, "Issue iss-00000000000000b1 stored and held until the incident is set will_fix.") {
		t.Fatalf("no flash:\n%s", body)
	}

	f = newFixture(t, time.Second, actionAPI(detail(incident.TriageWillFix),
		jsonReply(http.StatusOK, issueapi.Status{Ref: "iss-00000000000000b1", State: "created"})))
	w = f.post(t, "/incidents/"+ref+"/issues", userTok, url.Values{
		"csrf": {f.csrf.Token("alice")}, "key": {draftKey}, "kind": {"feat"}, "target": {"github:IUCLabs/argocd-apps"}, "title": {"More rules"},
		"need": {"Coverage"}, "proposal": {"A\nB"}, "acceptance": {"Rules exist"}, "problem": {"ignored for a feat"},
	}, nil)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "again=1") {
		t.Fatalf("code %d location %q", w.Code, w.Header().Get("Location"))
	}
	_, b = f.api.onlyPost(t)
	got = nil
	_ = json.Unmarshal(b, &got)
	if got["need"] != "Coverage" || got["problem"] != nil || len(got["proposal"].([]any)) != 2 {
		t.Fatalf("feat body %s", b)
	}
}

func TestIssueDraftValidationNeverCallsTheAPI(t *testing.T) {
	base := func() url.Values {
		return url.Values{"key": {draftKey}, "kind": {"bug"}, "target": {"github:IUCLabs/argocd-apps"}, "title": {"Pods restart"}}
	}
	for name, mut := range map[string]func(url.Values){
		"no kind":        func(v url.Values) { v.Del("kind") },
		"bad target":     func(v url.Values) { v.Set("target", "not a target") },
		"no title":       func(v url.Values) { v.Set("title", " ") },
		"long title":     func(v url.Values) { v.Set("title", strings.Repeat("t", issueapi.MaxTitle+1)) },
		"bad severity":   func(v url.Values) { v.Set("severity", "urgent") },
		"forged key":     func(v url.Values) { v.Set("key", "x") },
		"too many steps": func(v url.Values) { v.Set("reproduce", strings.Repeat("step\n", issueapi.MaxItems+1)) },
		"long step":      func(v url.Values) { v.Set("acceptance", strings.Repeat("a", issueapi.MaxItem+1)) },
		"long problem":   func(v url.Values) { v.Set("problem", strings.Repeat("p", issueapi.MaxText+1)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, time.Second, actionAPI(detail(incident.TriageNew), jsonReply(http.StatusAccepted, issueapi.Status{})))
			v := base()
			mut(v)
			v.Set("csrf", f.csrf.Token("alice"))
			w := f.post(t, "/incidents/"+ref+"/issues", userTok, v, nil)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Issue not sent") || len(f.api.posts()) != 0 {
				t.Fatalf("code %d posts %d:\n%s", w.Code, len(f.api.posts()), w.Body)
			}
		})
	}
}

func TestIssueConflictGivesAFreshKey(t *testing.T) {
	f := newFixture(t, time.Second, actionAPI(detail(incident.TriageNew),
		jsonReply(http.StatusConflict, map[string]string{"error": "idempotency_key was already used for a different request"})))
	w := f.post(t, "/incidents/"+ref+"/issues", userTok, actionForm(f, "issues"), nil)
	body := w.Body.String()
	if w.Code != http.StatusConflict || strings.Contains(body, draftKey) || !strings.Contains(body, `name="title" value="Pods restart"`) ||
		!regexp.MustCompile(`name="key" value="wiki-[0-9a-f]{32}"`).MatchString(body) {
		t.Fatalf("code %d:\n%s", w.Code, body)
	}
}

func TestFlashOnlyQuotesWhatTheIncidentShows(t *testing.T) {
	d := detail(incident.TriageWontFix)
	d.Issues = append(d.Issues, issue.Summary{Ref: "iss-00000000000000b1", State: "pending"})
	for q, want := range map[string]string{
		"done=triage&to=wont_fix":                                   "Already wont_fix; nothing changed.",
		"done=triage&to=wont_fix&changed=1&cancelled=3":             "Moved to wont_fix. Cancelled 3 held issue(s).",
		"done=triage&to=wont_fix&changed=1&released=-1":             "Moved to wont_fix.",
		"done=triage&to=will_fix&changed=1&released=5":              "",
		"done=triage&to=" + url.QueryEscape(evil):                   "",
		"done=issue&issue=iss-00000000000000b1":                     "Issue iss-00000000000000b1 queued for its provider (pending).",
		"done=issue&issue=iss-00000000000000b1&state=held":          "Issue iss-00000000000000b1 queued for its provider (pending).",
		"done=issue&issue=iss-00000000000000a2&again=1":             "Issue iss-00000000000000a2 was already submitted from this form (held); nothing new was filed.",
		"done=issue&issue=iss-00000000000000ff&state=pending":       "",
		"done=issue&issue=" + url.QueryEscape(evil) + "&state=held": "",
		"done=other": "",
		"":           "",
	} {
		v, _ := url.ParseQuery(q)
		if got := flash(v, d); got != want {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
}

func TestBusyReadAfterAPostLinksBackInsteadOfRefreshing(t *testing.T) {
	for name, reply := range map[string]func(http.ResponseWriter, *http.Request){
		"busy": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "5")
			jsonReply(http.StatusServiceUnavailable, map[string]string{"error": "busy"})(w, nil)
		},
		"idp down": jsonReply(http.StatusServiceUnavailable, map[string]string{"error": auth.ErrUnavailable.Error()}),
		"down":     jsonReply(http.StatusServiceUnavailable, map[string]string{"error": "store failed"}),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, time.Second, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					jsonReply(http.StatusConflict, map[string]string{"error": "incident is not in expected_state"})(w, r)
					return
				}
				reply(w, r)
			})
			for _, form := range []url.Values{actionForm(f, "triage"), {"csrf": {f.csrf.Token("alice")}}} {
				path := "/incidents/" + ref + "/triage"
				if form.Get("state") == "" {
					path = "/incidents/" + ref + "/issues"
				}
				w := f.post(t, path, userTok, form, nil)
				body := w.Body.String()
				if w.Code != http.StatusServiceUnavailable || strings.Contains(body, `http-equiv="refresh"`) || strings.Contains(body, "Retry now") ||
					!strings.Contains(body, `<a href="/incidents/`+ref+`">Back to the incident</a>`) {
					t.Fatalf("%s: code %d:\n%s", path, w.Code, body)
				}
			}
			if g := f.get(t, "/incidents/"+ref, userTok).Body.String(); !strings.Contains(g, `http-equiv="refresh"`) {
				t.Fatalf("a read no longer refreshes itself:\n%s", g)
			}
		})
	}
}

func TestTruncatedIssuesSayTheHeldListIsPartial(t *testing.T) {
	d := detail(incident.TriageInvestigating)
	link := `<a href="/issues?incident=` + ref + `&amp;state=held">all held issues</a>`
	for _, truncated := range []bool{false, true} {
		d.IssuesTruncated = truncated
		f := newFixture(t, time.Second, actionAPI(d, nil))
		body := f.get(t, "/incidents/"+ref, userTok).Body.String()
		if strings.Contains(body, link) != truncated || strings.Contains(body, "will_fix releases these held issues") == truncated ||
			!strings.Contains(body, "iss-00000000000000a2 · github:IUCLabs/vmalerts") {
			t.Fatalf("truncated=%v:\n%s", truncated, body)
		}
	}
}

func TestFullDraftFitsTheFormBound(t *testing.T) {
	f := newFixture(t, time.Second, actionAPI(detail(incident.TriageNew), jsonReply(http.StatusAccepted, issueapi.Status{Ref: "iss-00000000000000b1", State: "held"})))
	text := strings.Repeat("😀", issueapi.MaxText)
	items := strings.TrimSuffix(strings.Repeat(strings.Repeat("😀", issueapi.MaxItem)+"\r\n", issueapi.MaxItems), "\r\n")
	v := url.Values{"csrf": {f.csrf.Token("alice")}, "key": {draftKey}, "kind": {"bug"}, "target": {"github:IUCLabs/argocd-apps"},
		"title": {strings.Repeat("😀", issueapi.MaxTitle)}, "severity": {"high"},
		"problem": {text}, "expected": {text}, "actual": {text}, "need": {text},
		"reproduce": {items}, "proposal": {items}, "acceptance": {items}}
	w := f.post(t, "/incidents/"+ref+"/issues", userTok, v, nil)
	if w.Code != http.StatusSeeOther || len(f.api.posts()) != 1 {
		t.Fatalf("code %d (form %d bytes):\n%s", w.Code, len(v.Encode()), w.Body)
	}
}

func TestMovesFollowTheStateTable(t *testing.T) {
	names := func(ms []move) []string {
		var out []string
		for _, m := range ms {
			n := m.State
			if m.ApproverOnly {
				n += "*"
			}
			out = append(out, n)
		}
		return out
	}
	for from, want := range map[string][]string{
		incident.TriageNew:       {"investigating", "will_fix*", "wont_fix*", "duplicate"},
		incident.TriageWillFix:   {"fixed*"},
		incident.TriageWontFix:   {"investigating*"},
		incident.TriageDuplicate: {"investigating", "closed"},
		incident.TriageFixed:     {"investigating", "closed"},
	} {
		if got := names(moves(from)); !slices.Equal(got, want) {
			t.Errorf("from %s: %v, want %v", from, got, want)
		}
	}
}
