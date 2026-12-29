package wiki

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/auth"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
)

const (
	refA = "inc-00000000000000a1"
	refB = "inc-00000000000000b2"
	refC = "inc-00000000000000c3"
)

func queueResp(canReorder bool) incidentapi.QueueResponse {
	return incidentapi.QueueResponse{
		Version: 7, CanReorder: canReorder, MaxConcurrent: 2,
		Waiting: []incidentapi.QueueWaiting{
			{Ref: refA, Alertname: "KubePodCrashLooping", Severity: "critical", CreatedAt: t0, Pinned: true, Position: 1},
			{Ref: refB, Alertname: "DiskFull", Severity: "warning", CreatedAt: t0},
			{Ref: refC, Alertname: "", CreatedAt: t0},
		},
		Running: []incidentapi.QueueRunning{
			{Ref: ref, RunID: "run-1", Status: "queued", CreatedAt: t0},
			{Ref: otherRef, RunID: "run-2", Status: "running", CreatedAt: t0, JobStarted: true, Job: "autosre-agent-run-2"},
		},
		Recent: []incidentapi.QueueRecent{{Ref: ref, RunID: "run-0", Status: "failed", Error: "job " + evil, UpdatedAt: t0}},
	}
}

// queueAPI answers the queue read with q and every POST with post.
func queueAPI(q incidentapi.QueueResponse, post func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			post(w, r)
			return
		}
		jsonReply(http.StatusOK, q)(w, r)
	}
}

func rowOf(t *testing.T, body, r string) string {
	t.Helper()
	_, rest, ok := strings.Cut(body, `data-ref="`+r+`"`)
	if !ok {
		t.Fatalf("no row for %s", r)
	}
	row, _, _ := strings.Cut(rest, "</li>")
	return row
}

func TestQueuePageRendersSections(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, queueResp(true)))
	w := f.get(t, "/queue", userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	checkSecurityHeaders(t, w)
	checkDelegatedRead(t, f, incidentapi.QueuePath)
	body := w.Body.String()
	checkOnlyOwnScripts(t, body, "queue.js")
	for _, s := range []string{
		`<a class="nav-link active" href="/queue" aria-current="page">Agent queue</a>`,
		`<h2 id="waiting">Waiting</h2>`,
		`<ol class="queue list-group list-group-numbered" aria-labelledby="waiting" data-reorder>`,
		`<a class="text-nowrap" href="/incidents/` + refA + `">` + refA + `</a>`,
		`<bdi class="alertname">KubePodCrashLooping</bdi>`,
		`<span class="badge sev-critical"><bdi>critical</bdi></span>`,
		`<span class="badge sev-warning"><bdi>warning</bdi></span>`,
		`<bdi class="alertname">(no alertname)</bdi>`,
		`<span class="badge pinned">pinned</span>`,
		`<time datetime="2026-12-25T09:00:00Z" title="2026-12-25 09:00:00 UTC">`,
		"At most 2 investigation(s) run at once.",
		`<a href="/incidents/` + ref + `#investigation">run-1</a>`,
		`<td>Job starting</td>`,
		`<td>Job running <span class="ref">autosre-agent-run-2</span></td>`,
		`<span class="badge run-running">running</span>`,
		`<a href="/incidents/` + ref + `#investigation">run-0</a>`,
		`<span class="badge run-failed">failed</span>`,
		`<bdi class="text">job &lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;</bdi>`,
		`<input type="hidden" name="expected_version" value="7">`,
	} {
		if !strings.Contains(body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
	if strings.Count(body, `<span class="badge pinned">`) != 1 || strings.Contains(body, "more are waiting") {
		t.Error("pinned badge or truncation note wrong")
	}
	if n := strings.Count(body, `<form class="queue-move" method="post" action="/queue/move">`); n != 3 {
		t.Errorf("%d move forms, want one a row", n)
	}
	if n := strings.Count(body, `name="csrf" value="`+f.csrf.Token("alice")+`"`); n != 4 {
		t.Errorf("%d csrf fields, want one a row and one for drops", n)
	}
}

func TestQueueRowButtons(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, queueResp(true)))
	body := f.get(t, "/queue", userTok).Body.String()
	top := func(r string) string {
		return `name="before" value="` + refA + `" aria-label="Move ` + r + ` to the top">Top</button>`
	}
	up := func(r, before string) string {
		return `name="before" value="` + before + `" aria-label="Move ` + r + ` up">Up</button>`
	}
	down := func(r, before string) string {
		return `name="before" value="` + before + `" aria-label="Move ` + r + ` down">Down</button>`
	}
	unpin := `name="unpin" value="1" aria-label="Unpin `
	for _, tc := range []struct {
		ref       string
		want, not []string
	}{
		{refA, []string{down(refA, refC), unpin + refA + `"`}, []string{">Top<", ">Up<"}},
		{refB, []string{top(refB), up(refB, refA), down(refB, "")}, []string{unpin}},
		{refC, []string{top(refC), up(refC, refB)}, []string{">Down<", unpin}},
	} {
		row := rowOf(t, body, tc.ref)
		if !strings.Contains(row, `<input type="hidden" name="ref" value="`+tc.ref+`">`) {
			t.Errorf("%s: row form lacks its ref", tc.ref)
		}
		for _, s := range tc.want {
			if !strings.Contains(row, s) {
				t.Errorf("%s: row lacks %q", tc.ref, s)
			}
		}
		for _, s := range tc.not {
			if strings.Contains(row, s) {
				t.Errorf("%s: row has %q", tc.ref, s)
			}
		}
	}
}

func TestQueueRowsTruncated(t *testing.T) {
	q := queueResp(true)
	q.WaitingTruncated = true
	rows := queueRows(q)
	if !rows[0].HasDown || rows[0].Down != refC || rows[1].HasDown || rows[2].HasDown {
		t.Fatalf("truncated rows: %+v", rows)
	}
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, q))
	if body := f.get(t, "/queue", userTok).Body.String(); !strings.Contains(body, "Only the first 3 waiting incidents are shown") {
		t.Error("truncation not noted")
	}
	one := queueResp(true)
	one.Waiting = one.Waiting[:1]
	if r := queueRows(one)[0]; r.HasTop || r.HasUp || r.HasDown {
		t.Fatalf("single row has moves: %+v", r)
	}
}

func TestQueueHidesMovesFromNonApprovers(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, queueResp(false)))
	body := f.get(t, "/queue", userTok).Body.String()
	for _, s := range []string{"<form class=\"queue-move\"", `name="csrf"`, "<button class=\"btn btn-outline-secondary btn-sm\" type=\"submit\""} {
		if strings.Contains(body, s) {
			t.Errorf("non-approver page has %q", s)
		}
	}
	if !strings.Contains(body, "KubePodCrashLooping") {
		t.Error("queue not shown")
	}
}

func TestQueueDragAndDrop(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, queueResp(true)))
	w := f.get(t, "/queue", userTok)
	checkSecurityHeaders(t, w)
	body := w.Body.String()
	checkOnlyOwnScripts(t, body, "queue.js")
	if n := strings.Count(body, "/static/queue.js"); n != 1 {
		t.Errorf("queue.js loaded %d times", n)
	}
	drop := `<form id="queue-drop" method="post" action="/queue/move" hidden>
<input type="hidden" name="csrf" value="` + f.csrf.Token("alice") + `">
<input type="hidden" name="expected_version" value="7">
<input type="hidden" name="ref" value="">
<input type="hidden" name="before" value="">
</form>`
	for _, s := range []string{
		drop,
		`<p class="muted" id="queue-drag-hint" hidden>You can drag a waiting incident to a new place in the queue; the Top, Up and Down buttons make the same moves from the keyboard or a touch screen.</p>`,
	} {
		if strings.Count(body, s) != 1 {
			t.Errorf("page lacks %q once", s)
		}
	}
	if strings.Contains(body, "data-truncated") {
		t.Error("untruncated list marked truncated")
	}
	if strings.Contains(body, "aria-describedby") {
		t.Error("list describedby the hidden drag hint before queue.js runs")
	}
	if _, err := staticFS.ReadFile("static/_queue.test.js"); err == nil {
		t.Error("the node test for queue.js is embedded")
	}

	q := queueResp(true)
	q.WaitingTruncated = true
	f = newFixture(t, time.Second, jsonReply(http.StatusOK, q))
	if body := f.get(t, "/queue", userTok).Body.String(); !strings.Contains(body, `aria-labelledby="waiting" data-reorder data-truncated>`) {
		t.Error("truncated list not marked for queue.js")
	}

	one := queueResp(true)
	one.Waiting = one.Waiting[:1]
	for name, q := range map[string]incidentapi.QueueResponse{"non-approver": queueResp(false), "one row": one, "empty": {CanReorder: true}} {
		f := newFixture(t, time.Second, jsonReply(http.StatusOK, q))
		body := f.get(t, "/queue", userTok).Body.String()
		checkOnlyOwnScripts(t, body)
		for _, s := range []string{"queue.js", `id="queue-drop"`, "queue-drag-hint", "data-reorder"} {
			if strings.Contains(body, s) {
				t.Errorf("%s: page has %q", name, s)
			}
		}
	}
}

func TestQueueEmptyAndDisabled(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, incidentapi.QueueResponse{CanReorder: true}))
	body := f.get(t, "/queue", userTok).Body.String()
	for _, s := range []string{"No incidents are waiting.", "No investigations are running.", "No investigations finished in the last day."} {
		if !strings.Contains(body, s) {
			t.Errorf("empty page lacks %q", s)
		}
	}
	f = newFixture(t, time.Second, jsonReply(http.StatusNotFound, map[string]string{"error": "not found"}))
	w := f.get(t, "/queue", userTok)
	body = w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "The investigation agent is not enabled") || strings.Contains(body, "HTTP 404") {
		t.Fatalf("disabled: code %d:\n%s", w.Code, body)
	}
	if !strings.Contains(body, `aria-current="page">Agent queue</a>`) {
		t.Error("nav not active on the disabled page")
	}
	checkSecurityHeaders(t, w)
	if n := testutil.ToFloat64(f.metrics.calls.WithLabelValues("queue", "not_found")); n != 1 {
		t.Fatalf("not_found counted %v", n)
	}
}

func TestQueueEscapesAlertText(t *testing.T) {
	q := queueResp(true)
	q.Waiting[0].Alertname = evil + "\u202egnp.exe"
	q.Waiting[0].Severity = `"><script>x</script>`
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, q))
	body := f.get(t, "/queue", userTok).Body.String()
	if strings.Contains(body, "<script>") {
		t.Fatalf("unescaped content:\n%s", body)
	}
	for _, s := range []string{
		"<bdi class=\"alertname\">&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;\u202egnp.exe</bdi>",
		`<span class="badge "><bdi>&#34;&gt;&lt;script&gt;x&lt;/script&gt;</bdi></span>`,
	} {
		if !strings.Contains(body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
	checkOnlyOwnScripts(t, body, "queue.js")
}

func moveForm(f *fixture, extra url.Values) url.Values {
	v := url.Values{"csrf": {f.csrf.Token("alice")}, "ref": {refB}, "expected_version": {"7"}}
	for k, vs := range extra {
		v[k] = vs
	}
	return v
}

func TestQueueMovePostsAndRedirects(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra url.Values
		want  map[string]any
		loc   string
	}{
		{"up", url.Values{"before": {refA}}, map[string]any{"ref": refB, "before": refA, "expected_version": float64(7)}, "/queue?changed=1&done=move&ref=" + refB},
		{"to the end", url.Values{"before": {""}}, map[string]any{"ref": refB, "expected_version": float64(7)}, "/queue?changed=1&done=move&ref=" + refB},
		{"unpin", url.Values{"unpin": {"1"}}, map[string]any{"ref": refB, "unpin": true, "expected_version": float64(7)}, "/queue?changed=1&done=unpin&ref=" + refB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, time.Second, queueAPI(queueResp(true), jsonReply(http.StatusOK, incidentapi.QueueMoveResponse{Changed: true, Version: 8})))
			w := f.post(t, "/queue/move", userTok, moveForm(f, tc.extra), nil)
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != tc.loc {
				t.Fatalf("code %d, location %q:\n%s", w.Code, w.Header().Get("Location"), w.Body)
			}
			checkSecurityHeaders(t, w)
			r, b := f.api.onlyPost(t)
			checkDelegated(t, r, userTok)
			var got map[string]any
			if err := json.Unmarshal(b, &got); err != nil || r.URL.Path != incidentapi.QueueMovesPath || !equalJSON(got, tc.want) {
				t.Fatalf("api got %s %s", r.URL.Path, b)
			}
		})
	}
}

func TestQueueFlashOnlyQuotesWhatTheQueueShows(t *testing.T) {
	q := queueResp(true)
	for _, tc := range []struct {
		query, want string
	}{
		{"done=move&changed=1&ref=" + refA, "Moved " + refA + "."},
		{"done=move&ref=" + refA, ""},
		{"done=move&changed=1&ref=" + refB, ""},
		{"done=unpin&changed=1&ref=" + refB, refB + " is back in the automatic order."},
		{"done=unpin&ref=" + refB, refB + " was already in the automatic order; nothing changed."},
		{"done=unpin&changed=1&ref=" + refA, ""},
		{"done=move&changed=1&ref=inc-<b>", ""},
		{"done=move&changed=1&ref=" + otherRef, ""},
	} {
		v, _ := url.ParseQuery(tc.query)
		if got := queueFlash(v, q); got != tc.want {
			t.Errorf("%s: flash %q, want %q", tc.query, got, tc.want)
		}
	}
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, q))
	if body := f.get(t, "/queue?done=move&changed=1&ref="+refA, userTok).Body.String(); !strings.Contains(body, `<p class="flash" role="status">Moved `+refA+`.</p>`) {
		t.Error("flash not shown")
	}
}

func TestQueueMoveRefusedBeforeTheAPI(t *testing.T) {
	for _, tc := range []struct {
		name string
		form func(*fixture) url.Values
		code int
		want string
	}{
		{"no csrf", func(f *fixture) url.Values { v := moveForm(f, url.Values{"before": {refA}}); v.Del("csrf"); return v }, http.StatusForbidden, "Reload the queue"},
		{"other user's csrf", func(f *fixture) url.Values {
			return moveForm(f, url.Values{"before": {refA}, "csrf": {f.csrf.Token("bob")}})
		}, http.StatusForbidden, "Form rejected"},
		{"no move", func(f *fixture) url.Values { return moveForm(f, nil) }, http.StatusBadRequest, "Choose one move."},
		{"both moves", func(f *fixture) url.Values { return moveForm(f, url.Values{"before": {refA}, "unpin": {"1"}}) }, http.StatusBadRequest, "Choose one move."},
		{"bad ref", func(f *fixture) url.Values { return moveForm(f, url.Values{"before": {refA}, "ref": {"inc-1"}}) }, http.StatusBadRequest, "names no incident"},
		{"bad before", func(f *fixture) url.Values { return moveForm(f, url.Values{"before": {"x"}}) }, http.StatusBadRequest, "unknown place"},
		{"before itself", func(f *fixture) url.Values { return moveForm(f, url.Values{"before": {refB}}) }, http.StatusBadRequest, "unknown place"},
		{"no version", func(f *fixture) url.Values {
			return moveForm(f, url.Values{"before": {refA}, "expected_version": {"-1"}})
		}, http.StatusBadRequest, "no queue version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, time.Second, queueAPI(queueResp(true), jsonReply(http.StatusOK, incidentapi.QueueMoveResponse{})))
			w := f.post(t, "/queue/move", userTok, tc.form(f), nil)
			body := w.Body.String()
			if w.Code != tc.code || !strings.Contains(body, tc.want) || !strings.Contains(body, `<a href="/queue">Back to the queue</a>`) {
				t.Fatalf("code %d:\n%s", w.Code, body)
			}
			checkSecurityHeaders(t, w)
			if f.api.count() != 0 {
				t.Fatal("api called for a refused form")
			}
		})
	}
	f := newFixture(t, time.Second, queueAPI(queueResp(true), jsonReply(http.StatusOK, incidentapi.QueueMoveResponse{})))
	if w := f.post(t, "/queue/move", userTok, moveForm(f, url.Values{"before": {refA}}), map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden || f.api.count() != 0 {
		t.Fatalf("cross-site move: %d", w.Code)
	}
	if w := f.post(t, "/queue/move", "", moveForm(f, url.Values{"before": {refA}}), map[string]string{"Authorization": ""}); w.Code != http.StatusUnauthorized || f.api.count() != 0 {
		t.Fatalf("move without a user token: %d", w.Code)
	}
}

func TestQueueMoveErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply func(http.ResponseWriter, *http.Request)
		code  int
		want  []string
	}{
		{"stale", jsonReply(http.StatusConflict, map[string]string{"error": "agent queue changed; reload and try again", "field": "expected_version"}),
			http.StatusConflict, []string{`<div class="problem" role="alert">`, queueChanged, `<bdi class="alertname">KubePodCrashLooping</bdi>`, `name="expected_version" value="7"`}},
		{"forbidden", jsonReply(http.StatusForbidden, map[string]string{"error": "only a human approver may reorder the agent queue"}),
			http.StatusForbidden, []string{"Only an approver may reorder the agent queue.", "only a human approver may reorder", `<a href="/queue">Back to the queue</a>`}},
		{"disabled", jsonReply(http.StatusNotFound, map[string]string{"error": "not found"}),
			http.StatusNotFound, []string{"The investigation agent is not enabled"}},
		{"invalid", jsonReply(http.StatusBadRequest, map[string]string{"error": "must be an incident ref", "field": "before"}),
			http.StatusBadRequest, []string{"did not accept the move", "before: must be an incident ref"}},
		{"store down", jsonReply(http.StatusServiceUnavailable, map[string]string{"error": "store failed"}),
			http.StatusServiceUnavailable, []string{"nothing was moved", `<a href="/queue">Back to the queue</a>`}},
		{"idp down", jsonReply(http.StatusServiceUnavailable, map[string]string{"error": auth.ErrUnavailable.Error()}),
			http.StatusServiceUnavailable, []string{"could not reach the identity provider", "nothing was moved", `<a href="/queue">Back to the queue</a>`}},
		{"signed out", jsonReply(http.StatusUnauthorized, map[string]string{"error": "unauthorized"}),
			http.StatusUnauthorized, []string{`href="/oauth2/sign_out?rd=/"`}},
		{"server error", jsonReply(http.StatusInternalServerError, map[string]string{"error": "boom"}),
			http.StatusBadGateway, []string{"could not answer this request"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, time.Second, queueAPI(queueResp(true), tc.reply))
			w := f.post(t, "/queue/move", userTok, moveForm(f, url.Values{"before": {refA}}), nil)
			body := w.Body.String()
			if w.Code != tc.code {
				t.Fatalf("code %d:\n%s", w.Code, body)
			}
			for _, s := range tc.want {
				if !strings.Contains(body, s) {
					t.Errorf("page lacks %q", s)
				}
			}
			if strings.Contains(body, `class="flash"`) {
				t.Error("refused move shows a flash")
			}
			if outcome, ok := map[string]string{"store down": "error", "idp down": "idp_unavailable"}[tc.name]; ok {
				if n := testutil.ToFloat64(f.metrics.calls.WithLabelValues("queue_move", outcome)); n != 1 {
					t.Errorf("queue_move %s calls = %v", outcome, n)
				}
			}
			checkSecurityHeaders(t, w)
			if tc.name == "stale" {
				checkOnlyOwnScripts(t, body, "queue.js")
			} else {
				checkOnlyOwnScripts(t, body)
			}
		})
	}
}

func TestQueueReadAfterStaleMoveFailsBackToQueue(t *testing.T) {
	f := newFixture(t, time.Second, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			jsonReply(http.StatusConflict, map[string]string{"error": "changed", "field": "expected_version"})(w, r)
			return
		}
		w.Header().Set("Retry-After", "5")
		jsonReply(http.StatusServiceUnavailable, map[string]string{"error": "busy"})(w, r)
	})
	w := f.post(t, "/queue/move", userTok, moveForm(f, url.Values{"before": {refA}}), nil)
	body := w.Body.String()
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(body, "could not show the queue") ||
		!strings.Contains(body, `<a href="/queue">Back to the queue</a>`) || strings.Contains(body, "http-equiv") {
		t.Fatalf("code %d:\n%s", w.Code, body)
	}
}

func TestAgo(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{-time.Minute, "under a minute"},
		{30 * time.Second, "under a minute"},
		{5 * time.Minute, "5m"},
		{2*time.Hour + 3*time.Minute, "2h 3m"},
		{50 * time.Hour, "2d 2h"},
	} {
		if got := ago(t0.Add(tc.d), t0); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.d, got, tc.want)
		}
	}
}

func checkDelegatedRead(t *testing.T, f *fixture, path string) {
	t.Helper()
	r := f.api.last(t)
	if r.Method != http.MethodGet || r.URL.Path != path || r.Header.Get("Authorization") != "Bearer "+delegateTok {
		t.Fatalf("api call %s %s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
	}
}
