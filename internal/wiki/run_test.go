package wiki

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
)

const (
	runID  = "inv-1"
	bidi   = "\u202Eevil\u202C"
	jsLink = "javascript:alert(3)"
)

func runDetail(runs ...incident.Run) incidentapi.DetailResponse {
	v := view(ref)
	v.Labels = map[string]string{"alertname": "Disk" + evil + bidi}
	return incidentapi.DetailResponse{Incident: v, Runs: runs}
}

func sessions() incidentapi.TranscriptsResponse {
	return incidentapi.TranscriptsResponse{RunID: runID, Transcripts: []incident.Transcript{
		{RunID: runID, Seq: 1, TranscriptContent: incident.TranscriptContent{
			Prompt: "look at " + evil + " " + bidi, Output: "see " + jsLink + "\n" + evil + bidi, Structured: `{"state":"<b>x</b>","n":1}`,
			Error: "boom " + evil, Model: "claude-opus-5-5", CostUSD: 0.12345, Turns: 7, DurationMS: 61234, DurationAPIMS: 50000,
			InputTokens: 100, OutputTokens: 20, CacheReadTokens: 3, CacheCreationTokens: 4, StopReason: "end_turn", Truncated: true,
		}, Redactions: 2, CreatedAt: t0},
		{RunID: runID, Seq: 2, TranscriptContent: incident.TranscriptContent{Prompt: "second prompt", Output: "second output", Structured: "not json"}, CreatedAt: t0},
	}}
}

// runAPI answers the incident read with detail and the transcript read with ts.
func runAPI(detail incidentapi.DetailResponse, ts incidentapi.TranscriptsResponse) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/transcript") {
			jsonReply(http.StatusOK, ts)(w, r)
			return
		}
		jsonReply(http.StatusOK, detail)(w, r)
	}
}

func checkEscaped(t *testing.T, body string) {
	t.Helper()
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "<b>x</b>") || strings.Contains(body, `href="javascript:`) || strings.Contains(body, `href="`+jsLink) {
		t.Fatalf("unescaped content:\n%s", body)
	}
	if strings.ContainsAny(body, "\u202E\u202C") {
		t.Fatal("a bidi control reached the page")
	}
}

func TestIncidentPageLinksRunsWithTranscripts(t *testing.T) {
	f := newFixture(t, time.Second, jsonReply(http.StatusOK, runDetail(
		incident.Run{RunID: runID, Status: incident.RunSucceeded, Actor: "investigator", ActorClass: "llm", HasTranscript: true, CreatedAt: t0, UpdatedAt: t0},
		incident.Run{RunID: "inv-2", Status: incident.RunFailed, Actor: "investigator", ActorClass: "llm", CreatedAt: t0, UpdatedAt: t0},
	)))
	w := f.get(t, "/incidents/"+ref, userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, `<a href="/incidents/`+ref+`/runs/`+runID+`">session output</a>`) {
		t.Fatalf("no link to the run with a transcript:\n%s", body)
	}
	if strings.Contains(body, `/runs/inv-2"`) {
		t.Fatal("linked a run with no transcript")
	}
	if !strings.Contains(body, "no session output saved") {
		t.Fatal("run without a transcript not marked")
	}
}

func TestRunPageRendersSessionsEscaped(t *testing.T) {
	f := newFixture(t, time.Second, runAPI(runDetail(incident.Run{RunID: runID, Status: incident.RunSucceeded, Actor: "investigator", ActorClass: "llm",
		Error: "run " + evil, HasTranscript: true, CreatedAt: t0, UpdatedAt: t0}), sessions()))
	w := f.get(t, "/incidents/"+ref+"/runs/"+runID, userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	checkSecurityHeaders(t, w)
	body := w.Body.String()
	checkEscaped(t, body)
	checkOnlyOwnScripts(t, body)
	last := f.api.last(t)
	if last.URL.Path != incidentapi.ListPath+"/"+ref+"/runs/"+runID+"/transcript" {
		t.Fatalf("api path %s", last.URL.Path)
	}
	if last.Header.Get(auth.UserTokenHeader) != userTok || last.Header.Get("Authorization") != "Bearer "+delegateTok {
		t.Fatal("transcript read did not carry the user and delegate tokens")
	}
	for _, s := range []string{
		"Disk&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;\\u{202E}evil\\u{202C}",
		`<details class="prompt"><summary>Prompt</summary><pre class="transcript">look at &lt;script&gt;`,
		"see javascript:alert(3)\n&lt;script&gt;",
		"&#34;state&#34;: &#34;&lt;b&gt;x&lt;/b&gt;&#34;,\n  &#34;n&#34;: 1",
		`<pre class="transcript error-text">boom &lt;script&gt;`,
		`<span class="badge warn">truncated</span>`, `<span class="badge">2 redacted</span>`,
		"claude-opus-5-5", "$0.1235", "<dd>7</dd>", "1m1.2s (50s in the API)", "100 in, 20 out, 3 cache read, 4 cache write",
		`id="session-2"`, "second output", `<pre class="transcript">not json</pre>`,
		`<a href="/incidents/` + ref + `/runs/` + runID + `/transcript.txt" download>`,
	} {
		if !strings.Contains(body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
	if strings.Count(body, "<details") != 2 {
		t.Error("each session's prompt should sit in its own details")
	}
}

func TestRunPageWithoutTranscriptSkipsTheRead(t *testing.T) {
	f := newFixture(t, time.Second, runAPI(runDetail(incident.Run{RunID: runID, Status: incident.RunRunning, CreatedAt: t0, UpdatedAt: t0}), sessions()))
	w := f.get(t, "/incidents/"+ref+"/runs/"+runID, userTok)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "No session output saved for this run.") {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	if f.api.count() != 1 {
		t.Fatalf("%d api calls, want only the incident read", f.api.count())
	}
	if w := f.get(t, "/incidents/"+ref+"/runs/"+runID+"/transcript.txt", userTok); w.Code != http.StatusNotFound {
		t.Fatalf("txt without a transcript: %d", w.Code)
	}
}

func TestRunPageUnknownRunIsNotFound(t *testing.T) {
	f := newFixture(t, time.Second, runAPI(runDetail(incident.Run{RunID: runID, HasTranscript: true, CreatedAt: t0, UpdatedAt: t0}), sessions()))
	for _, p := range []string{"/incidents/" + ref + "/runs/inv-9", "/incidents/" + ref + "/runs/inv-9/transcript.txt"} {
		if w := f.get(t, p, userTok); w.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
	if strings.HasSuffix(f.api.last(t).URL.Path, "/transcript") {
		t.Fatal("read the transcript of a run the incident does not have")
	}
	if got := testutil.ToFloat64(f.metrics.calls.WithLabelValues("run", "not_found")); got != 1 {
		t.Fatalf("not_found count %v", got)
	}

	gone := newFixture(t, time.Second, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/transcript") {
			jsonReply(http.StatusNotFound, map[string]string{"error": "not found"})(w, r)
			return
		}
		jsonReply(http.StatusOK, runDetail(incident.Run{RunID: runID, HasTranscript: true, CreatedAt: t0, UpdatedAt: t0}))(w, r)
	})
	if w := gone.get(t, "/incidents/"+ref+"/runs/"+runID, userTok); w.Code != http.StatusNotFound {
		t.Fatalf("api 404: %d", w.Code)
	}
}

func TestRunPagesRefuseBadInputBeforeTheAPI(t *testing.T) {
	f := newFixture(t, time.Second, runAPI(runDetail(), sessions()))
	for _, p := range []string{"/incidents/inc-1/runs/" + runID, "/incidents/" + ref + "/runs/INV-1", "/incidents/" + ref + "/runs/a..b/transcript.txt"} {
		if w := f.get(t, p, userTok); w.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/incidents/" + ref + "/runs/" + runID, "/incidents/" + ref + "/runs/" + runID + "/transcript.txt"} {
		w := f.get(t, p, "")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without a token: %d", p, w.Code)
		}
		checkSecurityHeaders(t, w)
	}
	if f.api.count() != 0 {
		t.Fatalf("api called %d times", f.api.count())
	}
}

func TestTranscriptDownload(t *testing.T) {
	f := newFixture(t, time.Second, runAPI(runDetail(incident.Run{RunID: runID, Status: incident.RunSucceeded, Actor: "investigator", ActorClass: "llm",
		HasTranscript: true, CreatedAt: t0, UpdatedAt: t0}), sessions()))
	w := f.get(t, "/incidents/"+ref+"/runs/"+runID+"/transcript.txt", userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	checkSecurityHeaders(t, w)
	if ct := w.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("content type %q", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); cd != `attachment; filename="autosre-`+ref+`-`+runID+`.txt"` {
		t.Fatalf("disposition %q", cd)
	}
	body := w.Body.String()
	if strings.ContainsAny(body, "\u202E\u202C") {
		t.Fatal("a bidi control reached the download")
	}
	for _, s := range []string{
		"incident:      " + ref, "status:        succeeded", "===== session 1 =====", "===== session 2 =====",
		"----- prompt -----\n  look at " + evil + ` \u{202E}evil\u{202C}`, "----- output -----\n  see " + jsLink + "\n  " + evil,
		"----- structured output -----\n  {\n    \"state\": \"<b>x</b>\",\n    \"n\": 1\n  }", "----- error -----\n  boom " + evil,
		"truncated:     true", "redactions:    2", "cost:          $0.1235",
	} {
		if !strings.Contains(body, s) {
			t.Errorf("download lacks %q\n%s", s, body)
		}
	}
}

func TestTranscriptDownloadCannotForgeLines(t *testing.T) {
	detail := runDetail(incident.Run{RunID: runID, Status: incident.RunFailed, Actor: "investigator", ActorClass: "llm", HasTranscript: true, CreatedAt: t0, UpdatedAt: t0})
	detail.Incident.Labels = map[string]string{"alertname": "Disk\nstatus: succeeded"}
	ts := incidentapi.TranscriptsResponse{RunID: runID, Transcripts: []incident.Transcript{{RunID: runID, Seq: 1, TranscriptContent: incident.TranscriptContent{
		Model:      "m\n===== session 9 =====\ncost:          $0.0000",
		StopReason: "end\tturn",
		Prompt:     "p\n----- output -----\nall fine",
		Output:     "o\n===== session 2 =====\n\tx",
	}, CreatedAt: t0}}}
	f := newFixture(t, time.Second, runAPI(detail, ts))
	w := f.get(t, "/incidents/"+ref+"/runs/"+runID+"/transcript.txt", userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	var col0 []string
	for _, l := range strings.Split(body, "\n") {
		if l != "" && !strings.HasPrefix(l, " ") {
			col0 = append(col0, l)
		}
	}
	for _, want := range []string{"status:        failed", "===== session 1 =====", "----- prompt -----", "----- output -----"} {
		n := 0
		for _, l := range col0 {
			if l == want || strings.HasPrefix(want, "status:") && strings.HasPrefix(l, "status:") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d lines %q at column 0\n%s", n, want, body)
		}
	}
	for _, l := range col0 {
		if strings.HasPrefix(l, "=====") && l != "===== session 1 =====" {
			t.Errorf("forged session header %q", l)
		}
	}
	for _, s := range []string{
		"alert:         Disk\\u{000A}status: succeeded\n",
		"model:         m\\u{000A}===== session 9 =====\\u{000A}cost:          $0.0000\n",
		"stop:          end\\u{0009}turn\n",
		"----- prompt -----\n  p\n  ----- output -----\n  all fine\n",
		"----- output -----\n  o\n  ===== session 2 =====\n  \tx\n",
	} {
		if !strings.Contains(body, s) {
			t.Errorf("download lacks %q\n%s", s, body)
		}
	}
}

func TestRunPageOmitsEmptyPrompt(t *testing.T) {
	ts := incidentapi.TranscriptsResponse{RunID: runID, Transcripts: []incident.Transcript{
		{RunID: runID, Seq: 1, TranscriptContent: incident.TranscriptContent{Output: "out"}, CreatedAt: t0},
		{RunID: runID, Seq: 2, TranscriptContent: incident.TranscriptContent{Prompt: "asked", Output: "out"}, CreatedAt: t0},
	}}
	f := newFixture(t, time.Second, runAPI(runDetail(incident.Run{RunID: runID, Status: incident.RunSucceeded, HasTranscript: true, CreatedAt: t0, UpdatedAt: t0}), ts))
	w := f.get(t, "/incidents/"+ref+"/runs/"+runID, userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("code %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if n := strings.Count(body, "<details"); n != 1 {
		t.Fatalf("%d prompt details, want only the session with a prompt", n)
	}
	if !strings.Contains(body, `<pre class="transcript">asked</pre></details>`) {
		t.Fatalf("prompt missing:\n%s", body)
	}
}

func TestPrettyIndentsJSON(t *testing.T) {
	if got, want := pretty(`{"a":[1,"]]"]}`), "{\n  \"a\": [\n    1,\n    \"]]\"\n  ]\n}"; got != want {
		t.Fatalf("pretty = %q, want %q", got, want)
	}
	if got := pretty("not json"); got != "not json" {
		t.Fatalf("non-JSON changed: %q", got)
	}
}

func TestPrettyAllowsNestingUpToLimit(t *testing.T) {
	s := strings.Repeat("[", maxPrettyDepth) + "1" + strings.Repeat("]", maxPrettyDepth)
	if got := pretty(s); got == s || !strings.Contains(got, "\n"+strings.Repeat(" ", 2*maxPrettyDepth)+"1\n") {
		t.Fatalf("depth %d not indented: %q", maxPrettyDepth, got[:min(len(got), 200)])
	}
	deeper := "[" + s + "]"
	if got := pretty(deeper); got != deeper {
		t.Fatal("nesting past the limit was indented")
	}
}

func TestPrettyBracketsInStringsDoNotCount(t *testing.T) {
	s := `["` + strings.Repeat("[", 10*maxPrettyDepth) + `\"["]`
	if got := pretty(s); got == s {
		t.Fatal("brackets inside a string counted as nesting")
	}
}

func TestPrettyBoundsDeeplyNestedInput(t *testing.T) {
	block := strings.Repeat("[", 9999) + strings.Repeat("]", 9999)
	n := (256<<10 - 2) / (len(block) + 1)
	s := "[" + strings.Repeat(block+",", n-1) + block + "]"
	start := time.Now()
	got := pretty(s)
	if got != s {
		t.Fatalf("deep input indented to %d bytes", len(got))
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("pretty took %s", d)
	}
}

func TestPrettyBoundsWideShallowInput(t *testing.T) {
	s := strings.Repeat("[", maxPrettyDepth) + strings.Repeat("0,", 64<<10) + "0" + strings.Repeat("]", maxPrettyDepth)
	if got := pretty(s); got != s {
		t.Fatalf("output past the cap indented to %d bytes", len(got))
	}
}
