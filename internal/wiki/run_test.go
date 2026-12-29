package wiki

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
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
	if got, want := newPrettyBudget().Indent(`{"a":[1,"]]"]}`), "{\n  \"a\": [\n    1,\n    \"]]\"\n  ]\n}"; got != want {
		t.Fatalf("pretty = %q, want %q", got, want)
	}
	if got := newPrettyBudget().Indent("not json"); got != "not json" {
		t.Fatalf("non-JSON changed: %q", got)
	}
}

func TestPrettyAllowsNestingUpToLimit(t *testing.T) {
	s := strings.Repeat("[", maxPrettyDepth) + "1" + strings.Repeat("]", maxPrettyDepth)
	if got := newPrettyBudget().Indent(s); got == s || !strings.Contains(got, "\n"+strings.Repeat(" ", 2*maxPrettyDepth)+"1\n") {
		t.Fatalf("depth %d not indented: %q", maxPrettyDepth, got[:min(len(got), 200)])
	}
	deeper := "[" + s + "]"
	if got := newPrettyBudget().Indent(deeper); got != deeper {
		t.Fatal("nesting past the limit was indented")
	}
}

func TestPrettyBracketsInStringsDoNotCount(t *testing.T) {
	s := `["` + strings.Repeat("[", 10*maxPrettyDepth) + `\"["]`
	if got := newPrettyBudget().Indent(s); got == s {
		t.Fatal("brackets inside a string counted as nesting")
	}
}

func TestPrettyBoundsDeeplyNestedInput(t *testing.T) {
	block := strings.Repeat("[", 9999) + strings.Repeat("]", 9999)
	n := (256<<10 - 2) / (len(block) + 1)
	s := "[" + strings.Repeat(block+",", n-1) + block + "]"
	start := time.Now()
	got := newPrettyBudget().Indent(s)
	if got != s {
		t.Fatalf("deep input indented to %d bytes", len(got))
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("pretty took %s", d)
	}
}

func TestPrettyBoundsWideShallowInput(t *testing.T) {
	s := strings.Repeat("[", maxPrettyDepth) + strings.Repeat("0,", 64<<10) + "0" + strings.Repeat("]", maxPrettyDepth)
	if got := newPrettyBudget().Indent(s); got != s {
		t.Fatalf("output past the cap indented to %d bytes", len(got))
	}
}

// capStructured is object-heavy JSON at the structured-output cap.
var capStructured = "[" + strings.Repeat(`{"k":0},`, (incident.MaxTranscriptStructured-10)/8) + `{"k":0}]`

// capRun is a run's every session with each field at its cap.
func capRun() incidentapi.TranscriptsResponse {
	var ts []incident.Transcript
	for i := 1; i <= incident.MaxTranscripts; i++ {
		ts = append(ts, incident.Transcript{RunID: runID, Seq: i, TranscriptContent: incident.TranscriptContent{
			Prompt: strings.Repeat("p", incident.MaxTranscriptPrompt), Output: strings.Repeat("o<", incident.MaxTranscriptOutput/2),
			Structured: capStructured, Error: strings.Repeat("e", incident.MaxTranscriptError),
		}, CreatedAt: t0})
	}
	return incidentapi.TranscriptsResponse{RunID: runID, Transcripts: ts}
}

// writeLog is a ResponseWriter that records the size of every write, strings included.
type writeLog struct {
	*httptest.ResponseRecorder
	sizes []int
}

func (l *writeLog) Write(p []byte) (int, error) {
	l.sizes = append(l.sizes, len(p))
	return l.ResponseRecorder.Write(p)
}

func (l *writeLog) WriteString(s string) (int, error) {
	l.sizes = append(l.sizes, len(s))
	return l.ResponseRecorder.WriteString(s)
}

func TestRunPagesAtTheCaps(t *testing.T) {
	enc, err := json.Marshal(capRun())
	if err != nil {
		t.Fatal(err)
	}
	detail := runDetail(incident.Run{RunID: runID, Status: incident.RunSucceeded, HasTranscript: true, CreatedAt: t0, UpdatedAt: t0})
	var hold atomic.Pointer[chan struct{}]
	reached := make(chan struct{}, incident.MaxTranscripts)
	f := newFixture(t, 30*time.Second, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/transcript") {
			jsonReply(http.StatusOK, detail)(w, r)
			return
		}
		if c := hold.Load(); c != nil {
			reached <- struct{}{}
			<-*c
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(enc)
	})
	page, txt := "/incidents/"+ref+"/runs/"+runID, "/incidents/"+ref+"/runs/"+runID+"/transcript.txt"

	release := make(chan struct{})
	hold.Store(&release)
	var wg sync.WaitGroup
	held := make([]*httptest.ResponseRecorder, maxRunRenders)
	for i := range maxRunRenders {
		wg.Go(func() { held[i] = f.get(t, []string{page, txt}[i%2], userTok) })
		<-reached
	}
	for _, p := range []string{page, txt} {
		w := f.get(t, p, userTok)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "5" {
			t.Fatalf("%s with every slot taken: %d, Retry-After %q", p, w.Code, w.Header().Get("Retry-After"))
		}
		if !strings.Contains(w.Body.String(), `<meta http-equiv="refresh" content="5">`) {
			t.Fatalf("busy page does not retry itself:\n%s", w.Body)
		}
	}
	if got := testutil.ToFloat64(f.metrics.calls.WithLabelValues("run", "busy")) + testutil.ToFloat64(f.metrics.calls.WithLabelValues("transcript", "busy")); got != 2 {
		t.Fatalf("busy count %v", got)
	}
	hold.Store(nil)
	close(release)
	wg.Wait()
	for i, w := range held {
		if w.Code != http.StatusOK {
			t.Fatalf("held request %d: %d", i, w.Code)
		}
	}

	var indented bytes.Buffer
	if err := json.Indent(&indented, []byte(capStructured), "", "  "); err != nil {
		t.Fatal(err)
	}
	fits := maxRunPretty / indented.Len()
	if fits < 1 || fits >= incident.MaxTranscripts {
		t.Fatalf("test needs the budget to run out part way: %d of %d sessions fit", fits, incident.MaxTranscripts)
	}

	w := f.get(t, page, userTok)
	if w.Code != http.StatusOK {
		t.Fatalf("page: %d", w.Code)
	}
	body := w.Body.String()
	pre := `<h3>Structured output</h3><pre class="transcript">`
	if n := strings.Count(body, pre+"[\n  {\n    &#34;k&#34;: 0\n  },"); n != fits {
		t.Errorf("page indented %d sessions' structured output, want the %d the budget covers", n, fits)
	}
	if n := strings.Count(body, pre+"[{&#34;k&#34;:0},"); n != incident.MaxTranscripts-fits {
		t.Errorf("page left %d sessions raw, want %d", n, incident.MaxTranscripts-fits)
	}

	r := httptest.NewRequest(http.MethodGet, txt, nil)
	r.Header.Set("Authorization", "Bearer "+userTok)
	l := &writeLog{ResponseRecorder: httptest.NewRecorder()}
	f.wiki.ServeHTTP(l, r)
	if l.Code != http.StatusOK {
		t.Fatalf("download: %d", l.Code)
	}
	if total, largest := l.Body.Len(), slices.Max(l.sizes); total < incident.MaxTranscripts*incident.MaxTranscriptPrompt || largest > incident.MaxTranscriptPrompt {
		t.Fatalf("download of %d bytes not streamed a section at a time: %d writes, largest %d", total, len(l.sizes), largest)
	}
	text := l.Body.String()
	if n := strings.Count(text, "----- structured output -----\n  [\n    {\n      \"k\": 0\n    },"); n != fits {
		t.Errorf("download indented %d sessions, want %d", n, fits)
	}
	if n := strings.Count(text, "----- structured output -----\n  [{\"k\":0},"); n != incident.MaxTranscripts-fits {
		t.Errorf("download left %d sessions raw, want %d", n, incident.MaxTranscripts-fits)
	}
	if !strings.Contains(text, "===== session 10 =====") || !strings.HasSuffix(text, strings.Repeat("e", 64)+"\n") {
		t.Fatal("download incomplete")
	}

	if w := f.get(t, page, userTok); w.Code != http.StatusOK {
		t.Fatalf("slots not released: %d", w.Code)
	}
}

func TestRenderStreamedTemplateFailure(t *testing.T) {
	c, err := NewClient("http://127.0.0.1:1", delegateTok, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := NewCSRF([]byte(csrfKey), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(Options{Client: c, CSRF: csrf, Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	broken := func(prompt string) runPage {
		return runPage{Title: "t", Ref: ref, Run: incident.Run{RunID: runID}, Transcripts: []incident.Transcript{{Seq: 1,
			TranscriptContent: incident.TranscriptContent{Prompt: prompt, Structured: "{}"}}}}
	}

	w := httptest.NewRecorder()
	h.renderStreamed(w, "run", http.StatusOK, broken("short"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "Session 1") {
		t.Fatalf("early failure: %d\n%s", w.Code, w.Body)
	}

	w = httptest.NewRecorder()
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler {
				t.Fatalf("late failure recovered %v, want the response aborted", p)
			}
		}()
		h.renderStreamed(w, "run", http.StatusOK, broken(strings.Repeat("p", 2*streamHead)))
	}()
	if w.Body.Len() <= streamHead {
		t.Fatalf("late failure sent %d bytes; the head should have gone out before it", w.Body.Len())
	}
}

func TestIndentableCountsTheSpaceAfterEachColon(t *testing.T) {
	s := "[" + strings.Repeat(`{"a":1,"b":{"c":2}},`, 999) + `{"a":1,"b":{"c":2}}]`
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(s), "", "  "); err != nil {
		t.Fatal(err)
	}
	if got := (&prettyBudget{left: out.Len()}).Indent(s); got != out.String() {
		t.Fatal("output exactly the budget's size not indented")
	}
	if got := (&prettyBudget{left: out.Len() - 1}).Indent(s); got != s {
		t.Fatal("output one byte past the budget indented")
	}

	unit := out.Len() / 1000
	n := maxRunPretty/unit + 1
	big := "[" + strings.Repeat(`{"a":1,"b":{"c":2}},`, n-1) + `{"a":1,"b":{"c":2}}]`
	out.Reset()
	if err := json.Indent(&out, []byte(big), "", "  "); err != nil {
		t.Fatal(err)
	}
	if colons := strings.Count(big, ":"); out.Len() <= maxRunPretty || out.Len()-colons > maxRunPretty {
		t.Fatalf("test input should overshoot the cap by less than its colons: %d bytes, %d colons", out.Len(), colons)
	}
	if got := newPrettyBudget().Indent(big); got != big {
		t.Fatalf("object-heavy input indented to %d bytes past the %d cap", len(got), maxRunPretty)
	}
}
