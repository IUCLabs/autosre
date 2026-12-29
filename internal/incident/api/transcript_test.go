package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/oidc/oidctest"
)

type memTranscript struct {
	ref string
	incident.Transcript
}

func (m *memStore) AddTranscript(_ context.Context, n incident.NewTranscript) (incident.Transcript, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n.Actor.Class != auth.ClassLLM {
		return incident.Transcript{}, false, incident.ErrTranscriptActor
	}
	if n.Seq < 1 || n.Seq > incident.MaxTranscripts {
		return incident.Transcript{}, false, incident.ErrTranscriptSeq
	}
	if _, err := m.investigable(n.Ref); err != nil {
		return incident.Transcript{}, false, err
	}
	r, err := m.openRun(n.Ref, n.RunID, n.Actor)
	if err != nil {
		return incident.Transcript{}, false, err
	}
	c, redactions, size := incident.Scrub(n.Content)
	if err := incident.CheckScrubbed(c); err != nil {
		return incident.Transcript{}, false, err
	}
	for _, t := range m.transcripts {
		if t.ref == n.Ref && t.RunID == n.RunID && t.Seq == n.Seq {
			if t.TranscriptContent != c {
				return incident.Transcript{}, false, incident.ErrTranscriptExists
			}
			return t.Transcript, false, nil
		}
	}
	t := incident.Transcript{RunID: n.RunID, Seq: n.Seq, TranscriptContent: c, Redactions: redactions, Bytes: size, CreatedAt: clock}
	m.transcripts = append(m.transcripts, memTranscript{n.Ref, t})
	r.HasTranscript = true
	return t, true, nil
}

func (m *memStore) Transcripts(_ context.Context, ref, runID string) ([]incident.Transcript, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	if m.run(ref, runID) == nil {
		return nil, incident.ErrNotFound
	}
	out := []incident.Transcript{}
	for _, t := range m.transcripts {
		if t.ref == ref && t.RunID == runID {
			out = append(out, t.Transcript)
		}
	}
	return out, nil
}

func transcriptPath(runID string) string {
	return strings.NewReplacer("{ref}", ref, "{run_id}", runID).Replace(TranscriptPath)
}

func (f *fixture) startRun(t *testing.T, tok, runID string) {
	t.Helper()
	if r := f.post(t, RunsPath, tok, "", RunRequest{RunID: runID, Status: incident.RunRunning}); r.code != http.StatusOK {
		t.Fatalf("run: %d %s", r.code, r.body)
	}
}

func session() TranscriptRequest {
	return TranscriptRequest{Seq: 1, TranscriptContent: incident.TranscriptContent{
		Prompt: "investigate " + ref, Output: "root disk full\nused key sk-ant-api03-ABCDEFGHIJ to query \u202Elogs", Structured: `{"cause":"disk"}`,
		Subtype: "success", StopReason: "end_turn", Model: "claude-opus-5-5", CostUSD: 1.25, Turns: 12, DurationMS: 60000, DurationAPIMS: 50000,
		InputTokens: 1000, OutputTokens: 200, CacheReadTokens: 500, CacheCreationTokens: 100, SessionID: "0b1c-session"}}
}

func TestTranscriptStoredScrubbedAndReadByPeople(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	f.startRun(t, llmTok, "inv-1")
	r := f.post(t, transcriptPath("inv-1"), llmTok, "", session())
	if r.code != http.StatusCreated {
		t.Fatalf("store: %d %s", r.code, r.body)
	}
	rc := decodeAs[TranscriptResponse](t, r).Transcript
	if rc.RunID != "inv-1" || rc.Seq != 1 || rc.Redactions != 1 || rc.Bytes == 0 || strings.Contains(string(r.body), "root disk") {
		t.Fatalf("receipt = %s", r.body)
	}
	if again := f.post(t, transcriptPath("inv-1"), llmTok, "", session()); again.code != http.StatusOK || decodeAs[TranscriptResponse](t, again).Transcript != rc {
		t.Fatalf("identical repeat: %d %s", again.code, again.body)
	}
	other := session()
	other.Output = "a different story"
	if r := f.post(t, transcriptPath("inv-1"), llmTok, "", other); r.code != http.StatusConflict || decodeAs[errorBody](t, r).Field != "seq" {
		t.Fatalf("different repeat: %d %s", r.code, r.body)
	}
	other.Seq = 2
	if r := f.post(t, transcriptPath("inv-1"), llmTok, "", other); r.code != http.StatusCreated {
		t.Fatalf("second session: %d %s", r.code, r.body)
	}

	_, d := f.detail(t, humanTok)
	if len(d.Runs) != 1 || !d.Runs[0].HasTranscript {
		t.Fatalf("detail runs = %+v", d.Runs)
	}
	if det := f.do(t, http.MethodGet, "/api/v1/incidents/"+ref, humanTok, nil); strings.Contains(string(det.body), "root disk") || strings.Contains(string(det.body), "a different story") {
		t.Fatal("detail inlines transcript text")
	}

	got := f.do(t, http.MethodGet, transcriptPath("inv-1"), humanTok, nil)
	if got.code != http.StatusOK {
		t.Fatalf("read: %d %s", got.code, got.body)
	}
	ts := decodeAs[TranscriptsResponse](t, got)
	if ts.RunID != "inv-1" || len(ts.Transcripts) != 2 || ts.Transcripts[0].Seq != 1 || ts.Transcripts[1].Output != "a different story" {
		t.Fatalf("transcripts = %+v", ts)
	}
	out := ts.Transcripts[0].Output
	if strings.Contains(out, "ABCDEFGHIJ") || !strings.Contains(out, "[redacted:anthropic_key]") || !strings.Contains(out, `\u{202E}logs`) {
		t.Fatalf("stored output = %q", out)
	}
	if ts.Transcripts[0].Model != "claude-opus-5-5" || ts.Transcripts[0].InputTokens != 1000 || ts.Transcripts[0].CostUSD != 1.25 {
		t.Fatalf("stored usage = %+v", ts.Transcripts[0])
	}
	if invCount(f, endpointTranscript, OutcomeCreated) != 2 || invCount(f, endpointTranscript, OutcomeUnchanged) != 1 ||
		invCount(f, endpointTranscript, OutcomeConflict) != 1 || readCount(f, OutcomeRead) != 1 {
		t.Fatal("transcript metrics not recorded")
	}
}

func readCount(f *fixture, outcome string) float64 {
	return testutil.ToFloat64(f.metrics.transcriptReads.WithLabelValues(outcome))
}

func TestTranscriptReadIsForPeopleOnly(t *testing.T) {
	f, is := delegateFixture(t, incident.TriageInvestigating)
	f.startRun(t, llmTok, "inv-1")
	if r := f.post(t, transcriptPath("inv-1"), llmTok, "", session()); r.code != http.StatusCreated {
		t.Fatalf("store: %d %s", r.code, r.body)
	}
	for name, c := range map[string]struct {
		tok, user string
		code      int
	}{
		"llm":            {llmTok, "", http.StatusForbidden},
		"delegate alone": {wikiTok, "", http.StatusUnauthorized},
		"no token":       {"", "", http.StatusUnauthorized},
		"human":          {humanTok, "", http.StatusOK},
		"approver":       {approverTok, "", http.StatusOK},
		"delegated user": {wikiTok, is.Token(t, "carl", oidctest.UserGroup), http.StatusOK},
	} {
		if r := f.doAs(t, http.MethodGet, transcriptPath("inv-1"), c.tok, c.user, nil); r.code != c.code {
			t.Errorf("%s: %d %s, want %d", name, r.code, r.body, c.code)
		}
	}
	for name, p := range map[string]string{
		"unknown run": transcriptPath("inv-2"),
		"bad run id":  transcriptPath("Bad_ID"),
		"bad ref":     "/api/v1/incidents/inc-nope/runs/inv-1/transcript",
		"other inc":   "/api/v1/incidents/" + otherRef + "/runs/inv-1/transcript",
	} {
		if r := f.do(t, http.MethodGet, p, humanTok, nil); r.code != http.StatusNotFound {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if readCount(f, OutcomeForbidden) != 1 || readCount(f, OutcomeNotFound) != 4 {
		t.Fatal("read refusals not counted")
	}
}

func TestTranscriptWriteRules(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	f.startRun(t, llmTok, "inv-1")
	f.startRun(t, humanTok, "sam-1")
	for name, c := range map[string]struct {
		tok, run string
		code     int
	}{
		"person on own run":  {humanTok, "sam-1", http.StatusForbidden},
		"person on llm run":  {humanTok, "inv-1", http.StatusForbidden},
		"llm on person run":  {llmTok, "sam-1", http.StatusForbidden},
		"unknown run":        {llmTok, "inv-9", http.StatusNotFound},
		"bad run id in path": {llmTok, "Bad_ID", http.StatusNotFound},
	} {
		if r := f.post(t, transcriptPath(c.run), c.tok, "", session()); r.code != c.code {
			t.Errorf("%s: %d %s, want %d", name, r.code, r.body, c.code)
		}
	}
	if r := f.post(t, RunsPath, llmTok, "", RunRequest{RunID: "inv-1", Status: incident.RunSucceeded}); r.code != http.StatusOK {
		t.Fatalf("finish: %d %s", r.code, r.body)
	}
	if r := f.post(t, transcriptPath("inv-1"), llmTok, "", session()); r.code != http.StatusConflict || decodeAs[errorBody](t, r).Field != "run_id" {
		t.Fatalf("finished run: %d %s", r.code, r.body)
	}
	if len(f.store.transcripts) != 0 {
		t.Fatalf("refused writes stored: %+v", f.store.transcripts)
	}
}

func TestTranscriptValidation(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	f.startRun(t, llmTok, "inv-1")
	with := func(mod func(*TranscriptRequest)) TranscriptRequest {
		r := session()
		mod(&r)
		return r
	}
	for name, c := range map[string]struct {
		body  any
		field string
	}{
		"seq zero":     {with(func(r *TranscriptRequest) { r.Seq = 0 }), "seq"},
		"seq past cap": {with(func(r *TranscriptRequest) { r.Seq = incident.MaxTranscripts + 1 }), "seq"},
		"no prompt":    {with(func(r *TranscriptRequest) { r.Prompt = "  " }), "prompt"},
		"prompt too big": {with(func(r *TranscriptRequest) {
			r.Prompt, r.Output, r.Structured = strings.Repeat("p", MaxTranscriptPrompt+1), "", ""
		}), "prompt"},
		"output too big":    {with(func(r *TranscriptRequest) { r.Output = strings.Repeat("o", MaxTranscriptOutput+1) }), "output"},
		"structured big":    {with(func(r *TranscriptRequest) { r.Structured = strings.Repeat("s", MaxTranscriptStructured+1) }), "structured"},
		"error too big":     {with(func(r *TranscriptRequest) { r.Error = strings.Repeat("e", MaxTranscriptError+1) }), "error"},
		"model two lines":   {with(func(r *TranscriptRequest) { r.Model = "a\nb" }), "model"},
		"subtype bidi":      {with(func(r *TranscriptRequest) { r.Subtype = "ok\u202e" }), "subtype"},
		"model separator":   {with(func(r *TranscriptRequest) { r.Model = "a\u2028b" }), "model"},
		"error hidden":      {with(func(r *TranscriptRequest) { r.Error = strings.Repeat("\x01", MaxTranscriptError) }), "error"},
		"output hidden":     {with(func(r *TranscriptRequest) { r.Output = strings.Repeat("\u202e", MaxTranscriptOutput/3) }), "output"},
		"session too long":  {with(func(r *TranscriptRequest) { r.SessionID = strings.Repeat("x", MaxTranscriptLabel+1) }), "session_id"},
		"negative cost":     {with(func(r *TranscriptRequest) { r.CostUSD = -1 }), "cost_usd"},
		"negative turns":    {with(func(r *TranscriptRequest) { r.Turns = -1 }), "turns"},
		"negative tokens":   {with(func(r *TranscriptRequest) { r.CacheReadTokens = -1 }), "cache_read_tokens"},
		"server redactions": {`{"seq":1,"prompt":"p","redactions":0}`, "redactions"},
		"wrong type":        {`{"seq":"1","prompt":"p"}`, "seq"},
		"body too big":      {`{"seq":1,"prompt":"` + strings.Repeat("x", MaxTranscriptBody) + `"}`, "body"},
	} {
		r := f.post(t, transcriptPath("inv-1"), llmTok, "", c.body)
		if r.code != http.StatusBadRequest || decodeAs[errorBody](t, r).Field != c.field {
			t.Errorf("%s: %d %s, want 400 field %s", name, r.code, r.body, c.field)
		}
	}
	atCaps := with(func(r *TranscriptRequest) {
		r.Prompt, r.Output, r.Structured, r.Error = strings.Repeat("p", MaxTranscriptPrompt), strings.Repeat("o", MaxTranscriptOutput), "", strings.Repeat("e", MaxTranscriptError)
	})
	if r := f.post(t, transcriptPath("inv-1"), llmTok, "", atCaps); r.code != http.StatusCreated {
		t.Fatalf("at the caps: %d %.200s", r.code, r.body)
	}
	if r := f.do(t, http.MethodPost, transcriptPath("inv-1"), llmTok, nil); r.code != http.StatusUnsupportedMediaType {
		t.Fatalf("no content type: %d", r.code)
	}
	if invCount(f, endpointTranscript, OutcomeInvalid) != 20 {
		t.Fatalf("invalid = %v", invCount(f, endpointTranscript, OutcomeInvalid))
	}
}

// escapeAll writes s as a JSON string with every character \u-escaped, the largest encoding a client may send.
func escapeAll(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if r1, r2 := utf16.EncodeRune(r); r1 != unicode.ReplacementChar {
			fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
			continue
		}
		fmt.Fprintf(&b, `\u%04x`, r)
	}
	b.WriteByte('"')
	return b.String()
}

func TestTranscriptBodyCapFitsEveryFieldFullyEscaped(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	f.startRun(t, llmTok, "inv-1")
	label := escapeAll(strings.Repeat("\U0001F600", MaxTranscriptLabel))
	body := fmt.Sprintf(`{"seq":1,"prompt":%s,"output":%s,"structured":%s,"error":%s,"subtype":%s,"stop_reason":%s,"model":%s,"session_id":%s,`+
		`"is_error":false,"truncated":true,"cost_usd":1e300,"turns":2147483647,"duration_ms":9223372036854775807,"duration_api_ms":9223372036854775807,`+
		`"input_tokens":9223372036854775807,"output_tokens":9223372036854775807,"cache_read_tokens":9223372036854775807,"cache_creation_tokens":9223372036854775807}`,
		escapeAll(strings.Repeat("<", MaxTranscriptPrompt)), escapeAll(strings.Repeat("<", MaxTranscriptOutput)),
		escapeAll(strings.Repeat("<", MaxTranscriptStructured)), escapeAll(strings.Repeat("<", MaxTranscriptError)), label, label, label, label)
	if len(body) > MaxTranscriptBody {
		t.Fatalf("worst-case body is %d bytes, cap %d", len(body), MaxTranscriptBody)
	}
	if r := f.post(t, transcriptPath("inv-1"), llmTok, "", body); r.code != http.StatusCreated {
		t.Fatalf("fully escaped body at the caps: %d %.200s", r.code, r.body)
	}
}

// transcriptSlowStore holds a transcript read until released, so a second read meets a full gate.
type transcriptSlowStore struct {
	Store
	entered, release chan struct{}
}

func (s *transcriptSlowStore) Transcripts(context.Context, string, string) ([]incident.Transcript, error) {
	s.entered <- struct{}{}
	<-s.release
	return []incident.Transcript{}, nil
}

func TestTranscriptReadsGoThroughTheGate(t *testing.T) {
	tokens, err := auth.NewTokens(map[string]auth.Actor{humanTok: {Name: "sam", Class: auth.ClassHuman}})
	if err != nil {
		t.Fatal(err)
	}
	s := &transcriptSlowStore{entered: make(chan struct{}, 2), release: make(chan struct{})}
	h, err := NewHandler(Options{Tokens: tokens, Store: s, Issues: &memIssues{}, Reads: dbread.NewGate(1, 100*time.Millisecond),
		Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux.Handle)
	read := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, transcriptPath("inv-1"), nil)
		req.Header.Set("Authorization", "Bearer "+humanTok)
		mux.ServeHTTP(rec, req)
		return rec
	}
	first := make(chan *httptest.ResponseRecorder)
	go func() { first <- read() }()
	<-s.entered
	if rec := read(); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("read past the gate: %d %s", rec.Code, rec.Body)
	}
	close(s.release)
	if rec := <-first; rec.Code != http.StatusOK {
		t.Fatalf("first read: %d %s", rec.Code, rec.Body)
	}
}
