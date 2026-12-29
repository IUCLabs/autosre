package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
	"github.com/IUCLabs/autosre/internal/redact"
)

func TestAddTranscriptRequestShape(t *testing.T) {
	const ref = "inc-0000000000000001"
	var got incidentapi.TranscriptRequest
	var keys []string
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/incidents/"+ref+"/runs/inv-1/transcript" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("request %s %s %q", r.Method, r.URL.Path, r.Header.Get("Content-Type"))
		}
		b, _ := io.ReadAll(r.Body)
		var m map[string]json.RawMessage
		_ = json.Unmarshal(b, &m)
		keys = keys[:0]
		for k := range m {
			keys = append(keys, k)
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		got = incidentapi.TranscriptRequest{}
		if err := dec.Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		if got.Seq == 2 {
			_, _ = io.WriteString(w, `{"transcript":{"run_id":"inv-1","seq":2}}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"transcript":{"run_id":"inv-1","seq":1,"bytes":5,"redactions":1}}`)
	})
	c := newClient(t, srv.URL)
	req := incidentapi.TranscriptRequest{Seq: 1, TranscriptContent: incident.TranscriptContent{Prompt: "p", Output: "o", Structured: `{"a":1}`,
		Subtype: "success", Model: "m", CostUSD: 0.25, Turns: 4, InputTokens: 9, SessionID: "s"}}
	resp, created, err := c.AddTranscript(context.Background(), ref, "inv-1", req)
	if err != nil || !created || resp.Transcript.Bytes != 5 || resp.Transcript.Redactions != 1 {
		t.Fatalf("%+v %v %v", resp, created, err)
	}
	if got != req {
		t.Fatalf("sent %+v, want %+v", got, req)
	}
	for _, k := range []string{"seq", "prompt", "output", "structured", "error", "subtype", "is_error", "stop_reason", "model", "cost_usd", "turns",
		"duration_ms", "duration_api_ms", "input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens", "session_id", "truncated"} {
		if !slices.Contains(keys, k) {
			t.Errorf("body lacks %q", k)
		}
	}
	req.Seq = 2
	if _, created, err := c.AddTranscript(context.Background(), ref, "inv-1", req); err != nil || created {
		t.Fatalf("repeat: %v %v", created, err)
	}
}

func TestAddTranscriptReportsSeqConflict(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"run already has a different transcript with this seq","field":"seq"}`)
	})
	_, _, err := newClient(t, srv.URL).AddTranscript(context.Background(), "inc-0000000000000001", "inv-1",
		incidentapi.TranscriptRequest{Seq: 1, TranscriptContent: incident.TranscriptContent{Prompt: "p"}})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusConflict || ae.Field != "seq" {
		t.Fatalf("err = %v", err)
	}
}

func TestFitTranscriptTruncatesAtCaps(t *testing.T) {
	small := incident.TranscriptContent{Prompt: "p", Output: "o"}
	if got := FitTranscript(incidentapi.TranscriptRequest{TranscriptContent: small}); got.TranscriptContent != small {
		t.Fatalf("small transcript changed: %+v", got)
	}
	c := incident.TranscriptContent{
		Prompt:     strings.Repeat("p", incidentapi.MaxTranscriptPrompt+10),
		Output:     strings.Repeat("\u202e", incidentapi.MaxTranscriptOutput/3),
		Structured: strings.Repeat("s", incidentapi.MaxTranscriptStructured),
		Error:      strings.Repeat("é", incidentapi.MaxTranscriptError),
		Subtype:    " a\tb\u200bc\n ",
		Model:      strings.Repeat("m", incidentapi.MaxTranscriptLabel+5),
		CostUSD:    math.NaN(),
		Turns:      -1,
		DurationMS: -5,
	}
	got := FitTranscript(incidentapi.TranscriptRequest{Seq: 1, TranscriptContent: c}).TranscriptContent
	if !got.Truncated {
		t.Fatal("not marked truncated")
	}
	scrubbed := serverStores(t, got)
	for name, f := range map[string]struct {
		sent, stored string
		max          int
		cut          bool
	}{
		"prompt":     {got.Prompt, scrubbed.Prompt, incidentapi.MaxTranscriptPrompt, true},
		"output":     {got.Output, scrubbed.Output, incidentapi.MaxTranscriptOutput, true},
		"structured": {got.Structured, scrubbed.Structured, incidentapi.MaxTranscriptStructured, false},
		"error":      {got.Error, scrubbed.Error, incidentapi.MaxTranscriptError, true},
	} {
		if strings.HasSuffix(f.sent, TruncatedMarker) != f.cut {
			t.Errorf("%s cut = %v, want %v", name, !f.cut, f.cut)
		}
		if f.cut && len(f.stored) < f.max*3/4 {
			t.Errorf("%s cut too far: %d bytes scrubbed", name, len(f.stored))
		}
	}
	if got.Subtype != "abc" || len(got.Model) != incidentapi.MaxTranscriptLabel || got.CostUSD != 0 || got.Turns != 0 || got.DurationMS != 0 {
		t.Fatalf("labels or numbers not fitted: %q %d %v %d %d", got.Subtype, len(got.Model), got.CostUSD, got.Turns, got.DurationMS)
	}
}

func TestFitTranscriptCountsBytesAsSent(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat(strings.Repeat("A1b2", 16)+"\n", 200) + "-----END PRIVATE KEY-----\n"
	text := strings.Repeat(key, incidentapi.MaxTranscriptError/len(key)+2)
	if s, _ := redact.Text(text); len(s) > incidentapi.MaxTranscriptError {
		t.Fatalf("fixture scrubs to %d bytes, want it under the cap", len(s))
	}
	got := FitTranscript(incidentapi.TranscriptRequest{Seq: 1, TranscriptContent: incident.TranscriptContent{Prompt: "p", Error: text}})
	if !got.Truncated {
		t.Fatal("not marked truncated")
	}
	serverStores(t, got.TranscriptContent)
}

// serverStores sends c through JSON as the client does and holds it to the server's as-received caps, Scrub and CheckScrubbed.
func serverStores(t *testing.T, c incident.TranscriptContent) incident.TranscriptContent {
	t.Helper()
	b, err := json.Marshal(incidentapi.TranscriptRequest{Seq: 1, TranscriptContent: c})
	if err != nil {
		t.Fatal(err)
	}
	var req incidentapi.TranscriptRequest
	if err := json.Unmarshal(b, &req); err != nil {
		t.Fatal(err)
	}
	r := req.TranscriptContent
	if strings.TrimSpace(r.Prompt) == "" {
		t.Fatal("server would refuse an empty prompt")
	}
	for name, f := range map[string]struct {
		v   string
		max int
	}{
		"prompt": {r.Prompt, incidentapi.MaxTranscriptPrompt}, "output": {r.Output, incidentapi.MaxTranscriptOutput},
		"structured": {r.Structured, incidentapi.MaxTranscriptStructured}, "error": {r.Error, incidentapi.MaxTranscriptError},
	} {
		if len(f.v) > f.max {
			t.Fatalf("%s is %d bytes as received, over %d", name, len(f.v), f.max)
		}
	}
	scrubbed, _, _ := incident.Scrub(r)
	if err := incident.CheckScrubbed(scrubbed); err != nil {
		t.Fatalf("server would refuse the scrubbed transcript: %v", err)
	}
	return scrubbed
}

func TestFitTranscriptRedactsBeforeCutting(t *testing.T) {
	limit := incidentapi.MaxTranscriptError
	budget := limit - len(TruncatedMarker)
	for name, tok := range map[string]string{
		"github":    "ghp_" + strings.Repeat("Q7Z9", 9),
		"anthropic": "sk-ant-" + strings.Repeat("Q7Z9", 10),
		"aws":       "AKIA" + strings.Repeat("Q7Z9", 4),
		"vault":     "hvs." + strings.Repeat("Q7Z9", 6),
		"jwt":       "eyJQ7Z9Q7Z9.Q7Z9Q7Z9Q7Z9.Q7Z9Q7Z9",
		"bearer":    "Bearer " + strings.Repeat("Q7Z9q7z9", 3),
	} {
		for _, at := range []int{len(tok) / 4, len(tok) / 2, len(tok) - 1} {
			text := strings.Repeat("x", budget-at) + " " + tok + " " + strings.Repeat("y", 100)
			got := FitTranscript(incidentapi.TranscriptRequest{TranscriptContent: incident.TranscriptContent{Prompt: "p", Error: text}}).TranscriptContent
			if !strings.HasSuffix(got.Error, TruncatedMarker) {
				t.Fatalf("%s at %d: not cut", name, at)
			}
			if stored := serverStores(t, got).Error; strings.Contains(stored, "Q7Z") || strings.Contains(stored, "q7z") {
				t.Errorf("%s cut %d bytes in: a fragment survives the server scrub: %q", name, at, stored[len(stored)-len(TruncatedMarker)-40:])
			}
		}
	}
}

func TestFitTranscriptFitsGrowingText(t *testing.T) {
	limit := incidentapi.MaxTranscriptError
	for name, text := range map[string]string{
		"aws keys":       strings.Repeat("AKIAQ7Z9Q7Z9Q7Z9Q7Z9 ", limit/21+1),
		"anthropic keys": strings.Repeat("sk-ant-AAAAAAAA ", limit/16),
		"invalid utf-8":  strings.Repeat("\xff", limit),
		"mixed":          strings.Repeat("é\xff\u202e AKIAQ7Z9Q7Z9Q7Z9Q7Z9 ", limit/40+1),
	} {
		got := FitTranscript(incidentapi.TranscriptRequest{TranscriptContent: incident.TranscriptContent{Prompt: text, Error: text}}).TranscriptContent
		if !got.Truncated {
			t.Errorf("%s: not marked truncated", name)
		}
		serverStores(t, got)
	}
}

func TestFitTextKeepsMarkerWhenNothingFits(t *testing.T) {
	if got, cut := fitText(strings.Repeat("a", 100), len(TruncatedMarker)); !cut || got != TruncatedMarker {
		t.Fatalf("fitText = %q, %v", got, cut)
	}
}
