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
	for name, f := range map[string]struct {
		v   string
		max int
		cut bool
	}{
		"prompt":     {got.Prompt, incidentapi.MaxTranscriptPrompt, true},
		"output":     {got.Output, incidentapi.MaxTranscriptOutput, true},
		"structured": {got.Structured, incidentapi.MaxTranscriptStructured, false},
		"error":      {got.Error, incidentapi.MaxTranscriptError, true},
	} {
		scrubbed, _ := redact.Text(f.v)
		if len(f.v) > f.max || len(scrubbed) > f.max {
			t.Errorf("%s is %d bytes, %d scrubbed, over %d", name, len(f.v), len(scrubbed), f.max)
		}
		if strings.HasSuffix(f.v, TruncatedMarker) != f.cut {
			t.Errorf("%s cut = %v, want %v", name, !f.cut, f.cut)
		}
		if f.cut && len(scrubbed) < f.max*3/4 {
			t.Errorf("%s cut too far: %d bytes scrubbed", name, len(scrubbed))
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
	got := FitTranscript(incidentapi.TranscriptRequest{TranscriptContent: incident.TranscriptContent{Prompt: "p", Error: text}})
	if len(got.Error) > incidentapi.MaxTranscriptError || !got.Truncated {
		t.Fatalf("error is %d bytes, truncated %v", len(got.Error), got.Truncated)
	}
}
