package api

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/redact"
)

// TranscriptPath is where an investigator stores a run's LLM session text and a person reads it back.
const TranscriptPath = "/api/v1/incidents/{ref}/runs/{run_id}/transcript"

// Limits on a transcript write, in bytes for the session text and characters for the one-line fields; the store holds the
// scrubbed text to the same caps.
const (
	MaxTranscriptPrompt     = incident.MaxTranscriptPrompt
	MaxTranscriptOutput     = incident.MaxTranscriptOutput
	MaxTranscriptStructured = incident.MaxTranscriptStructured
	MaxTranscriptError      = incident.MaxTranscriptError
	MaxTranscriptLabel      = incident.MaxTranscriptLabel
	// MaxTranscriptBody fits every field at its cap however it is JSON-escaped: a byte as \u00XX is six bytes, and a
	// four-byte character as a surrogate pair twelve, with room left for the names and numbers.
	MaxTranscriptBody = 6*(MaxTranscriptPrompt+MaxTranscriptOutput+MaxTranscriptStructured+MaxTranscriptError) + 4*12*MaxTranscriptLabel + 4<<10
)

// endpointTranscript labels transcript writes in the investigation requests metric.
const endpointTranscript = "transcript"

// TranscriptRequest is the body of POST /api/v1/incidents/{ref}/runs/{run_id}/transcript; redactions and bytes are the server's to count.
type TranscriptRequest struct {
	Seq int `json:"seq"`
	incident.TranscriptContent
}

// TranscriptReceipt says what was stored, without echoing the text back.
type TranscriptReceipt struct {
	RunID      string    `json:"run_id"`
	Seq        int       `json:"seq"`
	Truncated  bool      `json:"truncated"`
	Redactions int       `json:"redactions"`
	Bytes      int       `json:"bytes"`
	CreatedAt  time.Time `json:"created_at"`
}

// TranscriptResponse is the body of a transcript write.
type TranscriptResponse struct {
	Transcript TranscriptReceipt `json:"transcript"`
}

// TranscriptsResponse is the body of GET /api/v1/incidents/{ref}/runs/{run_id}/transcript: the run's sessions in seq order.
type TranscriptsResponse struct {
	RunID       string                `json:"run_id"`
	Transcripts []incident.Transcript `json:"transcripts"`
}

func (h *Handler) transcript(w http.ResponseWriter, r *http.Request) {
	a, ok := h.investigationWriter(w, r, endpointTranscript)
	if !ok {
		return
	}
	runID := r.PathValue("run_id")
	if !incident.RunIDRE.MatchString(runID) {
		h.refuse(w, endpointTranscript, http.StatusNotFound, OutcomeNotFound, "not found", "")
		return
	}
	var req TranscriptRequest
	ref, ok := h.investigationBodyMax(w, r, endpointTranscript, MaxTranscriptBody, &req)
	if !ok {
		return
	}
	if field, msg := req.check(); field != "" {
		h.refuse(w, endpointTranscript, http.StatusBadRequest, OutcomeInvalid, msg, field)
		return
	}
	t, created, err := h.o.Store.AddTranscript(r.Context(), incident.NewTranscript{Ref: ref, RunID: runID, Seq: req.Seq, Content: req.TranscriptContent, Actor: a})
	switch {
	case errors.Is(err, incident.ErrRunNotFound):
		h.refuse(w, endpointTranscript, http.StatusNotFound, OutcomeNotFound, "not found", "")
		return
	case errors.Is(err, incident.ErrTranscriptActor):
		h.refuse(w, endpointTranscript, http.StatusForbidden, OutcomeForbidden, err.Error(), "")
		return
	case errors.Is(err, incident.ErrTranscriptSeq):
		h.refuse(w, endpointTranscript, http.StatusBadRequest, OutcomeInvalid, err.Error(), "seq")
		return
	case errors.Is(err, incident.ErrTranscriptExists):
		h.refuse(w, endpointTranscript, http.StatusConflict, OutcomeConflict, err.Error(), "seq")
		return
	}
	if tooBig := (*incident.TranscriptTooLargeError)(nil); errors.As(err, &tooBig) {
		h.refuse(w, endpointTranscript, http.StatusBadRequest, OutcomeInvalid, tooBig.Reason(), tooBig.Field)
		return
	}
	if h.storeFailed(w, endpointTranscript, a, ref, err) {
		return
	}
	resp := TranscriptResponse{Transcript: TranscriptReceipt{RunID: t.RunID, Seq: t.Seq, Truncated: t.Truncated, Redactions: t.Redactions, Bytes: t.Bytes, CreatedAt: t.CreatedAt}}
	if !created {
		h.o.Metrics.investigation.WithLabelValues(endpointTranscript, OutcomeUnchanged).Inc()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	h.o.Log.Info("transcript stored", "ref", ref, "run_id", runID, "seq", t.Seq, "bytes", t.Bytes, "redactions", t.Redactions, "actor", a.Name, "actor_class", a.Class)
	h.o.Metrics.investigation.WithLabelValues(endpointTranscript, OutcomeCreated).Inc()
	writeJSON(w, http.StatusCreated, resp)
}

// transcripts serves a run's session text to people only: it is private, and an investigator has no reason to read another's.
func (h *Handler) transcripts(w http.ResponseWriter, r *http.Request) {
	a, ok := h.authenticate(w, r, h.o.Tokens.ForRead, "transcript read", func(o string) { h.o.Metrics.transcriptReads.WithLabelValues(o).Inc() })
	if !ok {
		return
	}
	refuse := func(code int, outcome, msg string) {
		h.o.Metrics.transcriptReads.WithLabelValues(outcome).Inc()
		writeJSON(w, code, errorBody{Error: msg})
	}
	if a.Class != auth.ClassHuman {
		refuse(http.StatusForbidden, OutcomeForbidden, "only people may read transcripts")
		return
	}
	ref, runID := r.PathValue("ref"), r.PathValue("run_id")
	if !incident.RefRE.MatchString(ref) || !incident.RunIDRE.MatchString(runID) {
		refuse(http.StatusNotFound, OutcomeNotFound, "not found")
		return
	}
	ctx, done, err := h.o.Reads.Enter(r.Context())
	var ts []incident.Transcript
	if err == nil {
		ts, err = h.o.Store.Transcripts(ctx, ref, runID)
	}
	done()
	switch {
	case errors.Is(err, incident.ErrNotFound):
		refuse(http.StatusNotFound, OutcomeNotFound, "not found")
	case err != nil:
		h.o.Metrics.transcriptReads.WithLabelValues(OutcomeError).Inc()
		h.readFailed(w, "transcript read", err)
	default:
		h.o.Metrics.transcriptReads.WithLabelValues(OutcomeRead).Inc()
		writeJSON(w, http.StatusOK, TranscriptsResponse{RunID: runID, Transcripts: ts})
	}
}

// check bounds the session text by bytes as sent and leaves it so: the store escapes hidden characters, redacts credentials and
// holds the result to the same caps.
func (req *TranscriptRequest) check() (string, string) {
	c := &req.TranscriptContent
	if req.Seq < 1 || req.Seq > incident.MaxTranscripts {
		return "seq", "must be 1 to " + strconv.Itoa(incident.MaxTranscripts)
	}
	if strings.TrimSpace(c.Prompt) == "" {
		return "prompt", "is required"
	}
	for _, f := range []struct {
		name string
		v    string
		max  int
	}{
		{"prompt", c.Prompt, MaxTranscriptPrompt},
		{"output", c.Output, MaxTranscriptOutput},
		{"structured", c.Structured, MaxTranscriptStructured},
		{"error", c.Error, MaxTranscriptError},
	} {
		if len(f.v) > f.max {
			return f.name, "must be at most " + strconv.Itoa(f.max) + " bytes"
		}
	}
	for _, f := range []struct {
		name string
		v    *string
	}{{"subtype", &c.Subtype}, {"stop_reason", &c.StopReason}, {"model", &c.Model}, {"session_id", &c.SessionID}} {
		*f.v = strings.TrimSpace(*f.v)
		switch {
		case utf8.RuneCountInString(*f.v) > MaxTranscriptLabel:
			return f.name, "must be at most " + strconv.Itoa(MaxTranscriptLabel) + " characters"
		case strings.IndexFunc(*f.v, redact.Hidden) >= 0 || strings.ContainsAny(*f.v, "\n\t"):
			return f.name, "must be one line with no control or invisible characters"
		}
	}
	switch {
	case c.CostUSD < 0 || math.IsInf(c.CostUSD, 0) || math.IsNaN(c.CostUSD):
		return "cost_usd", "must not be negative"
	case c.Turns < 0 || c.Turns > math.MaxInt32:
		return "turns", "must be 0 to " + strconv.Itoa(math.MaxInt32)
	}
	for _, f := range []struct {
		name string
		v    int64
	}{
		{"duration_ms", c.DurationMS}, {"duration_api_ms", c.DurationAPIMS}, {"input_tokens", c.InputTokens}, {"output_tokens", c.OutputTokens},
		{"cache_read_tokens", c.CacheReadTokens}, {"cache_creation_tokens", c.CacheCreationTokens},
	} {
		if f.v < 0 {
			return f.name, "must not be negative"
		}
	}
	return "", ""
}
