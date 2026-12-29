package apiclient

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
	"github.com/IUCLabs/autosre/internal/redact"
)

// TruncatedMarker ends a transcript field cut to fit its cap.
const TruncatedMarker = "\n[autosre: truncated to fit the transcript cap]"

// AddTranscript is POST /api/v1/incidents/{ref}/runs/{run_id}/transcript. The request is first fitted to the API's caps, cutting
// text with TruncatedMarker and setting Truncated; created is false when the API matched an identical stored session.
func (c *Client) AddTranscript(ctx context.Context, ref, runID string, req incidentapi.TranscriptRequest) (incidentapi.TranscriptResponse, bool, error) {
	var out incidentapi.TranscriptResponse
	path := incidentPath(ref, "/runs/"+url.PathEscape(runID)+"/transcript")
	code, err := c.do(ctx, http.MethodPost, path, FitTranscript(req), &out, http.StatusCreated, http.StatusOK)
	return out, code == http.StatusCreated, err
}

// FitTranscript holds a transcript to the API's caps: text fields are cut so they still fit once the server scrubs them, labels
// lose the characters the API refuses and are clipped, and numbers the API would refuse become zero.
func FitTranscript(req incidentapi.TranscriptRequest) incidentapi.TranscriptRequest {
	c := &req.TranscriptContent
	for _, f := range []struct {
		v   *string
		max int
	}{
		{&c.Prompt, incidentapi.MaxTranscriptPrompt},
		{&c.Output, incidentapi.MaxTranscriptOutput},
		{&c.Structured, incidentapi.MaxTranscriptStructured},
		{&c.Error, incidentapi.MaxTranscriptError},
	} {
		var cut bool
		*f.v, cut = fitText(*f.v, f.max)
		c.Truncated = c.Truncated || cut
	}
	for _, f := range []*string{&c.Subtype, &c.StopReason, &c.Model, &c.SessionID} {
		*f = label(*f)
	}
	if c.CostUSD < 0 || math.IsNaN(c.CostUSD) || math.IsInf(c.CostUSD, 0) {
		c.CostUSD = 0
	}
	c.Turns = min(max(c.Turns, 0), math.MaxInt32)
	for _, n := range []*int64{&c.DurationMS, &c.DurationAPIMS, &c.InputTokens, &c.OutputTokens, &c.CacheReadTokens, &c.CacheCreationTokens} {
		*n = max(*n, 0)
	}
	return req
}

func scrubbedLen(s string) int {
	t, _ := redact.Text(s)
	return len(t)
}

// fitText cuts s at a character boundary so that, with TruncatedMarker, it is at most limit bytes both as sent and once scrubbed.
// Credentials are redacted before the cut, so none is cut into a fragment the server's scrub would no longer recognise.
func fitText(s string, limit int) (string, bool) {
	if len(s) <= limit && scrubbedLen(s) <= limit {
		return s, false
	}
	s, _ = redact.Secrets(s)
	for budget := limit - len(TruncatedMarker); budget > 0; budget -= limit/16 + 1 {
		cut := prefix(s, budget)
		if scrubbedLen(cut+TruncatedMarker) <= limit {
			return cut + TruncatedMarker, true
		}
	}
	return TruncatedMarker, true
}

// prefix is the longest start of s whose hidden characters, escaped as the server escapes them, take at most budget bytes.
func prefix(s string, budget int) string {
	n := 0
	for i, r := range s {
		w := utf8.RuneLen(r)
		if redact.Hidden(r) {
			w = len(fmt.Sprintf(`\u{%04X}`, r))
		}
		if n+w > budget {
			return s[:i]
		}
		n += w
	}
	return s
}

// label keeps one line of visible characters, clipped to the API's label cap.
func label(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || redact.Hidden(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > incidentapi.MaxTranscriptLabel {
		s = strings.TrimSpace(string(r[:incidentapi.MaxTranscriptLabel]))
	}
	return s
}
