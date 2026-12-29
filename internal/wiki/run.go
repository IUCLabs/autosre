package wiki

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/redact"
)

type runPage struct {
	Title       string
	Nav         string
	Ref         string
	Alert       string
	Run         incident.Run
	Transcripts []incident.Transcript
	Download    string
}

// loadRun reads the incident for the run's status and the alert's name, then the run's sessions; ok is false once it has answered.
func (h *Handler) loadRun(w http.ResponseWriter, r *http.Request, page string) (runPage, bool) {
	tok, ok := h.requireUser(w, r)
	if !ok {
		return runPage{}, false
	}
	ref, runID := r.PathValue("ref"), r.PathValue("run_id")
	if !incident.RefRE.MatchString(ref) || !incident.RunIDRE.MatchString(runID) {
		h.fail(w, http.StatusNotFound, "Not found", "There is no run with that reference.", "", 0)
		return runPage{}, false
	}
	inc, err := h.o.Client.Incident(r.Context(), tok, ref)
	if err != nil {
		h.apiFailed(w, r, page, err)
		return runPage{}, false
	}
	p := runPage{Title: runID + " · " + ref, Nav: "incidents", Ref: ref, Alert: alertTitle(inc.Incident.Labels)}
	found := false
	for _, run := range inc.Runs {
		if run.RunID == runID {
			p.Run, found = run, true
			break
		}
	}
	if !found {
		h.o.Metrics.calls.WithLabelValues(page, "not_found").Inc()
		h.fail(w, http.StatusNotFound, "Not found", "This incident has no run with that name.", "", 0)
		return runPage{}, false
	}
	if p.Run.HasTranscript {
		resp, err := h.o.Client.Transcripts(r.Context(), tok, ref, runID)
		if err != nil {
			h.apiFailed(w, r, page, err)
			return runPage{}, false
		}
		p.Transcripts = resp.Transcripts
	}
	h.o.Metrics.calls.WithLabelValues(page, "ok").Inc()
	p.Download = "/incidents/" + ref + "/runs/" + runID + "/transcript.txt"
	return p, true
}

func (h *Handler) run(w http.ResponseWriter, r *http.Request) {
	p, ok := h.loadRun(w, r, "run")
	if !ok {
		return
	}
	h.render(w, "run", http.StatusOK, p)
}

func (h *Handler) transcriptText(w http.ResponseWriter, r *http.Request) {
	p, ok := h.loadRun(w, r, "transcript")
	if !ok {
		return
	}
	if len(p.Transcripts) == 0 {
		h.fail(w, http.StatusNotFound, "No session output", "This run saved no session output.", "", 0)
		return
	}
	body := runText(p)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+transcriptFilename(p.Ref, p.Run.RunID)+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// transcriptFilename is built from a ref and run ID that already matched their patterns, so it needs no quoting.
func transcriptFilename(ref, runID string) string {
	return "autosre-" + ref + "-" + runID + ".txt"
}

// runText lays a run's sessions out as plain text, with hidden characters escaped as on the page.
func runText(p runPage) string {
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%-14s %s\n", k+":", oneLine(v)) }
	line("incident", p.Ref)
	line("alert", p.Alert)
	line("run", p.Run.RunID)
	line("status", p.Run.Status)
	line("actor", p.Run.Actor+" ("+p.Run.ActorClass+")")
	for _, t := range p.Transcripts {
		fmt.Fprintf(&b, "\n===== session %d =====\n", t.Seq)
		line("model", t.Model)
		line("stop", t.StopReason)
		line("subtype", t.Subtype)
		line("cost", usd(t.CostUSD))
		line("turns", fmt.Sprint(t.Turns))
		line("duration", ms(t.DurationMS))
		line("api duration", ms(t.DurationAPIMS))
		line("tokens", tokens(t))
		line("is error", fmt.Sprint(t.IsError))
		line("truncated", fmt.Sprint(t.Truncated))
		line("redactions", fmt.Sprint(t.Redactions))
		line("session", t.SessionID)
		line("saved", t.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
		for _, s := range []struct{ name, text string }{
			{"prompt", t.Prompt}, {"output", t.Output}, {"structured output", pretty(t.Structured)}, {"error", t.Error},
		} {
			if s.text == "" {
				continue
			}
			fmt.Fprintf(&b, "\n----- %s -----\n%s\n", s.name, indent(strings.TrimRight(redact.Escape(s.text), "\n")))
		}
	}
	return b.String()
}

var lineBreaks = strings.NewReplacer("\n", `\u{000A}`, "\t", `\u{0009}`)

// oneLine escapes a header value, line breaks and tabs included, so it cannot start a line of its own.
func oneLine(s string) string { return lineBreaks.Replace(redact.Escape(s)) }

// indent puts every line of a section body two spaces in, so only the real headers start at column 0.
func indent(s string) string { return "  " + strings.ReplaceAll(s, "\n", "\n  ") }

// pretty indents structured output that is JSON and leaves anything else as it came.
func pretty(s string) string {
	if !indentable(s) {
		return s
	}
	var out bytes.Buffer
	if json.Indent(&out, []byte(s), "", "  ") != nil {
		return s
	}
	return out.String()
}

const (
	maxPrettyDepth  = 64
	maxPrettyOutput = 4 << 20
)

// indentable reports whether s nests no deeper than maxPrettyDepth and its indented form cannot
// outgrow maxPrettyOutput, since indentation cost grows with depth on every line.
func indentable(s string) bool {
	size, depth, inString, escaped := len(s), 0, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '[', '{':
			depth++
			if depth > maxPrettyDepth {
				return false
			}
			size += 1 + 2*depth
		case ']', '}':
			depth--
			size += 1 + 2*max(depth, 0)
		case ',':
			size += 1 + 2*depth
		}
		if size > maxPrettyOutput {
			return false
		}
	}
	return true
}

func ms(n int64) string {
	if n == 0 {
		return "0s"
	}
	return (time.Duration(n) * time.Millisecond).Round(100 * time.Millisecond).String()
}

func usd(v float64) string { return fmt.Sprintf("$%.4f", v) }

func tokens(t incident.Transcript) string {
	return fmt.Sprintf("%d in, %d out, %d cache read, %d cache write", t.InputTokens, t.OutputTokens, t.CacheReadTokens, t.CacheCreationTokens)
}
