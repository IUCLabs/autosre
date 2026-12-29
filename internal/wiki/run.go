package wiki

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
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
	// Pretty is the run's indenting budget, shared by all its sessions.
	Pretty *prettyBudget
}

const (
	// maxRunRenders bounds the run pages and downloads built at once, each of which may hold a run's every session.
	maxRunRenders = 2
	// runBusyRetry is the Retry-After, in seconds, of a run page refused for want of a slot.
	runBusyRetry = 5
	// runWriteTimeout bounds how long a slow reader can hold a slot.
	runWriteTimeout = time.Minute
)

// runSlot takes one of the run render slots, or answers 503 when all are in use; release it once the answer is written.
func (h *Handler) runSlot(w http.ResponseWriter, page string) (func(), bool) {
	select {
	case h.runRenders <- struct{}{}:
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(runWriteTimeout))
		return func() { <-h.runRenders }, true
	default:
		h.o.Metrics.calls.WithLabelValues(page, "busy").Inc()
		w.Header().Set("Retry-After", strconv.Itoa(runBusyRetry))
		h.fail(w, http.StatusServiceUnavailable, "The wiki is busy",
			"The wiki is already preparing as many run pages as it allows; this page retries by itself.", "", runBusyRetry)
		return nil, false
	}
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
	p := runPage{Title: runID + " · " + ref, Nav: "incidents", Ref: ref, Alert: alertTitle(inc.Incident.Labels), Pretty: newPrettyBudget()}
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
	release, ok := h.runSlot(w, "run")
	if !ok {
		return
	}
	defer release()
	p, ok := h.loadRun(w, r, "run")
	if !ok {
		return
	}
	h.renderStreamed(w, "run", http.StatusOK, p)
}

func (h *Handler) transcriptText(w http.ResponseWriter, r *http.Request) {
	release, ok := h.runSlot(w, "transcript")
	if !ok {
		return
	}
	defer release()
	p, ok := h.loadRun(w, r, "transcript")
	if !ok {
		return
	}
	if len(p.Transcripts) == 0 {
		h.fail(w, http.StatusNotFound, "No session output", "This run saved no session output.", "", 0)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+transcriptFilename(p.Ref, p.Run.RunID)+`"`)
	w.WriteHeader(http.StatusOK)
	if err := writeRunText(w, p); err != nil {
		h.o.Log.Debug("transcript download cut short", "err", err)
	}
}

// transcriptFilename is built from a ref and run ID that already matched their patterns, so it needs no quoting.
func transcriptFilename(ref, runID string) string {
	return "autosre-" + ref + "-" + runID + ".txt"
}

// textChunk is the most the download hands the ResponseWriter at once.
const textChunk = 64 << 10

// writeRunText streams a run's sessions out as plain text, with hidden characters escaped as on the page, one
// section at a time so no copy of the whole download is built.
func writeRunText(w io.Writer, p runPage) error {
	b := bufio.NewWriterSize(w, textChunk)
	line := func(k, v string) { _, _ = fmt.Fprintf(b, "%-14s %s\n", k+":", oneLine(v)) }
	line("incident", p.Ref)
	line("alert", p.Alert)
	line("run", p.Run.RunID)
	line("status", p.Run.Status)
	line("actor", p.Run.Actor+" ("+p.Run.ActorClass+")")
	for _, t := range p.Transcripts {
		_, _ = fmt.Fprintf(b, "\n===== session %d =====\n", t.Seq)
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
			{"prompt", t.Prompt}, {"output", t.Output}, {"structured output", p.Pretty.Indent(t.Structured)}, {"error", t.Error},
		} {
			if s.text == "" {
				continue
			}
			_, _ = fmt.Fprintf(b, "\n----- %s -----\n", s.name)
			writeIndented(b, redact.Escape(strings.TrimRight(s.text, "\n")))
		}
	}
	return b.Flush()
}

var lineBreaks = strings.NewReplacer("\n", `\u{000A}`, "\t", `\u{0009}`)

// oneLine escapes a header value, line breaks and tabs included, so it cannot start a line of its own.
func oneLine(s string) string { return lineBreaks.Replace(redact.Escape(s)) }

// writeIndented puts every line of a section body two spaces in, so only the real headers start at column 0.
func writeIndented(b *bufio.Writer, s string) {
	for {
		line, rest, more := strings.Cut(s, "\n")
		_, _ = b.WriteString("  ")
		_, _ = b.WriteString(line)
		_ = b.WriteByte('\n')
		if !more {
			return
		}
		s = rest
	}
}

const (
	maxPrettyDepth = 64
	// maxRunPretty is the most indented structured output one run page or download builds, across all its sessions.
	maxRunPretty = 4 << 20
)

// prettyBudget is what is left of a run's maxRunPretty.
type prettyBudget struct{ left int }

func newPrettyBudget() *prettyBudget { return &prettyBudget{left: maxRunPretty} }

// Indent indents structured output that is JSON while the run's budget lasts, and leaves anything else, or anything
// past the budget, as it came.
func (b *prettyBudget) Indent(s string) string {
	if !indentable(s, b.left) {
		return s
	}
	var out bytes.Buffer
	if json.Indent(&out, []byte(s), "", "  ") != nil {
		return s
	}
	b.left -= out.Len()
	return out.String()
}

// indentable reports whether s nests no deeper than maxPrettyDepth and its indented form cannot outgrow limit, since
// indentation cost grows with depth on every line.
func indentable(s string, limit int) bool {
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
		case ':':
			size++
		}
		if size > limit {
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
