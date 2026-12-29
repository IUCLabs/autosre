package wiki

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
)

const (
	queuePath     = "/queue"
	queueMovePath = "/queue/move"
)

// queueChanged is the banner for a move the API refused because the queue moved on since the page was read.
const queueChanged = "The queue changed since you loaded it; nothing was moved."

var (
	severityClasses = []string{"critical", "high", "warning", "medium", "low", "info"}
	runClasses      = []string{incident.RunQueued, incident.RunRunning, incident.RunSucceeded, incident.RunFailed}
)

// queueRow is a waiting incident with the refs its reorder buttons send; a Has field false hides that button.
type queueRow struct {
	incidentapi.QueueWaiting
	Top, Up, Down          string
	HasTop, HasUp, HasDown bool
}

type queuePage struct {
	Title    string
	Nav      string
	Disabled bool
	Flash    string
	Problem  *problem
	CSRF     string
	Now      time.Time
	Queue    incidentapi.QueueResponse
	Rows     []queueRow
}

// Draggable is whether the page loads queue.js: an approver looking at two or more waiting incidents.
func (p queuePage) Draggable() bool {
	return !p.Disabled && p.Queue.CanReorder && len(p.Rows) > 1
}

// queueRows works out each row's moves: Top and Up go in front of the first and the previous row, Down in front of
// the row after next or, from the last but one, to the end; when the list is truncated the end is not the last row
// shown, so that Down is left out.
func queueRows(q incidentapi.QueueResponse) []queueRow {
	n := len(q.Waiting)
	rows := make([]queueRow, n)
	for i, w := range q.Waiting {
		r := queueRow{QueueWaiting: w}
		if i > 0 {
			r.Top, r.HasTop = q.Waiting[0].Ref, true
			r.Up, r.HasUp = q.Waiting[i-1].Ref, true
		}
		switch {
		case i+2 < n:
			r.Down, r.HasDown = q.Waiting[i+2].Ref, true
		case i+2 == n && !q.WaitingTruncated:
			r.HasDown = true
		}
		rows[i] = r
	}
	return rows
}

func (h *Handler) queue(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	h.showQueue(w, r, tok, http.StatusOK, nil)
}

// showQueue reads the queue and renders it with the flash from the query, or with p and status after a refused move.
func (h *Handler) showQueue(w http.ResponseWriter, r *http.Request, tok string, status int, p *problem) {
	resp, err := h.o.Client.AgentQueue(r.Context(), tok)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		h.o.Metrics.calls.WithLabelValues("queue", "not_found").Inc()
		h.render(w, "queue", http.StatusOK, queuePage{Title: "Agent queue", Nav: "queue", Disabled: true})
		return
	}
	if err != nil {
		h.apiFailed(w, r, "queue", err)
		return
	}
	h.o.Metrics.calls.WithLabelValues("queue", "ok").Inc()
	page := queuePage{Title: "Agent queue", Nav: "queue", Problem: p, Now: time.Now(), Queue: resp, Rows: queueRows(resp)}
	if p == nil && r.Method == http.MethodGet {
		page.Flash = queueFlash(r.URL.Query(), resp)
	}
	if resp.CanReorder {
		page.CSRF = h.o.CSRF.Token(subject(tok))
	}
	h.render(w, "queue", status, page)
}

// queueFlash rebuilds a move's result from the redirect's query only when the queue as just read bears it out.
func queueFlash(q url.Values, resp incidentapi.QueueResponse) string {
	ref := q.Get("ref")
	i := slices.IndexFunc(resp.Waiting, func(w incidentapi.QueueWaiting) bool { return w.Ref == ref })
	if !incident.RefRE.MatchString(ref) || i < 0 {
		return ""
	}
	pinned, changed := resp.Waiting[i].Pinned, q.Get("changed") == "1"
	switch {
	case q.Get("done") == "move" && pinned && changed:
		return "Moved " + ref + "."
	case q.Get("done") == "unpin" && !pinned && changed:
		return ref + " is back in the automatic order."
	case q.Get("done") == "unpin" && !pinned:
		return ref + " was already in the automatic order; nothing changed."
	}
	return ""
}

// queueMoveRequest reads the move form: one form per row, whose pressed button sends before (empty for the end) or unpin.
func queueMoveRequest(f url.Values) (incidentapi.QueueMoveRequest, string) {
	req := incidentapi.QueueMoveRequest{Ref: strings.TrimSpace(f.Get("ref"))}
	v, err := strconv.ParseInt(strings.TrimSpace(f.Get("expected_version")), 10, 64)
	befores, hasBefore := f["before"]
	_, req.Unpin = f["unpin"]
	switch {
	case !incident.RefRE.MatchString(req.Ref):
		return req, "The form names no incident; reload the queue."
	case err != nil || v < 0:
		return req, "The form carries no queue version; reload the queue."
	case hasBefore == req.Unpin || len(befores) > 1:
		return req, "Choose one move."
	}
	req.ExpectedVersion = &v
	if hasBefore {
		req.Before = strings.TrimSpace(befores[0])
		if req.Before != "" && (!incident.RefRE.MatchString(req.Before) || req.Before == req.Ref) {
			return req, "The move names an unknown place in the queue; reload the queue."
		}
	}
	return req, ""
}

func (h *Handler) queueMove(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.beginForm(w, r, queuePath, "queue")
	if !ok {
		return
	}
	req, msg := queueMoveRequest(r.PostForm)
	if msg != "" {
		h.page(w, http.StatusBadRequest, "Move not sent", msg, "", 0, queuePath)
		return
	}
	resp, err := h.o.Client.MoveInQueue(r.Context(), tok, req)
	if err != nil {
		h.queueMoveFailed(w, r, tok, err)
		return
	}
	h.o.Metrics.calls.WithLabelValues("queue_move", "ok").Inc()
	done := "move"
	if req.Unpin {
		done = "unpin"
	}
	h.o.Log.Info("wiki queue move", "op", done, "ref", req.Ref, "before", req.Before, "changed", resp.Changed)
	q := url.Values{"done": {done}, "ref": {req.Ref}}
	if resp.Changed {
		q.Set("changed", "1")
	}
	http.Redirect(w, r, queuePath+"?"+q.Encode(), http.StatusSeeOther)
}

// queueMoveFailed answers a move the API did not take: a stale version shows the queue as it is now, anything else
// an error page linking back to the queue.
func (h *Handler) queueMoveFailed(w http.ResponseWriter, r *http.Request, tok string, err error) {
	const page = "queue_move"
	var ae *APIError
	switch {
	case errors.Is(err, ErrTimeout):
		h.o.Metrics.calls.WithLabelValues(page, "timeout").Inc()
		h.o.Log.Warn("autosre api timed out", "page", page)
		h.page(w, http.StatusGatewayTimeout, "autosre is slow",
			"autosre did not answer in time. The move may or may not have been made: check the queue before trying again.", "", 0, queuePath)
	case errors.Is(err, context.Canceled) && r.Context().Err() != nil:
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Debug("wiki request cancelled", "page", page)
	case !errors.As(err, &ae):
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Warn("autosre api unreachable", "page", page)
		h.o.Log.Debug("autosre api error", "page", page, "err", err)
		h.page(w, http.StatusBadGateway, "autosre unreachable",
			"The wiki could not get an answer from autosre. The move may or may not have been made: check the queue before trying again.", "", 0, queuePath)
	case ae.Status == http.StatusConflict:
		h.o.Metrics.calls.WithLabelValues(page, "conflict").Inc()
		h.showQueue(w, r, tok, http.StatusConflict, &problem{Heading: "Not moved", Message: queueChanged})
	case ae.Status == http.StatusForbidden:
		h.o.Metrics.calls.WithLabelValues(page, "forbidden").Inc()
		h.page(w, http.StatusForbidden, "Not permitted", "Only an approver may reorder the agent queue.", ae.Message, 0, queuePath)
	case ae.Status == http.StatusNotFound:
		h.o.Metrics.calls.WithLabelValues(page, "not_found").Inc()
		h.render(w, "queue", http.StatusNotFound, queuePage{Title: "Agent queue", Nav: "queue", Disabled: true})
	case ae.Status == http.StatusBadRequest:
		h.o.Metrics.calls.WithLabelValues(page, "invalid").Inc()
		h.page(w, http.StatusBadRequest, "Not accepted", "autosre did not accept the move.", ae.Message, 0, queuePath)
	case ae.Status == http.StatusUnauthorized:
		h.apiError(w, page, ae, "")
	case ae.Status == http.StatusServiceUnavailable:
		outcome, msg := "error", "autosre could not take the move right now, so nothing was moved. Try again shortly."
		switch {
		case ae.Message == auth.ErrUnavailable.Error():
			outcome, msg = "idp_unavailable", "autosre could not reach the identity provider to check your sign-in, so nothing was moved. Try again shortly."
		case ae.RetryAfter > 0:
			outcome = "busy"
		}
		h.o.Metrics.calls.WithLabelValues(page, outcome).Inc()
		h.o.Log.Warn("autosre api unavailable", "page", page, "outcome", outcome)
		h.page(w, http.StatusServiceUnavailable, "autosre unavailable", msg, "", 0, queuePath)
	default:
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Warn("autosre api error", "page", page, "status", ae.Status)
		h.page(w, http.StatusBadGateway, "autosre error", "autosre could not answer this request.", ae.Message, 0, queuePath)
	}
}

// ago is how long before now t was, to the minute, in at most two units.
func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	default:
		return fmt.Sprintf("%dd %dh", int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour))
	}
}

// sevClass is the badge class for a known severity label value, empty for anything else.
func sevClass(s string) string {
	if slices.Contains(severityClasses, s) {
		return "sev-" + s
	}
	return ""
}

// runClass is the badge class for a known run status, empty for anything else.
func runClass(s string) string {
	if slices.Contains(runClasses, s) {
		return "run-" + s
	}
	return ""
}
