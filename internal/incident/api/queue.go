package api

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/IUCLabs/autosre/internal/agentjob"
	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
)

// Agent queue paths: anyone with a token reads the queue; a human approver moves an incident in it.
const (
	QueuePath      = "/api/v1/agent/queue"
	QueueMovesPath = "/api/v1/agent/queue/moves"
)

// QueueWaitingLimit bounds the waiting incidents a queue read returns.
const QueueWaitingLimit = 200

// Agent queue endpoints, the values of the queue requests metric's endpoint label.
const (
	endpointQueueRead  = "read"
	endpointQueueMove  = "move"
	endpointQueueUnpin = "unpin"
)

// OutcomeOK is a queue read that was answered.
const OutcomeOK = "ok"

// QueueStore is the agent queue persistence the handler needs.
type QueueStore interface {
	Queue(ctx context.Context, maxAge time.Duration, limit int) (incident.AgentQueue, error)
	MoveInQueue(ctx context.Context, m incident.QueueMove) (int64, error)
	UnpinFromQueue(ctx context.Context, m incident.QueueMove) (int64, error)
}

// QueueResponse is the body of GET /api/v1/agent/queue: waiting in the order runs are queued, running oldest first and
// recent newest first.
type QueueResponse struct {
	Version          int64          `json:"version"`
	CanReorder       bool           `json:"can_reorder"`
	MaxConcurrent    int            `json:"max_concurrent"`
	Waiting          []QueueWaiting `json:"waiting"`
	WaitingTruncated bool           `json:"waiting_truncated"`
	Running          []QueueRunning `json:"running"`
	Recent           []QueueRecent  `json:"recent"`
}

// QueueWaiting is an incident waiting for an automatic run; Position is its place among the pinned, 0 when unpinned.
type QueueWaiting struct {
	Ref       string    `json:"ref"`
	Alertname string    `json:"alertname"`
	Severity  string    `json:"severity,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	Pinned    bool      `json:"pinned"`
	Position  int64     `json:"position,omitempty"`
}

// QueueRunning is an open automatic run; Job is the Job's name once the controller created it.
type QueueRunning struct {
	Ref        string    `json:"ref"`
	RunID      string    `json:"run_id"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	JobStarted bool      `json:"job_started"`
	Job        string    `json:"job,omitempty"`
}

// QueueRecent is an automatic run that finished recently.
type QueueRecent struct {
	Ref       string    `json:"ref"`
	RunID     string    `json:"run_id"`
	Status    string    `json:"status"`
	Error     string    `json:"error,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// QueueMoveRequest is the body of POST /api/v1/agent/queue/moves: it puts ref in front of before, or last when before
// is empty, or with unpin returns ref to the automatic order. expected_version is the version of the queue read.
type QueueMoveRequest struct {
	Ref             string `json:"ref"`
	Before          string `json:"before,omitempty"`
	Unpin           bool   `json:"unpin,omitempty"`
	ExpectedVersion *int64 `json:"expected_version"`
}

// QueueMoveResponse says whether the move changed the queue, its version after the move, and the queue as read after
// it; queue is absent when that read failed, as the move is already stored.
type QueueMoveResponse struct {
	Changed bool           `json:"changed"`
	Version int64          `json:"version"`
	Queue   *QueueResponse `json:"queue,omitempty"`
}

func (h *Handler) queueCount(endpoint string) func(string) {
	return func(o string) { h.o.Metrics.queue.WithLabelValues(endpoint, o).Inc() }
}

func (h *Handler) queueRefuse(w http.ResponseWriter, endpoint string, code int, outcome, msg, field string) {
	h.queueCount(endpoint)(outcome)
	writeJSON(w, code, errorBody{Error: msg, Field: field})
}

func (h *Handler) queue(w http.ResponseWriter, r *http.Request) {
	a, ok := h.authenticate(w, r, h.o.Tokens.ForRead, "queue read", h.queueCount(endpointQueueRead))
	if !ok {
		return
	}
	if h.o.Queue == nil {
		h.queueRefuse(w, endpointQueueRead, http.StatusNotFound, OutcomeNotFound, "not found", "")
		return
	}
	q, err := h.readQueue(r.Context(), a)
	if err != nil {
		h.queueCount(endpointQueueRead)(OutcomeError)
		h.readFailed(w, "agent queue read", err)
		return
	}
	h.queueCount(endpointQueueRead)(OutcomeOK)
	writeJSON(w, http.StatusOK, q)
}

func (h *Handler) readQueue(ctx context.Context, a auth.Actor) (QueueResponse, error) {
	ctx, done, err := h.o.Reads.Enter(ctx)
	var q incident.AgentQueue
	if err == nil {
		q, err = h.o.Queue.Queue(ctx, h.o.AgentMaxIncidentAge, QueueWaitingLimit)
	}
	done()
	if err != nil {
		return QueueResponse{}, err
	}
	return h.queueView(q, a), nil
}

func (h *Handler) queueView(q incident.AgentQueue, a auth.Actor) QueueResponse {
	resp := QueueResponse{Version: q.Version, CanReorder: incident.MayOrderQueue(a), MaxConcurrent: h.o.AgentMaxConcurrent,
		WaitingTruncated: q.WaitingTruncated, Waiting: []QueueWaiting{}, Running: []QueueRunning{}, Recent: []QueueRecent{}}
	for _, w := range q.Waiting {
		resp.Waiting = append(resp.Waiting, QueueWaiting{Ref: w.Ref, Alertname: w.Labels["alertname"], Severity: w.Labels["severity"],
			CreatedAt: w.CreatedAt, Pinned: w.Position != 0, Position: w.Position})
	}
	for _, r := range q.Running {
		run := QueueRunning{Ref: r.Ref, RunID: r.RunID, Status: r.Status, CreatedAt: r.CreatedAt, JobStarted: r.JobStarted}
		if r.JobStarted {
			run.Job = agentjob.JobName(r.RunID)
		}
		resp.Running = append(resp.Running, run)
	}
	for _, r := range q.Recent {
		resp.Recent = append(resp.Recent, QueueRecent{Ref: r.Ref, RunID: r.RunID, Status: r.Status, Error: r.Error, UpdatedAt: r.UpdatedAt})
	}
	return resp
}

func (h *Handler) queueMove(w http.ResponseWriter, r *http.Request) {
	a, ok := h.authenticate(w, r, h.o.Tokens.ForWrite, "queue move", h.queueCount(endpointQueueMove))
	if !ok {
		return
	}
	if h.o.Queue == nil {
		h.queueRefuse(w, endpointQueueMove, http.StatusNotFound, OutcomeNotFound, "not found", "")
		return
	}
	if !incident.MayOrderQueue(a) {
		h.o.Log.Info("queue move refused", "actor", a.Name, "actor_class", a.Class, "via", a.Via)
		h.queueRefuse(w, endpointQueueMove, http.StatusForbidden, OutcomeForbidden, incident.ErrQueueForbidden.Error(), "")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		h.queueRefuse(w, endpointQueueMove, http.StatusUnsupportedMediaType, OutcomeInvalid, "content type must be application/json", "")
		return
	}
	var req QueueMoveRequest
	field, msg := decodeObject(http.MaxBytesReader(w, r.Body, maxBody), &req)
	if field == "" {
		field, msg = req.check()
	}
	if field != "" {
		h.queueRefuse(w, endpointQueueMove, http.StatusBadRequest, OutcomeInvalid, msg, field)
		return
	}
	endpoint, change := endpointQueueMove, h.o.Queue.MoveInQueue
	if req.Unpin {
		endpoint, change = endpointQueueUnpin, h.o.Queue.UnpinFromQueue
	}
	version, err := change(r.Context(), incident.QueueMove{Ref: req.Ref, Before: req.Before, Version: *req.ExpectedVersion,
		MaxAge: h.o.AgentMaxIncidentAge, Actor: a})
	switch {
	case errors.Is(err, incident.ErrQueueChanged):
		h.queueRefuse(w, endpoint, http.StatusConflict, OutcomeConflict, err.Error(), "expected_version")
		return
	case errors.Is(err, incident.ErrQueueForbidden):
		h.queueRefuse(w, endpoint, http.StatusForbidden, OutcomeForbidden, err.Error(), "")
		return
	case err != nil:
		h.o.Log.Warn("queue move not stored")
		h.o.Log.Debug("queue move store error", "err", err)
		h.queueRefuse(w, endpoint, http.StatusServiceUnavailable, OutcomeError, "store failed", "")
		return
	}
	resp := QueueMoveResponse{Changed: version != *req.ExpectedVersion, Version: version}
	outcome := OutcomeUnchanged
	if resp.Changed {
		outcome = OutcomeChanged
		h.o.Log.Info("agent queue changed", "op", endpoint, "ref", req.Ref, "before", req.Before, "version", version,
			"actor", a.Name, "actor_class", a.Class, "via", a.Via)
	}
	h.queueCount(endpoint)(outcome)
	if q, err := h.readQueue(r.Context(), a); err == nil {
		resp.Queue = &q
	} else {
		h.o.Log.Warn("agent queue read after move failed")
		h.o.Log.Debug("agent queue read error", "err", err)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (req *QueueMoveRequest) check() (string, string) {
	req.Ref, req.Before = strings.TrimSpace(req.Ref), strings.TrimSpace(req.Before)
	switch {
	case !incident.RefRE.MatchString(req.Ref):
		return "ref", "must be an incident ref"
	case req.Unpin && req.Before != "":
		return "before", "is not allowed with unpin"
	case req.Before != "" && !incident.RefRE.MatchString(req.Before):
		return "before", "must be an incident ref"
	case req.ExpectedVersion == nil:
		return "expected_version", "is required"
	case *req.ExpectedVersion < 0:
		return "expected_version", "must not be negative"
	}
	return "", ""
}
