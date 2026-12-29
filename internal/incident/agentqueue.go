package incident

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
)

// Bounds on what an agent queue read returns.
const (
	QueueRecentAge   = 24 * time.Hour
	QueueRecentLimit = 20
)

var (
	// ErrQueueChanged means the queue moved on since the caller read it: its version, or a named incident left it.
	ErrQueueChanged = errors.New("agent queue changed; reload and try again")
	// ErrQueueForbidden means the actor is not a human approver.
	ErrQueueForbidden = errors.New("only a human approver may reorder the agent queue")
)

// QueuedIncident is an incident waiting for an automatic run; Position is its place in the order people set, 0 when it
// is ordered automatically.
type QueuedIncident struct {
	Ref       string            `json:"ref"`
	Labels    map[string]string `json:"labels"`
	CreatedAt time.Time         `json:"created_at"`
	Position  int64             `json:"position,omitempty"`
}

// QueueRun is an automatic run, open or recently finished.
type QueueRun struct {
	Ref        string    `json:"ref"`
	RunID      string    `json:"run_id"`
	Status     string    `json:"status"`
	Error      string    `json:"error,omitempty"`
	Actor      string    `json:"actor"`
	JobStarted bool      `json:"job_started"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// AgentQueue is the investigation queue at one moment: Waiting in the order runs are queued, Running oldest first and
// Recent newest first.
type AgentQueue struct {
	Waiting          []QueuedIncident `json:"waiting"`
	WaitingTruncated bool             `json:"waiting_truncated"`
	Running          []QueueRun       `json:"running"`
	Recent           []QueueRun       `json:"recent"`
	Version          int64            `json:"version"`
}

// QueueMove changes one waiting incident's place, made against the queue at Version; MaxAge is the queue's age bound.
type QueueMove struct {
	Ref string
	// Before is the waiting incident Ref goes in front of; empty puts it last.
	Before  string
	Version int64
	MaxAge  time.Duration
	Actor   auth.Actor
}

// MayOrderQueue reports whether a may reorder the agent queue: only a human approver, directly or through a delegate.
func MayOrderQueue(a auth.Actor) bool { return a.Class == auth.ClassHuman && a.Approver }

const queueWaitingSQL = `SELECT i.ref, i.labels, i.created_at, p.position
FROM incidents i LEFT JOIN agent_queue_pins p ON p.incident_id = i.id
WHERE ` + waitingWhere + `
` + queueOrder + `
LIMIT $3`

const queueRunCols = `i.ref, r.run_id, r.status, r.error, r.actor, r.job_started_at IS NOT NULL, r.created_at, r.updated_at
FROM investigation_runs r JOIN incidents i ON i.id = r.incident_id`

const queueRunningSQL = `SELECT ` + queueRunCols + `
WHERE r.automatic AND r.status IN ('queued', 'running')
ORDER BY r.id`

const queueRecentSQL = `SELECT ` + queueRunCols + `
WHERE r.automatic AND r.status IN ('succeeded', 'failed') AND r.updated_at >= now() - $1::float8 * interval '1 second'
ORDER BY r.updated_at DESC, r.id DESC
LIMIT $2`

const queueVersionSQL = `SELECT version FROM agent_queue_state`

const lockQueueSQL = `SELECT version FROM agent_queue_state FOR UPDATE`

// shareQueueSQL holds off moves while an automatic run is queued, so a move never pins an incident whose run it cannot see
// yet. Every writer takes the queue state row before any incident row.
const shareQueueSQL = `SELECT 1 FROM agent_queue_state FOR SHARE`

// queueIDsSQL is the whole waiting list a move splices, with whether each incident is pinned.
const queueIDsSQL = `SELECT i.id, i.ref, p.position IS NOT NULL
FROM incidents i LEFT JOIN agent_queue_pins p ON p.incident_id = i.id
WHERE ` + waitingWhere + `
` + queueOrder

// prunePinsSQL drops the moved incident's pin and every pin outside the new pinned list, including those of incidents
// that left the queue.
const prunePinsSQL = `DELETE FROM agent_queue_pins WHERE incident_id = $1 OR NOT (incident_id = ANY ($2::bigint[]))`

// pinSQL numbers the pinned list 1..k; a pin that stays keeps who made it.
const pinSQL = `INSERT INTO agent_queue_pins (incident_id, position, actor, actor_class, via, subject)
SELECT u.id, u.pos, $2, $3, $4, $5 FROM unnest($1::bigint[]) WITH ORDINALITY AS u (id, pos)
ON CONFLICT (incident_id) DO UPDATE SET position = EXCLUDED.position`

const bumpQueueSQL = `UPDATE agent_queue_state SET version = version + 1 RETURNING version`

const deletePinSQL = `DELETE FROM agent_queue_pins WHERE incident_id = $1`

// Queue reads the agent queue in one read-only snapshot: up to limit waiting incidents created within maxAge, the open
// automatic runs and those finished within QueueRecentAge, at most QueueRecentLimit.
func (s *TriageStore) Queue(ctx context.Context, maxAge time.Duration, limit int) (AgentQueue, error) {
	var q AgentQueue
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		q = AgentQueue{}
		if err := dbread.Begin(ctx, tx); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, queueVersionSQL).Scan(&q.Version); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, queueWaitingSQL, maxAge.Seconds(), MaxAutoAttempts, limit+1)
		if err != nil {
			return err
		}
		q.Waiting, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (QueuedIncident, error) {
			var w QueuedIncident
			var pos *int64
			err := row.Scan(&w.Ref, &w.Labels, &w.CreatedAt, &pos)
			w.CreatedAt = w.CreatedAt.UTC()
			if pos != nil {
				w.Position = *pos
			}
			return w, err
		})
		if err != nil {
			return err
		}
		if len(q.Waiting) > limit {
			q.Waiting, q.WaitingTruncated = q.Waiting[:limit], true
		}
		if q.Running, err = queueRuns(ctx, tx, queueRunningSQL); err != nil {
			return err
		}
		q.Recent, err = queueRuns(ctx, tx, queueRecentSQL, QueueRecentAge.Seconds(), QueueRecentLimit)
		return err
	})
	if err != nil {
		return AgentQueue{}, err
	}
	numberPins(q.Waiting)
	return q, nil
}

// numberPins renumbers pinned positions 1..k in list order, since an automatic run leaves gaps.
func numberPins(w []QueuedIncident) {
	n := int64(0)
	for i := range w {
		if w[i].Position != 0 {
			n++
			w[i].Position = n
		}
	}
}

func queueRuns(ctx context.Context, tx pgx.Tx, sql string, args ...any) ([]QueueRun, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (QueueRun, error) {
		var r QueueRun
		var runErr *string
		err := row.Scan(&r.Ref, &r.RunID, &r.Status, &runErr, &r.Actor, &r.JobStarted, &r.CreatedAt, &r.UpdatedAt)
		r.Error, r.CreatedAt, r.UpdatedAt = deref(runErr), r.CreatedAt.UTC(), r.UpdatedAt.UTC()
		return r, err
	})
}

type waitingEntry struct {
	id     int64
	ref    string
	pinned bool
}

// MoveInQueue puts m.Ref in front of m.Before, or last, and pins it with whatever is above that slot when the move is
// written, which can include an incident that arrived after the approver's read. It returns the new version; ErrQueueChanged means m.Version is stale or either
// incident left the queue.
func (s *TriageStore) MoveInQueue(ctx context.Context, m QueueMove) (int64, error) {
	return s.changeQueue(ctx, m, func(list []waitingEntry, at int) ([]int64, string, error) {
		moved := list[at]
		rest := slices.Delete(slices.Clone(list), at, at+1)
		to := len(rest)
		if m.Before == m.Ref {
			to = at
		} else if m.Before != "" {
			to = slices.IndexFunc(rest, func(e waitingEntry) bool { return e.ref == m.Before })
			if to < 0 {
				return nil, "", ErrQueueChanged
			}
		}
		order := slices.Insert(rest, to, moved)
		last := to
		for i, e := range order {
			if e.pinned {
				last = max(last, i)
			}
		}
		ids := make([]int64, last+1)
		for i := range ids {
			ids[i] = order[i].id
		}
		return ids, fmt.Sprintf("moved to position %d of %d in the agent queue", to+1, len(order)), nil
	})
}

// UnpinFromQueue returns m.Ref to the automatic order, newest first after the pinned incidents; m.Before is ignored.
// An incident that was not pinned changes nothing and keeps the version.
func (s *TriageStore) UnpinFromQueue(ctx context.Context, m QueueMove) (int64, error) {
	return s.changeQueue(ctx, m, func(list []waitingEntry, at int) ([]int64, string, error) {
		if !list[at].pinned {
			return nil, "", nil
		}
		ids := []int64{}
		for i, e := range list {
			if e.pinned && i != at {
				ids = append(ids, e.id)
			}
		}
		return ids, "returned to the automatic order of the agent queue", nil
	})
}

// changeQueue checks the version under the queue lock, finds m.Ref in the waiting list and stores the pinned list plan
// returns, with an event on m.Ref; an empty reason changes nothing.
func (s *TriageStore) changeQueue(ctx context.Context, m QueueMove, plan func([]waitingEntry, int) ([]int64, string, error)) (int64, error) {
	if !MayOrderQueue(m.Actor) {
		return 0, ErrQueueForbidden
	}
	var version int64
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, lockQueueSQL).Scan(&version); err != nil {
			return err
		}
		if version != m.Version {
			return ErrQueueChanged
		}
		inc, err := lockIncident(ctx, tx, m.Ref)
		if errors.Is(err, ErrNotFound) {
			return ErrQueueChanged
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, queueIDsSQL, m.MaxAge.Seconds(), MaxAutoAttempts)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (waitingEntry, error) {
			var e waitingEntry
			return e, row.Scan(&e.id, &e.ref, &e.pinned)
		})
		if err != nil {
			return err
		}
		at := slices.IndexFunc(list, func(e waitingEntry) bool { return e.id == inc.id })
		if at < 0 {
			return ErrQueueChanged
		}
		ids, reason, err := plan(list, at)
		if err != nil || reason == "" {
			return err
		}
		if _, err := tx.Exec(ctx, prunePinsSQL, inc.id, ids); err != nil {
			return err
		}
		if len(ids) > 0 {
			a := m.Actor
			if _, err := tx.Exec(ctx, pinSQL, ids, a.Name, string(a.Class), nullString(a.Via), nullString(a.Subject)); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, bumpQueueSQL).Scan(&version); err != nil {
			return err
		}
		return note(ctx, tx, inc, m.Actor, EventQueue, reason)
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}
