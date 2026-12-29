package incident

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/auth"
)

// MaxAutoAttempts bounds how often autosre queues a run for an incident whose earlier automatic runs never got a Job.
const MaxAutoAttempts = 3

// OpenRun is a queued or running automatic run, as the agent job controller reconciles it.
type OpenRun struct {
	Ref       string
	RunID     string
	Status    string
	CreatedAt time.Time
	// JobStarted reports whether the run's Job was ever known to exist.
	JobStarted bool
}

// neverStarted matches an automatic run that failed before its Job existed; it does not count as the incident's run.
const neverStarted = `(r.automatic AND r.status = 'failed' AND r.job_started_at IS NULL)`

// waitingWhere is the agent queue: firing, untriaged incidents created within $1 seconds whose only runs are fewer than $2
// automatic ones that never got a Job, so a backlog older than the age bound is never picked up and an incident gets at
// most one automatic run that started. The query joins agent_queue_pins as p.
const waitingWhere = `i.triage_state = 'new' AND i.state = 'open' AND i.created_at >= now() - $1::float8 * interval '1 second'
AND NOT EXISTS (SELECT 1 FROM investigation_runs r WHERE r.incident_id = i.id AND NOT ` + neverStarted + `)
AND (SELECT count(*) FROM investigation_runs r WHERE r.incident_id = i.id) < $2`

// queueOrder puts pinned incidents first in the order people set, then the rest newest first.
const queueOrder = `ORDER BY p.position NULLS LAST, i.id DESC`

// uninvestigatedSQL picks the head of the agent queue.
const uninvestigatedSQL = `SELECT i.ref FROM incidents i LEFT JOIN agent_queue_pins p ON p.incident_id = i.id
WHERE ` + waitingWhere + `
` + queueOrder + `
LIMIT $3`

// autoBlockedSQL is uninvestigatedSQL's run condition for one incident, checked again under its lock before queueing.
const autoBlockedSQL = `SELECT EXISTS (SELECT 1 FROM investigation_runs r WHERE r.incident_id = $1 AND NOT ` + neverStarted + `)
OR (SELECT count(*) FROM investigation_runs r WHERE r.incident_id = $1) >= $2`

const openRunsOfSQL = `SELECT i.ref, r.run_id, r.status, r.created_at, r.job_started_at IS NOT NULL
FROM investigation_runs r JOIN incidents i ON i.id = r.incident_id
WHERE r.automatic AND r.status IN ('queued', 'running') AND r.actor = $1 AND r.actor_class = $2 AND r.subject IS NULL
ORDER BY r.id`

const markJobStartedSQL = `UPDATE investigation_runs r SET job_started_at = now()
FROM incidents i
WHERE i.id = r.incident_id AND i.ref = $1 AND r.run_id = $2 AND r.automatic AND r.job_started_at IS NULL`

// Uninvestigated lists up to limit new, firing incidents created within maxAge that autosre may queue a run for, in queue order.
func (s *TriageStore) Uninvestigated(ctx context.Context, maxAge time.Duration, limit int) ([]string, error) {
	return s.refs(ctx, uninvestigatedSQL, maxAge.Seconds(), MaxAutoAttempts, limit)
}

// OpenRunsOf lists the open runs autosre queued for a, oldest first; a run a posted itself is not listed.
func (s *TriageStore) OpenRunsOf(ctx context.Context, a auth.Actor) ([]OpenRun, error) {
	var out []OpenRun
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, openRunsOfSQL, a.Name, string(a.Class))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (OpenRun, error) {
			var r OpenRun
			err := row.Scan(&r.Ref, &r.RunID, &r.Status, &r.CreatedAt, &r.JobStarted)
			r.CreatedAt = r.CreatedAt.UTC()
			return r, err
		})
		return err
	})
	return out, err
}

// MarkJobStarted records that an automatic run's Job exists; the first mark wins and other runs are left alone.
func (s *TriageStore) MarkJobStarted(ctx context.Context, ref, runID string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, markJobStartedSQL, ref, runID)
		return err
	})
}
