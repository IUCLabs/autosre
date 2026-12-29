package incident

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/auth"
)

// OpenRun is a queued or running run, as the agent job controller reconciles it.
type OpenRun struct {
	Ref       string
	RunID     string
	Status    string
	CreatedAt time.Time
}

// uninvestigatedSQL picks firing, untriaged incidents that never had a run of any actor, newest first, so a backlog
// older than the age bound is never picked up and an incident gets at most one automatic run.
const uninvestigatedSQL = `SELECT i.ref FROM incidents i
WHERE i.triage_state = 'new' AND i.state = 'open' AND i.created_at >= now() - $2::float8 * interval '1 second'
AND NOT EXISTS (SELECT 1 FROM investigation_runs r WHERE r.incident_id = i.id)
ORDER BY i.id DESC
LIMIT $1`

const openRunsOfSQL = `SELECT i.ref, r.run_id, r.status, r.created_at
FROM investigation_runs r JOIN incidents i ON i.id = r.incident_id
WHERE r.status IN ('queued', 'running') AND r.actor = $1 AND r.actor_class = $2 AND r.subject IS NULL
ORDER BY r.id`

// Uninvestigated lists up to limit new, firing incidents created within maxAge that have no run, newest first.
func (s *TriageStore) Uninvestigated(ctx context.Context, maxAge time.Duration, limit int) ([]string, error) {
	return s.refs(ctx, uninvestigatedSQL, limit, maxAge.Seconds())
}

// OpenRunsOf lists the open runs a's own token holds, oldest first.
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
			err := row.Scan(&r.Ref, &r.RunID, &r.Status, &r.CreatedAt)
			r.CreatedAt = r.CreatedAt.UTC()
			return r, err
		})
		return err
	})
	return out, err
}
