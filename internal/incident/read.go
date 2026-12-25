package incident

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// MaxEvents bounds the timeline a detail read returns; the newest are kept.
const MaxEvents = 1000

// TimelineEvent is one incident_events row: a triage transition, or the creation when From is empty.
type TimelineEvent struct {
	From       string    `json:"from_state,omitempty"`
	To         string    `json:"to_state"`
	Actor      string    `json:"actor"`
	ActorClass string    `json:"actor_class"`
	Reason     string    `json:"reason,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// Detail is an incident with its timeline, oldest event first.
type Detail struct {
	View
	Events []TimelineEvent
	// EventsTruncated means older events than MaxEvents were left out.
	EventsTruncated bool
}

// readOnlySQL makes a detail read one consistent snapshot that cannot write; it must be the transaction's first statement.
const readOnlySQL = `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`

const getSQL = `SELECT ` + viewCols + `
FROM incidents
WHERE ref = $1`

const eventsSQL = `SELECT from_state, to_state, actor, actor_class, reason, created_at
FROM incident_events
WHERE incident_id = $1
ORDER BY id DESC
LIMIT $2`

// Get reads one incident with its links and timeline in one snapshot; it takes no locks and writes nothing.
func (s *TriageStore) Get(ctx context.Context, ref string) (Detail, error) {
	var d Detail
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, readOnlySQL); err != nil {
			return err
		}
		v, err := scanView(tx.QueryRow(ctx, getSQL, ref))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		views := []View{v}
		if err := loadLinks(ctx, tx, views); err != nil {
			return err
		}
		d = Detail{View: views[0], Events: []TimelineEvent{}}
		rows, err := tx.Query(ctx, eventsSQL, v.ID, MaxEvents+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e TimelineEvent
			var from, reason *string
			if err := rows.Scan(&from, &e.To, &e.Actor, &e.ActorClass, &reason, &e.CreatedAt); err != nil {
				return err
			}
			if from != nil {
				e.From = *from
			}
			if reason != nil {
				e.Reason = *reason
			}
			e.CreatedAt = e.CreatedAt.UTC()
			d.Events = append(d.Events, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(d.Events) > MaxEvents {
			d.Events, d.EventsTruncated = d.Events[:MaxEvents], true
		}
		slices.Reverse(d.Events)
		return nil
	})
	return d, err
}
