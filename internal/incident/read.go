package incident

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/dbread"
)

// MaxEvents bounds the timeline a detail read returns; the newest are kept.
const MaxEvents = 1000

// MaxInboundLinks bounds the inbound links a detail read returns; the newest are kept.
const MaxInboundLinks = 1000

// TimelineEvent is one incident_events row: a triage transition, the creation when From is empty, or for another Kind a
// run, finding or recommendation recorded in the state From and To both name.
type TimelineEvent struct {
	Kind       string `json:"kind"`
	From       string `json:"from_state,omitempty"`
	To         string `json:"to_state"`
	Actor      string `json:"actor"`
	ActorClass string `json:"actor_class"`
	Reason     string `json:"reason,omitempty"`
	// Via and Subject name the delegate and OIDC sub of a person who acted through one.
	Via       string    `json:"via,omitempty"`
	Subject   string    `json:"subject,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Detail is an incident with its timeline, oldest event first.
type Detail struct {
	View
	Events []TimelineEvent
	// EventsTruncated means older events than MaxEvents were left out.
	EventsTruncated bool
	// LinksTruncated means older inbound links than MaxInboundLinks were left out.
	LinksTruncated  bool
	Runs            []Run
	Findings        []Finding
	Recommendations []Recommendation
}

const getSQL = `SELECT ` + viewCols + `
FROM incidents
WHERE ref = $1`

const eventsSQL = `SELECT kind, from_state, to_state, actor, actor_class, reason, via, subject, created_at
FROM incident_events
WHERE incident_id = $1
ORDER BY id DESC
LIMIT $2`

// detailLinksSQL returns an incident's active outbound links and its newest $2 active inbound links, oldest first.
const detailLinksSQL = `SELECT from_incident_id, to_incident_id, kind, from_ref, to_ref, actor, actor_class, created_at FROM (
    (SELECT l.id, l.from_incident_id, l.to_incident_id, l.kind, f.ref AS from_ref, t.ref AS to_ref, l.actor, l.actor_class, l.created_at
     FROM incident_links l JOIN incidents f ON f.id = l.from_incident_id JOIN incidents t ON t.id = l.to_incident_id
     WHERE l.retired_at IS NULL AND l.from_incident_id = $1)
    UNION ALL
    (SELECT l.id, l.from_incident_id, l.to_incident_id, l.kind, f.ref, t.ref, l.actor, l.actor_class, l.created_at
     FROM incident_links l JOIN incidents f ON f.id = l.from_incident_id JOIN incidents t ON t.id = l.to_incident_id
     WHERE l.retired_at IS NULL AND l.to_incident_id = $1
     ORDER BY l.id DESC
     LIMIT $2)
) x
ORDER BY id`

// Get reads one incident with its links, timeline, runs, findings and recommendations in one read-only snapshot, then runs also, when set, in that
// snapshot; it takes no locks and writes nothing.
func (s *TriageStore) Get(ctx context.Context, ref string, also func(context.Context, pgx.Tx) error) (Detail, error) {
	var d Detail
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := dbread.Begin(ctx, tx); err != nil {
			return err
		}
		v, err := scanView(tx.QueryRow(ctx, getSQL, ref))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		d = Detail{View: v, Events: []TimelineEvent{}}
		if d.LinksTruncated, err = loadDetailLinks(ctx, tx, &d.View); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, eventsSQL, v.ID, MaxEvents+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e TimelineEvent
			var from, reason, via, subject *string
			if err := rows.Scan(&e.Kind, &from, &e.To, &e.Actor, &e.ActorClass, &reason, &via, &subject, &e.CreatedAt); err != nil {
				return err
			}
			if from != nil {
				e.From = *from
			}
			if reason != nil {
				e.Reason = *reason
			}
			if via != nil && subject != nil {
				e.Via, e.Subject = *via, *subject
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
		rows.Close()
		if err := loadInvestigation(ctx, tx, &d); err != nil {
			return err
		}
		if also != nil {
			return also(ctx, tx)
		}
		return nil
	})
	return d, err
}

// loadDetailLinks fills v's links, keeping the newest MaxInboundLinks inbound ones, and says whether any were left out.
func loadDetailLinks(ctx context.Context, tx pgx.Tx, v *View) (bool, error) {
	views := []View{*v}
	rows, err := tx.Query(ctx, detailLinksSQL, v.ID, MaxInboundLinks+1)
	if err != nil {
		return false, err
	}
	if err := scanLinks(rows, views); err != nil {
		return false, err
	}
	*v = views[0]
	inbound := 0
	for _, l := range v.Links {
		if l.Direction == LinkInbound {
			inbound++
		}
	}
	if inbound <= MaxInboundLinks {
		return false, nil
	}
	i := slices.IndexFunc(v.Links, func(l Link) bool { return l.Direction == LinkInbound })
	v.Links = slices.Delete(v.Links, i, i+1)
	return true, nil
}
