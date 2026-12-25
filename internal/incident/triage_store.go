package incident

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IUCLabs/autosre/internal/auth"
)

// WontFixReview is how long a wont_fix incident may keep firing before it is listed for review.
const WontFixReview = 30 * 24 * time.Hour

var (
	ErrNotFound = errors.New("incident not found")
	// ErrStale means the caller expected a different current state, so it acted on an old view.
	ErrStale = errors.New("incident is not in the expected state")
	// ErrConflict means reopening would give the alert a second open incident, or the incident is not the alert's newest.
	ErrConflict = errors.New("another incident for this alert is open or newer")
	// ErrUnknownCursor means the list's before ref names no incident.
	ErrUnknownCursor = errors.New("before names no incident")
)

// View is what the API shows of an incident.
type View struct {
	ID               int64             `json:"-"`
	Ref              string            `json:"ref"`
	AlertStatus      string            `json:"alert_status"`
	Labels           map[string]string `json:"labels"`
	Annotations      map[string]string `json:"annotations"`
	FirstStartsAt    time.Time         `json:"first_starts_at"`
	EpisodeStartsAt  time.Time         `json:"episode_starts_at"`
	ResolvedAt       *time.Time        `json:"resolved_at,omitempty"`
	ReopenCount      int               `json:"reopen_count"`
	WontFixRefires   int               `json:"wont_fix_refires"`
	TriageState      string            `json:"triage_state"`
	TriageReason     string            `json:"triage_reason,omitempty"`
	TriageActor      string            `json:"triage_actor"`
	TriageActorClass string            `json:"triage_actor_class"`
	// TriageVia and TriageSubject name the delegate and OIDC sub when a person triaged through a delegate.
	TriageVia     string    `json:"triage_via,omitempty"`
	TriageSubject string    `json:"triage_subject,omitempty"`
	TriageAt      time.Time `json:"triage_at"`
	CreatedAt     time.Time `json:"created_at"`
	// IssuesReleased and IssuesCancelled count the held issues the transition that returned this view moved.
	IssuesReleased  int64 `json:"-"`
	IssuesCancelled int64 `json:"-"`
}

// AlertStatus maps the stored incidents.state to the alert status callers see.
func AlertStatus(state string) string {
	if state == StateOpen {
		return statusFiring
	}
	return statusResolved
}

// Filter narrows a list; zero values filter nothing.
type Filter struct {
	States []string
	// Open selects incidents that are (true) or are not (false) closed.
	Open *bool
	// AlertStatus is firing or resolved.
	AlertStatus string
	// StaleWontFix selects wont_fix incidents set at least WontFixReview ago whose alert is firing or fired after that.
	StaleWontFix bool
	// Before is the ref of the last incident on the previous page.
	Before string
	Limit  int
	Now    time.Time
}

// Transition asks to move one incident to a triage state.
type Transition struct {
	Ref    string
	To     string
	Reason string
	// Expect, when set, must equal the current state.
	Expect string
	Actor  auth.Actor
}

const viewCols = `id, ref, state, labels, annotations, first_starts_at, episode_starts_at, resolved_at, reopen_count, wont_fix_refires,
triage_state, triage_reason, triage_actor, triage_actor_class, triage_via, triage_subject, triage_at, created_at`

const listSQL = `SELECT ` + viewCols + `
FROM incidents
WHERE ($1::text[] IS NULL OR triage_state = ANY ($1))
  AND ($2::boolean IS NULL OR (triage_state <> 'closed') = $2)
  AND ($3::text IS NULL OR state = $3)
  AND (NOT $4::boolean OR (triage_state = 'wont_fix' AND triage_at <= $5
       AND (state = 'open' OR episode_starts_at >= triage_at + make_interval(secs => $6))))
  AND ($7::bigint IS NULL OR id < $7)
ORDER BY id DESC
LIMIT $8`

const cursorSQL = `SELECT id FROM incidents WHERE ref = $1`

// fingerprintSQL finds the alert to lock; a ref's fingerprint never changes, so it needs no row lock.
const fingerprintSQL = `SELECT fingerprint FROM incidents WHERE ref = $1`

// newerSQL tells whether the alert has an incident newer than the one being reopened; the processor only ever follows the newest.
const newerSQL = `SELECT EXISTS (SELECT 1 FROM incidents WHERE fingerprint = $1 AND id > $2)`

const byRefSQL = `SELECT ` + viewCols + `
FROM incidents
WHERE ref = $1
FOR UPDATE`

const triageSQL = `UPDATE incidents
SET triage_state = $2, triage_reason = $3, triage_actor = $4, triage_actor_class = $5, triage_via = $6, triage_subject = $7,
    triage_at = now(), updated_at = now()
WHERE id = $1
RETURNING triage_at`

const eventSQL = `INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class, reason, created_at, via, subject)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING id`

// releaseSQL hands an incident's held issues to the writer queue, citing the will_fix event that accepted them.
const releaseSQL = `UPDATE issues
SET state = 'pending', next_attempt_at = now(), triage_event_id = $2, updated_at = now()
WHERE incident_id = $1 AND state = 'held'`

// cancelSQL ends an incident's held issues for good, citing the wont_fix or duplicate event; they are never sent.
const cancelSQL = `UPDATE issues
SET state = 'cancelled', triage_event_id = $2, updated_at = now()
WHERE incident_id = $1 AND state = 'held'`

// heldIssuesSQL returns the statement that settles held issues on a move to state, if any; other moves leave them held.
func heldIssuesSQL(state string) string {
	switch state {
	case TriageWillFix:
		return releaseSQL
	case TriageWontFix, TriageDuplicate:
		return cancelSQL
	}
	return ""
}

// TriageStore reads incidents and records triage transitions.
type TriageStore struct{ db Beginner }

// NewTriageStore wraps a pool.
func NewTriageStore(db Beginner) *TriageStore { return &TriageStore{db: db} }

func scanView(row pgx.Row) (View, error) {
	var v View
	var reason, via, subject *string
	err := row.Scan(&v.ID, &v.Ref, &v.AlertStatus, &v.Labels, &v.Annotations, &v.FirstStartsAt, &v.EpisodeStartsAt, &v.ResolvedAt,
		&v.ReopenCount, &v.WontFixRefires, &v.TriageState, &reason, &v.TriageActor, &v.TriageActorClass, &via, &subject, &v.TriageAt, &v.CreatedAt)
	if err != nil {
		return View{}, err
	}
	v.AlertStatus = AlertStatus(v.AlertStatus)
	v.TriageReason, v.TriageVia, v.TriageSubject = deref(reason), deref(via), deref(subject)
	v.FirstStartsAt, v.EpisodeStartsAt, v.TriageAt, v.CreatedAt = v.FirstStartsAt.UTC(), v.EpisodeStartsAt.UTC(), v.TriageAt.UTC(), v.CreatedAt.UTC()
	if v.ResolvedAt != nil {
		r := v.ResolvedAt.UTC()
		v.ResolvedAt = &r
	}
	return v, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// List returns incidents newest first.
func (s *TriageStore) List(ctx context.Context, f Filter) ([]View, error) {
	var states any
	if len(f.States) > 0 {
		states = f.States
	}
	var open any
	if f.Open != nil {
		open = *f.Open
	}
	var alert any
	switch f.AlertStatus {
	case statusFiring:
		alert = StateOpen
	case statusResolved:
		alert = StateResolved
	}
	out := []View{}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var before any
		if f.Before != "" {
			var id int64
			err := tx.QueryRow(ctx, cursorSQL, f.Before).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnknownCursor
			}
			if err != nil {
				return err
			}
			before = id
		}
		rows, err := tx.Query(ctx, listSQL, states, open, alert, f.StaleWontFix, f.Now.Add(-WontFixReview).UTC(),
			WontFixReview.Seconds(), before, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v, err := scanView(rows)
			if err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	return out, err
}

// Triage applies t under the alert's fingerprint lock and the incident's row lock, taken in the processor's order so its
// latest-incident pick never waits on a row this changes; it records the event and, in the same transaction, releases the
// incident's held issues on will_fix or cancels them on wont_fix or duplicate. A move to the current state changes nothing and returns false.
func (s *TriageStore) Triage(ctx context.Context, t Transition) (View, bool, error) {
	var v View
	changed := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var fp string
		err := tx.QueryRow(ctx, fingerprintSQL, t.Ref).Scan(&fp)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := (pgState{tx: tx}).lock(ctx, fp); err != nil {
			return err
		}
		cur, err := scanView(tx.QueryRow(ctx, byRefSQL, t.Ref))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if t.Expect != "" && t.Expect != cur.TriageState {
			return ErrStale
		}
		if cur.TriageState == t.To {
			if !MaySet(t.Actor, t.To) {
				return ErrForbidden
			}
			v = cur
			return nil
		}
		if err := CheckTransition(cur.TriageState, t.To, t.Actor, t.Reason); err != nil {
			return err
		}
		if cur.TriageState == TriageClosed {
			var newer bool
			if err := tx.QueryRow(ctx, newerSQL, fp, cur.ID).Scan(&newer); err != nil {
				return err
			}
			if newer {
				return ErrConflict
			}
		}
		if _, err := tx.Exec(ctx, healCreatedSQL, cur.ID, auth.System.Name, string(auth.System.Class)); err != nil {
			return err
		}
		var at time.Time
		via, subject := nullString(t.Actor.Via), nullString(t.Actor.Subject)
		if err := tx.QueryRow(ctx, triageSQL, cur.ID, t.To, nullString(t.Reason), t.Actor.Name, string(t.Actor.Class), via, subject).Scan(&at); err != nil {
			return err
		}
		var eventID int64
		if err := tx.QueryRow(ctx, eventSQL, cur.ID, cur.TriageState, t.To, t.Actor.Name, string(t.Actor.Class), nullString(t.Reason), at,
			via, subject).Scan(&eventID); err != nil {
			return err
		}
		v = cur
		if sql := heldIssuesSQL(t.To); sql != "" {
			tag, err := tx.Exec(ctx, sql, cur.ID, eventID)
			if err != nil {
				return err
			}
			if sql == releaseSQL {
				v.IssuesReleased = tag.RowsAffected()
			} else {
				v.IssuesCancelled = tag.RowsAffected()
			}
		}
		v.TriageState, v.TriageReason, v.TriageActor, v.TriageActorClass, v.TriageAt = t.To, t.Reason, t.Actor.Name, string(t.Actor.Class), at.UTC()
		v.TriageVia, v.TriageSubject = t.Actor.Via, t.Actor.Subject
		changed = true
		return nil
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return View{}, false, ErrConflict
	}
	if err != nil {
		return View{}, false, err
	}
	return v, changed, nil
}
