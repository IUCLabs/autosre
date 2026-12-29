package incident

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
)

// WontFixReview is how long a wont_fix incident may keep firing before it is listed for review.
const WontFixReview = 30 * 24 * time.Hour

var (
	ErrNotFound = errors.New("incident not found")
	// ErrStale means the caller expected a different current state, so it acted on an old view.
	ErrStale = errors.New("incident is not in the expected state")
	// ErrConflict means reopening would give the alert a second open incident, or the incident is not the alert's newest.
	ErrConflict = errors.New("another incident for this alert is open or newer")
	// ErrNotReady means a system move's precondition no longer held once the incident was locked, so nothing changed.
	ErrNotReady = errors.New("incident is no longer ready for this move")
	// ErrUnknownCursor means the list's before ref names no incident.
	ErrUnknownCursor = errors.New("before names no incident")
	// ErrTargetRequired means a move to duplicate named no incident it duplicates.
	ErrTargetRequired = errors.New("duplicate requires a duplicate_of target")
	// ErrTargetUnexpected means a duplicate_of target came with a move to another state.
	ErrTargetUnexpected = errors.New("duplicate_of is only for a move to duplicate")
	// ErrTargetSelf means the incident was named as its own duplicate.
	ErrTargetSelf = errors.New("an incident cannot duplicate itself")
	// ErrTargetNotFound means duplicate_of names no incident.
	ErrTargetNotFound = errors.New("duplicate_of names no incident")
	// ErrTargetCycle means the target is, through its own duplicate_of links, a duplicate of this incident.
	ErrTargetCycle = errors.New("duplicate_of would make a cycle")
	// ErrTargetChanged means the incident is already a duplicate of a different incident.
	ErrTargetChanged = errors.New("incident is already a duplicate of another incident")
)

// Link kinds; a link reads from_incident is <kind> to_incident.
const (
	LinkDuplicateOf  = "duplicate_of"
	LinkRecurrenceOf = "recurrence_of"
	LinkRelated      = "related"
)

// Link directions as seen from the incident a view shows.
const (
	// LinkOutbound means this incident is <kind> the linked one.
	LinkOutbound = "outbound"
	// LinkInbound means the linked incident is <kind> this one.
	LinkInbound = "inbound"
)

// Link is one active link of an incident.
type Link struct {
	Kind       string    `json:"kind"`
	Direction  string    `json:"direction"`
	Ref        string    `json:"ref"`
	Actor      string    `json:"actor"`
	ActorClass string    `json:"actor_class"`
	CreatedAt  time.Time `json:"created_at"`
}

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
	Links         []Link    `json:"links"`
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
	// Query matches, case-insensitively, the ref, the triage reason, or part of any label or annotation value.
	Query string
	// Labels must all be present with exactly these values.
	Labels map[string]string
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
	// DuplicateOf is the ref of the incident a move to duplicate names; it is required for that move and refused for any other.
	DuplicateOf string
	Actor       auth.Actor
	// ready, when set, is a query on the locked incident's id (then readyArgs) that must return true, else ErrNotReady.
	ready     string
	readyArgs []any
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
  AND ($9::text IS NULL OR ref = lower($9) OR strpos(lower(coalesce(triage_reason, '')), lower($9)) > 0
       OR EXISTS (SELECT 1 FROM jsonb_each_text(labels) l WHERE strpos(lower(l.value), lower($9)) > 0)
       OR EXISTS (SELECT 1 FROM jsonb_each_text(annotations) a WHERE strpos(lower(a.value), lower($9)) > 0))
  AND ($10::jsonb IS NULL OR labels @> $10)
ORDER BY id DESC
LIMIT $8`

const idByRefSQL = `SELECT id FROM incidents WHERE ref = $1`

// linksSQL returns the active links touching any of the incidents, oldest first.
const linksSQL = `SELECT l.from_incident_id, l.to_incident_id, l.kind, f.ref, t.ref, l.actor, l.actor_class, l.created_at
FROM incident_links l
JOIN incidents f ON f.id = l.from_incident_id
JOIN incidents t ON t.id = l.to_incident_id
WHERE l.retired_at IS NULL AND (l.from_incident_id = ANY ($1) OR l.to_incident_id = ANY ($1))
ORDER BY l.id`

// linkLockClass and linkLockKey serialise moves to duplicate, so two concurrent moves cannot each pass the cycle check.
// The lock is taken after the fingerprint lock and before the incident row lock, so a move never holds a row while
// waiting for it. A link's foreign key takes FOR KEY SHARE on its target's row, which the FOR NO KEY UPDATE row locks
// of triage and the processor never block, so writing a link never waits on another fingerprint's holder.
const (
	linkLockClass int32 = 0x61736c6b
	linkLockKey   int32 = 0
)

// cycleSQL tells whether following active duplicate_of links from the target ($1) reaches the incident ($2).
const cycleSQL = `WITH RECURSIVE chain (id) AS (
    SELECT $1::bigint
    UNION
    SELECT l.to_incident_id FROM incident_links l JOIN chain c ON l.from_incident_id = c.id
    WHERE l.kind = 'duplicate_of' AND l.retired_at IS NULL
)
SELECT EXISTS (SELECT 1 FROM chain WHERE id = $2)`

// duplicateLinkSQL records what a duplicate incident duplicates, citing the transition's event.
const duplicateLinkSQL = `INSERT INTO incident_links (from_incident_id, to_incident_id, kind, actor, actor_class, event_id, created_at)
VALUES ($1, $2, 'duplicate_of', $3, $4, $5, $6)`

// missingDuplicateLinkSQL gives a duplicate recorded before links existed the duplicate_of link its caller now names,
// citing the newest event that moved it to duplicate.
const missingDuplicateLinkSQL = `INSERT INTO incident_links (from_incident_id, to_incident_id, kind, actor, actor_class, event_id)
SELECT $1, $2, 'duplicate_of', $3, $4,
       (SELECT e.id FROM incident_events e WHERE e.incident_id = $1 AND e.kind = 'triage' AND e.to_state = 'duplicate' ORDER BY e.id DESC LIMIT 1)`

// retireDuplicateSQL retires an incident's duplicate_of link when it is reopened, citing the reopen event.
const retireDuplicateSQL = `UPDATE incident_links
SET retired_at = $3, retired_event_id = $2
WHERE from_incident_id = $1 AND kind = 'duplicate_of' AND retired_at IS NULL`

// fingerprintSQL finds the alert to lock; a ref's fingerprint never changes, so it needs no row lock.
const fingerprintSQL = `SELECT fingerprint FROM incidents WHERE ref = $1`

// newerSQL tells whether the alert has an incident newer than the one being reopened; the processor only ever follows the newest.
const newerSQL = `SELECT EXISTS (SELECT 1 FROM incidents WHERE fingerprint = $1 AND id > $2)`

const byRefSQL = `SELECT ` + viewCols + `
FROM incidents
WHERE ref = $1
FOR NO KEY UPDATE`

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

// List returns incidents newest first, in one read-only snapshot.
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
	var labels any
	if len(f.Labels) > 0 {
		labels = f.Labels
	}
	out := []View{}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := dbread.Begin(ctx, tx); err != nil {
			return err
		}
		var before any
		if f.Before != "" {
			var id int64
			err := tx.QueryRow(ctx, idByRefSQL, f.Before).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnknownCursor
			}
			if err != nil {
				return err
			}
			before = id
		}
		rows, err := tx.Query(ctx, listSQL, states, open, alert, f.StaleWontFix, f.Now.Add(-WontFixReview).UTC(),
			WontFixReview.Seconds(), before, f.Limit, nullString(f.Query), labels)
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
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		return loadLinks(ctx, tx, out)
	})
	return out, err
}

// loadLinks fills each view's active links in both directions with one query.
func loadLinks(ctx context.Context, tx pgx.Tx, views []View) error {
	if len(views) == 0 {
		return nil
	}
	ids := make([]int64, len(views))
	for i := range views {
		ids[i] = views[i].ID
	}
	rows, err := tx.Query(ctx, linksSQL, ids)
	if err != nil {
		return err
	}
	return scanLinks(rows, views)
}

// scanLinks adds each link row to the views it touches, once per direction.
func scanLinks(rows pgx.Rows, views []View) error {
	defer rows.Close()
	byID := make(map[int64]*View, len(views))
	for i := range views {
		views[i].Links = []Link{}
		byID[views[i].ID] = &views[i]
	}
	for rows.Next() {
		var from, to int64
		var l Link
		var fromRef, toRef string
		if err := rows.Scan(&from, &to, &l.Kind, &fromRef, &toRef, &l.Actor, &l.ActorClass, &l.CreatedAt); err != nil {
			return err
		}
		l.CreatedAt = l.CreatedAt.UTC()
		if v := byID[from]; v != nil {
			o := l
			o.Direction, o.Ref = LinkOutbound, toRef
			v.Links = append(v.Links, o)
		}
		if v := byID[to]; v != nil {
			in := l
			in.Direction, in.Ref = LinkInbound, fromRef
			v.Links = append(v.Links, in)
		}
	}
	return rows.Err()
}

// duplicateTarget returns the ref v is an active duplicate of, or "".
func duplicateTarget(v View) string {
	for _, l := range v.Links {
		if l.Kind == LinkDuplicateOf && l.Direction == LinkOutbound {
			return l.Ref
		}
	}
	return ""
}

// checkTarget validates a move's duplicate_of shape before any read: required for duplicate, refused otherwise, never the incident itself.
func checkTarget(t Transition) error {
	switch {
	case t.To == TriageDuplicate && t.DuplicateOf == "":
		return ErrTargetRequired
	case t.To != TriageDuplicate && t.DuplicateOf != "":
		return ErrTargetUnexpected
	case t.DuplicateOf != "" && t.DuplicateOf == t.Ref:
		return ErrTargetSelf
	}
	return nil
}

// resolveTarget finds the duplicate_of incident and refuses one that already duplicates cur; the caller holds the link lock.
func resolveTarget(ctx context.Context, tx pgx.Tx, ref string, cur int64) (int64, error) {
	var id int64
	err := tx.QueryRow(ctx, idByRefSQL, ref).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrTargetNotFound
	}
	if err != nil {
		return 0, err
	}
	if id == cur {
		return 0, ErrTargetSelf
	}
	var cycle bool
	if err := tx.QueryRow(ctx, cycleSQL, id, cur).Scan(&cycle); err != nil {
		return 0, err
	}
	if cycle {
		return 0, ErrTargetCycle
	}
	return id, nil
}

// Triage applies t under the alert's fingerprint lock and the incident's row lock, taken in the processor's order so its
// latest-incident pick never waits on a row this changes; it records the event and, in the same transaction, releases the
// incident's held issues on will_fix or cancels them on wont_fix or duplicate. A move to duplicate writes its duplicate_of
// link and a reopen retires it, both citing the transition's event. A move to the current state changes nothing and returns false,
// except that repeating duplicate on an incident with no active duplicate_of link, one recorded before links existed, writes it.
func (s *TriageStore) Triage(ctx context.Context, t Transition) (View, bool, error) {
	if err := checkTarget(t); err != nil {
		return View{}, false, err
	}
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
		if t.To == TriageDuplicate {
			if _, err := tx.Exec(ctx, lockSQL, linkLockClass, linkLockKey); err != nil {
				return err
			}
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
			views := []View{cur}
			if err := loadLinks(ctx, tx, views); err != nil {
				return err
			}
			v = views[0]
			prev := duplicateTarget(v)
			switch {
			case t.DuplicateOf == "" || prev == t.DuplicateOf:
				return nil
			case prev != "":
				return ErrTargetChanged
			}
			target, err := resolveTarget(ctx, tx, t.DuplicateOf, cur.ID)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, missingDuplicateLinkSQL, cur.ID, target, t.Actor.Name, string(t.Actor.Class)); err != nil {
				return err
			}
			changed = true
			views = []View{cur}
			if err := loadLinks(ctx, tx, views); err != nil {
				return err
			}
			v = views[0]
			return nil
		}
		if t.ready != "" {
			var ok bool
			if err := tx.QueryRow(ctx, t.ready, append([]any{cur.ID}, t.readyArgs...)...).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return ErrNotReady
			}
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
		var target int64
		if t.To == TriageDuplicate {
			if target, err = resolveTarget(ctx, tx, t.DuplicateOf, cur.ID); err != nil {
				return err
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
		switch {
		case t.To == TriageDuplicate:
			if _, err := tx.Exec(ctx, duplicateLinkSQL, cur.ID, target, t.Actor.Name, string(t.Actor.Class), eventID, at); err != nil {
				return err
			}
		case t.To == TriageInvestigating && (cur.TriageState == TriageDuplicate || cur.TriageState == TriageClosed):
			if _, err := tx.Exec(ctx, retireDuplicateSQL, cur.ID, eventID, at); err != nil {
				return err
			}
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
		views := []View{v}
		if err := loadLinks(ctx, tx, views); err != nil {
			return err
		}
		v = views[0]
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
