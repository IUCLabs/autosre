package incident

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"hash/fnv"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/auth"
)

// claimSQL skips rows another replica holds, so two processors split the backlog instead of queueing on it.
// A row a storm holds is skipped until its deferred_until. Rows whose hold has lapsed come first, read from
// inbox_deferred_idx, and the rest of the batch from inbox_ready_idx, so rows still held are never scanned.
const claimSQL = `WITH lapsed AS (
    SELECT id, fingerprint, status, starts_at, ends_at, labels, annotations
    FROM inbox
    WHERE processed_at IS NULL AND deferred_until IS NOT NULL AND deferred_until <= $2
    ORDER BY deferred_until, id
    LIMIT $1
    FOR UPDATE SKIP LOCKED
), ready AS (
    SELECT id, fingerprint, status, starts_at, ends_at, labels, annotations
    FROM inbox
    WHERE processed_at IS NULL AND deferred_until IS NULL
    ORDER BY id
    LIMIT $1 - (SELECT count(*) FROM lapsed)
    FOR UPDATE SKIP LOCKED
)
SELECT * FROM lapsed UNION ALL SELECT * FROM ready
ORDER BY id`

// lockSQL serialises one fingerprint across replicas even before it has an incident row to lock.
const lockSQL = `SELECT pg_advisory_xact_lock($1::int4, $2::int4)`

// latestSQL prefers the open incident; Triage reopens only the newest, so this guards rows that predate that rule.
const latestSQL = `SELECT id, state, labels, annotations, first_starts_at, episode_starts_at, resolved_at, reopen_count, triage_state, wont_fix_refires
FROM incidents
WHERE fingerprint = $1
ORDER BY triage_state = 'closed', id DESC
LIMIT 1
FOR NO KEY UPDATE`

// insertSQL gives every incident an opaque public ref that issue API callers link to. admitted_at is the processor's
// now, the clock storm windows are counted on and holds run on.
const insertSQL = `INSERT INTO incidents (fingerprint, state, labels, annotations, first_starts_at, episode_starts_at, resolved_at, reopen_count, ref, triage_state, admitted_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'new', $10)
RETURNING id`

// createdEventSQL records the incident's first triage state, so its audit trail starts at creation.
const createdEventSQL = `INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class)
VALUES ($1, NULL, 'new', $2, $3)`

// recurrenceSQL links a new incident to the closed one it follows for the same alert, citing its creation event.
const recurrenceSQL = `INSERT INTO incident_links (from_incident_id, to_incident_id, kind, actor, actor_class, event_id)
SELECT $1, $2, 'recurrence_of', $3, $4,
       (SELECT e.id FROM incident_events e WHERE e.incident_id = $1 AND e.from_state IS NULL ORDER BY e.id LIMIT 1)`

// healCreatedSQL gives an incident inserted by a pre-triage replica during a rolling deploy its missing creation event.
const healCreatedSQL = `INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class, created_at)
SELECT i.id, NULL, 'new', $2, $3, i.created_at
FROM incidents i
WHERE i.id = $1 AND NOT EXISTS (SELECT 1 FROM incident_events e WHERE e.incident_id = i.id AND e.from_state IS NULL)`

// closeDuplicateSQL closes a duplicate incident and records the event in one statement.
const closeDuplicateSQL = `WITH closed AS (
    UPDATE incidents
    SET triage_state = 'closed', triage_reason = $2, triage_actor = $3, triage_actor_class = $4, triage_via = NULL, triage_subject = NULL,
        triage_at = now(), updated_at = now()
    WHERE id = $1 AND triage_state = 'duplicate'
    RETURNING id, triage_at
)
INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class, reason, created_at)
SELECT id, 'duplicate', 'closed', $3, $4, $2, triage_at FROM closed`

// reopenFixedSQL moves a fixed incident back to investigating and records the event in one statement.
const reopenFixedSQL = `WITH moved AS (
    UPDATE incidents
    SET triage_state = 'investigating', triage_reason = $2, triage_actor = $3, triage_actor_class = $4, triage_via = NULL, triage_subject = NULL,
        triage_at = now(), updated_at = now()
    WHERE id = $1 AND triage_state = 'fixed'
    RETURNING id, triage_at
)
INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class, reason, created_at)
SELECT id, 'fixed', 'investigating', $3, $4, $2, triage_at FROM moved`

// FixedRefireReason is recorded when a new episode reopens a fixed incident.
const FixedRefireReason = "alert refired after fixed"

// DuplicateRefireReason is recorded when a new episode closes a duplicate incident.
const DuplicateRefireReason = "new alert episode after duplicate"

const updateSQL = `UPDATE incidents
SET state = $2, labels = $3, annotations = $4, episode_starts_at = $5, resolved_at = $6, reopen_count = $7, wont_fix_refires = $8, updated_at = now()
WHERE id = $1`

const markSQL = `UPDATE inbox SET processed_at = now(), incident_id = $2 WHERE id = $1`

// countSQL counts incidents per triage state and, of those, the ones whose alert is firing.
const countSQL = `SELECT triage_state, count(*), count(*) FILTER (WHERE state = 'open') FROM incidents GROUP BY triage_state`

// lockClass keeps fingerprint locks in the two-key advisory space, apart from golib's single-key migration lock.
const lockClass int32 = 0x61737265

// Beginner starts a transaction; *pgxpool.Pool satisfies it.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// stateTx is the per-fingerprint persistence processGroup drives.
type stateTx interface {
	lock(ctx context.Context, fingerprint string) error
	latest(ctx context.Context, fingerprint string) (*Incident, error)
	insert(ctx context.Context, inc *Incident, now time.Time) (int64, error)
	update(ctx context.Context, inc *Incident) error
	healCreated(ctx context.Context, id int64) error
	linkRecurrence(ctx context.Context, id, prev int64) error
	closeDuplicate(ctx context.Context, id int64, reason string) error
	reopenFixed(ctx context.Context, id int64, reason string) error
	markProcessed(ctx context.Context, inboxID int64, incidentID *int64) error
	admit(ctx context.Context, rule string, now time.Time) (admission, error)
	deferEvent(ctx context.Context, inboxID int64, a admission) error
}

// pgState is one fingerprint's savepoint; a nil storm admits every new incident.
type pgState struct {
	tx    pgx.Tx
	storm *StormLimits
	tally *stormTally
}

func claim(ctx context.Context, tx pgx.Tx, limit int, now time.Time) ([]Event, error) {
	rows, err := tx.Query(ctx, claimSQL, limit, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var ev Event
		if err := rows.Scan(&ev.InboxID, &ev.Fingerprint, &ev.Status, &ev.StartsAt, &ev.EndsAt, &ev.Labels, &ev.Annotations); err != nil {
			return nil, err
		}
		ev.StartsAt = ev.StartsAt.UTC()
		out = append(out, ev)
	}
	return out, rows.Err()
}

func lockKey(fingerprint string) int32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(fingerprint))
	return int32(h.Sum32()) //nolint:gosec // wraparound is fine for a lock key
}

func (s pgState) lock(ctx context.Context, fingerprint string) error {
	_, err := s.tx.Exec(ctx, lockSQL, lockClass, lockKey(fingerprint))
	return err
}

func (s pgState) latest(ctx context.Context, fingerprint string) (*Incident, error) {
	inc := Incident{Fingerprint: fingerprint}
	err := s.tx.QueryRow(ctx, latestSQL, fingerprint).Scan(
		&inc.ID, &inc.State, &inc.Labels, &inc.Annotations, &inc.FirstStartsAt, &inc.EpisodeStartsAt, &inc.ResolvedAt, &inc.ReopenCount, &inc.TriageState, &inc.WontFixRefires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	inc.FirstStartsAt = inc.FirstStartsAt.UTC()
	inc.EpisodeStartsAt = inc.EpisodeStartsAt.UTC()
	if inc.ResolvedAt != nil {
		r := inc.ResolvedAt.UTC()
		inc.ResolvedAt = &r
	}
	return &inc, nil
}

func (s pgState) insert(ctx context.Context, inc *Incident, now time.Time) (int64, error) {
	ref, err := NewRef()
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.tx.QueryRow(ctx, insertSQL,
		inc.Fingerprint, inc.State, inc.Labels, inc.Annotations, inc.FirstStartsAt, inc.EpisodeStartsAt, nullTime(inc.ResolvedAt), inc.ReopenCount, ref, now.UTC(),
	).Scan(&id)
	if err != nil {
		return 0, err
	}
	if _, err := s.tx.Exec(ctx, createdEventSQL, id, auth.System.Name, string(auth.System.Class)); err != nil {
		return 0, err
	}
	return id, nil
}

func (s pgState) update(ctx context.Context, inc *Incident) error {
	tag, err := s.tx.Exec(ctx, updateSQL,
		inc.ID, inc.State, inc.Labels, inc.Annotations, inc.EpisodeStartsAt, nullTime(inc.ResolvedAt), inc.ReopenCount, inc.WontFixRefires)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("incident row vanished during update")
	}
	return nil
}

func (s pgState) healCreated(ctx context.Context, id int64) error {
	_, err := s.tx.Exec(ctx, healCreatedSQL, id, auth.System.Name, string(auth.System.Class))
	return err
}

func (s pgState) linkRecurrence(ctx context.Context, id, prev int64) error {
	_, err := s.tx.Exec(ctx, recurrenceSQL, id, prev, auth.System.Name, string(auth.System.Class))
	return err
}

func (s pgState) closeDuplicate(ctx context.Context, id int64, reason string) error {
	tag, err := s.tx.Exec(ctx, closeDuplicateSQL, id, reason, auth.System.Name, string(auth.System.Class))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("duplicate incident changed during close")
	}
	return nil
}

func (s pgState) reopenFixed(ctx context.Context, id int64, reason string) error {
	tag, err := s.tx.Exec(ctx, reopenFixedSQL, id, reason, auth.System.Name, string(auth.System.Class))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("fixed incident changed during reopen")
	}
	return nil
}

func (s pgState) markProcessed(ctx context.Context, inboxID int64, incidentID *int64) error {
	var id any
	if incidentID != nil {
		id = *incidentID
	}
	_, err := s.tx.Exec(ctx, markSQL, inboxID, id)
	return err
}

// RefRE matches a public incident ref as NewRef makes it.
var RefRE = regexp.MustCompile(`^inc-[0-9a-f]{16}$`)

// NewRef returns an opaque public incident reference that reveals neither the fingerprint nor the row id.
func NewRef() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "inc-" + hex.EncodeToString(b[:]), nil
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}

// processGroup applies one fingerprint's events in alert-time order under its lock; it also returns how many closed,
// still firing incidents it resolved, which no event's outcome counts.
func processGroup(ctx context.Context, st stateTx, events []Event, now time.Time) (map[Outcome]int, int, error) {
	if len(events) == 0 {
		return nil, 0, nil
	}
	fp := events[0].Fingerprint
	if err := st.lock(ctx, fp); err != nil {
		return nil, 0, err
	}
	cur, err := st.latest(ctx, fp)
	if err != nil {
		return nil, 0, err
	}
	if cur != nil {
		if err := st.healCreated(ctx, cur.ID); err != nil {
			return nil, 0, err
		}
	}
	counts := map[Outcome]int{}
	closedResolved := 0
	for i, ev := range events {
		if cur != nil && cur.SupersededBy(ev) {
			if err := CheckTransition(cur.TriageState, TriageClosed, auth.System, DuplicateRefireReason); err != nil {
				return nil, 0, err
			}
			if err := st.closeDuplicate(ctx, cur.ID, DuplicateRefireReason); err != nil {
				return nil, 0, err
			}
			cur = cur.clone()
			cur.TriageState = TriageClosed
		}
		if cur != nil && cur.RefiresFixed(ev) {
			if err := CheckTransition(cur.TriageState, TriageInvestigating, auth.System, FixedRefireReason); err != nil {
				return nil, 0, err
			}
			if err := st.reopenFixed(ctx, cur.ID, FixedRefireReason); err != nil {
				return nil, 0, err
			}
			cur = cur.clone()
			cur.TriageState = TriageInvestigating
		}
		if cur != nil && cur.Unresolved(ev) {
			next := cur.resolvedAt(ev.StartsAt)
			if err := st.update(ctx, next); err != nil {
				return nil, 0, err
			}
			cur = next
			closedResolved++
		}
		next, out := Apply(cur, ev, now)
		if next != cur && next.ID == 0 {
			adm, err := st.admit(ctx, next.Labels[ruleLabel], now)
			if err != nil {
				return nil, 0, err
			}
			if adm.held {
				// Later events of this fingerprint wait with it, so it is replayed in alert-time order.
				for _, rest := range events[i:] {
					if err := st.deferEvent(ctx, rest.InboxID, adm); err != nil {
						return nil, 0, err
					}
				}
				return counts, closedResolved, nil
			}
		}
		if next != cur {
			if next.ID == 0 {
				id, err := st.insert(ctx, next, now)
				if err != nil {
					return nil, 0, err
				}
				next.ID = id
				// Apply only opens an incident after a closed one, so cur is the previous incident this one recurs.
				if cur != nil {
					if err := st.linkRecurrence(ctx, id, cur.ID); err != nil {
						return nil, 0, err
					}
				}
			} else {
				if err := st.update(ctx, next); err != nil {
					return nil, 0, err
				}
			}
			cur = next
		}
		var incID *int64
		// An ignored event older than the latest incident belongs to some earlier episode, not to it.
		if cur != nil && (out != Ignored || !ev.StartsAt.Before(cur.FirstStartsAt)) {
			incID = &cur.ID
		}
		if err := st.markProcessed(ctx, ev.InboxID, incID); err != nil {
			return nil, 0, err
		}
		counts[out]++
	}
	return counts, closedResolved, nil
}
