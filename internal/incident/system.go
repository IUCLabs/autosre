package incident

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/auth"
)

// Reasons autosre records on the moves its issue poller makes.
const (
	FixedReason  = "every issue raised from it is closed"
	ClosedReason = "fixed and the alert stayed resolved past the cooldown"
)

// allClosedCond holds for an incident with no issue unwritten, failed or still open, and at least one closed since it
// last entered will_fix (closed_at >= triage_at). Issues closed in an earlier fix cycle count only as not open, so a
// refired incident accepted again waits for an issue of this cycle instead of returning to fixed at once. A failed issue
// was meant to be raised, so it keeps the incident for a person to settle.
const allClosedCond = `EXISTS (SELECT 1 FROM issues s WHERE s.incident_id = i.id AND s.state = 'created' AND s.closed_at >= i.triage_at)
  AND NOT EXISTS (SELECT 1 FROM issues s WHERE s.incident_id = i.id
                  AND (s.state IN ('pending', 'held', 'failed') OR (s.state = 'created' AND s.closed_at IS NULL)))`

// settledAt is when a fixed incident's cooldown starts: the later of its alert resolving and its move to fixed.
const settledAt = `GREATEST(i.resolved_at, i.triage_at)`

// resolvedCond holds for an incident whose alert is resolved and that has been both resolved and fixed for at least $2
// seconds, by the database clock, so a fix made after the resolve still waits out the cooldown.
const resolvedCond = `i.state = 'resolved' AND ` + settledAt + ` <= now() - $2::float8 * interval '1 second'`

const readyToFixSQL = `SELECT i.ref FROM incidents i
WHERE i.triage_state = 'will_fix' AND ` + allClosedCond + `
ORDER BY i.id
LIMIT $1`

const fixReadySQL = `SELECT ` + allClosedCond + ` FROM incidents i WHERE i.id = $1`

const readyToCloseSQL = `SELECT i.ref FROM incidents i
WHERE i.triage_state = 'fixed' AND ` + resolvedCond + `
ORDER BY ` + settledAt + `, i.id
LIMIT $1`

const closeReadySQL = `SELECT ` + resolvedCond + ` FROM incidents i WHERE i.id = $1`

func (s *TriageStore) refs(ctx context.Context, sql string, args ...any) ([]string, error) {
	var out []string
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// ReadyToFix lists will_fix incidents whose issues are all written and closed, one of them in this will_fix cycle, oldest first.
func (s *TriageStore) ReadyToFix(ctx context.Context, limit int) ([]string, error) {
	return s.refs(ctx, readyToFixSQL, limit)
}

// ReadyToClose lists fixed incidents both resolved and fixed for cooldown, longest settled first.
func (s *TriageStore) ReadyToClose(ctx context.Context, cooldown time.Duration, limit int) ([]string, error) {
	return s.refs(ctx, readyToCloseSQL, limit, cooldown.Seconds())
}

// MarkFixed moves a will_fix incident to fixed as autosre, rechecking under the incident's locks that every issue is
// closed; it returns ErrStale when the incident left will_fix and ErrNotReady when an issue is open again or new.
func (s *TriageStore) MarkFixed(ctx context.Context, ref string) (View, bool, error) {
	return s.Triage(ctx, Transition{Ref: ref, To: TriageFixed, Expect: TriageWillFix, Reason: FixedReason, Actor: auth.System, ready: fixReadySQL})
}

// CloseFixed moves a fixed incident to closed as autosre, rechecking under the incident's locks that its alert is
// still resolved past cooldown; it returns ErrStale when the incident left fixed and ErrNotReady when the alert refired.
func (s *TriageStore) CloseFixed(ctx context.Context, ref string, cooldown time.Duration) (View, bool, error) {
	return s.Triage(ctx, Transition{Ref: ref, To: TriageClosed, Expect: TriageFixed, Reason: ClosedReason, Actor: auth.System,
		ready: closeReadySQL, readyArgs: []any{cooldown.Seconds()}})
}
