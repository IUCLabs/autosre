package issue

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Tracked is one created issue the poller follows.
type Tracked struct {
	ID         int64
	Target     provider.Target
	ExternalID string
	// Closed is whether the issue is recorded closed; ClosedAt and Reason are the recorded close, zero when open.
	Closed   bool
	ClosedAt time.Time
	Reason   string
}

// PollStore persists what the issue poller learns from providers.
type PollStore interface {
	// ClaimPoll stamps and returns up to limit followed issues of the named providers not polled within minAge, least recently polled first.
	ClaimPoll(ctx context.Context, limit int, minAge time.Duration, providers []string) ([]Tracked, error)
	// RecordClosed records a close, or a later close of an issue reopened and closed again between polls; it reports
	// false when the issue was already recorded closed at or after at.
	RecordClosed(ctx context.Context, id int64, at time.Time, reason string) (bool, error)
	// RecordOpen clears a recorded close after the issue was reopened; it reports false when none was recorded.
	RecordOpen(ctx context.Context, id int64) (bool, error)
}

// followedCond picks the created issues worth a provider call: open ones until their incident is closed, and closed ones
// while their incident is still will_fix, so a reopen before every issue is closed is seen.
const followedCond = `s.state = 'created'
  AND ((s.closed_at IS NULL AND (i.id IS NULL OR i.triage_state <> 'closed')) OR i.triage_state = 'will_fix')`

// claimPollSQL stamps polled_at as it claims, so replicas split the rows and each pass walks on to the next ones.
const claimPollSQL = `WITH due AS (
    SELECT s.id FROM issues s LEFT JOIN incidents i ON i.id = s.incident_id
    WHERE ` + followedCond + `
      AND s.provider = ANY($2::text[])
      AND (s.polled_at IS NULL OR s.polled_at <= now() - $3::float8 * interval '1 second')
    ORDER BY s.polled_at NULLS FIRST, s.id
    LIMIT $1
    FOR UPDATE OF s SKIP LOCKED
)
UPDATE issues s SET polled_at = now()
FROM due WHERE s.id = due.id
RETURNING s.id, s.provider, s.target, s.external_id, s.closed_at, s.close_reason`

const recordClosedSQL = `UPDATE issues SET closed_at = $2, close_reason = $3, updated_at = now()
WHERE id = $1 AND state = 'created' AND (closed_at IS NULL OR closed_at < $2)`

const recordOpenSQL = `UPDATE issues SET closed_at = NULL, close_reason = NULL, updated_at = now()
WHERE id = $1 AND state = 'created' AND closed_at IS NOT NULL`

func (s *PGStore) ClaimPoll(ctx context.Context, limit int, minAge time.Duration, providers []string) ([]Tracked, error) {
	if providers == nil {
		providers = []string{}
	}
	var out []Tracked
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, claimPollSQL, limit, providers, minAge.Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Tracked
			var at *time.Time
			var reason *string
			if err := rows.Scan(&t.ID, &t.Target.Provider, &t.Target.Path, &t.ExternalID, &at, &reason); err != nil {
				return err
			}
			if at != nil {
				t.Closed, t.ClosedAt = true, at.UTC()
			}
			if reason != nil {
				t.Reason = *reason
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PGStore) RecordClosed(ctx context.Context, id int64, at time.Time, reason string) (bool, error) {
	var r any
	if reason != "" {
		r = reason
	}
	return s.exec(ctx, recordClosedSQL, id, at.UTC(), r)
}

func (s *PGStore) RecordOpen(ctx context.Context, id int64) (bool, error) {
	return s.exec(ctx, recordOpenSQL, id)
}
