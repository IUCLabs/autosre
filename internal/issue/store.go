package issue

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Job is one claimed issue row with the rendered issue the API stored for it.
type Job struct {
	ID             int64
	Ref            string
	Attempts       int
	FirstAttemptAt time.Time
	Target         provider.Target
	Title          string
	Body           string
	Labels         []string
}

// Store persists issue rows; every write after Claim is fenced by the claim's lease token.
type Store interface {
	// Claim leases due rows, skipping those whose provider is in exclude because it is rate limited.
	Claim(ctx context.Context, limit int, lease time.Duration, token string, exclude []string) ([]Job, error)
	Created(ctx context.Context, id int64, token, externalID string) (bool, error)
	// Failed schedules a retry; refund hands back the claim's attempt, for a try the provider never weighed, such as a rate limit.
	Failed(ctx context.Context, id int64, token, stage string, retryIn time.Duration, refund bool) error
	// Abandon marks a row failed for good, after an error resending cannot fix.
	Abandon(ctx context.Context, id int64, token, stage string) (bool, error)
	Pending(ctx context.Context) (int64, error)
}

// claimSQL leases due rows for a bounded time; SKIP LOCKED lets two replicas split them and an expired lease frees a crashed replica's rows.
const claimSQL = `WITH due AS (
    SELECT id FROM issues
    WHERE state = 'pending' AND next_attempt_at <= now() AND (lease_until IS NULL OR lease_until < now())
      AND NOT (provider = ANY($4::text[]))
    ORDER BY next_attempt_at, id
    LIMIT $1
    FOR UPDATE SKIP LOCKED
), claimed AS (
    UPDATE issues s
    SET lease_token = $2, lease_until = now() + $3::float8 * interval '1 second', attempts = s.attempts + 1,
        first_attempt_at = COALESCE(s.first_attempt_at, now()), updated_at = now()
    FROM due WHERE s.id = due.id
    RETURNING s.id, s.ref, s.attempts, s.first_attempt_at, s.provider, s.target
)
SELECT c.id, c.ref, c.attempts, c.first_attempt_at, c.provider, c.target, r.title, r.body, r.labels
FROM claimed c JOIN issue_requests r ON r.issue_id = c.id
ORDER BY c.id`

const createdSQL = `UPDATE issues
SET state = 'created', external_id = $3, lease_token = NULL, lease_until = NULL, last_error_stage = NULL, updated_at = now()
WHERE id = $1 AND lease_token = $2 AND state = 'pending'`

const failedSQL = `UPDATE issues
SET lease_token = NULL, lease_until = NULL, last_error_stage = $3, next_attempt_at = now() + $4::float8 * interval '1 second',
    attempts = CASE WHEN $5::bool THEN GREATEST(attempts - 1, 0) ELSE attempts END, updated_at = now()
WHERE id = $1 AND lease_token = $2 AND state = 'pending'`

const abandonSQL = `UPDATE issues
SET state = 'failed', lease_token = NULL, lease_until = NULL, last_error_stage = $3, updated_at = now()
WHERE id = $1 AND lease_token = $2 AND state = 'pending'`

const pendingSQL = `SELECT count(*) FROM issues WHERE state = 'pending'`

// Beginner starts a transaction; *pgxpool.Pool satisfies it.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// PGStore is the Postgres Store.
type PGStore struct{ db Beginner }

// NewPGStore wraps a pool.
func NewPGStore(db Beginner) *PGStore { return &PGStore{db: db} }

func (s *PGStore) Claim(ctx context.Context, limit int, lease time.Duration, token string, exclude []string) ([]Job, error) {
	if exclude == nil {
		exclude = []string{}
	}
	var out []Job
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, claimSQL, limit, token, lease.Seconds(), exclude)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var j Job
			if err := rows.Scan(&j.ID, &j.Ref, &j.Attempts, &j.FirstAttemptAt, &j.Target.Provider, &j.Target.Path, &j.Title, &j.Body, &j.Labels); err != nil {
				return err
			}
			out = append(out, j)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PGStore) exec(ctx context.Context, sql string, args ...any) (bool, error) {
	var n int64
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, sql, args...)
		n = tag.RowsAffected()
		return err
	})
	return n == 1, err
}

func (s *PGStore) Created(ctx context.Context, id int64, token, externalID string) (bool, error) {
	return s.exec(ctx, createdSQL, id, token, externalID)
}

func (s *PGStore) Failed(ctx context.Context, id int64, token, stage string, retryIn time.Duration, refund bool) error {
	_, err := s.exec(ctx, failedSQL, id, token, stage, retryIn.Seconds(), refund)
	return err
}

func (s *PGStore) Abandon(ctx context.Context, id int64, token, stage string) (bool, error) {
	return s.exec(ctx, abandonSQL, id, token, stage)
}

func (s *PGStore) Pending(ctx context.Context) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, pendingSQL).Scan(&n)
	})
	return n, err
}

var errLeaseLost = errors.New("issue lease lost to another replica")
