package issue

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Job is one claimed issue row with the incident fields the template may read.
type Job struct {
	IncidentID     int64
	Ref            string
	Fired          bool
	Attempts       int
	FirstAttemptAt time.Time
	Repo           string
	Labels         map[string]string
	Annotations    map[string]string
}

// Store persists issue rows; every write after Claim is fenced by the claim's lease token.
type Store interface {
	Claim(ctx context.Context, limit int, lease time.Duration, token string) ([]Job, error)
	SetRepo(ctx context.Context, incidentID int64, token, repo string) (bool, error)
	Created(ctx context.Context, incidentID int64, token, repo string, number int) (bool, error)
	Failed(ctx context.Context, incidentID int64, token, stage string, retryIn time.Duration) error
	Skipped(ctx context.Context, incidentID int64, token, reason string) (bool, error)
	Pending(ctx context.Context) (int64, error)
}

// claimSQL leases due rows for a bounded time; SKIP LOCKED lets two replicas split them and an expired lease frees a crashed replica's rows.
const claimSQL = `WITH due AS (
    SELECT incident_id FROM issues
    WHERE state = 'pending' AND next_attempt_at <= now() AND (lease_until IS NULL OR lease_until < now())
    ORDER BY next_attempt_at, incident_id
    LIMIT $1
    FOR UPDATE SKIP LOCKED
), claimed AS (
    UPDATE issues s
    SET lease_token = $2, lease_until = now() + $3::float8 * interval '1 second', attempts = s.attempts + 1,
        first_attempt_at = COALESCE(s.first_attempt_at, now()), updated_at = now()
    FROM due WHERE s.incident_id = due.incident_id
    RETURNING s.incident_id, s.ref, s.fired, s.attempts, s.first_attempt_at, s.repo
)
SELECT c.incident_id, c.ref, c.fired, c.attempts, c.first_attempt_at, c.repo, i.labels, i.annotations
FROM claimed c JOIN incidents i ON i.id = c.incident_id
ORDER BY c.incident_id`

// setRepoSQL pins the target before the first create, so a later annotation or allowlist change cannot send the recovery search elsewhere.
const setRepoSQL = `UPDATE issues SET repo = $3, updated_at = now()
WHERE incident_id = $1 AND lease_token = $2 AND state = 'pending' AND repo IS NULL`

const createdSQL = `UPDATE issues
SET state = 'created', repo = $3, number = $4, lease_token = NULL, lease_until = NULL, last_error_stage = NULL, updated_at = now()
WHERE incident_id = $1 AND lease_token = $2 AND state = 'pending'`

const failedSQL = `UPDATE issues
SET lease_token = NULL, lease_until = NULL, last_error_stage = $3, next_attempt_at = now() + $4::float8 * interval '1 second', updated_at = now()
WHERE incident_id = $1 AND lease_token = $2 AND state = 'pending'`

// skippedSQL matches no row once a refire has set fired, so a skip racing the refire cannot drop the issue.
const skippedSQL = `UPDATE issues
SET state = 'skipped', skip_reason = $3, lease_token = NULL, lease_until = NULL, updated_at = now()
WHERE incident_id = $1 AND lease_token = $2 AND state = 'pending' AND NOT fired`

const pendingSQL = `SELECT count(*) FROM issues WHERE state = 'pending'`

// Beginner starts a transaction; *pgxpool.Pool satisfies it.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// PGStore is the Postgres Store.
type PGStore struct{ db Beginner }

// NewPGStore wraps a pool.
func NewPGStore(db Beginner) *PGStore { return &PGStore{db: db} }

func (s *PGStore) Claim(ctx context.Context, limit int, lease time.Duration, token string) ([]Job, error) {
	var out []Job
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, claimSQL, limit, token, lease.Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var j Job
			var repo *string
			if err := rows.Scan(&j.IncidentID, &j.Ref, &j.Fired, &j.Attempts, &j.FirstAttemptAt, &repo, &j.Labels, &j.Annotations); err != nil {
				return err
			}
			if repo != nil {
				j.Repo = *repo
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

func (s *PGStore) SetRepo(ctx context.Context, incidentID int64, token, repo string) (bool, error) {
	return s.exec(ctx, setRepoSQL, incidentID, token, repo)
}

func (s *PGStore) Created(ctx context.Context, incidentID int64, token, repo string, number int) (bool, error) {
	return s.exec(ctx, createdSQL, incidentID, token, repo, number)
}

func (s *PGStore) Failed(ctx context.Context, incidentID int64, token, stage string, retryIn time.Duration) error {
	_, err := s.exec(ctx, failedSQL, incidentID, token, stage, retryIn.Seconds())
	return err
}

func (s *PGStore) Skipped(ctx context.Context, incidentID int64, token, reason string) (bool, error) {
	return s.exec(ctx, skippedSQL, incidentID, token, reason)
}

func (s *PGStore) Pending(ctx context.Context) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, pendingSQL).Scan(&n)
	})
	return n, err
}

var errLeaseLost = errors.New("issue lease lost to another replica")
