package inbox

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// upsertSQL's conflict target must match the inbox_key constraint in migrations/0002_inbox.sql.
// xmax is 0 only on a freshly inserted row, which tells new rows from repeats.
const upsertSQL = `INSERT INTO inbox AS i (fingerprint, status, starts_at, ends_at, labels, annotations, generator_url, source, raw)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (fingerprint, status, starts_at) DO UPDATE
SET last_seen = now(), ends_at = COALESCE(EXCLUDED.ends_at, i.ends_at), seen_count = i.seen_count + 1
RETURNING (xmax = 0) AS inserted`

// Beginner starts a transaction; *pgxpool.Pool from golib pg.NewMigrated satisfies it.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// PGStore is the Postgres-backed Store.
type PGStore struct {
	db Beginner
}

// NewPGStore returns a Store writing to the inbox table.
func NewPGStore(db Beginner) *PGStore { return &PGStore{db: db} }

// Put upserts the batch in one transaction so a 2xx to Alertmanager means every alert is committed.
func (s *PGStore) Put(ctx context.Context, src Source, alerts []Alert) (Result, error) {
	if len(alerts) == 0 {
		return Result{}, nil
	}
	alerts = lockOrder(alerts)
	var res Result
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		res = Result{}
		b := &pgx.Batch{}
		for _, a := range alerts {
			b.Queue(upsertSQL, upsertArgs(src, a)...)
		}
		br := tx.SendBatch(ctx, b)
		for range alerts {
			var inserted bool
			if err := br.QueryRow().Scan(&inserted); err != nil {
				return errors.Join(err, br.Close())
			}
			if inserted {
				res.Stored++
			} else {
				res.Duplicate++
			}
		}
		return br.Close()
	})
	if err != nil {
		return Result{}, err
	}
	return res, nil
}

// lockOrder sorts a copy by key so concurrent webhook and poll batches lock shared rows in the same order and cannot deadlock.
func lockOrder(alerts []Alert) []Alert {
	out := slices.Clone(alerts)
	slices.SortFunc(out, func(a, b Alert) int {
		ka, kb := a.Key(), b.Key()
		return cmp.Or(
			cmp.Compare(ka.Fingerprint, kb.Fingerprint),
			cmp.Compare(ka.Status, kb.Status),
			ka.StartsAt.Compare(kb.StartsAt),
		)
	})
	return out
}

func upsertArgs(src Source, a Alert) []any {
	k := a.Key()
	var endsAt any
	if a.EndsAt != nil {
		endsAt = a.EndsAt.UTC()
	}
	return []any{k.Fingerprint, k.Status, k.StartsAt, endsAt, a.Labels, a.Annotations, a.GeneratorURL, string(src), []byte(a.Raw)}
}
