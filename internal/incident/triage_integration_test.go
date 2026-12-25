package incident

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/migrations"
)

// newTestDB starts a throwaway Postgres; it skips under -short and when Docker is unavailable.
func newTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping container-backed test in -short mode")
	}
	ctx := context.Background()
	pg, err := postgres.Run(ctx, "postgres:17-alpine",
		postgres.WithDatabase("autosre"),
		postgres.WithUsername("autosre"),
		postgres.WithPassword("autosre"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).WithStartupTimeout(60*time.Second)),
	)
	if err != nil {
		t.Skipf("skipping: cannot start postgres container (Docker unavailable?): %v", err)
	}
	t.Cleanup(func() { _ = pg.Terminate(ctx) })
	dsn, err := pg.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("connection string: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func applyMigrations(t *testing.T, db *pgxpool.Pool, names ...string) {
	t.Helper()
	for _, n := range names {
		b, err := migrations.FS.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(context.Background(), string(b)); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
}

func exec(t *testing.T, db *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := db.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func scalar[T any](t *testing.T, db *pgxpool.Pool, sql string, args ...any) T {
	t.Helper()
	var v T
	if err := db.QueryRow(context.Background(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

const seedSQL = `INSERT INTO incidents (fingerprint, state, labels, annotations, first_starts_at, episode_starts_at, resolved_at, created_at, ref)
VALUES ($1, $2, '{"alertname":"X"}', '{}', $3, $3, $4, $3, $5)
RETURNING id`

func seed(t *testing.T, db *pgxpool.Pool, fp, state string, start time.Time, resolvedAt *time.Time, ref string) int64 {
	t.Helper()
	return scalar[int64](t, db, seedSQL, fp, state, start, nullTime(resolvedAt), ref)
}

type triageSnapshot struct {
	ID     int64
	State  string
	Reason string
	Events int
}

func snapshot(t *testing.T, db *pgxpool.Pool) []triageSnapshot {
	t.Helper()
	rows, err := db.Query(context.Background(), `SELECT i.id, i.triage_state, coalesce(i.triage_reason, ''), (SELECT count(*) FROM incident_events e WHERE e.incident_id = i.id)
FROM incidents i ORDER BY i.id`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[triageSnapshot])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIntegrationTriageSchema(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	applyMigrations(t, db, "0001_meta.sql", "0002_inbox.sql", "0003_incidents.sql", "0004_issues.sql", "0005_issue_requests.sql")

	base := time.Now().UTC().Add(-90 * 24 * time.Hour).Truncate(time.Second)
	oldID := seed(t, db, "fp1", StateResolved, base, ptr(base.Add(time.Hour)), "inc-0000000000000001")
	latestID := seed(t, db, "fp1", StateOpen, base.Add(24*time.Hour), nil, "inc-0000000000000002")

	applyMigrations(t, db, "0006_triage.sql")
	snap := snapshot(t, db)
	if len(snap) != 2 || snap[0].ID != oldID || snap[0].State != TriageClosed || snap[0].Events != 2 || snap[1].ID != latestID || snap[1].State != TriageNew || snap[1].Events != 1 {
		t.Fatalf("after 0006: %+v", snap)
	}
	for _, id := range []int64{oldID, latestID} {
		if n := scalar[int](t, db, `SELECT count(*) FROM incident_events WHERE incident_id = $1 AND from_state IS NULL AND to_state = 'new'`, id); n != 1 {
			t.Fatalf("incident %d has %d creation events", id, n)
		}
	}
	if n := scalar[int](t, db, `SELECT count(*) FROM incident_events WHERE incident_id = $1 AND from_state = 'new' AND to_state = 'closed' AND actor_class = 'system'`, oldID); n != 1 {
		t.Fatalf("superseded incident has %d close events", n)
	}
	if !scalar[time.Time](t, db, `SELECT triage_at FROM incidents WHERE id = $1`, latestID).Equal(base.Add(24 * time.Hour)) {
		t.Fatal("existing incident's triage_at is not its created_at")
	}

	applyMigrations(t, db, "0006_triage.sql")
	if again := snapshot(t, db); !reflect.DeepEqual(again, snap) {
		t.Fatalf("rerunning 0006 changed rows: %+v -> %+v", snap, again)
	}

	s := NewTriageStore(db)
	human := auth.Actor{Name: "sam", Class: auth.ClassHuman}

	t.Run("reopen while another is active conflicts", func(t *testing.T) {
		_, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000001", To: TriageInvestigating, Actor: human})
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("err = %v, want conflict", err)
		}
		if got := scalar[string](t, db, `SELECT triage_state FROM incidents WHERE id = $1`, oldID); got != TriageClosed {
			t.Fatalf("conflicting reopen left %s", got)
		}
	})

	t.Run("stale wont_fix and pagination", func(t *testing.T) {
		now := time.Now().UTC()
		stale := seed(t, db, "fp-stale", StateOpen, now.Add(-60*24*time.Hour), nil, "inc-0000000000000003")
		recent := seed(t, db, "fp-recent", StateOpen, now.Add(-20*24*time.Hour), nil, "inc-0000000000000004")
		quiet := seed(t, db, "fp-quiet", StateResolved, now.Add(-60*24*time.Hour), ptr(now.Add(-59*24*time.Hour)), "inc-0000000000000005")
		refired := seed(t, db, "fp-refired", StateResolved, now.Add(-60*24*time.Hour), ptr(now.Add(-59*24*time.Hour)), "inc-0000000000000006")
		exec(t, db, `UPDATE incidents SET triage_state = 'wont_fix', triage_reason = 'noise', triage_at = now() - interval '40 days' WHERE id = ANY ($1)`, []int64{stale, quiet, refired})
		exec(t, db, `UPDATE incidents SET triage_state = 'wont_fix', triage_reason = 'noise', triage_at = now() - interval '10 days' WHERE id = $1`, recent)
		exec(t, db, `UPDATE incidents SET episode_starts_at = now() - interval '2 days', resolved_at = now() - interval '1 day' WHERE id = $1`, refired)

		views, err := s.List(ctx, Filter{StaleWontFix: true, Limit: 10, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if refs(views) != "inc-0000000000000006,inc-0000000000000003" {
			t.Fatalf("stale wont_fix = %s", refs(views))
		}

		page1, err := s.List(ctx, Filter{States: []string{TriageWontFix}, Limit: 2, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		page2, err := s.List(ctx, Filter{States: []string{TriageWontFix}, Before: page1[len(page1)-1].Ref, Limit: 2, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if refs(page1) != "inc-0000000000000006,inc-0000000000000005" || refs(page2) != "inc-0000000000000004,inc-0000000000000003" {
			t.Fatalf("pages = %s | %s", refs(page1), refs(page2))
		}
		if _, err := s.List(ctx, Filter{Before: "inc-00000000000000ff", Limit: 2, Now: now}); !errors.Is(err, ErrUnknownCursor) {
			t.Fatalf("unknown before: %v", err)
		}
	})

	t.Run("triage heals a missing creation event", func(t *testing.T) {
		id := seed(t, db, "fp-old-replica", StateOpen, time.Now().UTC(), nil, "inc-0000000000000007")
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000007", To: TriageInvestigating, Actor: human}); err != nil {
			t.Fatal(err)
		}
		if got := scalar[string](t, db, `SELECT string_agg(coalesce(from_state, '-') || '>' || to_state, ',' ORDER BY id) FROM incident_events WHERE incident_id = $1`, id); got != "->new,new>investigating" {
			t.Fatalf("events = %s", got)
		}
	})

	t.Run("refire on a duplicate closes it and opens a new incident", func(t *testing.T) {
		llm := auth.Actor{Name: "investigator", Class: auth.ClassLLM}
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000002", To: TriageDuplicate, Reason: "same as inc-0000000000000004", Actor: llm}); err != nil {
			t.Fatal(err)
		}
		ev := Event{Fingerprint: "fp1", Status: statusFiring, StartsAt: time.Now().UTC().Truncate(time.Millisecond), Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}}
		err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			counts, err := processGroup(ctx, pgState{tx: tx}, []Event{ev}, time.Now())
			if err == nil && counts[Opened] != 1 {
				t.Errorf("outcomes = %v", counts)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := scalar[string](t, db, `SELECT triage_state FROM incidents WHERE id = $1`, latestID); got != TriageClosed {
			t.Fatalf("duplicate left %s", got)
		}
		if got := scalar[string](t, db, `SELECT string_agg(to_state || ':' || actor_class || ':' || coalesce(reason, ''), ',' ORDER BY id) FROM incident_events WHERE incident_id = $1 AND from_state IS NOT NULL`, latestID); got != "duplicate:llm:same as inc-0000000000000004,closed:system:"+DuplicateRefireReason {
			t.Fatalf("events = %s", got)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM incidents WHERE fingerprint = 'fp1' AND triage_state = 'new'`); n != 1 {
			t.Fatalf("new incidents for fp1 = %d", n)
		}
	})
}

func refs(vs []View) string {
	var s string
	for i, v := range vs {
		if i > 0 {
			s += ","
		}
		s += v.Ref
	}
	return s
}
