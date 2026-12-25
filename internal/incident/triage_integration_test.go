package incident

import (
	"context"
	"errors"
	"fmt"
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

// pgServer is one throwaway Postgres; each test takes its own database on it, so tests share no rows.
type pgServer struct {
	admin *pgxpool.Pool
	cfg   *pgxpool.Config
	n     int
}

// newPGServer starts Postgres; it skips under -short and fails when the container cannot start, so CI never passes without running.
func newPGServer(t *testing.T) *pgServer {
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
		t.Fatalf("cannot start postgres container: %v", err)
	}
	t.Cleanup(func() { _ = pg.Terminate(ctx) })
	dsn, err := pg.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("connection string: %v", err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(admin.Close)
	return &pgServer{admin: admin, cfg: cfg}
}

// db creates an empty database and applies the named migrations to it.
func (s *pgServer) db(t *testing.T, migs ...string) *pgxpool.Pool {
	t.Helper()
	s.n++
	name := fmt.Sprintf("t%d", s.n)
	exec(t, s.admin, "CREATE DATABASE "+name)
	cfg := s.cfg.Copy()
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("connect %s: %v", name, err)
	}
	t.Cleanup(pool.Close)
	applyMigrations(t, pool, migs...)
	return pool
}

var allMigrations = []string{"0001_meta.sql", "0002_inbox.sql", "0003_incidents.sql", "0004_issues.sql", "0005_issue_requests.sql", "0006_triage.sql"}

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

const seedTriagedSQL = `INSERT INTO incidents (fingerprint, state, labels, annotations, first_starts_at, episode_starts_at, resolved_at, created_at, ref, triage_state)
VALUES ($1, $2, '{"alertname":"X"}', '{}', $3, $3, $4, $3, $5, $6)
RETURNING id`

// seedTriaged inserts an incident already in triage state triage, so a fingerprint can hold closed incidents beside its one active one.
func seedTriaged(t *testing.T, db *pgxpool.Pool, fp, state, triage string, start time.Time, resolvedAt *time.Time, ref string) int64 {
	t.Helper()
	return scalar[int64](t, db, seedTriagedSQL, fp, state, start, nullTime(resolvedAt), ref, triage)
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

func TestIntegrationTriage(t *testing.T) {
	srv := newPGServer(t)
	ctx := context.Background()
	human := auth.Actor{Name: "sam", Class: auth.ClassHuman}
	llm := auth.Actor{Name: "investigator", Class: auth.ClassLLM}

	t.Run("0006 backfills events and closes superseded incidents", func(t *testing.T) {
		db := srv.db(t, allMigrations[:5]...)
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
	})

	t.Run("reopen while another is active conflicts", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Add(-48 * time.Hour)
		oldID := seedTriaged(t, db, "fp-conflict", StateResolved, TriageClosed, start, ptr(start.Add(time.Hour)), "inc-0000000000000011")
		seed(t, db, "fp-conflict", StateOpen, start.Add(24*time.Hour), nil, "inc-0000000000000012")
		_, _, err := NewTriageStore(db).Triage(ctx, Transition{Ref: "inc-0000000000000011", To: TriageInvestigating, Actor: human})
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("err = %v, want conflict", err)
		}
		if got := scalar[string](t, db, `SELECT triage_state FROM incidents WHERE id = $1`, oldID); got != TriageClosed {
			t.Fatalf("conflicting reopen left %s", got)
		}
	})

	t.Run("stale wont_fix and pagination", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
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
		db := srv.db(t, allMigrations...)
		id := seed(t, db, "fp-old-replica", StateOpen, time.Now().UTC(), nil, "inc-0000000000000007")
		if _, _, err := NewTriageStore(db).Triage(ctx, Transition{Ref: "inc-0000000000000007", To: TriageInvestigating, Actor: human}); err != nil {
			t.Fatal(err)
		}
		if got := scalar[string](t, db, `SELECT string_agg(coalesce(from_state, '-') || '>' || to_state, ',' ORDER BY id) FROM incident_events WHERE incident_id = $1`, id); got != "->new,new>investigating" {
			t.Fatalf("events = %s", got)
		}
	})

	t.Run("refire on a firing duplicate resolves and closes it and opens a new incident", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		dupID := seed(t, db, "fp-dup", StateOpen, time.Now().UTC().Add(-time.Hour), nil, "inc-0000000000000021")
		if _, _, err := NewTriageStore(db).Triage(ctx, Transition{Ref: "inc-0000000000000021", To: TriageDuplicate, Reason: "same as inc-0000000000000004", Actor: llm}); err != nil {
			t.Fatal(err)
		}
		ev := Event{Fingerprint: "fp-dup", Status: statusFiring, StartsAt: time.Now().UTC().Truncate(time.Millisecond), Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}}
		if counts := runGroup(t, db, ev); counts[Opened] != 1 {
			t.Fatalf("outcomes = %v", counts)
		}
		if got := scalar[string](t, db, `SELECT triage_state || ':' || state FROM incidents WHERE id = $1`, dupID); got != TriageClosed+":"+StateResolved {
			t.Fatalf("duplicate left %s", got)
		}
		if got := scalar[time.Time](t, db, `SELECT resolved_at FROM incidents WHERE id = $1`, dupID); !got.Equal(ev.StartsAt) {
			t.Fatalf("duplicate resolved_at = %v, want the new episode's start %v", got, ev.StartsAt)
		}
		if got := scalar[string](t, db, `SELECT string_agg(to_state || ':' || actor_class || ':' || coalesce(reason, ''), ',' ORDER BY id) FROM incident_events WHERE incident_id = $1 AND from_state IS NOT NULL`, dupID); got != "duplicate:llm:same as inc-0000000000000004,closed:system:"+DuplicateRefireReason {
			t.Fatalf("events = %s", got)
		}
		if got := scalar[string](t, db, `SELECT string_agg(triage_state || ':' || state, ',') FROM incidents WHERE fingerprint = 'fp-dup' AND id <> $1`, dupID); got != TriageNew+":"+StateOpen {
			t.Fatalf("new incidents for fp-dup = %s", got)
		}
	})

	t.Run("refire on wont_fix counts a refire, not a reopen", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Millisecond)
		id := seed(t, db, "fp-wf", StateResolved, start, ptr(start.Add(time.Minute)), "inc-0000000000000031")
		exec(t, db, `UPDATE incidents SET triage_state = 'wont_fix', triage_reason = 'noise' WHERE id = $1`, id)
		ev := Event{Fingerprint: "fp-wf", Status: statusFiring, StartsAt: start.Add(time.Hour), Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}}
		if counts := runGroup(t, db, ev); counts[RefiredWontFix] != 1 || len(counts) != 1 {
			t.Fatalf("outcomes = %v", counts)
		}
		if got := scalar[string](t, db, `SELECT format('%s:%s:%s:%s', triage_state, state, wont_fix_refires, reopen_count) FROM incidents WHERE id = $1`, id); got != "wont_fix:open:1:0" {
			t.Fatalf("incident = %s", got)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM incidents WHERE fingerprint = 'fp-wf'`); n != 1 {
			t.Fatalf("incidents for fp-wf = %d", n)
		}
	})

	t.Run("only the newest closed incident can be reopened and refires go to it", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Millisecond)
		older := seedTriaged(t, db, "fp-reopen", StateResolved, TriageClosed, start, ptr(start.Add(time.Hour)), "inc-0000000000000041")
		newer := seedTriaged(t, db, "fp-reopen", StateResolved, TriageClosed, start.Add(24*time.Hour), ptr(start.Add(25*time.Hour)), "inc-0000000000000042")
		s := NewTriageStore(db)
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000041", To: TriageInvestigating, Actor: human}); !errors.Is(err, ErrConflict) {
			t.Fatalf("reopening the older: err = %v, want conflict", err)
		}
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000042", To: TriageInvestigating, Actor: human}); err != nil {
			t.Fatal(err)
		}
		ev := Event{Fingerprint: "fp-reopen", Status: statusFiring, StartsAt: start.Add(30 * time.Hour), Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}}
		if counts := runGroup(t, db, ev); counts[Reopened] != 1 || len(counts) != 1 {
			t.Fatalf("outcomes = %v", counts)
		}
		if got := scalar[string](t, db, `SELECT string_agg(id || ':' || triage_state || ':' || state, ',' ORDER BY id) FROM incidents WHERE fingerprint = 'fp-reopen'`); got != fmt.Sprintf("%d:closed:resolved,%d:investigating:open", older, newer) {
			t.Fatalf("incidents = %s", got)
		}
	})

	t.Run("reopening an older incident while a newer closed one fires conflicts", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Millisecond)
		older := seedTriaged(t, db, "fp-older", StateResolved, TriageClosed, start, ptr(start.Add(time.Hour)), "inc-0000000000000061")
		newerStart := start.Add(24 * time.Hour)
		newer := seedTriaged(t, db, "fp-older", StateOpen, TriageClosed, newerStart, nil, "inc-0000000000000062")
		_, _, err := NewTriageStore(db).Triage(ctx, Transition{Ref: "inc-0000000000000061", To: TriageInvestigating, Actor: human})
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("err = %v, want conflict", err)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM incident_events WHERE incident_id = $1`, older); n != 0 {
			t.Fatalf("refused reopen wrote %d events", n)
		}
		end := newerStart.Add(time.Hour)
		ev := Event{Fingerprint: "fp-older", Status: statusResolved, StartsAt: newerStart, EndsAt: &end, Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}}
		if counts := runGroup(t, db, ev); counts[Resolved] != 1 || len(counts) != 1 {
			t.Fatalf("outcomes = %v", counts)
		}
		if got := scalar[string](t, db, `SELECT string_agg(id || ':' || triage_state || ':' || state || ':' || reopen_count, ',' ORDER BY id) FROM incidents WHERE fingerprint = 'fp-older'`); got != fmt.Sprintf("%d:closed:resolved:0,%d:closed:resolved:0", older, newer) {
			t.Fatalf("incidents = %s", got)
		}
		if got := scalar[time.Time](t, db, `SELECT resolved_at FROM incidents WHERE id = $1`, newer); !got.Equal(end) {
			t.Fatalf("newer resolved_at = %v, want %v", got, end)
		}
	})

	t.Run("closed while firing is resolved by the next episode", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Millisecond)
		id := seedTriaged(t, db, "fp-closed-firing", StateOpen, TriageClosed, start, nil, "inc-0000000000000051")
		next := start.Add(time.Hour)
		ev := Event{Fingerprint: "fp-closed-firing", Status: statusFiring, StartsAt: next, Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}}
		if counts := runGroup(t, db, ev); counts[Opened] != 1 || len(counts) != 1 {
			t.Fatalf("outcomes = %v", counts)
		}
		if got := scalar[string](t, db, `SELECT triage_state || ':' || state FROM incidents WHERE id = $1`, id); got != TriageClosed+":"+StateResolved {
			t.Fatalf("closed incident left %s", got)
		}
		if got := scalar[time.Time](t, db, `SELECT resolved_at FROM incidents WHERE id = $1`, id); !got.Equal(next) {
			t.Fatalf("resolved_at = %v, want the new episode's start %v", got, next)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM incident_events WHERE incident_id = $1`, id); n != 1 {
			t.Fatalf("resolving the closed incident wrote %d events, want only the healed creation event", n)
		}
		late := Event{Fingerprint: "fp-closed-firing", Status: statusResolved, StartsAt: start, EndsAt: ptr(next.Add(time.Hour)), Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}}
		if counts := runGroup(t, db, late); counts[Ignored] != 1 {
			t.Fatalf("late resolve outcomes = %v", counts)
		}
		if got := scalar[string](t, db, `SELECT string_agg(triage_state || ':' || state, ',' ORDER BY id) FROM incidents WHERE fingerprint = 'fp-closed-firing'`); got != "closed:resolved,new:open" {
			t.Fatalf("incidents = %s", got)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM incidents WHERE state = 'open' AND triage_state = 'closed'`); n != 0 {
			t.Fatalf("%d closed incidents still counted firing", n)
		}
	})

	t.Run("concurrent triage and processing on one alert serialise", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
		start := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Millisecond)
		for i := range 20 {
			fp := fmt.Sprintf("fp-race-%d", i)
			ref := fmt.Sprintf("inc-%016x", 0x100+i)
			id := seedTriaged(t, db, fp, StateOpen, TriageDuplicate, start, nil, ref)
			exec(t, db, `INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class) VALUES ($1, NULL, 'new', 'autosre', 'system')`, id)
			ev := Event{Fingerprint: fp, Status: statusFiring, StartsAt: start.Add(time.Hour), Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}}
			var changed bool
			errs := make(chan error, 2)
			gate := make(chan struct{})
			go func() {
				<-gate
				var err error
				_, changed, err = s.Triage(ctx, Transition{Ref: ref, To: TriageClosed, Actor: human})
				errs <- err
			}()
			go func() {
				<-gate
				errs <- pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
					_, _, err := processGroup(ctx, pgState{tx: tx}, []Event{ev}, time.Now())
					return err
				})
			}()
			close(gate)
			for range 2 {
				if err := <-errs; err != nil {
					t.Fatalf("%s: %v", fp, err)
				}
			}
			if row := scalar[string](t, db, `SELECT triage_state || ':' || state FROM incidents WHERE id = $1`, id); row != TriageClosed+":"+StateResolved {
				t.Fatalf("%s: incident = %s", fp, row)
			}
			if got := scalar[time.Time](t, db, `SELECT resolved_at FROM incidents WHERE id = $1`, id); !got.Equal(ev.StartsAt) {
				t.Fatalf("%s: resolved_at = %v, want %v", fp, got, ev.StartsAt)
			}
			want := "->new:system,duplicate>closed:system"
			if changed {
				want = "->new:system,duplicate>closed:human"
			}
			if trail := scalar[string](t, db, `SELECT string_agg(coalesce(from_state, '-') || '>' || to_state || ':' || actor_class, ',' ORDER BY id) FROM incident_events WHERE incident_id = $1`, id); trail != want {
				t.Fatalf("%s: trail %s, want %s (triage changed=%v)", fp, trail, want, changed)
			}
			if got := scalar[string](t, db, `SELECT string_agg(triage_state || ':' || state, ',' ORDER BY id) FROM incidents WHERE fingerprint = $1`, fp); got != "closed:resolved,new:open" {
				t.Fatalf("%s: incidents = %s", fp, got)
			}
		}
	})
}

// runGroup folds events for one fingerprint in a committed transaction, as ProcessOnce does.
func runGroup(t *testing.T, db *pgxpool.Pool, events ...Event) map[Outcome]int {
	t.Helper()
	var counts map[Outcome]int
	err := pgx.BeginFunc(context.Background(), db, func(tx pgx.Tx) error {
		var err error
		counts, _, err = processGroup(context.Background(), pgState{tx: tx}, events, time.Now())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return counts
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
