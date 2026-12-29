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
	"github.com/prometheus/client_golang/prometheus"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/issue"
	issueapi "github.com/IUCLabs/autosre/internal/issue/api"
	"github.com/IUCLabs/autosre/internal/issue/provider"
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

var allMigrations = []string{"0001_meta.sql", "0002_inbox.sql", "0003_incidents.sql", "0004_issues.sql", "0005_issue_requests.sql", "0006_triage.sql", "0007_will_fix_gate.sql", "0008_incident_links.sql", "0010_storm_limits.sql", "0012_oidc.sql", "0013_findings.sql", "0014_open_runs.sql", "0015_run_transcripts.sql", "0016_agent_queue.sql"}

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

	t.Run("0012 stores a delegated person's via and subject, and clears them on a direct move", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		id := seed(t, db, "fp-oidc", StateOpen, time.Now().UTC(), nil, "inc-0000000000000051")
		s := NewTriageStore(db)
		alice := auth.Actor{Name: "alice", Class: auth.ClassHuman, Approver: true, Via: "wiki", Subject: "sub-alice"}
		v, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000051", To: TriageWillFix, Actor: alice})
		if err != nil {
			t.Fatal(err)
		}
		if v.TriageVia != "wiki" || v.TriageSubject != "sub-alice" {
			t.Fatalf("returned view = %+v", v)
		}
		if got := scalar[string](t, db, `SELECT format('%s:%s:%s', triage_actor, triage_via, triage_subject) FROM incidents WHERE id = $1`, id); got != "alice:wiki:sub-alice" {
			t.Fatalf("incident = %s", got)
		}
		listed, err := s.List(ctx, Filter{Limit: 10, Now: time.Now()})
		if err != nil || len(listed) != 1 || listed[0].TriageVia != "wiki" || listed[0].TriageSubject != "sub-alice" {
			t.Fatalf("listed = %+v %v", listed, err)
		}
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000051", To: TriageFixed, Actor: auth.Actor{Name: "ben", Class: auth.ClassHuman, Approver: true}}); err != nil {
			t.Fatal(err)
		}
		if got := scalar[string](t, db, `SELECT string_agg(format('%s:%s:%s:%s', to_state, actor, coalesce(via, '-'), coalesce(subject, '-')), ',' ORDER BY id) FROM incident_events WHERE incident_id = $1 AND from_state IS NOT NULL`, id); got != "will_fix:alice:wiki:sub-alice,fixed:ben:-:-" {
			t.Fatalf("events = %s", got)
		}
		if got := scalar[string](t, db, `SELECT format('%s:%s:%s', triage_actor, coalesce(triage_via, '-'), coalesce(triage_subject, '-')) FROM incidents WHERE id = $1`, id); got != "ben:-:-" {
			t.Fatalf("incident after direct move = %s", got)
		}
		if _, err := db.Exec(ctx, `INSERT INTO incident_events (incident_id, to_state, actor, actor_class, via) VALUES ($1, 'fixed', 'x', 'human', 'wiki')`, id); err == nil {
			t.Fatal("via without subject accepted")
		}
		applyMigrations(t, db, "0012_oidc.sql")
	})

	t.Run("refire on a firing duplicate resolves and closes it and opens a new incident", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		dupID := seed(t, db, "fp-dup", StateOpen, time.Now().UTC().Add(-time.Hour), nil, "inc-0000000000000021")
		targetID := seed(t, db, "fp-dup-target", StateOpen, time.Now().UTC().Add(-time.Hour), nil, "inc-0000000000000004")
		if _, _, err := NewTriageStore(db).Triage(ctx, Transition{Ref: "inc-0000000000000021", To: TriageDuplicate, Reason: "same as inc-0000000000000004", DuplicateOf: "inc-0000000000000004", Actor: llm}); err != nil {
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
		links := `SELECT string_agg(format('%s>%s:%s', from_incident_id, to_incident_id, kind), ',' ORDER BY id) FROM incident_links WHERE retired_at IS NULL`
		newID := scalar[int64](t, db, `SELECT id FROM incidents WHERE fingerprint = 'fp-dup' AND id <> $1`, dupID)
		if got, want := scalar[string](t, db, links), fmt.Sprintf("%d>%d:duplicate_of,%d>%d:recurrence_of", dupID, targetID, newID, dupID); got != want {
			t.Fatalf("links = %s, want %s: the closed duplicate keeps its target and the new incident recurs it", got, want)
		}
	})

	t.Run("0008 backfills recurrences of closed incidents", func(t *testing.T) {
		db := srv.db(t, allMigrations[:7]...)
		start := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Millisecond)
		a := seedTriaged(t, db, "fp-bf", StateResolved, TriageClosed, start, ptr(start.Add(time.Hour)), "inc-0000000000000c01")
		b := seedTriaged(t, db, "fp-bf", StateResolved, TriageClosed, start.Add(24*time.Hour), ptr(start.Add(25*time.Hour)), "inc-0000000000000c02")
		c := seed(t, db, "fp-bf", StateOpen, start.Add(48*time.Hour), nil, "inc-0000000000000c03")
		seed(t, db, "fp-bf-other", StateOpen, start, nil, "inc-0000000000000c04")
		exec(t, db, `INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class) VALUES ($1, NULL, 'new', 'autosre', 'system')`, c)
		applyMigrations(t, db, "0008_incident_links.sql")
		q := `SELECT string_agg(format('%s>%s:%s:%s', from_incident_id, to_incident_id, kind, (event_id IS NOT NULL)::text), ',' ORDER BY from_incident_id) FROM incident_links`
		want := fmt.Sprintf("%d>%d:recurrence_of:false,%d>%d:recurrence_of:true", b, a, c, b)
		if got := scalar[string](t, db, q); got != want {
			t.Fatalf("backfill = %s, want %s", got, want)
		}
		applyMigrations(t, db, "0008_incident_links.sql")
		if got := scalar[string](t, db, q); got != want {
			t.Fatalf("rerunning 0008 changed links: %s", got)
		}
	})

	t.Run("refire after closed links the new incident recurrence_of the closed one", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Millisecond)
		prev := seedTriaged(t, db, "fp-rec", StateResolved, TriageClosed, start, ptr(start.Add(time.Hour)), "inc-0000000000000d01")
		ev := Event{Fingerprint: "fp-rec", Status: statusFiring, StartsAt: start.Add(24 * time.Hour), Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}}
		if counts := runGroup(t, db, ev); counts[Opened] != 1 {
			t.Fatalf("outcomes = %v", counts)
		}
		runGroup(t, db, ev)
		next := scalar[int64](t, db, `SELECT id FROM incidents WHERE fingerprint = 'fp-rec' AND id <> $1`, prev)
		got := scalar[string](t, db, `SELECT string_agg(format('%s>%s:%s:%s:%s', l.from_incident_id, l.to_incident_id, l.kind, l.actor_class, e.to_state), ',')
FROM incident_links l JOIN incident_events e ON e.id = l.event_id AND e.incident_id = l.from_incident_id AND e.from_state IS NULL`)
		if want := fmt.Sprintf("%d>%d:recurrence_of:system:new", next, prev); got != want {
			t.Fatalf("links = %s, want %s citing the creation event", got, want)
		}
		views, err := NewTriageStore(db).List(ctx, Filter{Limit: 10, Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if len(views) != 2 || len(views[0].Links) != 1 || len(views[1].Links) != 1 ||
			views[0].Links[0] != (Link{Kind: LinkRecurrenceOf, Direction: LinkOutbound, Ref: "inc-0000000000000d01", Actor: "autosre", ActorClass: "system", CreatedAt: views[0].Links[0].CreatedAt}) ||
			views[1].Links[0].Direction != LinkInbound || views[1].Links[0].Ref != views[0].Ref {
			t.Fatalf("listed links = %+v | %+v", views[0].Links, views[1].Links)
		}
	})

	t.Run("duplicate_of is validated, audited, listed and retired on reopen", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
		start := time.Now().UTC().Add(-time.Hour)
		x := seed(t, db, "fp-lx", StateOpen, start, nil, "inc-0000000000000e11")
		y := seed(t, db, "fp-ly", StateOpen, start, nil, "inc-0000000000000e12")
		z := seed(t, db, "fp-lz", StateOpen, start, nil, "inc-0000000000000e13")
		dup := func(from, to string) error {
			_, _, err := s.Triage(ctx, Transition{Ref: from, To: TriageDuplicate, Reason: "same", DuplicateOf: to, Actor: llm})
			return err
		}
		if err := dup("inc-0000000000000e11", "inc-0000000000000eff"); !errors.Is(err, ErrTargetNotFound) {
			t.Fatalf("unknown target: %v", err)
		}
		if err := dup("inc-0000000000000e11", "inc-0000000000000e11"); !errors.Is(err, ErrTargetSelf) {
			t.Fatalf("self: %v", err)
		}
		if err := dup("inc-0000000000000e11", "inc-0000000000000e12"); err != nil {
			t.Fatal(err)
		}
		if err := dup("inc-0000000000000e12", "inc-0000000000000e11"); !errors.Is(err, ErrTargetCycle) {
			t.Fatalf("direct cycle: %v", err)
		}
		if err := dup("inc-0000000000000e12", "inc-0000000000000e13"); err != nil {
			t.Fatal(err)
		}
		if err := dup("inc-0000000000000e13", "inc-0000000000000e11"); !errors.Is(err, ErrTargetCycle) {
			t.Fatalf("transitive cycle: %v", err)
		}
		if got := scalar[string](t, db, `SELECT triage_state FROM incidents WHERE id = $1`, z); got != TriageNew {
			t.Fatalf("refused duplicate moved the incident to %s", got)
		}
		audited := `SELECT string_agg(format('%s>%s:%s:%s', l.from_incident_id, l.to_incident_id, l.actor_class, e.to_state), ',' ORDER BY l.id)
FROM incident_links l JOIN incident_events e ON e.id = l.event_id AND e.incident_id = l.from_incident_id AND e.created_at = l.created_at
WHERE l.kind = 'duplicate_of' AND l.retired_at IS NULL`
		if got, want := scalar[string](t, db, audited), fmt.Sprintf("%d>%d:llm:duplicate,%d>%d:llm:duplicate", x, y, y, z); got != want {
			t.Fatalf("duplicate links = %s, want %s each citing its transition", got, want)
		}
		views, err := s.List(ctx, Filter{Limit: 10, Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		byRef := map[string][]Link{}
		for _, v := range views {
			byRef[v.Ref] = v.Links
		}
		if l := byRef["inc-0000000000000e12"]; len(l) != 2 || l[0].Direction != LinkInbound || l[0].Ref != "inc-0000000000000e11" || l[1].Direction != LinkOutbound || l[1].Ref != "inc-0000000000000e13" {
			t.Fatalf("middle incident links = %+v", l)
		}

		v, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000e11", To: TriageInvestigating, Actor: human})
		if err != nil || len(v.Links) != 0 {
			t.Fatalf("reopen: links=%+v err=%v", v.Links, err)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM incident_links l JOIN incident_events e ON e.id = l.retired_event_id
WHERE l.from_incident_id = $1 AND e.to_state = 'investigating' AND e.from_state = 'duplicate' AND l.retired_at = e.created_at`, x); n != 1 {
			t.Fatalf("%d retired links cite the reopen", n)
		}
		if err := dup("inc-0000000000000e13", "inc-0000000000000e11"); err != nil {
			t.Fatalf("no cycle once the reopened link is retired: %v", err)
		}
		if err := dup("inc-0000000000000e11", "inc-0000000000000e12"); !errors.Is(err, ErrTargetCycle) {
			t.Fatalf("re-duplicating into the new cycle: %v", err)
		}
	})

	t.Run("concurrent opposite duplicates never both land", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
		start := time.Now().UTC().Add(-time.Hour)
		for i := range 10 {
			a, b := fmt.Sprintf("inc-%016x", 0x200+2*i), fmt.Sprintf("inc-%016x", 0x201+2*i)
			seed(t, db, "fp-ca-"+a, StateOpen, start, nil, a)
			seed(t, db, "fp-cb-"+b, StateOpen, start, nil, b)
			errs := make(chan error, 2)
			gate := make(chan struct{})
			for _, pair := range [][2]string{{a, b}, {b, a}} {
				go func() {
					<-gate
					_, _, err := s.Triage(ctx, Transition{Ref: pair[0], To: TriageDuplicate, Reason: "same", DuplicateOf: pair[1], Actor: llm})
					errs <- err
				}()
			}
			close(gate)
			var ok, cycles int
			for range 2 {
				switch err := <-errs; {
				case err == nil:
					ok++
				case errors.Is(err, ErrTargetCycle):
					cycles++
				default:
					t.Fatalf("%s/%s: %v", a, b, err)
				}
			}
			if ok != 1 || cycles != 1 {
				t.Fatalf("%s/%s: %d landed, %d refused", a, b, ok, cycles)
			}
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM incident_links WHERE kind = 'duplicate_of'`); n != 10 {
			t.Fatalf("%d duplicate links, want 10", n)
		}
	})

	t.Run("duplicate racing a processor pass over both alerts never deadlocks", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
		p, err := NewProcessor(Options{DB: db, Interval: time.Hour, Metrics: NewMetrics(prometheus.NewRegistry()), Log: quietLog()})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
		for i := range 20 {
			fpT, fpD := fmt.Sprintf("fp-dl-t-%d", i), fmt.Sprintf("fp-dl-d-%d", i)
			if lockKey(fpT) > lockKey(fpD) {
				fpT, fpD = fpD, fpT
			}
			target, dup := fmt.Sprintf("inc-%016x", 0x300+2*i), fmt.Sprintf("inc-%016x", 0x301+2*i)
			targetID := seed(t, db, fpT, StateOpen, start, nil, target)
			dupID := seed(t, db, fpD, StateOpen, start, nil, dup)
			for _, fp := range []string{fpT, fpD} {
				exec(t, db, `INSERT INTO inbox (fingerprint, status, starts_at, labels, annotations, source, raw) VALUES ($1, 'firing', $2, '{"alertname":"X"}', '{}', 'webhook', '{}')`, fp, start)
			}
			var st Stats
			errs := make(chan error, 2)
			gate := make(chan struct{})
			go func() {
				<-gate
				var err error
				st, err = p.ProcessOnce(ctx)
				errs <- err
			}()
			go func() {
				<-gate
				_, _, err := s.Triage(ctx, Transition{Ref: dup, To: TriageDuplicate, Reason: "same", DuplicateOf: target, Actor: llm})
				errs <- err
			}()
			close(gate)
			for range 2 {
				if err := <-errs; err != nil {
					t.Fatalf("round %d: %v", i, err)
				}
			}
			if st.Claimed != 2 || st.FailedGroups != 0 {
				t.Fatalf("round %d: processor claimed %d, failed %d groups", i, st.Claimed, st.FailedGroups)
			}
			if n := scalar[int](t, db, `SELECT count(*) FROM incident_links WHERE from_incident_id = $1 AND to_incident_id = $2 AND kind = 'duplicate_of' AND retired_at IS NULL`, dupID, targetID); n != 1 {
				t.Fatalf("round %d: %d duplicate links", i, n)
			}
		}
	})

	t.Run("repeating duplicate writes the missing link of a duplicate from before links", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
		start := time.Now().UTC().Add(-time.Hour)
		old := seedTriaged(t, db, "fp-old-dup", StateOpen, TriageDuplicate, start, nil, "inc-0000000000000f01")
		exec(t, db, `INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class) VALUES ($1, NULL, 'new', 'autosre', 'system')`, old)
		moved := scalar[int64](t, db, `INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class, reason) VALUES ($1, 'new', 'duplicate', 'sam', 'human', 'same') RETURNING id`, old)
		seed(t, db, "fp-old-dup-a", StateOpen, start, nil, "inc-0000000000000f02")
		b := seed(t, db, "fp-old-dup-b", StateOpen, start, nil, "inc-0000000000000f03")
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000f02", To: TriageDuplicate, Reason: "same", DuplicateOf: "inc-0000000000000f01", Actor: llm}); err != nil {
			t.Fatal(err)
		}
		again := func(to string) (View, bool, error) {
			return s.Triage(ctx, Transition{Ref: "inc-0000000000000f01", To: TriageDuplicate, Reason: "same", DuplicateOf: to, Actor: llm})
		}
		if _, _, err := again("inc-0000000000000fff"); !errors.Is(err, ErrTargetNotFound) {
			t.Fatalf("unknown target: %v", err)
		}
		if _, _, err := again("inc-0000000000000f02"); !errors.Is(err, ErrTargetCycle) {
			t.Fatalf("cycle: %v", err)
		}
		v, changed, err := again("inc-0000000000000f03")
		if err != nil || !changed || duplicateTarget(v) != "inc-0000000000000f03" {
			t.Fatalf("changed=%v err=%v links=%+v", changed, err, v.Links)
		}
		got := scalar[string](t, db, `SELECT format('%s>%s:%s:%s', from_incident_id, to_incident_id, actor_class, event_id) FROM incident_links WHERE from_incident_id = $1 AND retired_at IS NULL`, old)
		if want := fmt.Sprintf("%d>%d:llm:%d", old, b, moved); got != want {
			t.Fatalf("link = %s, want %s citing the move to duplicate", got, want)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM incident_events WHERE incident_id = $1`, old); n != 2 {
			t.Fatalf("writing the missing link added events: %d", n)
		}
		if _, changed, err := again("inc-0000000000000f03"); err != nil || changed {
			t.Fatalf("repeat: changed=%v err=%v", changed, err)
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

// submitIssue queues one API issue for incidentRef the way POST /api/v1/issues does.
func submitIssue(t *testing.T, db *pgxpool.Pool, n int, incidentRef string) issueapi.Status {
	t.Helper()
	st, out, err := issueapi.NewPGStore(db).Submit(context.Background(), issueapi.Submission{
		Key: fmt.Sprintf("key-%d", n), Hash: "h", Ref: fmt.Sprintf("iss-%016x", n), Target: provider.Target{Provider: "github", Path: "IUCLabs/autosre"},
		Title: "bug: t", Body: "b", IncidentRef: incidentRef,
	})
	if err != nil || out != issueapi.Accepted {
		t.Fatalf("submit %d: out=%v err=%v", n, out, err)
	}
	return st
}

// claimable is how many rows the writer would claim now.
func claimable(t *testing.T, db *pgxpool.Pool) int {
	t.Helper()
	jobs, err := issue.NewPGStore(db).Claim(context.Background(), 100, time.Minute, fmt.Sprintf("tok-%d", time.Now().UnixNano()), nil)
	if err != nil {
		t.Fatal(err)
	}
	return len(jobs)
}

func issueStates(t *testing.T, db *pgxpool.Pool, incidentID int64) string {
	t.Helper()
	return scalar[string](t, db, `SELECT coalesce(string_agg(state, ',' ORDER BY id), '') FROM issues WHERE incident_id = $1`, incidentID)
}

func TestIntegrationWillFixGate(t *testing.T) {
	srv := newPGServer(t)
	ctx := context.Background()
	approver := auth.Actor{Name: "sam", Class: auth.ClassHuman, Approver: true}
	llm := auth.Actor{Name: "investigator", Class: auth.ClassLLM}
	start := time.Now().UTC().Add(-time.Hour)

	t.Run("will_fix releases held issues in its transaction and later issues queue directly", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
		id := seed(t, db, "fp-gate", StateOpen, start, nil, "inc-0000000000000a01")
		for n := range 2 {
			if st := submitIssue(t, db, n+1, "inc-0000000000000a01"); st.State != issueapi.StateHeld {
				t.Fatalf("issue %d for a new incident: %+v", n+1, st)
			}
		}
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000a01", To: TriageInvestigating, Actor: llm}); err != nil {
			t.Fatal(err)
		}
		if got := issueStates(t, db, id); got != "held,held" || claimable(t, db) != 0 {
			t.Fatalf("before will_fix: states %s", got)
		}
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000a01", To: TriageWillFix, Expect: TriageNew, Actor: approver}); !errors.Is(err, ErrStale) {
			t.Fatalf("stale will_fix: %v", err)
		}
		if got := issueStates(t, db, id); got != "held,held" {
			t.Fatalf("refused will_fix released issues: %s", got)
		}
		v, changed, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000a01", To: TriageWillFix, Actor: approver})
		if err != nil || !changed || v.IssuesReleased != 2 {
			t.Fatalf("will_fix: changed=%v released=%d err=%v", changed, v.IssuesReleased, err)
		}
		ev := scalar[int64](t, db, `SELECT id FROM incident_events WHERE incident_id = $1 AND to_state = 'will_fix'`, id)
		if n := scalar[int](t, db, `SELECT count(*) FROM issues WHERE incident_id = $1 AND state = 'pending' AND triage_event_id = $2`, id, ev); n != 2 {
			t.Fatalf("%d issues released citing the will_fix event", n)
		}
		if st := submitIssue(t, db, 3, "inc-0000000000000a01"); st.State != issueapi.StatePending {
			t.Fatalf("issue for a will_fix incident: %+v", st)
		}
		if n := claimable(t, db); n != 3 {
			t.Fatalf("writer can claim %d issues, want 3", n)
		}
		if v, changed, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000a01", To: TriageWillFix, Actor: approver}); err != nil || changed || v.IssuesReleased != 0 {
			t.Fatalf("repeat will_fix: changed=%v released=%d err=%v", changed, v.IssuesReleased, err)
		}
	})

	t.Run("wont_fix and duplicate cancel held issues for good", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
		wf := seed(t, db, "fp-wf-gate", StateOpen, start, nil, "inc-0000000000000b01")
		dup := seed(t, db, "fp-dup-gate", StateOpen, start, nil, "inc-0000000000000b02")
		other := seed(t, db, "fp-other-gate", StateOpen, start, nil, "inc-0000000000000b03")
		submitIssue(t, db, 1, "inc-0000000000000b01")
		submitIssue(t, db, 2, "inc-0000000000000b01")
		submitIssue(t, db, 3, "inc-0000000000000b02")
		submitIssue(t, db, 4, "inc-0000000000000b03")
		v, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000b01", To: TriageWontFix, Reason: "noise", Actor: approver})
		if err != nil || v.IssuesCancelled != 2 {
			t.Fatalf("wont_fix: cancelled=%d err=%v", v.IssuesCancelled, err)
		}
		if v, _, err = s.Triage(ctx, Transition{Ref: "inc-0000000000000b02", To: TriageDuplicate, Reason: "same cause", DuplicateOf: "inc-0000000000000b03", Actor: llm}); err != nil || v.IssuesCancelled != 1 {
			t.Fatalf("duplicate: cancelled=%d err=%v", v.IssuesCancelled, err)
		}
		if got := issueStates(t, db, wf) + "|" + issueStates(t, db, dup) + "|" + issueStates(t, db, other); got != "cancelled,cancelled|cancelled|held" {
			t.Fatalf("states = %s", got)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM issues s JOIN incident_events e ON e.id = s.triage_event_id WHERE s.state = 'cancelled' AND e.to_state IN ('wont_fix', 'duplicate') AND e.incident_id = s.incident_id`); n != 3 {
			t.Fatalf("%d cancelled issues cite their cancelling event", n)
		}
		if claimable(t, db) != 0 {
			t.Fatal("writer claimed a held or cancelled issue")
		}
		if st := submitIssue(t, db, 5, "inc-0000000000000b01"); st.State != issueapi.StateHeld {
			t.Fatalf("issue for a wont_fix incident: %+v", st)
		}
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000b01", To: TriageInvestigating, Actor: approver}); err != nil {
			t.Fatal(err)
		}
		if v, _, err = s.Triage(ctx, Transition{Ref: "inc-0000000000000b01", To: TriageWillFix, Actor: approver}); err != nil || v.IssuesReleased != 1 {
			t.Fatalf("will_fix after reopen: released=%d err=%v", v.IssuesReleased, err)
		}
		if got := issueStates(t, db, wf); got != "cancelled,cancelled,pending" {
			t.Fatalf("cancelled issues revived: %s", got)
		}
	})

	t.Run("leaving will_fix holds new issues and leaves released ones queued", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
		id := seed(t, db, "fp-leave", StateOpen, start, nil, "inc-0000000000000c01")
		submitIssue(t, db, 1, "inc-0000000000000c01")
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000c01", To: TriageWillFix, Actor: approver}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Triage(ctx, Transition{Ref: "inc-0000000000000c01", To: TriageFixed, Actor: auth.System}); err != nil {
			t.Fatal(err)
		}
		if st := submitIssue(t, db, 2, "inc-0000000000000c01"); st.State != issueapi.StateHeld {
			t.Fatalf("issue after will_fix was left: %+v", st)
		}
		if got := issueStates(t, db, id); got != "pending,held" {
			t.Fatalf("states = %s", got)
		}
	})

	t.Run("submits racing will_fix are never left held", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		s := NewTriageStore(db)
		for i := range 20 {
			ref := fmt.Sprintf("inc-%016x", 0xd00+i)
			id := seed(t, db, fmt.Sprintf("fp-gate-race-%d", i), StateOpen, start, nil, ref)
			errs := make(chan error, 2)
			gate := make(chan struct{})
			go func() {
				<-gate
				_, _, err := s.Triage(ctx, Transition{Ref: ref, To: TriageWillFix, Actor: approver})
				errs <- err
			}()
			go func() {
				<-gate
				_, _, err := issueapi.NewPGStore(db).Submit(ctx, issueapi.Submission{
					Key: fmt.Sprintf("race-%d", i), Hash: "h", Ref: fmt.Sprintf("iss-%016x", 0xd00+i), Target: provider.Target{Provider: "github", Path: "IUCLabs/autosre"},
					Title: "bug: t", Body: "b", IncidentRef: ref,
				})
				errs <- err
			}()
			close(gate)
			for range 2 {
				if err := <-errs; err != nil {
					t.Fatalf("%s: %v", ref, err)
				}
			}
			if got := issueStates(t, db, id); got != "pending" {
				t.Fatalf("%s: issue left %s after will_fix", ref, got)
			}
		}
	})

	t.Run("0007 links API issues and holds unsent ones for undecided incidents", func(t *testing.T) {
		db := srv.db(t, allMigrations[:6]...)
		undecided := seed(t, db, "fp-mig-a", StateOpen, start, nil, "inc-0000000000000e01")
		accepted := seedTriaged(t, db, "fp-mig-b", StateOpen, TriageWillFix, start, nil, "inc-0000000000000e02")
		add := func(n int, state, incidentRef string) {
			var ext any
			if state == "created" {
				ext = "1"
			}
			id := scalar[int64](t, db, `INSERT INTO issues (ref, provider, target, state, external_id, lease_token, lease_until) VALUES ($1, 'github', 'IUCLabs/autosre', $2, $3, 'tok', now() + interval '1 minute') RETURNING id`,
				fmt.Sprintf("iss-%016x", n), state, ext)
			exec(t, db, `INSERT INTO issue_requests (idempotency_key, request_hash, issue_id, title, body, incident_ref) VALUES ($1, 'h', $2, 't', 'b', $3)`,
				fmt.Sprintf("mig-%d", n), id, nullString(incidentRef))
		}
		add(1, "pending", "inc-0000000000000e01")
		add(2, "created", "inc-0000000000000e01")
		add(3, "pending", "inc-0000000000000e02")
		add(4, "pending", "")
		applyMigrations(t, db, "0007_will_fix_gate.sql")
		if got := issueStates(t, db, undecided) + "|" + issueStates(t, db, accepted); got != "held,created|pending" {
			t.Fatalf("after 0007: %s", got)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM issues WHERE state = 'held' AND lease_token IS NULL AND lease_until IS NULL`); n != 1 {
			t.Fatal("held issue kept its lease")
		}
		if got := scalar[string](t, db, `SELECT state || ':' || (incident_id IS NULL)::text FROM issues WHERE ref = 'iss-0000000000000004'`); got != "pending:true" {
			t.Fatalf("standalone issue after 0007: %s", got)
		}
		exec(t, db, `UPDATE incidents SET triage_state = 'investigating' WHERE id = $1`, accepted)
		applyMigrations(t, db, "0007_will_fix_gate.sql")
		if got := issueStates(t, db, undecided) + "|" + issueStates(t, db, accepted); got != "held,created|pending" {
			t.Fatalf("rerunning 0007 changed issues: %s", got)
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
