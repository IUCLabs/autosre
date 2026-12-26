package incident

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

const inboxInsertSQL = `INSERT INTO inbox (fingerprint, status, starts_at, labels, annotations, source, raw)
VALUES ($1, 'firing', $2, jsonb_build_object('alertname', $3::text), '{}', 'webhook', '{}')`

func stormProcessor(t *testing.T, db *pgxpool.Pool, clock *time.Time) (*Processor, *Metrics) {
	t.Helper()
	m := NewMetrics(prometheus.NewRegistry())
	limits := StormLimits{Window: 10 * time.Minute, RuleLimit: 5, GlobalLimit: 20}
	p, err := NewProcessor(Options{DB: db, Interval: time.Hour, Metrics: m, Log: quietLog(), Now: func() time.Time { return *clock }, Storm: &limits})
	if err != nil {
		t.Fatal(err)
	}
	return p, m
}

func TestIntegrationStormLimits(t *testing.T) {
	srv := newPGServer(t)
	ctx := context.Background()

	t.Run("fifty alerts give bounded incidents, one notice and no lost row", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Truncate(time.Second)
		for i := range 50 {
			exec(t, db, inboxInsertSQL, fmt.Sprintf("fp%02d", i), start, fmt.Sprintf("R%d", i%25))
		}
		clock := start.Add(time.Minute)
		p, m := stormProcessor(t, db, &clock)
		// Windows and holds both run on the processor's clock, so moving it on is enough.
		advance := func() { clock = clock.Add(11 * time.Minute) }

		var perPass []int
		for range 4 {
			st, err := p.ProcessOnce(ctx)
			if err != nil {
				t.Fatal(err)
			}
			perPass = append(perPass, st.Outcomes[Opened])
			pending := scalar[int](t, db, `SELECT count(*) FROM inbox WHERE processed_at IS NULL`)
			if n := scalar[int](t, db, `SELECT count(*) FROM incidents`); n+pending != 50 {
				t.Fatalf("incidents %d + pending %d != 50", n, pending)
			}
			// Held rows are not claimed again until their hold ends.
			if again, err := p.ProcessOnce(ctx); err != nil || again.Claimed != 0 {
				t.Fatalf("held rows reclaimed: %+v %v", again, err)
			}
			advance()
		}
		if fmt.Sprint(perPass) != "[20 20 10 0]" {
			t.Fatalf("incidents per window = %v", perPass)
		}
		if got := scalar[string](t, db, `SELECT string_agg(scope || ':' || notice || ':' || trips, ',') FROM storms`); got != "global:true:2" {
			t.Fatalf("storms = %s", got)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM inbox WHERE storm_id IS NOT NULL AND processed_at IS NOT NULL AND incident_id IS NOT NULL`); n != 30 {
			t.Fatalf("rows recorded against the storm = %d, want 30", n)
		}
		if testutil.ToFloat64(m.storm.notices) != 1 || testutil.ToFloat64(m.storm.trips.WithLabelValues(ScopeGlobal)) != 2 || testutil.ToFloat64(m.storm.deferred) != 40 {
			t.Fatalf("metrics: notices %v trips %v deferred %v", testutil.ToFloat64(m.storm.notices), testutil.ToFloat64(m.storm.trips.WithLabelValues(ScopeGlobal)), testutil.ToFloat64(m.storm.deferred))
		}
		// The next admission after a calm window ends the storm.
		exec(t, db, inboxInsertSQL, "late", start, "R0")
		advance()
		if _, err := p.ProcessOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM storms WHERE ended_at IS NULL`); n != 0 {
			t.Fatal("storm not ended")
		}
	})

	t.Run("per-rule limit holds one rule only", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Truncate(time.Second)
		for i := range 8 {
			exec(t, db, inboxInsertSQL, fmt.Sprintf("a%d", i), start, "A")
		}
		exec(t, db, inboxInsertSQL, "b0", start, "B")
		clock := start.Add(time.Minute)
		p, m := stormProcessor(t, db, &clock)
		st, err := p.ProcessOnce(ctx)
		if err != nil || st.Outcomes[Opened] != 6 || st.Deferred != 3 {
			t.Fatalf("stats = %+v %v", st, err)
		}
		if got := scalar[string](t, db, `SELECT scope || ':' || rule || ':' || notice FROM storms`); got != "rule:A:true" {
			t.Fatalf("storm = %s", got)
		}
		p.refreshStorms(ctx)
		if testutil.ToFloat64(m.storm.holding.WithLabelValues(ScopeRule)) != 1 || testutil.ToFloat64(m.storm.held) != 3 {
			t.Fatal("storm gauges not read from the tables")
		}
	})

	t.Run("two replicas racing over fifty alerts stay within the limit with one notice", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Truncate(time.Second)
		for i := range 50 {
			exec(t, db, inboxInsertSQL, fmt.Sprintf("fp%02d", i), start, fmt.Sprintf("R%d", i%25))
		}
		clock := start.Add(time.Minute)
		var replicas []*Processor
		for range 2 {
			p, _ := stormProcessor(t, db, &clock)
			p.batch = 25
			replicas = append(replicas, p)
		}
		check := func() {
			t.Helper()
			incidents := scalar[int](t, db, `SELECT count(*) FROM incidents`)
			pending := scalar[int](t, db, `SELECT count(*) FROM inbox WHERE processed_at IS NULL`)
			if incidents > 20 || incidents+pending != 50 {
				t.Fatalf("incidents %d (limit 20) + pending %d != 50", incidents, pending)
			}
		}
		var wg sync.WaitGroup
		errs := make([]error, len(replicas))
		for i, p := range replicas {
			wg.Go(func() { _, errs[i] = p.ProcessOnce(ctx) })
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		check()
		// Rows left by a busy storm lock are taken by the next passes, still inside the window.
		for range 2 {
			for _, p := range replicas {
				if _, err := p.ProcessOnce(ctx); err != nil {
					t.Fatal(err)
				}
			}
		}
		check()
		if n := scalar[int](t, db, `SELECT count(*) FROM storms WHERE notice`); n != 1 {
			t.Fatalf("notice storms = %d, want 1", n)
		}
	})

	t.Run("busy storm lock leaves the fingerprint pending without error", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Truncate(time.Second)
		exec(t, db, inboxInsertSQL, "aa", start, "A")
		clock := start.Add(time.Minute)
		p, _ := stormProcessor(t, db, &clock)

		other, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := (pgStorms{tx: other}).tryLock(ctx); err != nil || !ok {
			t.Fatalf("lock: %v %v", ok, err)
		}
		st, err := p.ProcessOnce(ctx)
		if err != nil || st.Contended != 1 || st.FailedGroups != 0 {
			t.Fatalf("stats = %+v %v", st, err)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM inbox WHERE processed_at IS NULL AND deferred_until IS NULL`); n != 1 {
			t.Fatal("row not left pending")
		}
		if err := other.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if st, err := p.ProcessOnce(ctx); err != nil || st.Outcomes[Opened] != 1 {
			t.Fatalf("after release: %+v %v", st, err)
		}
	})

	t.Run("lapsed holds are claimed before lower-id ready rows within the batch", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		start := time.Now().UTC().Truncate(time.Second)
		clock := start.Add(time.Minute)
		for i := range 4 {
			exec(t, db, inboxInsertSQL, fmt.Sprintf("r%d", i), start, fmt.Sprintf("R%d", i))
		}
		// l0 lapsed most recently and l3 earliest, so the lapsed arm orders by deferred_until, not id.
		for i := range 4 {
			fp := fmt.Sprintf("l%d", i)
			exec(t, db, inboxInsertSQL, fp, start, "L"+fp)
			exec(t, db, `UPDATE inbox SET deferred_until = $2 WHERE fingerprint = $1`, fp, clock.Add(-time.Duration(i+1)*time.Minute))
		}
		exec(t, db, inboxInsertSQL, "held", start, "H")
		exec(t, db, `UPDATE inbox SET deferred_until = $2 WHERE fingerprint = $1`, "held", clock.Add(time.Hour))
		if !scalar[bool](t, db, `SELECT max(id) FILTER (WHERE fingerprint LIKE 'r%') < min(id) FILTER (WHERE fingerprint LIKE 'l%') FROM inbox`) {
			t.Fatal("ready rows must have the lower ids")
		}
		// Nine distinct rules and at most eight admissions stay under both limits, so no storm holds anything here.
		p, _ := stormProcessor(t, db, &clock)
		p.batch = 3
		processed := func() string {
			return scalar[string](t, db, `SELECT coalesce(string_agg(fingerprint, ',' ORDER BY fingerprint), '') FROM inbox WHERE processed_at IS NOT NULL`)
		}
		for i, want := range []struct {
			claimed   int
			processed string
		}{
			{3, "l1,l2,l3"},
			{3, "l0,l1,l2,l3,r0,r1"},
			{2, "l0,l1,l2,l3,r0,r1,r2,r3"},
			{0, "l0,l1,l2,l3,r0,r1,r2,r3"},
		} {
			st, err := p.ProcessOnce(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if st.Claimed != want.claimed || st.Outcomes[Opened] != want.claimed || st.Deferred != 0 {
				t.Fatalf("pass %d: stats %+v, want %d claimed and opened", i, st, want.claimed)
			}
			if got := processed(); got != want.processed {
				t.Fatalf("pass %d: processed %s, want %s", i, got, want.processed)
			}
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM storms`); n != 0 {
			t.Fatalf("storms = %d, want none", n)
		}
	})

	t.Run("0010 is idempotent", func(t *testing.T) {
		db := srv.db(t, allMigrations...)
		applyMigrations(t, db, "0010_storm_limits.sql")
	})
}
