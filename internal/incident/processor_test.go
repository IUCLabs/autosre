package incident

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/pgfake"
	"github.com/IUCLabs/autosre/migrations"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newTestProcessor(t *testing.T, db Beginner, batch int) (*Processor, *Metrics) {
	t.Helper()
	m := NewMetrics(prometheus.NewRegistry())
	p, err := NewProcessor(Options{DB: db, Interval: time.Hour, BatchSize: batch, Metrics: m, Log: quietLog(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return p, m
}

func inboxRow(id int64, fp, status string, start time.Time) []any {
	return []any{id, fp, status, start, nil, map[string]string{"alertname": "X"}, map[string]string{}}
}

// One fingerprint's insert fails: its savepoint is rolled back and its row left pending while the others commit.
func TestProcessOnceIsolatesFailingFingerprint(t *testing.T) {
	var nextID int64
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		switch sql {
		case claimSQL:
			if args[0] != 10 {
				return nil, errors.New("claim limit not passed")
			}
			return [][]any{inboxRow(1, "bb", statusFiring, t0), inboxRow(2, "aa", statusFiring, t0), inboxRow(3, "cc", statusFiring, t0)}, nil
		case insertSQL:
			if args[0] == "bb" {
				return nil, errors.New("insert failed")
			}
			nextID++
			return [][]any{{nextID}}, nil
		}
		return nil, nil
	}}
	p, m := newTestProcessor(t, db, 10)

	st, err := p.ProcessOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Claimed != 3 || st.FailedGroups != 1 || st.Outcomes[Opened] != 2 {
		t.Fatalf("stats = %+v", st)
	}
	ok := []string{"savepoint", lockSQL, latestSQL, insertSQL, createdEventSQL, markSQL, "release"}
	want := []string{"begin", claimSQL}
	for _, g := range groupByFingerprint([]Event{{Fingerprint: "aa"}, {Fingerprint: "bb"}, {Fingerprint: "cc"}}) {
		if g[0].Fingerprint == "bb" {
			want = append(want, "savepoint", lockSQL, latestSQL, insertSQL, "rollback to savepoint")
			continue
		}
		want = append(want, ok...)
	}
	want = append(want, "commit")
	if got := db.Log(); !reflect.DeepEqual(got, want) {
		t.Fatalf("statements:\n got %q\nwant %q", got, want)
	}
	if testutil.ToFloat64(m.opened) != 2 || testutil.ToFloat64(m.errors.WithLabelValues(stageFingerprint)) != 1 || testutil.ToFloat64(m.errors.WithLabelValues(stageBatch)) != 0 {
		t.Fatal("metrics not recorded")
	}
	if testutil.ToFloat64(m.processed.WithLabelValues("opened")) != 2 {
		t.Fatal("processed rows not counted by outcome")
	}
}

func TestProcessOnceLocksBeforeReadingAndLinksRows(t *testing.T) {
	var lockArgs, markArgs [][]any
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		switch sql {
		case claimSQL:
			end := at(5 * time.Minute)
			return [][]any{
				{int64(5), "aa", statusResolved, t0, end, map[string]string{}, map[string]string{}},
				inboxRow(4, "aa", statusFiring, t0),
			}, nil
		case lockSQL:
			lockArgs = append(lockArgs, args)
		case latestSQL:
			return [][]any{{int64(9), StateResolved, map[string]string{}, map[string]string{}, at(-time.Hour), at(-time.Hour), at(-50 * time.Minute), 0, TriageClosed, 0}}, nil
		case insertSQL:
			return [][]any{{int64(10)}}, nil
		case updateSQL:
			return [][]any{{}}, nil
		case markSQL:
			markArgs = append(markArgs, args)
		}
		return nil, nil
	}}
	p, m := newTestProcessor(t, db, 10)
	st, err := p.ProcessOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(lockArgs) != 1 || lockArgs[0][0] != lockClass || lockArgs[0][1] != lockKey("aa") {
		t.Fatalf("lock args = %v", lockArgs)
	}
	// The previous incident is closed, so firing opens id 10 and the resolve resolves it.
	if st.Outcomes[Opened] != 1 || st.Outcomes[Resolved] != 1 {
		t.Fatalf("outcomes = %v", st.Outcomes)
	}
	if !reflect.DeepEqual(markArgs, [][]any{{int64(4), int64(10)}, {int64(5), int64(10)}}) {
		t.Fatalf("mark args = %v", markArgs)
	}
	if testutil.ToFloat64(m.resolved) != 1 {
		t.Fatal("resolved not counted")
	}
}

func TestProcessOnceBatchFailureCommitsNothing(t *testing.T) {
	db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
		if sql == claimSQL {
			return nil, errors.New("connection reset by host db.internal")
		}
		return nil, nil
	}}
	p, m := newTestProcessor(t, db, 10)
	if _, err := p.ProcessOnce(context.Background()); err == nil {
		t.Fatal("want error")
	}
	if got := db.Log(); !reflect.DeepEqual(got, []string{"begin", claimSQL, "rollback"}) {
		t.Fatalf("log = %q", got)
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(stageBatch)) != 1 {
		t.Fatal("batch error not counted")
	}
}

func TestProcessOnceCancelledIsNotAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	db := &pgfake.DB{BeginErr: context.Canceled}
	p, m := newTestProcessor(t, db, 10)
	if _, err := p.ProcessOnce(ctx); err == nil {
		t.Fatal("want error")
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(stageBatch)) != 0 {
		t.Fatal("shutdown counted as a processing error")
	}
}

func TestRunDrainsFullBatches(t *testing.T) {
	var claims atomic.Int32
	db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
		switch sql {
		case claimSQL:
			if claims.Add(1) <= 2 {
				return [][]any{inboxRow(1, "aa", statusFiring, t0), inboxRow(2, "bb", statusFiring, t0)}, nil
			}
		case insertSQL:
			return [][]any{{int64(1)}}, nil
		}
		return nil, nil
	}}
	p, _ := newTestProcessor(t, db, 2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for claims.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if got := claims.Load(); got != 3 {
		t.Fatalf("claims = %d, want 3 (two full batches drained, then a short one before waiting the hour-long interval)", got)
	}
}

func TestNewProcessorValidates(t *testing.T) {
	m := NewMetrics(prometheus.NewRegistry())
	db := &pgfake.DB{}
	for name, o := range map[string]Options{
		"no db":         {Metrics: m, Interval: time.Second},
		"no metrics":    {DB: db, Interval: time.Second},
		"zero interval": {DB: db, Metrics: m},
	} {
		if _, err := NewProcessor(o); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	p, err := NewProcessor(Options{DB: db, Metrics: m, Interval: time.Second})
	if err != nil || p.batch != DefaultBatchSize {
		t.Fatalf("defaults not applied: %v %+v", err, p)
	}
}

func TestClaimSkipsLockedUnprocessedRows(t *testing.T) {
	for _, want := range []string{"processed_at IS NULL", "ORDER BY id", "LIMIT $1", "FOR UPDATE SKIP LOCKED"} {
		if !strings.Contains(claimSQL, want) {
			t.Errorf("claimSQL lacks %q", want)
		}
	}
	if !strings.Contains(latestSQL, "FOR NO KEY UPDATE") || !strings.Contains(latestSQL, "ORDER BY triage_state = 'closed', id DESC") {
		t.Error("latestSQL must lock the open incident row, else the newest")
	}
}

// The SQL here and the migrations must agree on columns and on the one-open index.
func TestSQLMatchesMigration(t *testing.T) {
	b, err := migrations.FS.ReadFile("0003_incidents.sql")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	triage, err := migrations.FS.ReadFile("0006_triage.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(triage), "CREATE UNIQUE INDEX IF NOT EXISTS incidents_one_active ON incidents (fingerprint) WHERE triage_state <> 'closed'") ||
		!strings.Contains(string(triage), "DROP INDEX IF EXISTS incidents_one_open") {
		t.Fatal("migration lacks the partial unique index on not-closed incidents")
	}
	for _, col := range []string{"triage_state", "triage_reason", "triage_actor", "triage_actor_class", "triage_at", "wont_fix_refires"} {
		if !strings.Contains(string(triage), "ADD COLUMN IF NOT EXISTS "+col+" ") {
			t.Errorf("incidents lacks column %s", col)
		}
	}
	for _, col := range []string{"incident_id", "from_state", "to_state", "actor", "actor_class", "reason", "created_at"} {
		if !strings.Contains(string(triage), "\n    "+col+" ") {
			t.Errorf("incident_events lacks column %s", col)
		}
	}
	for _, col := range []string{"fingerprint", "state", "labels", "annotations", "first_starts_at", "episode_starts_at", "resolved_at", "reopen_count", "updated_at"} {
		if !strings.Contains(body, "\n    "+col+" ") {
			t.Errorf("incidents lacks column %s", col)
		}
	}
	for _, col := range []string{"processed_at", "incident_id"} {
		if !strings.Contains(body, "ADD COLUMN IF NOT EXISTS "+col+" ") {
			t.Errorf("inbox lacks column %s", col)
		}
	}
	if !strings.Contains(body, "WHERE processed_at IS NULL") {
		t.Error("claim has no partial index on unprocessed rows")
	}
}

// Two versions disagreeing on the key during a rolling deploy could both open an incident for one fingerprint.
func TestLockKeyIsPinned(t *testing.T) {
	if got := lockKey("3f6c2a1b9e8d7c60"); got != -399085053 {
		t.Fatalf("lockKey = %d, want the pinned FNV-32a value", got)
	}
	if lockKey("aa") == lockKey("ab") {
		t.Fatal("lock keys must spread fingerprints")
	}
}

func TestInsertGivesIncidentOpaqueRef(t *testing.T) {
	var ins []any
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		switch sql {
		case claimSQL:
			return [][]any{inboxRow(1, "aa", statusFiring, t0)}, nil
		case insertSQL:
			ins = args
			return [][]any{{int64(42)}}, nil
		}
		return nil, nil
	}}
	p, _ := newTestProcessor(t, db, 10)
	if _, err := p.ProcessOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(ins) != 10 {
		t.Fatalf("insert args = %v", ins)
	}
	if ins[9] != now.UTC() {
		t.Fatalf("admitted_at = %v; want the processor's now, the clock storm windows count on", ins[9])
	}
	if ref, _ := ins[8].(string); !regexp.MustCompile(`^inc-[0-9a-f]{16}$`).MatchString(ref) {
		t.Fatalf("ref %q is not an opaque inc-<16 hex>", ref)
	}
	for _, banned := range []string{"issues", "fired"} {
		for _, sql := range db.Log() {
			if strings.Contains(sql, banned) {
				t.Fatalf("processor touched %s: %q", banned, sql)
			}
		}
	}
}

func TestNewRefIsRandom(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		r, err := NewRef()
		if err != nil {
			t.Fatal(err)
		}
		if seen[r] {
			t.Fatalf("duplicate ref %q", r)
		}
		seen[r] = true
	}
}

func TestRefreshCountsReadsTable(t *testing.T) {
	rows := [][]any{{TriageNew, int64(3), int64(2)}, {TriageWontFix, int64(4), int64(1)}, {TriageClosed, int64(9), int64(1)}}
	db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
		if sql == countSQL {
			return rows, nil
		}
		return nil, nil
	}}
	p, m := newTestProcessor(t, db, 10)
	m.active.WithLabelValues(TriageInvestigating).Set(5)
	p.RefreshCounts(context.Background())
	if got := testutil.ToFloat64(m.firing); got != 4 {
		t.Fatalf("firing gauge = %v, want 4", got)
	}
	want := map[string]float64{TriageNew: 3, TriageWontFix: 4, TriageInvestigating: 0}
	for s, n := range want {
		if got := testutil.ToFloat64(m.active.WithLabelValues(s)); got != n {
			t.Fatalf("active{%s} = %v, want %v", s, got, n)
		}
	}
	if n := testutil.CollectAndCount(m.active); n != len(TriageStates)-1 {
		t.Fatalf("active has %d series, want every state but closed", n)
	}
	if !strings.Contains(countSQL, "FILTER (WHERE state = 'open')") {
		t.Fatal("firing must count incidents whose alert is open")
	}
}

// Refires on a wont_fix incident are counted per outcome but are not reopens.
func TestMetricsWontFixRefiresAreNotReopens(t *testing.T) {
	m := NewMetrics(prometheus.NewRegistry())
	m.record(map[Outcome]int{Reopened: 1, ReopenedResolved: 1, RefiredWontFix: 2, RefiredWontFixResolved: 3}, 0)
	if got := testutil.ToFloat64(m.reopened); got != 2 {
		t.Fatalf("reopened = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.resolved); got != 4 {
		t.Fatalf("resolved = %v, want 4", got)
	}
	m.record(map[Outcome]int{}, 2)
	if got := testutil.ToFloat64(m.resolved); got != 6 {
		t.Fatalf("resolved = %v after two closed firing incidents resolved, want 6", got)
	}
	if testutil.ToFloat64(m.processed.WithLabelValues("refired_wont_fix")) != 2 || testutil.ToFloat64(m.processed.WithLabelValues("refired_wont_fix_resolved")) != 3 {
		t.Fatal("wont_fix refires not counted by outcome")
	}
}
