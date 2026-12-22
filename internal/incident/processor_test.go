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
	p, err := NewProcessor(Options{DB: db, Cooldown: cooldown, Interval: time.Hour, BatchSize: batch, Metrics: m, Log: quietLog(), Now: func() time.Time { return now }})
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
	ok := []string{"savepoint", lockSQL, latestSQL, insertSQL, markSQL, "release"}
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
			return [][]any{{int64(9), StateResolved, map[string]string{}, map[string]string{}, at(-time.Hour), at(-time.Hour), at(-50 * time.Minute), 0}}, nil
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
	// The previous incident resolved 50m before t0, past the 30m cooldown, so firing opens id 10 and the resolve closes it.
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
		"no db":             {Metrics: m, Interval: time.Second},
		"no metrics":        {DB: db, Interval: time.Second},
		"zero interval":     {DB: db, Metrics: m},
		"negative cooldown": {DB: db, Metrics: m, Interval: time.Second, Cooldown: -time.Second},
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
	if !strings.Contains(latestSQL, "FOR UPDATE") || !strings.Contains(latestSQL, "ORDER BY id DESC") {
		t.Error("latestSQL must lock the newest incident row")
	}
}

// The SQL here and migrations/0003_incidents.sql must agree on columns and on the one-open index.
func TestSQLMatchesMigration(t *testing.T) {
	b, err := migrations.FS.ReadFile("0003_incidents.sql")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	if !strings.Contains(body, "CREATE UNIQUE INDEX IF NOT EXISTS incidents_one_open ON incidents (fingerprint) WHERE state = 'open'") {
		t.Fatal("migration lacks the partial unique index on open incidents")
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

func TestProcessOnceQueuesIssueOnlyWhenEnabled(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		var enq [][]any
		db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
			switch sql {
			case claimSQL:
				return [][]any{inboxRow(1, "aa", statusFiring, t0)}, nil
			case insertSQL:
				return [][]any{{int64(42)}}, nil
			case enqueueIssueSQL:
				enq = append(enq, args)
			}
			return nil, nil
		}}
		m := NewMetrics(prometheus.NewRegistry())
		p, err := NewProcessor(Options{DB: db, Cooldown: cooldown, Interval: time.Hour, Metrics: m, Log: quietLog(), Now: func() time.Time { return now }, Issues: enabled})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.ProcessOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !enabled {
			if len(enq) != 0 {
				t.Fatalf("disabled writer queued %v", enq)
			}
			continue
		}
		if len(enq) != 1 || enq[0][0] != int64(42) || enq[0][2] != true {
			t.Fatalf("enqueue args = %v", enq)
		}
		ref, _ := enq[0][1].(string)
		if !regexp.MustCompile(`^inc-[0-9a-f]{16}$`).MatchString(ref) {
			t.Fatalf("ref %q is not an opaque inc-<16 hex>", ref)
		}
	}
}

// A resolve-only incident queued an unfired row; its refire inside the cooldown must re-arm that row in the same transaction.
func TestProcessOnceReopenFiresQueuedIssue(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		var fired [][]any
		db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
			switch sql {
			case claimSQL:
				return [][]any{inboxRow(1, "aa", statusFiring, t0)}, nil
			case latestSQL:
				return [][]any{{int64(9), StateResolved, map[string]string{}, map[string]string{}, at(-time.Hour), at(-time.Hour), at(-10 * time.Minute), 0}}, nil
			case updateSQL:
				return [][]any{{}}, nil
			case fireIssueSQL:
				fired = append(fired, args)
			}
			return nil, nil
		}}
		m := NewMetrics(prometheus.NewRegistry())
		p, err := NewProcessor(Options{DB: db, Cooldown: cooldown, Interval: time.Hour, Metrics: m, Log: quietLog(), Now: func() time.Time { return now }, Issues: enabled})
		if err != nil {
			t.Fatal(err)
		}
		st, err := p.ProcessOnce(context.Background())
		if err != nil || st.Outcomes[Reopened] != 1 {
			t.Fatalf("stats=%+v err=%v", st, err)
		}
		if !enabled {
			if len(fired) != 0 {
				t.Fatalf("disabled writer touched issues: %v", fired)
			}
			continue
		}
		if !reflect.DeepEqual(fired, [][]any{{int64(9)}}) {
			t.Fatalf("fire args = %v", fired)
		}
		want := []string{"begin", claimSQL, "savepoint", lockSQL, latestSQL, updateSQL, fireIssueSQL, markSQL, "release", "commit"}
		if got := db.Log(); !reflect.DeepEqual(got, want) {
			t.Fatalf("statements:\n got %q\nwant %q", got, want)
		}
	}
	for _, want := range []string{"fired = true", "state = 'pending'", "skip_reason = NULL", "NOT fired", "state IN ('pending', 'skipped')",
		"next_attempt_at = CASE WHEN state = 'skipped' THEN now() ELSE next_attempt_at END"} {
		if !strings.Contains(fireIssueSQL, want) {
			t.Errorf("fireIssueSQL lacks %q", want)
		}
	}
}

// A refire of a leased pending row must leave the lease alone, or a second replica could claim it mid-create.
func TestFireIssueSQLKeepsPendingLease(t *testing.T) {
	for _, banned := range []string{"lease_token", "lease_until", "attempts"} {
		if strings.Contains(fireIssueSQL, banned) {
			t.Errorf("fireIssueSQL touches %s", banned)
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

func TestRefreshOpenReadsTable(t *testing.T) {
	db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
		if sql == openCountSQL {
			return [][]any{{int64(3)}}, nil
		}
		return nil, nil
	}}
	p, m := newTestProcessor(t, db, 10)
	p.RefreshOpen(context.Background())
	if got := testutil.ToFloat64(m.open); got != 3 {
		t.Fatalf("open gauge = %v, want 3", got)
	}
	if !strings.Contains(openCountSQL, "state = 'open'") {
		t.Fatal("open count must read open incidents")
	}
}

// The issue row the processor queues must match migrations/0004_issues.sql.
func TestEnqueueMatchesIssuesMigration(t *testing.T) {
	b, err := migrations.FS.ReadFile("0004_issues.sql")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, want := range []string{"incident_id      BIGINT PRIMARY KEY REFERENCES incidents (id)", "ref              TEXT NOT NULL UNIQUE", "fired            BOOLEAN NOT NULL"} {
		if !strings.Contains(body, want) {
			t.Errorf("0004 lacks %q", want)
		}
	}
	if !strings.Contains(enqueueIssueSQL, "ON CONFLICT (incident_id) DO NOTHING") {
		t.Error("enqueue must be idempotent on incident_id")
	}
}
