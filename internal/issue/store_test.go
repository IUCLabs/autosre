package issue

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/pgfake"
	"github.com/IUCLabs/autosre/migrations"
)

func TestPGStoreClaimScansJobs(t *testing.T) {
	first := newClock().Now()
	var claimArgs []any
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		if sql == claimSQL {
			claimArgs = args
			return [][]any{
				{int64(7), "iss-0123456789abcdef", 2, first, "github", "IUCLabs/vmalerts", "feat: x", "body", []string{"enhancement"}},
				{int64(8), "iss-fedcba9876543210", 1, first, "wiki", "sre/x", "bug: y", "body", []string{}},
			}, nil
		}
		return nil, nil
	}}
	jobs, err := NewPGStore(db).Claim(context.Background(), 5, leaseDuration, "tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(claimArgs, []any{5, "tok", leaseDuration.Seconds(), []string{}}) {
		t.Fatalf("claim args = %v", claimArgs)
	}
	if len(jobs) != 2 || jobs[0].Target != (provider.Target{Provider: "github", Path: "IUCLabs/vmalerts"}) || jobs[1].Target.Provider != "wiki" || jobs[0].Labels[0] != "enhancement" || jobs[0].Attempts != 2 {
		t.Fatalf("jobs = %+v", jobs)
	}
	if got := db.Log(); !reflect.DeepEqual(got, []string{"begin", claimSQL, "commit"}) {
		t.Fatalf("log = %q", got)
	}
}

func TestPGStoreFencedWrites(t *testing.T) {
	affected := 1
	var seen [][]any
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		seen = append(seen, args)
		if sql == pendingSQL {
			return [][]any{{int64(4)}}, nil
		}
		return make([][]any, affected), nil
	}}
	s := NewPGStore(db)
	ctx := context.Background()
	if ok, err := s.Created(ctx, 7, "tok", "12"); !ok || err != nil {
		t.Fatalf("created ok=%v err=%v", ok, err)
	}
	if err := s.Failed(ctx, 7, "tok", "create", 90e9, true); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(seen[1], []any{int64(7), "tok", "create", 90.0, true}) {
		t.Fatalf("failed args = %v", seen[1])
	}
	if err := s.Failed(ctx, 7, "tok", "provider", 30e9, false); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(seen[2], []any{int64(7), "tok", "provider", 30.0, false}) {
		t.Fatalf("failed args without refund = %v", seen[2])
	}
	if ok, err := s.Abandon(ctx, 7, "tok", "create"); !ok || err != nil {
		t.Fatalf("abandon ok=%v err=%v", ok, err)
	}
	if n, err := s.Pending(ctx); n != 4 || err != nil {
		t.Fatalf("pending = %d %v", n, err)
	}
	affected = 0
	if ok, _ := s.Created(ctx, 7, "stale", "12"); ok {
		t.Fatal("a write with a lost lease reported success")
	}
}

func TestPGStoreFailedRefund(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		gotSQL, gotArgs = sql, args
		return make([][]any, 1), nil
	}}
	if err := NewPGStore(db).Failed(context.Background(), 9, "tok", "search", 2*time.Minute, true); err != nil {
		t.Fatal(err)
	}
	if gotSQL != failedSQL || !strings.Contains(gotSQL, "GREATEST(attempts - 1, 0)") {
		t.Fatalf("sql = %q", gotSQL)
	}
	if !reflect.DeepEqual(gotArgs, []any{int64(9), "tok", "search", 120.0, true}) {
		t.Fatalf("args = %v", gotArgs)
	}
}

func TestStoreSQLIsFencedAndMatchesMigration(t *testing.T) {
	for name, sql := range map[string]string{"created": createdSQL, "failed": failedSQL, "abandon": abandonSQL} {
		if !strings.Contains(sql, "lease_token = $2 AND state = 'pending'") {
			t.Errorf("%s is not fenced by the lease token", name)
		}
	}
	for _, want := range []string{"attempts = CASE WHEN $5::bool THEN GREATEST(attempts - 1, 0) ELSE attempts END", "next_attempt_at = now() + $4::float8 * interval '1 second'"} {
		if !strings.Contains(failedSQL, want) {
			t.Errorf("failedSQL lacks %q", want)
		}
	}
	for _, want := range []string{"FOR UPDATE SKIP LOCKED", "state = 'pending'", "next_attempt_at <= now()", "lease_until < now()", "attempts = s.attempts + 1",
		"COALESCE(s.first_attempt_at, now())", "NOT (provider = ANY($4::text[]))", "JOIN issue_requests r ON r.issue_id = c.id"} {
		if !strings.Contains(claimSQL, want) {
			t.Errorf("claimSQL lacks %q", want)
		}
	}
	b, err := migrations.FS.ReadFile("0005_issue_requests.sql")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, want := range []string{"ADD COLUMN IF NOT EXISTS id BIGINT GENERATED ALWAYS AS IDENTITY", "PRIMARY KEY (id)", "ADD COLUMN IF NOT EXISTS provider TEXT",
		"ADD COLUMN IF NOT EXISTS target TEXT", "ADD COLUMN IF NOT EXISTS external_id TEXT", "ALTER COLUMN fired DROP NOT NULL",
		"'pending', 'created', 'skipped', 'failed'", "idempotency_key TEXT PRIMARY KEY", "issue_id        BIGINT NOT NULL UNIQUE REFERENCES issues (id)",
		"SET provider = 'github', target = repo", "SET external_id = number::text",
		"c.conname = 'issues_pkey' AND a.attname = 'incident_id'", "ALTER TABLE issues DROP CONSTRAINT issues_pkey;",
		"SET ref = 'inc-' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 16) WHERE ref IS NULL", "ALTER TABLE incidents ALTER COLUMN ref SET NOT NULL"} {
		if !strings.Contains(body, want) {
			t.Errorf("0005 lacks %q", want)
		}
	}
	if strings.Contains(body, "DROP CONSTRAINT IF EXISTS issues_pkey") {
		t.Error("0005 drops issues_pkey unguarded; a re-run fails once issue_requests references it")
	}
	if strings.Index(body, "gen_random_uuid") < strings.Index(body, "FROM issues s WHERE s.incident_id = i.id") ||
		strings.Index(body, "ALTER COLUMN ref SET NOT NULL") < strings.Index(body, "gen_random_uuid") {
		t.Error("0005 must keep issue refs, then mint the rest, then set NOT NULL")
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "ALTER TABLE") && strings.Contains(line, " ADD COLUMN ") && !strings.Contains(line, "IF NOT EXISTS") {
			t.Errorf("0005: %q is not re-runnable", line)
		}
	}
}

// The writer only ever claims and writes pending rows, so held and cancelled issues never reach a provider.
func TestWriterNeverSeesHeldOrCancelled(t *testing.T) {
	for name, sql := range map[string]string{"claim": claimSQL, "created": createdSQL, "failed": failedSQL, "abandon": abandonSQL, "pending": pendingSQL} {
		if !strings.Contains(sql, "state = 'pending'") || strings.Contains(sql, "'held'") || strings.Contains(sql, "'cancelled'") {
			t.Errorf("%s must touch pending rows only: %s", name, sql)
		}
	}
	b, err := migrations.FS.ReadFile("0007_will_fix_gate.sql")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, want := range []string{"'pending', 'created', 'skipped', 'failed', 'held', 'cancelled'", "ADD COLUMN IF NOT EXISTS triage_event_id BIGINT REFERENCES incident_events (id)",
		"WHERE r.issue_id = s.id AND s.incident_id IS NULL", "s.state = 'pending' AND i.triage_state <> 'will_fix' THEN 'held'"} {
		if !strings.Contains(body, want) {
			t.Errorf("0007 lacks %q", want)
		}
	}
}
