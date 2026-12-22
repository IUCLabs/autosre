package issue

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/pgfake"
	"github.com/IUCLabs/autosre/migrations"
)

func TestPGStoreClaimScansJobs(t *testing.T) {
	first := newClock().Now()
	var claimArgs []any
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		if sql == claimSQL {
			claimArgs = args
			repo := "IUCLabs/vmalerts"
			return [][]any{
				{int64(7), testRef, true, 2, first, repo, map[string]string{"alertname": "X"}, map[string]string{}},
				{int64(8), testRef, false, 1, first, nil, map[string]string{}, map[string]string{}},
			}, nil
		}
		return nil, nil
	}}
	jobs, err := NewPGStore(db).Claim(context.Background(), 5, leaseDuration, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(claimArgs, []any{5, "tok", leaseDuration.Seconds()}) {
		t.Fatalf("claim args = %v", claimArgs)
	}
	if len(jobs) != 2 || jobs[0].Repo != "IUCLabs/vmalerts" || jobs[0].Attempts != 2 || jobs[1].Repo != "" || jobs[1].Fired {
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
	if ok, err := s.Created(ctx, 7, "tok", "o/r", 12); !ok || err != nil {
		t.Fatalf("created ok=%v err=%v", ok, err)
	}
	if ok, err := s.SetRepo(ctx, 7, "tok", "o/r"); !ok || err != nil {
		t.Fatalf("set repo ok=%v err=%v", ok, err)
	}
	if err := s.Failed(ctx, 7, "tok", StageCreate, 90*time.Second); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(seen[2], []any{int64(7), "tok", StageCreate, 90.0}) {
		t.Fatalf("failed args = %v", seen[2])
	}
	if n, err := s.Pending(ctx); n != 4 || err != nil {
		t.Fatalf("pending = %d %v", n, err)
	}
	affected = 0
	if ok, _ := s.Created(ctx, 7, "stale", "o/r", 12); ok {
		t.Fatal("a write with a lost lease reported success")
	}
	if ok, err := s.Skipped(ctx, 7, "stale", SkipOpenedResolved); ok || err != nil {
		t.Fatalf("skip with a lost lease or a refire: ok=%v err=%v", ok, err)
	}
}

func TestStoreSQLIsFencedAndMatchesMigration(t *testing.T) {
	for name, sql := range map[string]string{"setRepo": setRepoSQL, "created": createdSQL, "failed": failedSQL, "skipped": skippedSQL} {
		if !strings.Contains(sql, "lease_token = $2 AND state = 'pending'") {
			t.Errorf("%s is not fenced by the lease token", name)
		}
	}
	if !strings.Contains(skippedSQL, "AND NOT fired") {
		t.Error("skippedSQL is not fenced against a refire")
	}
	for _, want := range []string{"FOR UPDATE SKIP LOCKED", "state = 'pending'", "next_attempt_at <= now()", "lease_until < now()", "attempts = s.attempts + 1", "COALESCE(s.first_attempt_at, now())"} {
		if !strings.Contains(claimSQL, want) {
			t.Errorf("claimSQL lacks %q", want)
		}
	}
	b, err := migrations.FS.ReadFile("0004_issues.sql")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, col := range []string{"incident_id", "ref", "fired", "state", "repo", "number", "attempts", "first_attempt_at", "next_attempt_at", "lease_token", "lease_until", "last_error_stage", "skip_reason", "updated_at"} {
		if !strings.Contains(body, "\n    "+col+" ") {
			t.Errorf("issues lacks column %s", col)
		}
	}
	for _, want := range []string{"incident_id      BIGINT PRIMARY KEY", "CHECK (state IN ('pending', 'created', 'skipped'))"} {
		if !strings.Contains(body, want) {
			t.Errorf("migration lacks %q", want)
		}
	}
}
