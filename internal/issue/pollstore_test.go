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

func TestPGStoreClaimPoll(t *testing.T) {
	var args []any
	closed := time.Date(2026, 12, 24, 10, 0, 0, 0, time.FixedZone("x", 3600))
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		if sql != claimPollSQL {
			t.Fatalf("unexpected %s", sql)
		}
		args = a
		return [][]any{{int64(3), "github", "o/r", "12", nil, nil}, {int64(4), "github", "o/r", "13", closed, "completed"}}, nil
	}}
	got, err := NewPGStore(db).ClaimPoll(context.Background(), 50, 2*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []Tracked{
		{ID: 3, Target: provider.Target{Provider: "github", Path: "o/r"}, ExternalID: "12"},
		{ID: 4, Target: provider.Target{Provider: "github", Path: "o/r"}, ExternalID: "13", Closed: true, ClosedAt: closed.UTC(), Reason: "completed"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tracked = %+v", got)
	}
	if !reflect.DeepEqual(args, []any{50, []string{}, float64(120)}) {
		t.Fatalf("args = %v", args)
	}
}

func TestPGStoreRecordStatus(t *testing.T) {
	affected := 1
	var seen [][]any
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		seen = append(seen, append([]any{sql}, a...))
		return make([][]any, affected), nil
	}}
	s := NewPGStore(db)
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.FixedZone("x", 3600))
	if ok, err := s.RecordClosed(context.Background(), 3, at, "completed"); !ok || err != nil {
		t.Fatalf("closed ok=%v err=%v", ok, err)
	}
	if ok, err := s.RecordClosed(context.Background(), 3, at, ""); !ok || err != nil {
		t.Fatalf("closed ok=%v err=%v", ok, err)
	}
	affected = 0
	if ok, err := s.RecordOpen(context.Background(), 3); ok || err != nil {
		t.Fatalf("open ok=%v err=%v", ok, err)
	}
	want := [][]any{{recordClosedSQL, int64(3), at.UTC(), "completed"}, {recordClosedSQL, int64(3), at.UTC(), nil}, {recordOpenSQL, int64(3)}}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("seen = %v", seen)
	}
}

// The poller only ever follows written issues, skips other replicas' rows, and records each change once.
func TestPollSQLMatchesMigration(t *testing.T) {
	for _, want := range []string{"s.state = 'created'", "FOR UPDATE OF s SKIP LOCKED", "polled_at NULLS FIRST", "i.triage_state = 'will_fix'", "i.triage_state <> 'closed'"} {
		if !strings.Contains(claimPollSQL, want) {
			t.Errorf("claimPollSQL lacks %q", want)
		}
	}
	if !strings.Contains(recordClosedSQL, "closed_at IS NULL OR closed_at < $2") || !strings.Contains(recordOpenSQL, "closed_at IS NOT NULL") {
		t.Error("record statements are not idempotent")
	}
	b, err := migrations.FS.ReadFile("0009_issue_poller.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, col := range []string{"closed_at", "close_reason", "polled_at"} {
		if !strings.Contains(string(b), "ADD COLUMN IF NOT EXISTS "+col+" ") {
			t.Errorf("issues lacks column %s", col)
		}
	}
}
