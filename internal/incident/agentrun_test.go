package incident

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/pgfake"
	"github.com/IUCLabs/autosre/migrations"
)

func TestRecordRunQueuesForLLM(t *testing.T) {
	s, d := newInvDB(&invDB{})
	r, changed, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "run-1", Status: RunQueued, Actor: auth.System, For: investigator})
	if err != nil || !changed || r.Actor != "investigator" || r.ActorClass != "llm" || r.Status != RunQueued {
		t.Fatalf("queue: %+v %v %v", r, changed, err)
	}
	if got := d.inserted[insertRunSQL]; got[2] != "investigator" || got[3] != "llm" || got[4] != nil || got[5] != nil || got[8] != true {
		t.Fatalf("insert args = %v", got)
	}
	if !reflect.DeepEqual(d.blockedArgs, []any{int64(7), MaxAutoAttempts}) {
		t.Fatalf("blocked args = %v", d.blockedArgs)
	}
	if want := []any{int64(7), TriageInvestigating, "autosre", "system", "run run-1 queued for investigator", nil, nil, EventRun}; !reflect.DeepEqual(d.notes[0], want) {
		t.Fatalf("note = %v", d.notes[0])
	}
	if d.counted != 1 {
		t.Fatal("a run queued for an llm must count against the llm cap")
	}
	if !reflect.DeepEqual(d.unpinned, []any{int64(7)}) {
		t.Fatalf("queueing an automatic run must drop the queue pin: %v", d.unpinned)
	}

	s, _ = newInvDB(&invDB{count: MaxRuns})
	if _, _, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "run-2", Status: RunQueued, Actor: auth.System, For: investigator}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("cap: %v", err)
	}

	s, d = newInvDB(&invDB{hasRun: true})
	if _, _, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "run-3", Status: RunQueued, Actor: auth.System, For: investigator}); !errors.Is(err, ErrRunExists) {
		t.Fatalf("second automatic run: %v", err)
	}
	if len(d.notes) != 0 || d.inserted[insertRunSQL] != nil {
		t.Fatalf("second automatic run wrote %v %v", d.notes, d.inserted)
	}
	s, d = newInvDB(&invDB{hasRun: true})
	if _, _, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "run-3", Status: RunQueued, Actor: carl}); err != nil || d.inserted[insertRunSQL] == nil {
		t.Fatalf("a person's run must not need an empty incident: %v", err)
	}
	if d.unpinned != nil {
		t.Fatal("a person's run must leave the queue pin alone")
	}

	s, d = newInvDB(&invDB{run: runRow(RunQueued, investigator), hasRun: true})
	if _, changed, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-1", Status: RunQueued, Actor: auth.System, For: investigator}); err != nil || changed || len(d.notes) != 0 {
		t.Fatalf("repeat: %v %v %v", changed, err, d.notes)
	}

	for name, u := range map[string]RunUpdate{
		"running":         {Status: RunRunning, Actor: auth.System, For: investigator},
		"failed":          {Status: RunFailed, Error: "x", Actor: auth.System, For: investigator},
		"for a person":    {Status: RunQueued, Actor: auth.System, For: carl},
		"for a delegate":  {Status: RunQueued, Actor: auth.System, For: auth.Actor{Name: "wiki", Class: auth.ClassDelegate}},
		"for subject llm": {Status: RunQueued, Actor: auth.System, For: auth.Actor{Name: "x", Class: auth.ClassLLM, Via: "wiki", Subject: "s"}},
		"llm for llm":     {Status: RunQueued, Actor: investigator, For: auth.Actor{Name: "other", Class: auth.ClassLLM}},
		"person for llm":  {Status: RunQueued, Actor: carl, For: investigator},
	} {
		s, d := newInvDB(&invDB{})
		u.Ref, u.RunID = testRef, "run-1"
		if _, _, err := s.RecordRun(context.Background(), u); !errors.Is(err, ErrActorClass) {
			t.Errorf("%s: %v", name, err)
		}
		if len(d.notes) != 0 || d.inserted[insertRunSQL] != nil {
			t.Errorf("%s wrote %v %v", name, d.notes, d.inserted)
		}
	}

	s, _ = newInvDB(&invDB{run: runRow(RunQueued, carl)})
	if _, _, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-1", Status: RunQueued, Actor: auth.System, For: investigator}); !errors.Is(err, ErrRunOwner) {
		t.Fatalf("someone else's run id: %v", err)
	}
}

func TestOpenRunsOfAndUninvestigated(t *testing.T) {
	var args map[string][]any
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		args[sql] = a
		switch sql {
		case openRunsOfSQL:
			return [][]any{{testRef, "run-1", RunRunning, t0.In(time.FixedZone("x", 3600)), true}}, nil
		case uninvestigatedSQL:
			return [][]any{{testRef}}, nil
		}
		return nil, errors.New("unexpected " + sql)
	}}
	args = map[string][]any{}
	s := NewTriageStore(db)
	runs, err := s.OpenRunsOf(context.Background(), investigator)
	if err != nil || !reflect.DeepEqual(runs, []OpenRun{{Ref: testRef, RunID: "run-1", Status: RunRunning, CreatedAt: t0, JobStarted: true}}) {
		t.Fatalf("open runs: %+v %v", runs, err)
	}
	if !reflect.DeepEqual(args[openRunsOfSQL], []any{"investigator", "llm"}) {
		t.Fatalf("open runs args = %v", args[openRunsOfSQL])
	}
	refs, err := s.Uninvestigated(context.Background(), time.Hour, 2)
	if err != nil || !reflect.DeepEqual(refs, []string{testRef}) || !reflect.DeepEqual(args[uninvestigatedSQL], []any{3600.0, MaxAutoAttempts, 2}) {
		t.Fatalf("uninvestigated: %v %v %v", refs, err, args[uninvestigatedSQL])
	}
	for _, want := range []string{"triage_state = 'new'", "state = 'open'", "NOT EXISTS (SELECT 1 FROM investigation_runs", "AND NOT " + neverStarted, ") < $2", "LEFT JOIN agent_queue_pins p", "ORDER BY p.position NULLS LAST, i.id DESC"} {
		if !strings.Contains(uninvestigatedSQL, want) {
			t.Errorf("uninvestigated SQL lacks %q", want)
		}
	}
	for _, want := range []string{"AND NOT " + neverStarted, ">= $2"} {
		if !strings.Contains(autoBlockedSQL, want) {
			t.Errorf("queue check SQL lacks %q", want)
		}
	}
	if !strings.Contains(openRunsOfSQL, "WHERE r.automatic AND") || !strings.Contains(countRunsSQL, "AND NOT "+neverStarted) {
		t.Error("open runs must be automatic ones and never-started runs must not count against the llm cap")
	}

	if err := s.MarkJobStarted(context.Background(), testRef, "run-1"); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("mark: %v", err)
	}
	db.Handler = func(sql string, a []any) ([][]any, error) {
		args[sql] = a
		return nil, nil
	}
	if err := s.MarkJobStarted(context.Background(), testRef, "run-1"); err != nil || !reflect.DeepEqual(args[markJobStartedSQL], []any{testRef, "run-1"}) {
		t.Fatalf("mark: %v %v", err, args[markJobStartedSQL])
	}
	if !strings.Contains(markJobStartedSQL, "r.automatic AND r.job_started_at IS NULL") {
		t.Error("only an automatic run's first start is marked")
	}

	db.Handler = func(string, []any) ([][]any, error) { return nil, errors.New("boom") }
	if _, err := s.OpenRunsOf(context.Background(), investigator); err == nil {
		t.Fatal("open runs error swallowed")
	}
}

func TestOpenRunsIndexMatchesQuery(t *testing.T) {
	b, err := migrations.FS.ReadFile("0014_open_runs.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "ON investigation_runs (actor, id) WHERE automatic AND status IN ('queued', 'running')") ||
		!strings.Contains(openRunsOfSQL, "r.automatic AND r.status IN ('queued', 'running') AND r.actor = $1") {
		t.Fatal("open runs query and its partial index disagree")
	}
}
