package incident

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/auth"
)

func TestIntegrationAgentRuns(t *testing.T) {
	srv := newPGServer(t)
	ctx := context.Background()
	agent := auth.Actor{Name: "autosre-agent", Class: auth.ClassLLM}
	db := srv.db(t, pollerMigrations...)
	s := NewTriageStore(db)
	now := time.Now().UTC().Truncate(time.Microsecond)
	const fresh, older, resolved, triaged, stale = "inc-0000000000000c01", "inc-0000000000000c02", "inc-0000000000000c03", "inc-0000000000000c04", "inc-0000000000000c05"
	seed(t, db, "fp-c1", StateOpen, now.Add(-2*time.Hour), nil, older)
	seed(t, db, "fp-c2", StateOpen, now.Add(-time.Hour), nil, fresh)
	seed(t, db, "fp-c3", StateResolved, now.Add(-time.Hour), ptr(now), resolved)
	seedTriaged(t, db, "fp-c4", StateOpen, TriageInvestigating, now.Add(-time.Hour), nil, triaged)
	seed(t, db, "fp-c5", StateOpen, now.Add(-48*time.Hour), nil, stale)

	refs, err := s.Uninvestigated(ctx, 24*time.Hour, 10)
	if err != nil || !reflect.DeepEqual(refs, []string{fresh, older}) {
		t.Fatalf("uninvestigated = %v %v", refs, err)
	}
	r, changed, err := s.RecordRun(ctx, RunUpdate{Ref: fresh, RunID: "run-a", Status: RunQueued, Actor: auth.System, For: agent})
	if err != nil || !changed || r.Actor != agent.Name {
		t.Fatalf("queue: %+v %v %v", r, changed, err)
	}
	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: fresh, RunID: "run-b", Status: RunQueued, Actor: auth.System, For: agent}); !errors.Is(err, ErrRunExists) {
		t.Fatalf("second automatic run: %v", err)
	}
	if refs, _ := s.Uninvestigated(ctx, 24*time.Hour, 10); !reflect.DeepEqual(refs, []string{older}) {
		t.Fatalf("an incident with a run is picked again: %v", refs)
	}
	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: fresh, RunID: "run-a", Status: RunRunning, Actor: agent}); err != nil {
		t.Fatalf("the agent moves its queued run: %v", err)
	}
	runs, err := s.OpenRunsOf(ctx, agent)
	if err != nil || len(runs) != 1 || runs[0].Ref != fresh || runs[0].RunID != "run-a" || runs[0].Status != RunRunning {
		t.Fatalf("open runs = %+v %v", runs, err)
	}
	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: fresh, RunID: "run-a", Status: RunFailed, Error: "job gone", Actor: auth.System}); err != nil {
		t.Fatal(err)
	}
	if runs, _ := s.OpenRunsOf(ctx, agent); len(runs) != 0 {
		t.Fatalf("failed run still open: %+v", runs)
	}
	if got := scalar[string](t, db, `SELECT actor || ':' || reason FROM incident_events WHERE kind = 'run' ORDER BY id LIMIT 1`); got != "autosre:run run-a queued for autosre-agent" {
		t.Fatalf("queue event = %q", got)
	}
}
