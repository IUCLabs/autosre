package incident

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
	const posted = "inc-0000000000000c06"
	seed(t, db, "fp-c1", StateOpen, now.Add(-2*time.Hour), nil, older)
	seed(t, db, "fp-c2", StateOpen, now.Add(-time.Hour), nil, fresh)
	seed(t, db, "fp-c3", StateResolved, now.Add(-time.Hour), ptr(now), resolved)
	seedTriaged(t, db, "fp-c4", StateOpen, TriageInvestigating, now.Add(-time.Hour), nil, triaged)
	seed(t, db, "fp-c5", StateOpen, now.Add(-48*time.Hour), nil, stale)
	seed(t, db, "fp-c6", StateOpen, now.Add(-3*time.Hour), nil, posted)

	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: posted, RunID: "run-own", Status: RunQueued, Actor: agent}); err != nil {
		t.Fatalf("the agent posts its own run: %v", err)
	}
	refs, err := s.Uninvestigated(ctx, 24*time.Hour, 10)
	if err != nil || !slices.Equal(refs, []string{fresh, older}) {
		t.Fatalf("uninvestigated = %v %v", refs, err)
	}
	r, changed, err := s.RecordRun(ctx, RunUpdate{Ref: fresh, RunID: "run-a", Status: RunQueued, Actor: auth.System, For: agent})
	if err != nil || !changed || r.Actor != agent.Name {
		t.Fatalf("queue: %+v %v %v", r, changed, err)
	}
	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: fresh, RunID: "run-b", Status: RunQueued, Actor: auth.System, For: agent}); !errors.Is(err, ErrRunExists) {
		t.Fatalf("second automatic run: %v", err)
	}
	if refs, _ := s.Uninvestigated(ctx, 24*time.Hour, 10); !slices.Equal(refs, []string{older}) {
		t.Fatalf("an incident with a run is picked again: %v", refs)
	}
	runs, err := s.OpenRunsOf(ctx, agent)
	if err != nil || len(runs) != 1 || runs[0].Ref != fresh || runs[0].RunID != "run-a" || runs[0].JobStarted {
		t.Fatalf("open runs = %+v %v: only the automatic run, not yet started", runs, err)
	}
	if err := s.MarkJobStarted(ctx, fresh, "run-a"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobStarted(ctx, posted, "run-own"); err != nil {
		t.Fatal(err)
	}
	if got := scalar[int](t, db, `SELECT count(*) FROM investigation_runs WHERE job_started_at IS NOT NULL`); got != 1 {
		t.Fatalf("started runs = %d, want only the automatic one", got)
	}
	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: fresh, RunID: "run-a", Status: RunRunning, Actor: agent}); err != nil {
		t.Fatalf("the agent moves its queued run: %v", err)
	}
	runs, err = s.OpenRunsOf(ctx, agent)
	if err != nil || len(runs) != 1 || runs[0].Ref != fresh || runs[0].RunID != "run-a" || runs[0].Status != RunRunning || !runs[0].JobStarted {
		t.Fatalf("open runs = %+v %v", runs, err)
	}
	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: fresh, RunID: "run-a", Status: RunFailed, Error: "job gone", Actor: auth.System}); err != nil {
		t.Fatal(err)
	}
	if runs, _ := s.OpenRunsOf(ctx, agent); len(runs) != 0 {
		t.Fatalf("failed run still open: %+v", runs)
	}
	if refs, _ := s.Uninvestigated(ctx, 24*time.Hour, 10); !slices.Equal(refs, []string{older}) {
		t.Fatalf("a run that started and failed is retried: %v", refs)
	}

	for i := range MaxAutoAttempts {
		id := fmt.Sprintf("run-o%d", i)
		if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: older, RunID: id, Status: RunQueued, Actor: auth.System, For: agent}); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: older, RunID: id, Status: RunFailed, Error: "no job", Actor: auth.System}); err != nil {
			t.Fatal(err)
		}
		want := []string{older}
		if i == MaxAutoAttempts-1 {
			want = nil
		}
		if refs, _ := s.Uninvestigated(ctx, 24*time.Hour, 10); !slices.Equal(refs, want) {
			t.Fatalf("after %d never-started runs uninvestigated = %v, want %v", i+1, refs, want)
		}
	}
	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: older, RunID: "run-o9", Status: RunQueued, Actor: auth.System, For: agent}); !errors.Is(err, ErrRunExists) {
		t.Fatalf("queued past the attempt bound: %v", err)
	}
	if got := scalar[string](t, db, `SELECT actor || ':' || reason FROM incident_events WHERE kind = 'run' AND reason LIKE 'run run-a %' ORDER BY id LIMIT 1`); got != "autosre:run run-a queued for autosre-agent" {
		t.Fatalf("queue event = %q", got)
	}
}
