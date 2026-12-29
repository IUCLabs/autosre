package incident

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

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

func TestIntegrationAgentQueue(t *testing.T) {
	srv := newPGServer(t)
	ctx := context.Background()
	agent := auth.Actor{Name: "autosre-agent", Class: auth.ClassLLM}
	ann := auth.Actor{Name: "ann", Class: auth.ClassHuman, Approver: true}
	db := srv.db(t, pollerMigrations...)
	s := NewTriageStore(db)
	now := time.Now().UTC().Truncate(time.Microsecond)
	const q1, q2, q3, q4 = "inc-0000000000000d01", "inc-0000000000000d02", "inc-0000000000000d03", "inc-0000000000000d04"
	for i, ref := range []string{q1, q2, q3, q4} {
		seed(t, db, fmt.Sprintf("fp-d%d", i), StateOpen, now.Add(-time.Duration(4-i)*time.Hour), nil, ref)
	}
	order := func(want ...string) {
		t.Helper()
		if refs, err := s.Uninvestigated(ctx, 24*time.Hour, 10); err != nil || !slices.Equal(refs, want) {
			t.Fatalf("uninvestigated = %v %v, want %v", refs, err, want)
		}
	}
	move := func(ref, before string, version int64) error {
		_, err := s.MoveInQueue(ctx, QueueMove{Ref: ref, Before: before, Version: version, MaxAge: 24 * time.Hour, Actor: ann})
		return err
	}
	order(q4, q3, q2, q1)
	q, err := s.Queue(ctx, 24*time.Hour, 200)
	if err != nil || q.Version != 0 || len(q.Waiting) != 4 || q.Waiting[0].Ref != q4 || q.Waiting[0].Position != 0 || q.Waiting[0].Labels["alertname"] != "X" {
		t.Fatalf("queue = %+v %v", q, err)
	}

	if err := move(q1, q4, 0); err != nil {
		t.Fatal(err)
	}
	order(q1, q4, q3, q2)
	if err := move(q2, q3, 0); !errors.Is(err, ErrQueueChanged) {
		t.Fatalf("stale version: %v", err)
	}
	if err := move(q2, q3, 1); err != nil {
		t.Fatal(err)
	}
	order(q1, q4, q2, q3)
	if got := scalar[string](t, db, `SELECT string_agg(i.ref || '@' || p.position || ':' || p.actor, ',' ORDER BY p.position) FROM agent_queue_pins p JOIN incidents i ON i.id = p.incident_id`); got != q1+"@1:ann,"+q4+"@2:ann,"+q2+"@3:ann" {
		t.Fatalf("pins = %s", got)
	}
	if got := scalar[string](t, db, `SELECT reason FROM incident_events WHERE kind = 'queue' ORDER BY id DESC LIMIT 1`); got != "moved to position 3 of 4 in the agent queue" {
		t.Fatalf("queue event = %q", got)
	}

	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: q1, RunID: "run-q1", Status: RunQueued, Actor: auth.System, For: agent}); err != nil {
		t.Fatal(err)
	}
	order(q4, q2, q3)
	if got := scalar[int](t, db, `SELECT count(*) FROM agent_queue_pins p JOIN incidents i ON i.id = p.incident_id WHERE i.ref = $1`, q1); got != 0 {
		t.Fatal("queueing a run left the incident pinned")
	}
	q, err = s.Queue(ctx, 24*time.Hour, 2)
	if err != nil || q.Version != 2 || !q.WaitingTruncated || len(q.Waiting) != 2 || q.Waiting[0].Position != 1 || q.Waiting[1].Position != 2 ||
		len(q.Running) != 1 || q.Running[0].Ref != q1 || len(q.Recent) != 0 {
		t.Fatalf("queue = %+v %v", q, err)
	}
	if _, err := s.UnpinFromQueue(ctx, QueueMove{Ref: q4, Version: 2, MaxAge: 24 * time.Hour, Actor: ann}); err != nil {
		t.Fatal(err)
	}
	order(q2, q4, q3)
	if err := move(q1, "", 3); !errors.Is(err, ErrQueueChanged) {
		t.Fatalf("moved an incident that left the queue: %v", err)
	}
	if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: q1, RunID: "run-q1", Status: RunFailed, Error: "no job", Actor: auth.System}); err != nil {
		t.Fatal(err)
	}
	q, err = s.Queue(ctx, 24*time.Hour, 200)
	if err != nil || len(q.Running) != 0 || len(q.Recent) != 1 || q.Recent[0].Ref != q1 || q.Recent[0].Error != "no job" {
		t.Fatalf("queue = %+v %v", q, err)
	}
	order(q2, q4, q3, q1)
}

// waitForLock waits until another connection is blocked on a lock while running a statement containing sql.
func waitForLock(t *testing.T, db *pgxpool.Pool, sql string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if scalar[int](t, db, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND pid <> pg_backend_pid() AND position($1 in query) > 0`, sql) > 0 {
			return
		}
	}
	t.Fatalf("nothing waited on a lock running %q", sql)
}

func TestIntegrationAgentQueueLockOrder(t *testing.T) {
	srv := newPGServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	agent := auth.Actor{Name: "autosre-agent", Class: auth.ClassLLM}
	ann := auth.Actor{Name: "ann", Class: auth.ClassHuman, Approver: true}
	db := srv.db(t, pollerMigrations...)
	s := NewTriageStore(db)
	now := time.Now().UTC().Truncate(time.Microsecond)
	const q1, q2, q3 = "inc-0000000000000e01", "inc-0000000000000e02", "inc-0000000000000e03"
	id1 := seed(t, db, "fp-e1", StateOpen, now.Add(-3*time.Hour), nil, q1)
	id2 := seed(t, db, "fp-e2", StateOpen, now.Add(-2*time.Hour), nil, q2)
	seed(t, db, "fp-e3", StateOpen, now.Add(-time.Hour), nil, q3)
	pinned := func() string {
		t.Helper()
		return scalar[string](t, db, `SELECT coalesce(string_agg(i.ref, ',' ORDER BY p.position), '') FROM agent_queue_pins p JOIN incidents i ON i.id = p.incident_id`)
	}

	move, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = move.Rollback(ctx) }()
	var version int64
	if err := move.QueryRow(ctx, lockQueueSQL).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if _, err := move.Exec(ctx, pinSQL, []int64{id1}, ann.Name, string(ann.Class), nil, nil); err != nil {
		t.Fatal(err)
	}
	queued := make(chan error, 1)
	go func() {
		_, _, err := s.RecordRun(ctx, RunUpdate{Ref: q1, RunID: "run-e1", Status: RunQueued, Actor: auth.System, For: agent})
		queued <- err
	}()
	waitForLock(t, db, shareQueueSQL)
	if _, err := move.Exec(ctx, bumpQueueSQL); err != nil {
		t.Fatal(err)
	}
	if err := move.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-queued; err != nil {
		t.Fatal(err)
	}
	if got := pinned(); got != "" {
		t.Fatalf("an automatic run queued during a move left the pin %q", got)
	}

	run, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = run.Rollback(ctx) }()
	if _, err := run.Exec(ctx, shareQueueSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := run.Exec(ctx, insertRunSQL, id2, "run-e2", agent.Name, string(agent.Class), nil, nil, RunQueued, nil, true); err != nil {
		t.Fatal(err)
	}
	version = scalar[int64](t, db, `SELECT version FROM agent_queue_state`)
	moved := make(chan error, 1)
	go func() {
		_, err := s.MoveInQueue(ctx, QueueMove{Ref: q3, Version: version, MaxAge: 24 * time.Hour, Actor: ann})
		moved <- err
	}()
	waitForLock(t, db, lockQueueSQL)
	if err := run.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-moved; err != nil {
		t.Fatal(err)
	}
	if got := pinned(); got != q3 {
		t.Fatalf("a move waiting on a queued run pinned %q, want only %s", got, q3)
	}
}
