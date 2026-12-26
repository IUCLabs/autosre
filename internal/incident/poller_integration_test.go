package incident

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/issue"
)

var pollerMigrations = slices.Sorted(slices.Values(append(slices.Clone(allMigrations), "0009_issue_poller.sql")))

// writeIssues marks an incident's queued issues written, as the writer does, and returns their ids.
func writeIssues(t *testing.T, db *pgxpool.Pool, incidentID int64) []int64 {
	t.Helper()
	exec(t, db, `UPDATE issues SET state = 'created', external_id = id::text WHERE incident_id = $1 AND state = 'pending'`, incidentID)
	rows, err := db.Query(context.Background(), `SELECT id FROM issues WHERE incident_id = $1 AND state = 'created' ORDER BY id`, incidentID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

func claimPoll(t *testing.T, s *issue.PGStore) map[int64]bool {
	t.Helper()
	rows, err := s.ClaimPoll(context.Background(), 100, 0, []string{"github"})
	if err != nil {
		t.Fatal(err)
	}
	out := map[int64]bool{}
	for _, r := range rows {
		out[r.ID] = r.Closed
	}
	return out
}

func lastEvent(t *testing.T, db *pgxpool.Pool, incidentID int64) string {
	t.Helper()
	return scalar[string](t, db, `SELECT from_state || '->' || to_state || ' ' || actor || '/' || actor_class || ' ' || coalesce(reason, '')
FROM incident_events WHERE incident_id = $1 ORDER BY id DESC LIMIT 1`, incidentID)
}

func TestIntegrationIssuePoller(t *testing.T) {
	srv := newPGServer(t)
	ctx := context.Background()
	approver := auth.Actor{Name: "sam", Class: auth.ClassHuman, Approver: true}
	start := time.Now().UTC().Add(-2 * time.Hour)

	accept := func(t *testing.T, db *pgxpool.Pool, fp, ref string, issues int) int64 {
		t.Helper()
		id := seed(t, db, fp, StateOpen, start, nil, ref)
		for n := range issues {
			submitIssue(t, db, int(id)*100+n, ref)
		}
		if _, _, err := NewTriageStore(db).Triage(ctx, Transition{Ref: ref, To: TriageWillFix, Actor: approver}); err != nil {
			t.Fatal(err)
		}
		return id
	}

	t.Run("closing every issue fixes the incident and a resolved alert closes it after the cooldown", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s, issues := NewTriageStore(db), issue.NewPGStore(db)
		const ref = "inc-0000000000000f01"
		id := accept(t, db, "fp-poll", ref, 2)
		ids := writeIssues(t, db, id)
		if got := claimPoll(t, issues); !reflect.DeepEqual(got, map[int64]bool{ids[0]: false, ids[1]: false}) {
			t.Fatalf("claimed %v", got)
		}
		if got := claimPoll(t, issues); len(got) != 2 {
			t.Fatalf("a zero min age must allow an immediate re-poll: %v", got)
		}
		if again, err := issues.ClaimPoll(ctx, 100, time.Hour, []string{"github"}); err != nil || len(again) != 0 {
			t.Fatalf("issues polled within the min age were claimed: %v %v", again, err)
		}
		closedAt := time.Now()
		if ok, err := issues.RecordClosed(ctx, ids[0], closedAt, "completed"); !ok || err != nil {
			t.Fatalf("record closed: %v %v", ok, err)
		}
		if ok, err := issues.RecordClosed(ctx, ids[0], closedAt, "completed"); ok || err != nil {
			t.Fatalf("second record of the same close: %v %v", ok, err)
		}
		if refs, err := s.ReadyToFix(ctx, 10); err != nil || len(refs) != 0 {
			t.Fatalf("ready with one issue open: %v %v", refs, err)
		}
		if _, _, err := s.MarkFixed(ctx, ref); !errors.Is(err, ErrNotReady) {
			t.Fatalf("fixed with one issue open: %v", err)
		}
		if _, err := issues.RecordClosed(ctx, ids[1], time.Now(), "not_planned"); err != nil {
			t.Fatal(err)
		}
		if refs, err := s.ReadyToFix(ctx, 10); err != nil || !reflect.DeepEqual(refs, []string{ref}) {
			t.Fatalf("ready to fix = %v %v", refs, err)
		}
		v, changed, err := s.MarkFixed(ctx, ref)
		if err != nil || !changed || v.TriageState != TriageFixed {
			t.Fatalf("mark fixed: %v %v %+v", changed, err, v)
		}
		if got := lastEvent(t, db, id); got != "will_fix->fixed autosre/system "+FixedReason {
			t.Fatalf("event = %s", got)
		}
		if _, _, err := s.MarkFixed(ctx, ref); !errors.Is(err, ErrStale) {
			t.Fatalf("repeat fix: %v", err)
		}
		if got := claimPoll(t, issues); len(got) != 0 {
			t.Fatalf("closed issues of a fixed incident still polled: %v", got)
		}

		if refs, err := s.ReadyToClose(ctx, 0, 10); err != nil || len(refs) != 0 {
			t.Fatalf("ready to close while firing: %v %v", refs, err)
		}
		if _, _, err := s.CloseFixed(ctx, ref, 0); !errors.Is(err, ErrNotReady) {
			t.Fatalf("closed while firing: %v", err)
		}
		exec(t, db, `UPDATE incidents SET state = 'resolved', resolved_at = now() - interval '10 minutes' WHERE id = $1`, id)
		if refs, err := s.ReadyToClose(ctx, 5*time.Minute, 10); err != nil || len(refs) != 0 {
			t.Fatalf("ready to close inside the cooldown from the fix: %v %v", refs, err)
		}
		if _, _, err := s.CloseFixed(ctx, ref, 5*time.Minute); !errors.Is(err, ErrNotReady) {
			t.Fatalf("closed inside the cooldown from the fix: %v", err)
		}
		exec(t, db, `UPDATE incidents SET triage_at = now() - interval '10 minutes' WHERE id = $1`, id)
		if refs, err := s.ReadyToClose(ctx, time.Hour, 10); err != nil || len(refs) != 0 {
			t.Fatalf("ready to close inside the cooldown: %v %v", refs, err)
		}
		if _, _, err := s.CloseFixed(ctx, ref, time.Hour); !errors.Is(err, ErrNotReady) {
			t.Fatalf("closed inside the cooldown: %v", err)
		}
		if refs, err := s.ReadyToClose(ctx, 5*time.Minute, 10); err != nil || !reflect.DeepEqual(refs, []string{ref}) {
			t.Fatalf("ready to close = %v %v", refs, err)
		}
		if v, changed, err := s.CloseFixed(ctx, ref, 5*time.Minute); err != nil || !changed || v.TriageState != TriageClosed {
			t.Fatalf("close fixed: %v %v %+v", changed, err, v)
		}
		if got := lastEvent(t, db, id); got != "fixed->closed autosre/system "+ClosedReason {
			t.Fatalf("event = %s", got)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM incident_events WHERE incident_id = $1`, id); n != 4 {
			t.Fatalf("%d events, want new, will_fix, fixed, closed", n)
		}
	})

	t.Run("a reopen, an unsent issue or a failed one keeps the incident in will_fix", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s, issues := NewTriageStore(db), issue.NewPGStore(db)
		const ref = "inc-0000000000000f02"
		id := accept(t, db, "fp-poll-reopen", ref, 1)
		ids := writeIssues(t, db, id)
		if _, err := issues.RecordClosed(ctx, ids[0], time.Now(), "completed"); err != nil {
			t.Fatal(err)
		}
		if got := claimPoll(t, issues); !reflect.DeepEqual(got, map[int64]bool{ids[0]: true}) {
			t.Fatalf("closed issue of a will_fix incident not followed for a reopen: %v", got)
		}
		if ok, err := issues.RecordOpen(ctx, ids[0]); !ok || err != nil {
			t.Fatalf("record open: %v %v", ok, err)
		}
		if n := scalar[int](t, db, `SELECT count(*) FROM issues WHERE id = $1 AND closed_at IS NULL AND close_reason IS NULL`, ids[0]); n != 1 {
			t.Fatal("reopen left the close recorded")
		}
		if refs, _ := s.ReadyToFix(ctx, 10); len(refs) != 0 {
			t.Fatalf("ready after reopen: %v", refs)
		}
		if _, err := issues.RecordClosed(ctx, ids[0], time.Now(), "completed"); err != nil {
			t.Fatal(err)
		}
		submitIssue(t, db, 9001, ref)
		if refs, _ := s.ReadyToFix(ctx, 10); len(refs) != 0 {
			t.Fatalf("ready with an unsent issue: %v", refs)
		}
		exec(t, db, `UPDATE issues SET state = 'failed' WHERE incident_id = $1 AND state = 'pending'`, id)
		if _, _, err := s.MarkFixed(ctx, ref); !errors.Is(err, ErrNotReady) {
			t.Fatalf("fixed with a failed issue: %v", err)
		}
		exec(t, db, `UPDATE issues SET state = 'cancelled' WHERE incident_id = $1 AND state = 'failed'`, id)
		if _, changed, err := s.MarkFixed(ctx, ref); err != nil || !changed {
			t.Fatalf("cancelled issue blocked fixed: %v %v", changed, err)
		}
	})

	t.Run("an incident with no written issue is never fixed by autosre", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		const ref = "inc-0000000000000f03"
		accept(t, db, "fp-poll-none", ref, 0)
		if refs, err := NewTriageStore(db).ReadyToFix(ctx, 10); err != nil || len(refs) != 0 {
			t.Fatalf("ready with no issues: %v %v", refs, err)
		}
	})

	t.Run("a refire while fixed moves the incident back to investigating", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		id := seedTriaged(t, db, "fp-poll-refire", StateResolved, TriageFixed, start, ptr(start.Add(time.Minute)), "inc-0000000000000f04")
		if _, err := db.Exec(ctx, `UPDATE incidents SET triage_actor = 'alice', triage_actor_class = 'human', triage_via = 'wiki', triage_subject = 'sub-alice' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		got := runGroup(t, db, Event{Fingerprint: "fp-poll-refire", Status: statusFiring, StartsAt: start.Add(time.Hour),
			Labels: map[string]string{"alertname": "X"}, Annotations: map[string]string{}})
		if got[Reopened] != 1 {
			t.Fatalf("outcomes = %v", got)
		}
		if st := scalar[string](t, db, `SELECT triage_state || '/' || state FROM incidents WHERE id = $1`, id); st != "investigating/open" {
			t.Fatalf("incident = %s", st)
		}
		if ev := lastEvent(t, db, id); ev != "fixed->investigating autosre/system "+FixedRefireReason {
			t.Fatalf("event = %s", ev)
		}
		if got := scalar[string](t, db, `SELECT format('%s:%s:%s', triage_actor, coalesce(triage_via, '-'), coalesce(triage_subject, '-')) FROM incidents WHERE id = $1`, id); got != "autosre:-:-" {
			t.Fatalf("system reopen kept the delegated mover: %s", got)
		}
		if refs, _ := NewTriageStore(db).ReadyToClose(ctx, 0, 10); len(refs) != 0 {
			t.Fatalf("refired incident ready to close: %v", refs)
		}
	})

	t.Run("a second will_fix waits for an issue closed in that cycle", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s, issues := NewTriageStore(db), issue.NewPGStore(db)
		const ref = "inc-0000000000000f05"
		id := accept(t, db, "fp-poll-again", ref, 1)
		old := writeIssues(t, db, id)
		if _, err := issues.RecordClosed(ctx, old[0], time.Now(), "completed"); err != nil {
			t.Fatal(err)
		}
		if _, changed, err := s.MarkFixed(ctx, ref); err != nil || !changed {
			t.Fatalf("first fix: %v %v", changed, err)
		}
		for _, to := range []string{TriageInvestigating, TriageWillFix} {
			if _, _, err := s.Triage(ctx, Transition{Ref: ref, To: to, Actor: approver}); err != nil {
				t.Fatalf("move to %s: %v", to, err)
			}
		}
		if refs, err := s.ReadyToFix(ctx, 10); err != nil || len(refs) != 0 {
			t.Fatalf("ready on an earlier cycle's closes: %v %v", refs, err)
		}
		if _, _, err := s.MarkFixed(ctx, ref); !errors.Is(err, ErrNotReady) {
			t.Fatalf("fixed on an earlier cycle's closes: %v", err)
		}
		submitIssue(t, db, 9101, ref)
		if st := scalar[string](t, db, `SELECT state FROM issues WHERE incident_id = $1 AND id <> $2`, id, old[0]); st != "pending" {
			t.Fatalf("issue submitted in will_fix is %s, want pending", st)
		}
		ids := writeIssues(t, db, id)
		if refs, _ := s.ReadyToFix(ctx, 10); len(refs) != 0 {
			t.Fatalf("ready with this cycle's issue open: %v", refs)
		}
		if _, err := issues.RecordClosed(ctx, ids[len(ids)-1], time.Now(), "completed"); err != nil {
			t.Fatal(err)
		}
		if refs, err := s.ReadyToFix(ctx, 10); err != nil || !reflect.DeepEqual(refs, []string{ref}) {
			t.Fatalf("ready to fix = %v %v", refs, err)
		}
		if _, changed, err := s.MarkFixed(ctx, ref); err != nil || !changed {
			t.Fatalf("second fix: %v %v", changed, err)
		}
	})

	t.Run("an earlier cycle's issue reopened and closed again counts for the new cycle", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s, issues := NewTriageStore(db), issue.NewPGStore(db)
		const ref = "inc-0000000000000f06"
		id := accept(t, db, "fp-poll-reuse", ref, 1)
		ids := writeIssues(t, db, id)
		if _, err := issues.RecordClosed(ctx, ids[0], time.Now(), "completed"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.MarkFixed(ctx, ref); err != nil {
			t.Fatal(err)
		}
		for _, to := range []string{TriageInvestigating, TriageWillFix} {
			if _, _, err := s.Triage(ctx, Transition{Ref: ref, To: to, Actor: approver}); err != nil {
				t.Fatalf("move to %s: %v", to, err)
			}
		}
		if ok, err := issues.RecordOpen(ctx, ids[0]); !ok || err != nil {
			t.Fatalf("record open: %v %v", ok, err)
		}
		if _, err := issues.RecordClosed(ctx, ids[0], time.Now(), "completed"); err != nil {
			t.Fatal(err)
		}
		if _, changed, err := s.MarkFixed(ctx, ref); err != nil || !changed {
			t.Fatalf("fix after the reopened issue closed again: %v %v", changed, err)
		}
	})

	t.Run("reclosed without an observed reopen", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s, issues := NewTriageStore(db), issue.NewPGStore(db)
		const ref = "inc-0000000000000f07"
		id := accept(t, db, "fp-poll-reclose", ref, 1)
		ids := writeIssues(t, db, id)
		first := scalar[time.Time](t, db, `SELECT now()`).UTC().Truncate(time.Microsecond)
		if _, err := issues.RecordClosed(ctx, ids[0], first, "completed"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.MarkFixed(ctx, ref); err != nil {
			t.Fatal(err)
		}
		for _, to := range []string{TriageInvestigating, TriageWillFix} {
			if _, _, err := s.Triage(ctx, Transition{Ref: ref, To: to, Actor: approver}); err != nil {
				t.Fatalf("move to %s: %v", to, err)
			}
		}
		rows, err := issues.ClaimPoll(ctx, 100, 0, []string{"github"})
		if err != nil || len(rows) != 1 || !rows[0].Closed || !rows[0].ClosedAt.Equal(first) || rows[0].Reason != "completed" {
			t.Fatalf("claim = %+v %v, want the recorded close", rows, err)
		}
		if ok, err := issues.RecordClosed(ctx, ids[0], first, "completed"); ok || err != nil {
			t.Fatalf("same close recorded again: %v %v", ok, err)
		}
		if refs, _ := s.ReadyToFix(ctx, 10); len(refs) != 0 {
			t.Fatalf("ready on the earlier cycle's close: %v", refs)
		}
		if ok, err := issues.RecordClosed(ctx, ids[0], time.Now(), "not_planned"); !ok || err != nil {
			t.Fatalf("later close not recorded: %v %v", ok, err)
		}
		if reason := scalar[string](t, db, `SELECT close_reason FROM issues WHERE id = $1`, ids[0]); reason != "not_planned" {
			t.Fatalf("close_reason = %q", reason)
		}
		if _, changed, err := s.MarkFixed(ctx, ref); err != nil || !changed {
			t.Fatalf("fix after the issue closed again: %v %v", changed, err)
		}
	})

	t.Run("0009 is rerunnable", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		applyMigrations(t, db, "0009_issue_poller.sql")
		if n := scalar[int](t, db, `SELECT count(*) FROM pg_indexes WHERE indexname IN ('issues_poll_idx', 'incidents_fixed_settled_idx')`); n != 2 {
			t.Fatalf("%d poller indexes", n)
		}
	})
}
