package incident

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/pgfake"
	"github.com/IUCLabs/autosre/migrations"
)

const (
	testRef   = "inc-00000000000000aa"
	targetRef = "inc-00000000000000bb"
)

func viewRow(state, triage string, reason any) []any {
	return []any{int64(7), testRef, state, map[string]string{"alertname": "X"}, map[string]string{}, t0, t0, nil, 0, 2,
		triage, reason, "autosre", "system", nil, nil, t0, t0}
}

type triageDB struct {
	row     []any
	updates [][]any
	events  [][]any
	healed  [][]any
	updErr  error
	locks   [][]any
	newer   bool
	asked   [][]any
	held    int
	settled []settled
	settErr error
	// links are linksSQL rows; targets maps refs to ids for idByRefSQL; cycle answers cycleSQL.
	links   [][]any
	targets map[string]int64
	cycle   bool
	linked  [][]any
	missing [][]any
	retired [][]any
	cycles  [][]any
}

type settled struct {
	sql  string
	args []any
}

func (d *triageDB) handler(sql string, args []any) ([][]any, error) {
	switch sql {
	case fingerprintSQL:
		if args[0] != testRef || d.row == nil {
			return nil, nil
		}
		return [][]any{{"fp-x"}}, nil
	case lockSQL:
		d.locks = append(d.locks, args)
		return [][]any{{}}, nil
	case byRefSQL:
		if args[0] != testRef || d.row == nil {
			return nil, nil
		}
		return [][]any{d.row}, nil
	case newerSQL:
		d.asked = append(d.asked, args)
		return [][]any{{d.newer}}, nil
	case healCreatedSQL:
		d.healed = append(d.healed, args)
		return [][]any{{}}, nil
	case triageSQL:
		if d.updErr != nil {
			return nil, d.updErr
		}
		d.updates = append(d.updates, args)
		return [][]any{{now}}, nil
	case eventSQL:
		d.events = append(d.events, args)
		return [][]any{{int64(90 + len(d.events))}}, nil
	case linksSQL:
		return d.links, nil
	case idByRefSQL:
		if id, ok := d.targets[args[0].(string)]; ok {
			return [][]any{{id}}, nil
		}
		return nil, nil
	case cycleSQL:
		d.cycles = append(d.cycles, args)
		return [][]any{{d.cycle}}, nil
	case duplicateLinkSQL:
		d.linked = append(d.linked, args)
		return [][]any{{}}, nil
	case missingDuplicateLinkSQL:
		d.missing = append(d.missing, args)
		return [][]any{{}}, nil
	case retireDuplicateSQL:
		d.retired = append(d.retired, args)
		return make([][]any, len(d.links)), nil
	case releaseSQL, cancelSQL:
		if d.settErr != nil {
			return nil, d.settErr
		}
		d.settled = append(d.settled, settled{sql, args})
		return make([][]any, d.held), nil
	}
	return nil, errors.New("unexpected statement")
}

func newTriageStore(d *triageDB) (*TriageStore, *pgfake.DB) {
	db := &pgfake.DB{Handler: d.handler}
	return NewTriageStore(db), db
}

func TestTriageStoreRecordsTransitionAndEvent(t *testing.T) {
	d := &triageDB{row: viewRow(StateOpen, TriageInvestigating, nil)}
	s, db := newTriageStore(d)
	v, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageWontFix, Reason: "known flake", Actor: approver})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if v.TriageState != TriageWontFix || v.TriageReason != "known flake" || v.TriageActor != "ben" || v.TriageActorClass != "human" || !v.TriageAt.Equal(now) {
		t.Fatalf("view = %+v", v)
	}
	if v.AlertStatus != "firing" || v.WontFixRefires != 2 {
		t.Fatalf("alert fields = %s %d", v.AlertStatus, v.WontFixRefires)
	}
	if !reflect.DeepEqual(d.updates, [][]any{{int64(7), TriageWontFix, "known flake", "ben", "human", nil, nil}}) {
		t.Fatalf("update args = %v", d.updates)
	}
	if !reflect.DeepEqual(d.events, [][]any{{int64(7), TriageInvestigating, TriageWontFix, "ben", "human", "known flake", now, nil, nil}}) {
		t.Fatalf("event args = %v", d.events)
	}
	if !reflect.DeepEqual(d.healed, [][]any{{int64(7), "autosre", "system"}}) {
		t.Fatalf("creation event not healed before the transition: %v", d.healed)
	}
	if got := db.Log(); got[0] != "begin" || got[len(got)-1] != "commit" {
		t.Fatalf("not one committed transaction: %q", got)
	}
	if got := db.Log()[1:4]; !reflect.DeepEqual(got, []string{fingerprintSQL, lockSQL, byRefSQL}) {
		t.Fatalf("fingerprint lock not taken before the row lock: %q", got)
	}
	if !reflect.DeepEqual(d.locks, [][]any{{lockClass, lockKey("fp-x")}}) {
		t.Fatalf("lock args = %v, want the processor's fingerprint lock", d.locks)
	}
}

// A person acting through a delegate is stored with the delegate and their OIDC sub on the incident and the event.
func TestTriageStoreRecordsDelegation(t *testing.T) {
	d := &triageDB{row: viewRow(StateOpen, TriageInvestigating, nil)}
	s, _ := newTriageStore(d)
	alice := auth.Actor{Name: "alice", Class: auth.ClassHuman, Approver: true, Via: "wiki", Subject: "sub-alice"}
	v, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageWillFix, Actor: alice})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if v.TriageActor != "alice" || v.TriageVia != "wiki" || v.TriageSubject != "sub-alice" {
		t.Fatalf("view = %+v", v)
	}
	if !reflect.DeepEqual(d.updates, [][]any{{int64(7), TriageWillFix, nil, "alice", "human", "wiki", "sub-alice"}}) {
		t.Fatalf("update args = %v", d.updates)
	}
	if !reflect.DeepEqual(d.events, [][]any{{int64(7), TriageInvestigating, TriageWillFix, "alice", "human", nil, now, "wiki", "sub-alice"}}) {
		t.Fatalf("event args = %v", d.events)
	}
}

// Held issues follow the decision in the same transaction as the transition, citing its event; other moves leave them held.
func TestTriageStoreSettlesHeldIssues(t *testing.T) {
	cases := []struct {
		name      string
		from      string
		tr        Transition
		sql       string
		released  int64
		cancelled int64
	}{
		{"will_fix releases", TriageInvestigating, Transition{Ref: testRef, To: TriageWillFix, Actor: approver}, releaseSQL, 3, 0},
		{"wont_fix cancels", TriageNew, Transition{Ref: testRef, To: TriageWontFix, Reason: "noise", Actor: approver}, cancelSQL, 0, 3},
		{"duplicate cancels", TriageInvestigating, Transition{Ref: testRef, To: TriageDuplicate, Reason: "same as another", DuplicateOf: targetRef, Actor: llm}, cancelSQL, 0, 3},
		{"investigating keeps them held", TriageNew, Transition{Ref: testRef, To: TriageInvestigating, Actor: llm}, "", 0, 0},
		{"needs_info keeps them held", TriageInvestigating, Transition{Ref: testRef, To: TriageNeedsInfo, Reason: "which host?", Actor: llm}, "", 0, 0},
		{"leaving will_fix for fixed keeps them held", TriageWillFix, Transition{Ref: testRef, To: TriageFixed, Actor: sys}, "", 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := &triageDB{row: viewRow(StateOpen, c.from, nil), held: 3, targets: map[string]int64{targetRef: 8}}
			s, db := newTriageStore(d)
			v, changed, err := s.Triage(context.Background(), c.tr)
			if err != nil || !changed {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
			if v.IssuesReleased != c.released || v.IssuesCancelled != c.cancelled {
				t.Fatalf("released=%d cancelled=%d, want %d %d", v.IssuesReleased, v.IssuesCancelled, c.released, c.cancelled)
			}
			if c.sql == "" {
				if len(d.settled) != 0 {
					t.Fatalf("%s touched held issues: %v", c.tr.To, d.settled)
				}
				return
			}
			if !reflect.DeepEqual(d.settled, []settled{{c.sql, []any{int64(7), int64(91)}}}) {
				t.Fatalf("settled = %v, want %s for incident 7 citing event 91", d.settled, c.sql)
			}
			log := db.Log()
			if log[len(log)-1] != "commit" || log[len(log)-2] != linksSQL || log[len(log)-3] != c.sql || !slices.Contains(log[len(log)-5:len(log)-3], eventSQL) {
				t.Fatalf("held issues not settled after the event in the transition's transaction: %q", log)
			}
		})
	}
}

// A failed release rolls back the transition too, so the incident never reads will_fix with its issues still held.
func TestTriageStoreSettleFailureRollsBack(t *testing.T) {
	d := &triageDB{row: viewRow(StateOpen, TriageInvestigating, nil), settErr: errors.New("boom")}
	s, db := newTriageStore(d)
	if _, _, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageWillFix, Actor: approver}); err == nil {
		t.Fatal("release error swallowed")
	}
	if got := db.Log(); got[len(got)-1] != "rollback" {
		t.Fatalf("not rolled back: %q", got)
	}
}

func TestSettleSQLTouchesOnlyHeld(t *testing.T) {
	for name, sql := range map[string]string{"release": releaseSQL, "cancel": cancelSQL} {
		if !strings.Contains(sql, "WHERE incident_id = $1 AND state = 'held'") || !strings.Contains(sql, "triage_event_id = $2") {
			t.Errorf("%s must move only the incident's held issues and cite the event: %s", name, sql)
		}
	}
	if !strings.Contains(releaseSQL, "state = 'pending'") || !strings.Contains(cancelSQL, "state = 'cancelled'") || !strings.Contains(eventSQL, "RETURNING id") {
		t.Error("release must queue, cancel must cancel, and the event must return its id")
	}
}

func TestTriageStoreRefusals(t *testing.T) {
	cases := []struct {
		name string
		row  []any
		tr   Transition
		want error
	}{
		{"unknown ref", nil, Transition{Ref: testRef, To: TriageInvestigating, Actor: llm}, ErrNotFound},
		{"llm sets will_fix", viewRow(StateOpen, TriageInvestigating, nil), Transition{Ref: testRef, To: TriageWillFix, Actor: llm}, ErrForbidden},
		{"plain human sets will_fix", viewRow(StateOpen, TriageInvestigating, nil), Transition{Ref: testRef, To: TriageWillFix, Actor: human}, ErrForbidden},
		{"system sets will_fix", viewRow(StateOpen, TriageNew, nil), Transition{Ref: testRef, To: TriageWillFix, Actor: sys}, ErrForbidden},
		{"no-op will_fix still needs the right", viewRow(StateOpen, TriageWillFix, nil), Transition{Ref: testRef, To: TriageWillFix, Actor: llm}, ErrForbidden},
		{"stale expectation", viewRow(StateOpen, TriageNeedsInfo, nil), Transition{Ref: testRef, To: TriageInvestigating, Expect: TriageNew, Actor: llm}, ErrStale},
		{"bad source", viewRow(StateOpen, TriageNew, nil), Transition{Ref: testRef, To: TriageClosed, Actor: human}, ErrInvalidTransition},
		{"wont_fix without reason", viewRow(StateOpen, TriageNew, nil), Transition{Ref: testRef, To: TriageWontFix, Actor: approver}, ErrReasonRequired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := &triageDB{row: c.row}
			s, db := newTriageStore(d)
			if _, _, err := s.Triage(context.Background(), c.tr); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if len(d.updates)+len(d.events)+len(d.healed)+len(d.settled) != 0 {
				t.Fatalf("refused transition wrote: %v %v %v %v", d.updates, d.events, d.healed, d.settled)
			}
			if got := db.Log(); got[len(got)-1] != "rollback" {
				t.Fatalf("refusal not rolled back: %q", got)
			}
		})
	}
}

func TestTriageStoreSameStateIsNoop(t *testing.T) {
	d := &triageDB{row: viewRow(StateResolved, TriageWillFix, "go")}
	s, _ := newTriageStore(d)
	v, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageWillFix, Expect: TriageWillFix, Actor: approver})
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if v.TriageState != TriageWillFix || v.TriageReason != "go" || v.AlertStatus != "resolved" {
		t.Fatalf("view = %+v", v)
	}
	if len(d.updates)+len(d.events)+len(d.settled) != 0 {
		t.Fatal("no-op wrote a transition or touched issues")
	}
}

// Reopening a closed incident while the alert already has an open one trips the unique index.
func TestTriageStoreMapsUniqueViolation(t *testing.T) {
	d := &triageDB{row: viewRow(StateResolved, TriageClosed, nil), updErr: &pgconn.PgError{Code: "23505"}}
	s, _ := newTriageStore(d)
	if _, _, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageInvestigating, Actor: human}); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v, want conflict", err)
	}
}

// Only the alert's newest incident may leave closed: the processor follows the newest, so an older reopened one would
// take the newer one's refires and leave it firing forever.
func TestTriageStoreReopenOnlyNewest(t *testing.T) {
	d := &triageDB{row: viewRow(StateResolved, TriageClosed, nil), newer: true}
	s, db := newTriageStore(d)
	if _, _, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageInvestigating, Actor: human}); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v, want conflict", err)
	}
	if !reflect.DeepEqual(d.asked, [][]any{{"fp-x", int64(7)}}) {
		t.Fatalf("newer args = %v", d.asked)
	}
	if len(d.updates)+len(d.events)+len(d.healed) != 0 {
		t.Fatalf("refused reopen wrote: %v %v %v", d.updates, d.events, d.healed)
	}
	if got := db.Log(); got[len(got)-1] != "rollback" || !reflect.DeepEqual(got[1:3], []string{fingerprintSQL, lockSQL}) {
		t.Fatalf("newest check not under the fingerprint lock: %q", got)
	}

	d = &triageDB{row: viewRow(StateResolved, TriageClosed, nil)}
	s, _ = newTriageStore(d)
	v, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageInvestigating, Actor: human})
	if err != nil || !changed || v.TriageState != TriageInvestigating || len(d.asked) != 1 || len(d.updates) != 1 {
		t.Fatalf("newest reopen: changed=%v err=%v view=%+v asked=%v", changed, err, v, d.asked)
	}

	d = &triageDB{row: viewRow(StateOpen, TriageInvestigating, nil), newer: true}
	s, _ = newTriageStore(d)
	if _, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageNeedsInfo, Reason: "which host?", Actor: human}); err != nil || !changed {
		t.Fatalf("move within triage: changed=%v err=%v", changed, err)
	}
	if len(d.asked) != 0 {
		t.Fatalf("newest check ran for a move that is not a reopen: %v", d.asked)
	}
}

func TestTriageStoreList(t *testing.T) {
	var args, linkArgs []any
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		if sql == linksSQL {
			linkArgs = a
			return [][]any{
				{int64(8), int64(7), LinkRecurrenceOf, targetRef, testRef, "autosre", "system", t0},
				{int64(7), int64(99), LinkDuplicateOf, testRef, "inc-00000000000000cc", "ben", "human", now},
			}, nil
		}
		if sql == dbread.ReadOnlySQL || sql == dbread.TimeoutSQL {
			return nil, nil
		}
		if sql == idByRefSQL {
			if a[0] != testRef {
				return nil, nil
			}
			return [][]any{{int64(7)}}, nil
		}
		if sql != listSQL {
			return nil, errors.New("unexpected statement")
		}
		args = a
		second := viewRow(StateResolved, TriageNew, nil)
		second[0], second[1] = int64(8), targetRef
		return [][]any{viewRow(StateOpen, TriageWontFix, "noise"), second}, nil
	}}
	open := true
	views, err := NewTriageStore(db).List(context.Background(), Filter{
		States: []string{TriageWontFix}, Open: &open, AlertStatus: "firing", StaleWontFix: true, Before: testRef, Limit: 50, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 2 || views[0].TriageReason != "noise" || views[0].AlertStatus != "firing" || views[1].AlertStatus != "resolved" {
		t.Fatalf("views = %+v", views)
	}
	if !reflect.DeepEqual(linkArgs, []any{[]int64{7, 8}}) {
		t.Fatalf("links asked for %v, want both listed incidents in one query", linkArgs)
	}
	wantLinks := [][]Link{
		{
			{Kind: LinkRecurrenceOf, Direction: LinkInbound, Ref: targetRef, Actor: "autosre", ActorClass: "system", CreatedAt: t0},
			{Kind: LinkDuplicateOf, Direction: LinkOutbound, Ref: "inc-00000000000000cc", Actor: "ben", ActorClass: "human", CreatedAt: now},
		},
		{{Kind: LinkRecurrenceOf, Direction: LinkOutbound, Ref: testRef, Actor: "autosre", ActorClass: "system", CreatedAt: t0}},
	}
	for i, v := range views {
		if !reflect.DeepEqual(v.Links, wantLinks[i]) {
			t.Fatalf("view %d links = %+v\nwant %+v", i, v.Links, wantLinks[i])
		}
	}
	want := []any{[]string{TriageWontFix}, true, StateOpen, true, now.Add(-WontFixReview), WontFixReview.Seconds(), int64(7), 50, nil, nil}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %v\nwant %v", args, want)
	}

	args = nil
	if _, err := NewTriageStore(db).List(context.Background(), Filter{Limit: 10, Now: now}); err != nil {
		t.Fatal(err)
	}
	if args[0] != nil || args[1] != nil || args[2] != nil || args[3] != false || args[6] != nil || args[8] != nil || args[9] != nil {
		t.Fatalf("empty filter args = %v", args)
	}

	args = nil
	if _, err := NewTriageStore(db).List(context.Background(), Filter{Before: "inc-00000000000000ff", Limit: 10, Now: now}); !errors.Is(err, ErrUnknownCursor) {
		t.Fatalf("unknown before: err = %v", err)
	}
	if args != nil {
		t.Fatal("listed with an unknown cursor")
	}
}

// Decision 11: the review list is wont_fix incidents set at least 30 days ago whose alert fired after that.
func TestStaleWontFixQuery(t *testing.T) {
	if WontFixReview != 30*24*time.Hour {
		t.Fatalf("review window = %s", WontFixReview)
	}
	for _, want := range []string{"triage_state = 'wont_fix'", "triage_at <= $5", "state = 'open' OR episode_starts_at >= triage_at + make_interval(secs => $6)"} {
		if !strings.Contains(listSQL, want) {
			t.Errorf("listSQL lacks %q", want)
		}
	}
	if !strings.Contains(byRefSQL, "FOR NO KEY UPDATE") {
		t.Error("triage must lock the incident row without blocking a link's foreign key share lock")
	}
}

// A move to duplicate writes its duplicate_of link after the event, citing it, once the link lock is held and the target
// is known not to duplicate this incident already.
func TestTriageStoreDuplicateWritesLink(t *testing.T) {
	d := &triageDB{row: viewRow(StateOpen, TriageInvestigating, nil), targets: map[string]int64{targetRef: 8},
		links: [][]any{{int64(7), int64(8), LinkDuplicateOf, testRef, targetRef, "claude", "llm", now}}}
	s, db := newTriageStore(d)
	v, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageDuplicate, Reason: "same disk", DuplicateOf: targetRef, Actor: llm})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if !reflect.DeepEqual(d.cycles, [][]any{{int64(8), int64(7)}}) {
		t.Fatalf("cycle check args = %v", d.cycles)
	}
	if !reflect.DeepEqual(d.locks, [][]any{{lockClass, lockKey("fp-x")}, {linkLockClass, linkLockKey}}) {
		t.Fatalf("locks = %v, want the fingerprint lock then the link lock", d.locks)
	}
	if !reflect.DeepEqual(d.linked, [][]any{{int64(7), int64(8), "investigator", "llm", int64(91), now}}) {
		t.Fatalf("link args = %v", d.linked)
	}
	log := db.Log()
	if !reflect.DeepEqual(log[1:5], []string{fingerprintSQL, lockSQL, lockSQL, byRefSQL}) {
		t.Fatalf("link lock not taken between the fingerprint lock and the row lock: %q", log)
	}
	ev, ln := slices.Index(log, eventSQL), slices.Index(log, duplicateLinkSQL)
	if ev < 0 || ln != ev+1 || slices.Index(log, cycleSQL) > ev || log[len(log)-1] != "commit" {
		t.Fatalf("link not written after a checked event in one transaction: %q", log)
	}
	if duplicateTarget(v) != targetRef || len(d.retired) != 0 {
		t.Fatalf("view links = %+v retired = %v", v.Links, d.retired)
	}
}

func TestTriageStoreDuplicateRefusals(t *testing.T) {
	dup := func(target string) Transition {
		return Transition{Ref: testRef, To: TriageDuplicate, Reason: "same", DuplicateOf: target, Actor: llm}
	}
	cases := []struct {
		name  string
		tr    Transition
		cycle bool
		begun bool
		want  error
	}{
		{"no target", dup(""), false, false, ErrTargetRequired},
		{"target on another state", Transition{Ref: testRef, To: TriageInvestigating, DuplicateOf: targetRef, Actor: llm}, false, false, ErrTargetUnexpected},
		{"itself", dup(testRef), false, false, ErrTargetSelf},
		{"unknown target", dup("inc-00000000000000ff"), false, true, ErrTargetNotFound},
		{"cycle", dup(targetRef), true, true, ErrTargetCycle},
		{"system may not set duplicate", Transition{Ref: testRef, To: TriageDuplicate, Reason: "same", DuplicateOf: targetRef, Actor: sys}, false, true, ErrForbidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := &triageDB{row: viewRow(StateOpen, TriageInvestigating, nil), targets: map[string]int64{targetRef: 8}, cycle: c.cycle}
			s, db := newTriageStore(d)
			if _, _, err := s.Triage(context.Background(), c.tr); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if len(d.updates)+len(d.events)+len(d.linked)+len(d.settled) != 0 {
				t.Fatalf("refused duplicate wrote: %v %v %v %v", d.updates, d.events, d.linked, d.settled)
			}
			log := db.Log()
			if !c.begun {
				if len(log) != 0 {
					t.Fatalf("malformed target reached the database: %q", log)
				}
				return
			}
			if log[len(log)-1] != "rollback" {
				t.Fatalf("not rolled back: %q", log)
			}
		})
	}
}

// A reopen from duplicate, or from a duplicate autosre closed, retires the duplicate_of link citing the reopen event;
// closing a duplicate keeps it.
func TestTriageStoreReopenRetiresDuplicateLink(t *testing.T) {
	for _, from := range []string{TriageDuplicate, TriageClosed} {
		t.Run(from, func(t *testing.T) {
			d := &triageDB{row: viewRow(StateResolved, from, "same")}
			s, _ := newTriageStore(d)
			if _, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageInvestigating, Actor: human}); err != nil || !changed {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
			if !reflect.DeepEqual(d.retired, [][]any{{int64(7), int64(91), now}}) {
				t.Fatalf("retire args = %v", d.retired)
			}
		})
	}
	d := &triageDB{row: viewRow(StateResolved, TriageDuplicate, "same")}
	s, _ := newTriageStore(d)
	if _, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageClosed, Actor: human}); err != nil || !changed {
		t.Fatalf("close: changed=%v err=%v", changed, err)
	}
	d2 := &triageDB{row: viewRow(StateOpen, TriageNew, nil)}
	s2, _ := newTriageStore(d2)
	if _, _, err := s2.Triage(context.Background(), Transition{Ref: testRef, To: TriageInvestigating, Actor: llm}); err != nil {
		t.Fatal(err)
	}
	if len(d.retired)+len(d2.retired) != 0 {
		t.Fatalf("retired a link on a move that is not a reopen: %v %v", d.retired, d2.retired)
	}
}

// Repeating duplicate with the same target changes nothing; naming a different one is refused rather than silently ignored.
func TestTriageStoreDuplicateSameState(t *testing.T) {
	link := [][]any{{int64(7), int64(8), LinkDuplicateOf, testRef, targetRef, "claude", "llm", now}}
	d := &triageDB{row: viewRow(StateOpen, TriageDuplicate, "same"), links: link}
	s, _ := newTriageStore(d)
	v, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageDuplicate, Reason: "again", DuplicateOf: targetRef, Actor: llm})
	if err != nil || changed || duplicateTarget(v) != targetRef {
		t.Fatalf("changed=%v err=%v links=%+v", changed, err, v.Links)
	}
	if _, _, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageDuplicate, Reason: "again", DuplicateOf: "inc-00000000000000cc", Actor: llm}); !errors.Is(err, ErrTargetChanged) {
		t.Fatalf("err = %v, want target changed", err)
	}
	if len(d.updates)+len(d.events)+len(d.linked) != 0 {
		t.Fatal("same-state duplicate wrote")
	}
}

// A duplicate recorded before links existed has no duplicate_of link; repeating duplicate checks the named target and writes it.
func TestTriageStoreDuplicateSameStateWritesMissingLink(t *testing.T) {
	d := &triageDB{row: viewRow(StateOpen, TriageDuplicate, "same"), targets: map[string]int64{targetRef: 8}}
	s, db := newTriageStore(d)
	_, changed, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageDuplicate, Reason: "again", DuplicateOf: targetRef, Actor: llm})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if !reflect.DeepEqual(d.cycles, [][]any{{int64(8), int64(7)}}) || !reflect.DeepEqual(d.missing, [][]any{{int64(7), int64(8), "investigator", "llm"}}) {
		t.Fatalf("cycles = %v missing links = %v", d.cycles, d.missing)
	}
	if len(d.updates)+len(d.events)+len(d.linked)+len(d.settled) != 0 || db.Log()[len(db.Log())-1] != "commit" {
		t.Fatalf("missing link wrote more than the link: %v %v %v %v %q", d.updates, d.events, d.linked, d.settled, db.Log())
	}
	for _, c := range []struct {
		target string
		cycle  bool
		want   error
	}{{"inc-00000000000000ff", false, ErrTargetNotFound}, {targetRef, true, ErrTargetCycle}} {
		d := &triageDB{row: viewRow(StateOpen, TriageDuplicate, "same"), targets: map[string]int64{targetRef: 8}, cycle: c.cycle}
		s, db := newTriageStore(d)
		if _, _, err := s.Triage(context.Background(), Transition{Ref: testRef, To: TriageDuplicate, Reason: "again", DuplicateOf: c.target, Actor: llm}); !errors.Is(err, c.want) {
			t.Fatalf("%s: err = %v, want %v", c.target, err, c.want)
		}
		if len(d.missing) != 0 || db.Log()[len(db.Log())-1] != "rollback" {
			t.Fatalf("%s: refused target wrote %v: %q", c.target, d.missing, db.Log())
		}
	}
}

func TestLinkSQLShape(t *testing.T) {
	if !strings.Contains(linksSQL, "retired_at IS NULL") || !strings.Contains(cycleSQL, "kind = 'duplicate_of' AND l.retired_at IS NULL") {
		t.Error("links and the cycle check must see only active links")
	}
	if !strings.Contains(cycleSQL, "UNION\n") || strings.Contains(cycleSQL, "UNION ALL") {
		t.Error("cycle walk must use UNION so a cycle already stored cannot loop forever")
	}
	if !strings.Contains(recurrenceSQL, "'recurrence_of'") || !strings.Contains(recurrenceSQL, "from_state IS NULL") {
		t.Error("recurrence link must cite the new incident's creation event")
	}
}

func TestLinksMigrationShape(t *testing.T) {
	b, err := migrations.FS.ReadFile("0008_incident_links.sql")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, want := range []string{
		"CHECK (kind IN ('duplicate_of', 'recurrence_of', 'related'))",
		"CHECK (from_incident_id <> to_incident_id)",
		"event_id         BIGINT REFERENCES incident_events (id)",
		"ON incident_links (from_incident_id)\n    WHERE kind = 'duplicate_of' AND retired_at IS NULL",
		"ON incident_links (from_incident_id)\n    WHERE kind = 'recurrence_of';",
		") p ON p.triage_state = 'closed'",
		"WHERE NOT EXISTS (SELECT 1 FROM incident_links l WHERE l.from_incident_id = n.id AND l.kind = 'recurrence_of')",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("0008 lacks %q", want)
		}
	}
}
