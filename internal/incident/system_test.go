package incident

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/pgfake"
)

// systemDB answers the triage statements, plus the ready check a system move runs under the incident's locks.
type systemDB struct {
	triageDB
	ready     bool
	readySQL  string
	readyArgs []any
}

func (d *systemDB) handler(sql string, args []any) ([][]any, error) {
	if sql == fixReadySQL || sql == closeReadySQL {
		d.readySQL, d.readyArgs = sql, args
		return [][]any{{d.ready}}, nil
	}
	return d.triageDB.handler(sql, args)
}

func newSystemStore(d *systemDB) (*TriageStore, *pgfake.DB) {
	db := &pgfake.DB{Handler: d.handler}
	return NewTriageStore(db), db
}

func TestMarkFixedChecksIssuesUnderLocks(t *testing.T) {
	d := &systemDB{triageDB: triageDB{row: viewRow(StateOpen, TriageWillFix, nil)}, ready: true}
	s, db := newSystemStore(d)
	v, changed, err := s.MarkFixed(context.Background(), testRef)
	if err != nil || !changed || v.TriageState != TriageFixed || v.TriageActorClass != "system" || v.TriageReason != FixedReason {
		t.Fatalf("changed=%v err=%v view=%+v", changed, err, v)
	}
	if got := db.Log()[1:5]; !reflect.DeepEqual(got, []string{fingerprintSQL, lockSQL, byRefSQL, fixReadySQL}) {
		t.Fatalf("ready check not made after the fingerprint and row locks: %q", got)
	}
	if !reflect.DeepEqual(d.readyArgs, []any{int64(7)}) {
		t.Fatalf("ready args = %v", d.readyArgs)
	}
	if !reflect.DeepEqual(d.events, [][]any{{int64(7), TriageWillFix, TriageFixed, "autosre", "system", FixedReason, now, nil, nil}}) {
		t.Fatalf("event args = %v", d.events)
	}
	if len(d.settled) != 0 {
		t.Fatalf("fixed settled issues: %v", d.settled)
	}
}

func TestCloseFixedChecksAlertUnderLocks(t *testing.T) {
	d := &systemDB{triageDB: triageDB{row: viewRow(StateResolved, TriageFixed, nil)}, ready: true}
	s, _ := newSystemStore(d)
	v, changed, err := s.CloseFixed(context.Background(), testRef, 90*time.Minute)
	if err != nil || !changed || v.TriageState != TriageClosed || v.TriageReason != ClosedReason {
		t.Fatalf("changed=%v err=%v view=%+v", changed, err, v)
	}
	if d.readySQL != closeReadySQL || !reflect.DeepEqual(d.readyArgs, []any{int64(7), float64(5400)}) {
		t.Fatalf("ready = %q %v", d.readySQL, d.readyArgs)
	}
	if !reflect.DeepEqual(d.events, [][]any{{int64(7), TriageFixed, TriageClosed, "autosre", "system", ClosedReason, now, nil, nil}}) {
		t.Fatalf("event args = %v", d.events)
	}
}

func TestSystemMovesRefuseWhenNotReady(t *testing.T) {
	cases := []struct {
		name  string
		row   []any
		ready bool
		move  func(*TriageStore) error
		want  error
	}{
		{"issue reopened", viewRow(StateOpen, TriageWillFix, nil), false, func(s *TriageStore) error {
			_, _, err := s.MarkFixed(context.Background(), testRef)
			return err
		}, ErrNotReady},
		{"left will_fix", viewRow(StateOpen, TriageInvestigating, nil), true, func(s *TriageStore) error {
			_, _, err := s.MarkFixed(context.Background(), testRef)
			return err
		}, ErrStale},
		{"alert refired", viewRow(StateOpen, TriageFixed, nil), false, func(s *TriageStore) error {
			_, _, err := s.CloseFixed(context.Background(), testRef, time.Hour)
			return err
		}, ErrNotReady},
		{"reopened by a person", viewRow(StateResolved, TriageInvestigating, nil), true, func(s *TriageStore) error {
			_, _, err := s.CloseFixed(context.Background(), testRef, time.Hour)
			return err
		}, ErrStale},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &systemDB{triageDB: triageDB{row: tc.row}, ready: tc.ready}
			s, db := newSystemStore(d)
			if err := tc.move(s); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if len(d.updates) != 0 || len(d.events) != 0 {
				t.Fatalf("refused move wrote: %v %v", d.updates, d.events)
			}
			if got := db.Log(); got[len(got)-1] != "rollback" {
				t.Fatalf("refused move not rolled back: %q", got)
			}
		})
	}
}

func TestReadyLists(t *testing.T) {
	var asked [][]any
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		asked = append(asked, append([]any{sql}, args...))
		return [][]any{{"inc-a"}, {"inc-b"}}, nil
	}}
	s := NewTriageStore(db)
	fix, err := s.ReadyToFix(context.Background(), 10)
	if err != nil || !reflect.DeepEqual(fix, []string{"inc-a", "inc-b"}) {
		t.Fatalf("ReadyToFix = %v, %v", fix, err)
	}
	if _, err := s.ReadyToClose(context.Background(), 30*time.Minute, 5); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(asked, [][]any{{readyToFixSQL, 10}, {readyToCloseSQL, 5, float64(1800)}}) {
		t.Fatalf("asked = %v", asked)
	}
}

// The fix condition must wait for unsent and failed issues and need one closed in the current will_fix cycle; the close
// condition must time the cooldown from the later of the resolve and the fix, by the database clock.
func TestSystemConditions(t *testing.T) {
	for _, want := range []string{"s.state = 'created' AND s.closed_at >= i.triage_at", "'pending', 'held', 'failed'", "s.closed_at IS NULL"} {
		if !strings.Contains(allClosedCond, want) {
			t.Errorf("fix condition lacks %q", want)
		}
	}
	for _, sql := range []string{readyToCloseSQL, closeReadySQL} {
		if !strings.Contains(sql, "i.state = 'resolved'") || !strings.Contains(sql, "GREATEST(i.resolved_at, i.triage_at) <= now() -") {
			t.Errorf("close condition must time the cooldown from the resolve and the fix by the database clock: %s", sql)
		}
	}
	if !strings.Contains(readyToCloseSQL, "ORDER BY GREATEST(i.resolved_at, i.triage_at), i.id") {
		t.Errorf("close sweep must walk in the order of its index: %s", readyToCloseSQL)
	}
	if !strings.Contains(readyToFixSQL, "triage_state = 'will_fix'") || !strings.Contains(readyToCloseSQL, "triage_state = 'fixed'") {
		t.Error("ready lists select the wrong states")
	}
}
