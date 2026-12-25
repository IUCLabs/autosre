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

func readDB(t *testing.T, row []any, events [][]any, links [][]any) (*pgfake.DB, *[]any) {
	t.Helper()
	var eventArgs []any
	return &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		switch sql {
		case readOnlySQL:
			return nil, nil
		case getSQL:
			if a[0] != testRef || row == nil {
				return nil, nil
			}
			return [][]any{row}, nil
		case linksSQL:
			return links, nil
		case eventsSQL:
			eventArgs = a
			return events, nil
		}
		t.Fatalf("unexpected %s", sql)
		return nil, nil
	}}, &eventArgs
}

// A detail read is one read-only snapshot: the incident, its links both ways and its timeline oldest first.
func TestGetReadsIncidentLinksAndTimeline(t *testing.T) {
	later := t0.Add(time.Hour)
	db, eventArgs := readDB(t, viewRow(StateOpen, TriageInvestigating, "looking"),
		[][]any{
			{TriageNew, TriageInvestigating, "sam", "human", "looking", later},
			{nil, TriageNew, "autosre", "system", nil, t0},
		},
		[][]any{{int64(9), int64(7), LinkRecurrenceOf, targetRef, testRef, "autosre", "system", t0}})
	d, err := NewTriageStore(db).Get(context.Background(), testRef)
	if err != nil {
		t.Fatal(err)
	}
	if d.Ref != testRef || d.TriageState != TriageInvestigating || d.TriageReason != "looking" || d.AlertStatus != statusFiring || d.Labels["alertname"] != "X" {
		t.Fatalf("view = %+v", d.View)
	}
	wantEvents := []TimelineEvent{
		{To: TriageNew, Actor: "autosre", ActorClass: "system", CreatedAt: t0},
		{From: TriageNew, To: TriageInvestigating, Actor: "sam", ActorClass: "human", Reason: "looking", CreatedAt: later},
	}
	if !reflect.DeepEqual(d.Events, wantEvents) || d.EventsTruncated {
		t.Fatalf("events = %+v truncated=%v", d.Events, d.EventsTruncated)
	}
	if want := []Link{{Kind: LinkRecurrenceOf, Direction: LinkInbound, Ref: targetRef, Actor: "autosre", ActorClass: "system", CreatedAt: t0}}; !reflect.DeepEqual(d.Links, want) {
		t.Fatalf("links = %+v", d.Links)
	}
	if !reflect.DeepEqual(*eventArgs, []any{int64(7), MaxEvents + 1}) {
		t.Fatalf("event args = %v", *eventArgs)
	}
	if want := []string{"begin", readOnlySQL, getSQL, linksSQL, eventsSQL, "commit"}; !reflect.DeepEqual(db.Log(), want) {
		t.Fatalf("log = %q", db.Log())
	}
}

// Past MaxEvents the newest are kept, so the timeline always ends at the current state.
func TestGetTruncatesOldestEvents(t *testing.T) {
	events := make([][]any, MaxEvents+1)
	for i := range events {
		events[i] = []any{TriageInvestigating, TriageNeedsInfo, "sam", "human", nil, now.Add(-time.Duration(i) * time.Minute)}
	}
	db, _ := readDB(t, viewRow(StateOpen, TriageNeedsInfo, nil), events, nil)
	d, err := NewTriageStore(db).Get(context.Background(), testRef)
	if err != nil {
		t.Fatal(err)
	}
	if !d.EventsTruncated || len(d.Events) != MaxEvents || !d.Events[len(d.Events)-1].CreatedAt.Equal(now) {
		t.Fatalf("truncated=%v len=%d last=%v", d.EventsTruncated, len(d.Events), d.Events[len(d.Events)-1].CreatedAt)
	}
	if d.Links == nil {
		t.Fatal("an incident with no links must show an empty list")
	}
}

func TestGetNotFound(t *testing.T) {
	db, _ := readDB(t, nil, nil, nil)
	if _, err := NewTriageStore(db).Get(context.Background(), testRef); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if want := []string{"begin", readOnlySQL, getSQL, "rollback"}; !reflect.DeepEqual(db.Log(), want) {
		t.Fatalf("log = %q", db.Log())
	}
}

// Reads take no row lock, so a detail view never waits on or blocks triage and the processor.
func TestReadSQLTakesNoLocks(t *testing.T) {
	for name, sql := range map[string]string{"getSQL": getSQL, "eventsSQL": eventsSQL, "listSQL": listSQL} {
		if strings.Contains(sql, " FOR ") {
			t.Errorf("%s locks rows", name)
		}
	}
	if !strings.Contains(readOnlySQL, "READ ONLY") {
		t.Error("detail reads must run read-only")
	}
}

// Search terms reach the list as bound parameters: q as text, labels as a jsonb containment object.
func TestListSearchArgs(t *testing.T) {
	var args []any
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		if sql == listSQL {
			args = a
		}
		return nil, nil
	}}
	f := Filter{Query: "Disk Full", Labels: map[string]string{"alertname": "X", "namespace": "a'b"}, Limit: 10, Now: now}
	if _, err := NewTriageStore(db).List(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if args[8] != "Disk Full" || !reflect.DeepEqual(args[9], f.Labels) {
		t.Fatalf("search args = %v", args)
	}
	for _, want := range []string{"jsonb_each_text(labels)", "jsonb_each_text(annotations)", "triage_reason", "labels @> $10", "strpos(lower("} {
		if !strings.Contains(listSQL, want) {
			t.Errorf("listSQL lacks %q", want)
		}
	}
	if strings.Contains(listSQL, "LIKE") {
		t.Error("q must match literally, not as a LIKE pattern")
	}
}
