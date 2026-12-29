package incident

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/pgfake"
)

func readDB(t *testing.T, row []any, events [][]any, links [][]any) (*pgfake.DB, *[]any) {
	t.Helper()
	return readDBWith(t, row, events, links, nil)
}

// readDBWith also answers the investigation reads from inv, keyed by statement.
func readDBWith(t *testing.T, row []any, events [][]any, links [][]any, inv map[string][][]any) (*pgfake.DB, *[]any) {
	t.Helper()
	var eventArgs []any
	return &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		switch sql {
		case dbread.ReadOnlySQL, dbread.TimeoutSQL:
			return nil, nil
		case getSQL:
			if a[0] != testRef || row == nil {
				return nil, nil
			}
			return [][]any{row}, nil
		case detailLinksSQL:
			return links, nil
		case eventsSQL:
			eventArgs = a
			return events, nil
		case runsSQL, findingsSQL, recommendationsSQL:
			if a[0] != int64(7) {
				t.Fatalf("%s args = %v", sql, a)
			}
			return inv[sql], nil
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
			{EventFinding, TriageNeedsInfo, TriageNeedsInfo, "investigator", "llm", "cause finding", nil, nil, later.Add(2 * time.Minute)},
			{EventTriage, TriageInvestigating, TriageNeedsInfo, "alice", "human", "logs?", "wiki", "sub-alice", later.Add(time.Minute)},
			{EventTriage, TriageNew, TriageInvestigating, "sam", "human", "looking", nil, nil, later},
			{EventTriage, nil, TriageNew, "autosre", "system", nil, nil, nil, t0},
		},
		[][]any{{int64(9), int64(7), LinkRecurrenceOf, targetRef, testRef, "autosre", "system", t0}})
	d, err := NewTriageStore(db).Get(context.Background(), testRef, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Ref != testRef || d.TriageState != TriageInvestigating || d.TriageReason != "looking" || d.AlertStatus != statusFiring || d.Labels["alertname"] != "X" {
		t.Fatalf("view = %+v", d.View)
	}
	wantEvents := []TimelineEvent{
		{Kind: EventTriage, To: TriageNew, Actor: "autosre", ActorClass: "system", CreatedAt: t0},
		{Kind: EventTriage, From: TriageNew, To: TriageInvestigating, Actor: "sam", ActorClass: "human", Reason: "looking", CreatedAt: later},
		{Kind: EventTriage, From: TriageInvestigating, To: TriageNeedsInfo, Actor: "alice", ActorClass: "human", Reason: "logs?", Via: "wiki", Subject: "sub-alice", CreatedAt: later.Add(time.Minute)},
		{Kind: EventFinding, From: TriageNeedsInfo, To: TriageNeedsInfo, Actor: "investigator", ActorClass: "llm", Reason: "cause finding", CreatedAt: later.Add(2 * time.Minute)},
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
	if want := []string{"begin", dbread.ReadOnlySQL, dbread.TimeoutSQL, getSQL, detailLinksSQL, eventsSQL, runsSQL, findingsSQL, recommendationsSQL, "commit"}; !reflect.DeepEqual(db.Log(), want) {
		t.Fatalf("log = %q", db.Log())
	}
}

// Past MaxEvents the newest are kept, so the timeline always ends at the current state.
func TestGetTruncatesOldestEvents(t *testing.T) {
	events := make([][]any, MaxEvents+1)
	for i := range events {
		events[i] = []any{EventTriage, TriageInvestigating, TriageNeedsInfo, "sam", "human", nil, nil, nil, now.Add(-time.Duration(i) * time.Minute)}
	}
	db, _ := readDB(t, viewRow(StateOpen, TriageNeedsInfo, nil), events, nil)
	d, err := NewTriageStore(db).Get(context.Background(), testRef, nil)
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
	if _, err := NewTriageStore(db).Get(context.Background(), testRef, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if want := []string{"begin", dbread.ReadOnlySQL, dbread.TimeoutSQL, getSQL, "rollback"}; !reflect.DeepEqual(db.Log(), want) {
		t.Fatalf("log = %q", db.Log())
	}
}

// Reads take no row lock, so a detail view never waits on or blocks triage and the processor.
func TestReadSQLTakesNoLocks(t *testing.T) {
	for name, sql := range map[string]string{"getSQL": getSQL, "eventsSQL": eventsSQL, "listSQL": listSQL, "detailLinksSQL": detailLinksSQL,
		"runsSQL": runsSQL, "findingsSQL": findingsSQL, "recommendationsSQL": recommendationsSQL} {
		if strings.Contains(sql, " FOR ") {
			t.Errorf("%s locks rows", name)
		}
	}
}

// Past MaxInboundLinks the newest inbound links are kept; outbound links are never dropped.
func TestGetTruncatesOldestInboundLinks(t *testing.T) {
	links := [][]any{{int64(7), int64(99), LinkDuplicateOf, testRef, "inc-00000000000000cc", "ben", "human", t0}}
	for i := range MaxInboundLinks + 1 {
		links = append(links, []any{int64(100 + i), int64(7), LinkDuplicateOf, "inc-00000000000000dd", testRef, "ben", "human", t0.Add(time.Duration(i) * time.Second)})
	}
	var linkArgs []any
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		switch sql {
		case getSQL:
			return [][]any{viewRow(StateOpen, TriageNew, nil)}, nil
		case detailLinksSQL:
			linkArgs = a
			return links, nil
		}
		return nil, nil
	}}
	d, err := NewTriageStore(db).Get(context.Background(), testRef, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(linkArgs, []any{int64(7), MaxInboundLinks + 1}) {
		t.Fatalf("link args = %v", linkArgs)
	}
	if !d.LinksTruncated || len(d.Links) != MaxInboundLinks+1 || d.Links[0].Direction != LinkOutbound || !d.Links[1].CreatedAt.Equal(t0.Add(time.Second)) {
		t.Fatalf("truncated=%v len=%d first=%+v second=%+v", d.LinksTruncated, len(d.Links), d.Links[0], d.Links[1])
	}
	db, _ = readDB(t, viewRow(StateOpen, TriageNew, nil), nil, links[:2])
	if d, err := NewTriageStore(db).Get(context.Background(), testRef, nil); err != nil || d.LinksTruncated || len(d.Links) != 2 {
		t.Fatalf("under the cap: truncated=%v links=%d err=%v", d.LinksTruncated, len(d.Links), err)
	}
}

// also runs inside the detail's read-only transaction, after the timeline and investigation, and its error rolls the read back.
func TestGetRunsAlsoInTheSnapshot(t *testing.T) {
	db, _ := readDB(t, viewRow(StateOpen, TriageNew, nil), nil, nil)
	var got pgx.Tx
	_, err := NewTriageStore(db).Get(context.Background(), testRef, func(_ context.Context, tx pgx.Tx) error {
		got = tx
		return errors.New("issues failed")
	})
	if err == nil || got == nil {
		t.Fatalf("err=%v tx=%v", err, got)
	}
	if want := []string{"begin", dbread.ReadOnlySQL, dbread.TimeoutSQL, getSQL, detailLinksSQL, eventsSQL, runsSQL, findingsSQL, recommendationsSQL, "rollback"}; !reflect.DeepEqual(db.Log(), want) {
		t.Fatalf("log = %q", db.Log())
	}
}

// The store bounds each statement by the caller's deadline, so a cancelled request cannot leave a query running.
func TestReadsSetStatementTimeoutFromDeadline(t *testing.T) {
	var timeouts []any
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		switch sql {
		case dbread.TimeoutSQL:
			timeouts = append(timeouts, a[0])
		case getSQL:
			return [][]any{viewRow(StateOpen, TriageNew, nil)}, nil
		}
		return nil, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s := NewTriageStore(db)
	if _, err := s.Get(ctx, testRef, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(ctx, Filter{Limit: 10, Now: now}); err != nil {
		t.Fatal(err)
	}
	if len(timeouts) != 2 {
		t.Fatalf("statement timeouts = %v", timeouts)
	}
	for _, v := range timeouts {
		ms, err := strconv.Atoi(v.(string))
		if err != nil || ms <= 0 || ms > 2000 {
			t.Fatalf("statement_timeout %v is not bounded by the 2s deadline", v)
		}
	}
	if log := db.Log(); log[1] != dbread.ReadOnlySQL {
		t.Fatalf("list is not read-only: %q", log)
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

// A detail read carries the incident's runs, findings and recommendations from the same snapshot, oldest first.
func TestGetReadsInvestigation(t *testing.T) {
	later := t0.Add(time.Hour)
	db, _ := readDBWith(t, viewRow(StateOpen, TriageInvestigating, nil), nil, nil, map[string][][]any{
		runsSQL: {{int64(1), "inv-1", RunFailed, "budget", "investigator", "llm", nil, nil, t0, later, true}},
		findingsSQL: {
			{"inv-1", "cause", "disk full", []Evidence{{Type: "logs", Ref: "q"}}, "investigator", "llm", nil, t0},
			{nil, "observation", "only canary", nil, "carl", "human", "wiki", later},
		},
		recommendationsSQL: {{"inv-1", TriageDuplicate, targetRef, "same disk", "high", "investigator", "llm", nil, later}},
	})
	d, err := NewTriageStore(db).Get(context.Background(), testRef, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantRuns := []Run{{RunID: "inv-1", Status: RunFailed, Error: "budget", Actor: "investigator", ActorClass: "llm", CreatedAt: t0, UpdatedAt: later, HasTranscript: true}}
	wantFindings := []Finding{
		{RunID: "inv-1", Kind: "cause", Text: "disk full", Evidence: []Evidence{{Type: "logs", Ref: "q"}}, Actor: "investigator", ActorClass: "llm", CreatedAt: t0},
		{Kind: "observation", Text: "only canary", Evidence: []Evidence{}, Actor: "carl", ActorClass: "human", Via: "wiki", CreatedAt: later},
	}
	wantRecs := []Recommendation{{RunID: "inv-1", State: TriageDuplicate, DuplicateOf: targetRef, Rationale: "same disk", Confidence: "high", Actor: "investigator", ActorClass: "llm", CreatedAt: later}}
	if !reflect.DeepEqual(d.Runs, wantRuns) || !reflect.DeepEqual(d.Findings, wantFindings) || !reflect.DeepEqual(d.Recommendations, wantRecs) {
		t.Fatalf("runs=%+v findings=%+v recs=%+v", d.Runs, d.Findings, d.Recommendations)
	}
	db, _ = readDB(t, viewRow(StateOpen, TriageInvestigating, nil), nil, nil)
	if d, err := NewTriageStore(db).Get(context.Background(), testRef, nil); err != nil || d.Runs == nil || d.Findings == nil || d.Recommendations == nil {
		t.Fatalf("an incident with no investigation must show empty lists: %+v err=%v", d, err)
	}
}
