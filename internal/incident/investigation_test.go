package incident

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/pgfake"
)

var (
	investigator = auth.Actor{Name: "investigator", Class: auth.ClassLLM}
	carl         = auth.Actor{Name: "carl", Class: auth.ClassHuman, Via: "wiki", Subject: "sub-carl"}
)

func TestCheckRunStatus(t *testing.T) {
	for _, c := range []struct {
		from, to string
		changed  bool
		err      error
	}{
		{"", RunQueued, true, nil},
		{"", RunRunning, true, nil},
		{"", RunSucceeded, false, ErrRunStatus},
		{"", RunFailed, false, ErrRunStatus},
		{"", "done", false, ErrRunStatus},
		{RunQueued, RunRunning, true, nil},
		{RunQueued, RunFailed, true, nil},
		{RunRunning, RunSucceeded, true, nil},
		{RunRunning, RunRunning, false, nil},
		{RunRunning, RunQueued, false, ErrRunStatus},
		{RunSucceeded, RunSucceeded, false, nil},
		{RunSucceeded, RunFailed, false, ErrRunFinished},
		{RunFailed, RunRunning, false, ErrRunFinished},
	} {
		changed, err := CheckRunStatus(c.from, c.to)
		if changed != c.changed || !errors.Is(err, c.err) {
			t.Errorf("%q -> %q: changed=%v err=%v, want %v %v", c.from, c.to, changed, err, c.changed, c.err)
		}
	}
}

func TestOwnsRunAndMayInvestigate(t *testing.T) {
	r := Run{Actor: "carl", ActorClass: "human", Subject: "sub-carl"}
	if !OwnsRun(r, carl) || OwnsRun(r, auth.Actor{Name: "carl", Class: auth.ClassHuman}) || OwnsRun(r, auth.Actor{Name: "carl", Class: auth.ClassLLM, Subject: "sub-carl"}) {
		t.Fatal("run ownership must match name, class and subject")
	}
	for a, want := range map[auth.Actor]bool{investigator: true, carl: true, auth.System: false, {Name: "wiki", Class: auth.ClassDelegate}: false} {
		if MayInvestigate(a) != want {
			t.Errorf("MayInvestigate(%v) != %v", a, want)
		}
	}
}

// invDB answers the investigation writes for incident 7 (testRef) in state investigating.
type invDB struct {
	run         []any
	hasRun      bool
	blockedArgs []any
	count       int
	counted     int
	same        []any
	sameArgs    []any
	conflict    bool
	targets     map[string]int64
	notes       [][]any
	inserted    map[string][]any
	updated     []any
	unpinned    []any
}

func (d *invDB) handler(sql string, a []any) ([][]any, error) {
	switch sql {
	case lockIncidentSQL:
		if a[0] != testRef {
			return nil, nil
		}
		return [][]any{{int64(7), TriageInvestigating}}, nil
	case runByIDSQL:
		if d.run == nil {
			return nil, nil
		}
		return [][]any{d.run}, nil
	case autoBlockedSQL:
		d.blockedArgs = a
		return [][]any{{d.hasRun}}, nil
	case countRunsSQL, countFindingsSQL:
		d.counted++
		return [][]any{{d.count}}, nil
	case sameFindingSQL:
		d.sameArgs = a
		if d.same == nil || !reflect.DeepEqual(a[7], d.same[0]) {
			return nil, nil
		}
		return [][]any{{d.same[1]}}, nil
	case insertRunSQL, insertFindingSQL:
		d.inserted[sql] = a
		return [][]any{rowTimes(sql)}, nil
	case insertRecommendationSQL:
		d.inserted[sql] = a
		if d.conflict {
			return nil, nil
		}
		return [][]any{{t0}}, nil
	case deletePinSQL:
		d.unpinned = a
		return nil, nil
	case shareQueueSQL:
		return nil, nil
	case updateRunSQL:
		d.updated = a
		return [][]any{{t0}}, nil
	case idByRefSQL:
		if id, ok := d.targets[a[0].(string)]; ok {
			return [][]any{{id}}, nil
		}
		return nil, nil
	case noteSQL:
		d.notes = append(d.notes, a)
		return nil, nil
	}
	return nil, errors.New("unexpected " + sql)
}

func rowTimes(sql string) []any {
	if sql == insertRunSQL {
		return []any{t0, t0}
	}
	return []any{t0}
}

func newInvDB(d *invDB) (*TriageStore, *invDB) {
	d.inserted = map[string][]any{}
	return NewTriageStore(&pgfake.DB{Handler: d.handler}), d
}

func runRow(status string, a auth.Actor) []any {
	var via, subject any
	if a.Via != "" {
		via, subject = a.Via, a.Subject
	}
	return []any{int64(3), "inv-1", status, nil, a.Name, string(a.Class), via, subject, t0, t0, false}
}

func TestRecordRunStartsAndMoves(t *testing.T) {
	s, d := newInvDB(&invDB{})
	r, changed, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-1", Status: RunQueued, Error: "ignored", Actor: investigator})
	if err != nil || !changed || r.Status != RunQueued || r.Error != "" || r.Actor != "investigator" {
		t.Fatalf("start: %+v %v %v", r, changed, err)
	}
	if got := d.inserted[insertRunSQL]; got[6] != RunQueued || got[7] != nil || got[8] != false {
		t.Fatalf("insert args = %v", got)
	}
	if want := []any{int64(7), TriageInvestigating, "investigator", "llm", "run inv-1 queued", nil, nil, EventRun}; !reflect.DeepEqual(d.notes[0], want) {
		t.Fatalf("note = %v", d.notes[0])
	}

	s, d = newInvDB(&invDB{run: runRow(RunRunning, investigator)})
	r, changed, err = s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-1", Status: RunFailed, Error: "budget", Actor: investigator})
	if err != nil || !changed || r.Status != RunFailed || r.Error != "budget" || !reflect.DeepEqual(d.updated, []any{int64(3), RunFailed, "budget", true}) {
		t.Fatalf("fail: %+v %v %v %v", r, changed, err, d.updated)
	}

	s, d = newInvDB(&invDB{run: runRow(RunRunning, investigator)})
	if _, changed, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-1", Status: RunRunning, Actor: investigator}); err != nil || changed || len(d.notes) != 0 {
		t.Fatalf("repeat: %v %v notes=%v", changed, err, d.notes)
	}
	s, _ = newInvDB(&invDB{run: runRow(RunRunning, investigator)})
	if _, _, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-1", Status: RunSucceeded, Actor: carl}); !errors.Is(err, ErrRunOwner) {
		t.Fatalf("other actor: %v", err)
	}
	s, _ = newInvDB(&invDB{count: MaxRuns})
	if _, _, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-2", Status: RunQueued, Actor: investigator}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("cap: %v", err)
	}
	s, _ = newInvDB(&invDB{})
	if _, _, err := s.RecordRun(context.Background(), RunUpdate{Ref: "inc-00000000000000ff", RunID: "inv-1", Status: RunQueued, Actor: investigator}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown incident: %v", err)
	}
	if _, _, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-1", Status: RunQueued, Actor: auth.System}); !errors.Is(err, ErrActorClass) {
		t.Fatalf("system: %v", err)
	}
	s, d = newInvDB(&invDB{count: MaxRuns})
	if _, _, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-2", Status: RunQueued, Actor: carl}); err != nil || d.counted != 0 {
		t.Fatalf("person past the llm cap: %v counted=%d", err, d.counted)
	}
}

func TestMayFailRun(t *testing.T) {
	for _, c := range []struct {
		a      auth.Actor
		status string
		want   bool
	}{
		{auth.System, RunFailed, true},
		{carl, RunFailed, true},
		{investigator, RunFailed, false},
		{auth.System, RunSucceeded, false},
		{carl, RunRunning, false},
		{auth.Actor{Name: "wiki", Class: auth.ClassDelegate}, RunFailed, false},
	} {
		if MayFailRun(c.a, c.status) != c.want {
			t.Errorf("MayFailRun(%v, %s) != %v", c.a, c.status, c.want)
		}
	}
}

func TestAbandonedRunFailedByOthers(t *testing.T) {
	for name, a := range map[string]auth.Actor{"system": auth.System, "person": carl} {
		s, d := newInvDB(&invDB{run: runRow(RunRunning, investigator)})
		r, changed, err := s.RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "inv-1", Status: RunFailed, Error: "owner gone", Actor: a})
		if err != nil || !changed || r.Status != RunFailed || r.Error != "owner gone" || r.Actor != "investigator" {
			t.Fatalf("%s fails: %+v %v %v", name, r, changed, err)
		}
		if !reflect.DeepEqual(d.updated, []any{int64(3), RunFailed, "owner gone", false}) || d.notes[0][2] != a.Name || d.notes[0][3] != string(a.Class) {
			t.Fatalf("%s: update %v note %v", name, d.updated, d.notes)
		}
	}
	for name, c := range map[string]struct {
		db  *invDB
		u   RunUpdate
		err error
	}{
		"person succeeds":     {&invDB{run: runRow(RunRunning, investigator)}, RunUpdate{Status: RunSucceeded, Actor: carl}, ErrRunOwner},
		"other llm fails":     {&invDB{run: runRow(RunRunning, investigator)}, RunUpdate{Status: RunFailed, Error: "x", Actor: auth.Actor{Name: "other", Class: auth.ClassLLM}}, ErrRunOwner},
		"system on finished":  {&invDB{run: runRow(RunSucceeded, investigator)}, RunUpdate{Status: RunFailed, Error: "x", Actor: auth.System}, ErrRunFinished},
		"system on no run":    {&invDB{}, RunUpdate{Status: RunFailed, Error: "x", Actor: auth.System}, ErrRunNotFound},
		"system moves status": {&invDB{run: runRow(RunQueued, investigator)}, RunUpdate{Status: RunRunning, Actor: auth.System}, ErrActorClass},
	} {
		s, d := newInvDB(c.db)
		c.u.Ref, c.u.RunID = testRef, "inv-1"
		if _, _, err := s.RecordRun(context.Background(), c.u); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", name, err, c.err)
		}
		if len(d.notes) != 0 || d.updated != nil || d.inserted[insertRunSQL] != nil {
			t.Errorf("%s: wrote %v %v %v", name, d.notes, d.updated, d.inserted)
		}
	}
}

func TestAddFindingRepeatAndCaps(t *testing.T) {
	stored := []Evidence{{Type: "logs", Ref: "q"}}
	s, d := newInvDB(&invDB{run: runRow(RunRunning, investigator), same: []any{stored, t0}, count: MaxFindings})
	f, created, err := s.AddFinding(context.Background(), NewFinding{Ref: testRef, RunID: "inv-1", Kind: "cause", Text: "oom", Evidence: stored, Actor: investigator})
	if err != nil || created || !reflect.DeepEqual(f.Evidence, stored) || !f.CreatedAt.Equal(t0) {
		t.Fatalf("repeat: %+v %v %v", f, created, err)
	}
	if len(d.notes) != 0 || d.inserted[insertFindingSQL] != nil || d.counted != 0 {
		t.Fatalf("repeat wrote: %v %v counted=%d", d.notes, d.inserted, d.counted)
	}

	for _, status := range []string{RunSucceeded, RunFailed} {
		s, d = newInvDB(&invDB{run: runRow(status, investigator), same: []any{stored, t0}})
		f, created, err = s.AddFinding(context.Background(), NewFinding{Ref: testRef, RunID: "inv-1", Kind: "cause", Text: "oom", Evidence: stored, Actor: investigator})
		if err != nil || created || !f.CreatedAt.Equal(t0) || len(d.notes) != 0 || d.inserted[insertFindingSQL] != nil {
			t.Fatalf("repeat after the run %s: %+v %v %v", status, f, created, err)
		}
		s, _ = newInvDB(&invDB{run: runRow(status, investigator), same: []any{stored, t0}})
		if _, _, err := s.AddFinding(context.Background(), NewFinding{Ref: testRef, RunID: "inv-1", Kind: "cause", Text: "new", Evidence: []Evidence{{Type: "logs", Ref: "q3"}}, Actor: investigator}); !errors.Is(err, ErrRunFinished) {
			t.Fatalf("new finding after the run %s: %v", status, err)
		}
	}
	s, _ = newInvDB(&invDB{run: runRow(RunSucceeded, carl), same: []any{stored, t0}})
	if _, _, err := s.AddFinding(context.Background(), NewFinding{Ref: testRef, RunID: "inv-1", Kind: "cause", Text: "oom", Evidence: stored, Actor: investigator}); !errors.Is(err, ErrRunOwner) {
		t.Fatalf("repeat under someone else's run: %v", err)
	}

	s, d = newInvDB(&invDB{run: runRow(RunRunning, investigator), same: []any{stored, t0}})
	other := []Evidence{{Type: "logs", Ref: "q2"}}
	f, created, err = s.AddFinding(context.Background(), NewFinding{Ref: testRef, RunID: "inv-1", Kind: "cause", Text: "oom", Evidence: other, Actor: investigator})
	if err != nil || !created || !reflect.DeepEqual(f.Evidence, other) {
		t.Fatalf("same text, other evidence: %+v %v %v", f, created, err)
	}
	if got := d.inserted[insertFindingSQL]; got == nil || !reflect.DeepEqual(got[8], other) || len(d.notes) != 1 {
		t.Fatalf("same text, other evidence wrote: %v %v", got, d.notes)
	}

	s, d = newInvDB(&invDB{run: runRow(RunRunning, investigator), same: []any{[]Evidence{}, t0}})
	if _, created, err := s.AddFinding(context.Background(), NewFinding{Ref: testRef, RunID: "inv-1", Kind: "cause", Text: "oom", Actor: investigator}); err != nil || created {
		t.Fatalf("repeat without evidence: %v %v", created, err)
	}
	if !reflect.DeepEqual(d.sameArgs[7], []Evidence{}) {
		t.Fatalf("match evidence = %#v, want the normalised empty list", d.sameArgs[7])
	}

	s, d = newInvDB(&invDB{count: MaxFindings})
	if _, created, err := s.AddFinding(context.Background(), NewFinding{Ref: testRef, Kind: "observation", Text: "x", Actor: carl}); err != nil || !created || d.counted != 0 {
		t.Fatalf("person past the llm cap: %v %v counted=%d", created, err, d.counted)
	}
}

func TestAddFinding(t *testing.T) {
	s, d := newInvDB(&invDB{run: runRow(RunRunning, investigator)})
	ev := []Evidence{{Type: "logs", Ref: `{app="x"} |= "oom"`}}
	f, created, err := s.AddFinding(context.Background(), NewFinding{Ref: testRef, RunID: "inv-1", Kind: "cause", Text: "oom", Evidence: ev, Actor: investigator})
	if err != nil || !created || f.RunID != "inv-1" || !reflect.DeepEqual(f.Evidence, ev) {
		t.Fatalf("finding: %+v %v", f, err)
	}
	if got := d.inserted[insertFindingSQL]; got[1] != int64(3) || !reflect.DeepEqual(got[8], ev) {
		t.Fatalf("insert args = %v", got)
	}
	if d.notes[0][4] != "cause finding in run inv-1" || d.notes[0][7] != EventFinding {
		t.Fatalf("note = %v", d.notes[0])
	}

	s, d = newInvDB(&invDB{})
	f, _, err = s.AddFinding(context.Background(), NewFinding{Ref: testRef, Kind: "observation", Text: "canary only", Actor: carl})
	if err != nil || f.Evidence == nil || f.Via != "wiki" {
		t.Fatalf("person's finding: %+v %v", f, err)
	}
	if got := d.inserted[insertFindingSQL]; got[1] != nil || got[4] != "wiki" || got[5] != "sub-carl" {
		t.Fatalf("insert args = %v", got)
	}

	for name, c := range map[string]struct {
		db  *invDB
		run string
		err error
	}{
		"no such run":    {&invDB{}, "inv-1", ErrRunNotFound},
		"finished run":   {&invDB{run: runRow(RunSucceeded, investigator)}, "inv-1", ErrRunFinished},
		"someone else's": {&invDB{run: runRow(RunRunning, carl)}, "inv-1", ErrRunOwner},
		"at the cap":     {&invDB{run: runRow(RunRunning, investigator), count: MaxFindings}, "inv-1", ErrTooMany},
		"no run":         {&invDB{}, "", ErrRunRequired},
	} {
		s, d := newInvDB(c.db)
		if _, _, err := s.AddFinding(context.Background(), NewFinding{Ref: testRef, RunID: c.run, Kind: "cause", Text: "x", Actor: investigator}); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", name, err, c.err)
		}
		if len(d.notes) != 0 || d.inserted[insertFindingSQL] != nil {
			t.Errorf("%s: wrote %v %v", name, d.notes, d.inserted)
		}
	}
}

// A recommendation is stored with its event and never touches the incident's triage columns or held issues.
func TestAddRecommendation(t *testing.T) {
	var statements []string
	d := &invDB{run: runRow(RunRunning, investigator), targets: map[string]int64{targetRef: 9}}
	d.inserted = map[string][]any{}
	s := NewTriageStore(&pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		statements = append(statements, sql)
		return d.handler(sql, a)
	}})
	c, err := s.AddRecommendation(context.Background(), NewRecommendation{Ref: testRef, RunID: "inv-1", State: TriageDuplicate, DuplicateOf: targetRef,
		Rationale: "same disk", Confidence: "high", Actor: investigator})
	if err != nil || c.State != TriageDuplicate || c.DuplicateOf != targetRef {
		t.Fatalf("recommendation: %+v %v", c, err)
	}
	if got := d.inserted[insertRecommendationSQL]; got[1] != int64(3) || got[7] != int64(9) {
		t.Fatalf("insert args = %v", got)
	}
	if d.notes[0][4] != "recommends duplicate (high confidence) in run inv-1" || d.notes[0][7] != EventRecommendation {
		t.Fatalf("note = %v", d.notes[0])
	}
	for _, sql := range statements {
		if slices.Contains([]string{triageSQL, eventSQL, releaseSQL, cancelSQL}, sql) || strings.Contains(sql, "UPDATE incidents") {
			t.Fatalf("recommendation ran %s", sql)
		}
	}

	for name, c := range map[string]struct {
		db  *invDB
		rec NewRecommendation
		err error
	}{
		"twice":           {&invDB{run: runRow(RunRunning, investigator), conflict: true}, NewRecommendation{State: TriageWillFix}, ErrRecommended},
		"no run":          {&invDB{}, NewRecommendation{State: TriageWillFix}, ErrRunNotFound},
		"finished":        {&invDB{run: runRow(RunFailed, investigator)}, NewRecommendation{State: TriageWillFix}, ErrRunFinished},
		"unknown target":  {&invDB{run: runRow(RunRunning, investigator)}, NewRecommendation{State: TriageDuplicate, DuplicateOf: targetRef}, ErrTargetNotFound},
		"target missing":  {&invDB{run: runRow(RunRunning, investigator)}, NewRecommendation{State: TriageDuplicate}, ErrTargetRequired},
		"target unwanted": {&invDB{run: runRow(RunRunning, investigator)}, NewRecommendation{State: TriageWontFix, DuplicateOf: targetRef}, ErrTargetRequired},
		"target self":     {&invDB{run: runRow(RunRunning, investigator)}, NewRecommendation{State: TriageDuplicate, DuplicateOf: testRef}, ErrTargetSelf},
	} {
		s, d := newInvDB(c.db)
		c.rec.Ref, c.rec.RunID, c.rec.Rationale, c.rec.Confidence, c.rec.Actor = testRef, "inv-1", "x", "low", investigator
		if _, err := s.AddRecommendation(context.Background(), c.rec); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", name, err, c.err)
		}
		if len(d.notes) != 0 {
			t.Errorf("%s: noted %v", name, d.notes)
		}
	}
}

// A finding recorded while an incident is a duplicate must not pass for the move that made it one.
func TestMissingDuplicateLinkCitesTriageEvents(t *testing.T) {
	if !strings.Contains(missingDuplicateLinkSQL, "e.kind = 'triage'") {
		t.Fatal("missingDuplicateLinkSQL must only cite triage events")
	}
}
