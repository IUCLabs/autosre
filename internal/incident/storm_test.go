package incident

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/pgfake"
	"github.com/IUCLabs/autosre/migrations"
)

// memState admits every new incident, as processing without storm limits does.
func (m *memState) admit(context.Context, string, time.Time) (admission, error) {
	return admission{}, nil
}

func (m *memState) deferEvent(context.Context, int64, admission) error {
	return errors.New("memState never defers")
}

type memStorm struct {
	storm
	rule   string
	notice bool
	calm   time.Time
	ended  bool
	trips  int
}

type created struct {
	rule string
	at   time.Time
}

// memStorms models the storms table and the incidents' admission times.
type memStorms struct {
	busy    bool
	failOn  string
	storms  []*memStorm
	created []created
}

func (m *memStorms) fail(op string) error {
	if m.failOn == op {
		return errors.New(op + " failed")
	}
	return nil
}

func (m *memStorms) tryLock(context.Context) (bool, error) { return !m.busy, m.fail("lock") }

func (m *memStorms) endExpired(_ context.Context, now time.Time) ([]string, error) {
	var out []string
	for _, s := range m.storms {
		if !s.ended && !s.calm.After(now) {
			s.ended = true
			out = append(out, s.Scope)
		}
	}
	return out, m.fail("end")
}

func (m *memStorms) active(_ context.Context, rule string) ([]storm, error) {
	var out []storm
	for _, s := range m.storms {
		if !s.ended && (s.Scope == ScopeGlobal || s.rule == rule) {
			out = append(out, s.storm)
		}
	}
	return out, m.fail("active")
}

func (m *memStorms) countCreated(_ context.Context, rule string, now time.Time, window time.Duration) (int, int, error) {
	since := now.Add(-window)
	var g, r int
	for _, c := range m.created {
		if c.at.After(since) {
			g++
			if c.rule == rule {
				r++
			}
		}
	}
	return g, r, m.fail("count")
}

func (m *memStorms) open(_ context.Context, scope, rule string, _, hold, calm time.Time) (int64, bool, error) {
	notice := true
	for _, s := range m.storms {
		if !s.ended {
			notice = false
		}
		if !s.ended && s.Scope == scope && s.rule == rule {
			return 0, false, errors.New("duplicate key value violates unique constraint storms_one_active")
		}
	}
	id := int64(len(m.storms) + 1)
	m.storms = append(m.storms, &memStorm{storm: storm{ID: id, Scope: scope, HoldUntil: hold}, rule: rule, notice: notice, calm: calm, trips: 1})
	return id, notice, m.fail("open")
}

func (m *memStorms) extend(_ context.Context, id int64, hold, calm time.Time) error {
	s := m.storms[id-1]
	if s.ended {
		return errors.New("storm ended during extend")
	}
	s.HoldUntil, s.calm = hold, calm
	s.trips++
	return m.fail("extend")
}

func (m *memStorms) notices() int {
	n := 0
	for _, s := range m.storms {
		if s.notice {
			n++
		}
	}
	return n
}

var testLimits = StormLimits{Window: 10 * time.Minute, RuleLimit: 5, GlobalLimit: 20}

func TestStormLimitsValidate(t *testing.T) {
	for _, l := range []StormLimits{
		{Window: 0, RuleLimit: 1, GlobalLimit: 1},
		{Window: time.Minute, RuleLimit: 0, GlobalLimit: 1},
		{Window: time.Minute, RuleLimit: 1, GlobalLimit: 0},
		{Window: time.Minute, RuleLimit: 6, GlobalLimit: 5},
	} {
		if l.Validate() == nil {
			t.Errorf("%+v validated", l)
		}
	}
	if err := testLimits.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestStormGateRuleLimit(t *testing.T) {
	ctx := context.Background()
	s := &memStorms{}
	clock := t0
	tally := &stormTally{}
	admitN := func(rule string, n int) {
		t.Helper()
		for range n {
			a, err := testLimits.admit(ctx, s, rule, clock, tally)
			if err != nil || a.held {
				t.Fatalf("admit %s: %+v %v", rule, a, err)
			}
			s.created = append(s.created, created{rule: rule, at: clock})
		}
	}
	admitN("A", 5)

	a, err := testLimits.admit(ctx, s, "A", clock, tally)
	if err != nil || !a.held || !a.until.Equal(clock.Add(testLimits.Window)) || a.stormID != 1 {
		t.Fatalf("sixth A = %+v %v", a, err)
	}
	if len(s.storms) != 1 || s.storms[0].Scope != ScopeRule || s.storms[0].rule != "A" || !s.storms[0].notice {
		t.Fatalf("storms = %+v", s.storms[0])
	}
	// The hold applies to the rule that tripped only.
	clock = clock.Add(time.Minute)
	if a, _ := testLimits.admit(ctx, s, "A", clock, tally); !a.held || a.stormID != 1 || !a.until.Equal(t0.Add(testLimits.Window)) {
		t.Fatalf("held A = %+v", a)
	}
	admitN("B", 1)
	if len(s.storms) != 1 || s.storms[0].trips != 1 {
		t.Fatal("a hold must not trip again")
	}
	if !reflect.DeepEqual(tally.events, []stormEvent{{kind: stormOpened, scope: ScopeRule, rule: "A", notice: true, until: t0.Add(testLimits.Window)}}) {
		t.Fatalf("events = %+v", tally.events)
	}
}

// A trip in the calm window after a hold extends the storm, so a long storm gives one notice; a calm window ends it.
func TestStormGateExtendsThenEnds(t *testing.T) {
	ctx := context.Background()
	s := &memStorms{}
	tally := &stormTally{}
	for i := range 5 {
		s.created = append(s.created, created{rule: "A", at: t0.Add(time.Duration(i) * time.Second)})
	}
	clock := t0.Add(10 * time.Second)
	if a, _ := testLimits.admit(ctx, s, "A", clock, tally); !a.held {
		t.Fatal("not held")
	}
	// Hold over: the window has emptied, so five more are admitted and the sixth extends the storm.
	clock = clock.Add(testLimits.Window)
	for range 5 {
		if a, err := testLimits.admit(ctx, s, "A", clock, tally); err != nil || a.held {
			t.Fatalf("after hold: %+v %v", a, err)
		}
		s.created = append(s.created, created{rule: "A", at: clock})
	}
	a, err := testLimits.admit(ctx, s, "A", clock, tally)
	if err != nil || !a.held || a.stormID != 1 || len(s.storms) != 1 || s.storms[0].trips != 2 || !s.storms[0].calm.Equal(clock.Add(2*testLimits.Window)) {
		t.Fatalf("extend: %+v %v %+v", a, err, s.storms)
	}
	// Two windows later the storm has been calm for a full window and ends; the next trip is a new notice.
	clock = clock.Add(2 * testLimits.Window)
	for range 5 {
		s.created = append(s.created, created{rule: "A", at: clock})
	}
	if a, _ := testLimits.admit(ctx, s, "A", clock, tally); !a.held || a.stormID != 2 {
		t.Fatalf("new storm: %+v", a)
	}
	if !s.storms[0].ended || s.notices() != 2 {
		t.Fatalf("storms = %+v", s.storms)
	}
	var kinds []string
	for _, ev := range tally.events {
		kinds = append(kinds, ev.kind)
	}
	if strings.Join(kinds, ",") != "opened,extended,ended,opened" {
		t.Fatalf("events = %v", kinds)
	}
}

// Global and rule limits tripping together open two storms but only one notice.
func TestStormGateGlobalAndRuleGiveOneNotice(t *testing.T) {
	s := &memStorms{}
	for i := range 20 {
		rule := fmt.Sprintf("R%d", i)
		if i < 5 {
			rule = "A"
		}
		s.created = append(s.created, created{rule: rule, at: t0})
	}
	tally := &stormTally{}
	a, err := testLimits.admit(context.Background(), s, "A", t0, tally)
	if err != nil || !a.held || a.stormID != 1 {
		t.Fatalf("%+v %v", a, err)
	}
	if len(s.storms) != 2 || s.storms[0].Scope != ScopeGlobal || s.storms[1].Scope != ScopeRule || s.notices() != 1 {
		t.Fatalf("storms = %+v %+v", s.storms[0], s.storms[1])
	}
	// Any rule is now held by the global storm.
	if a, _ := testLimits.admit(context.Background(), s, "Z", t0, tally); !a.held || a.stormID != 1 {
		t.Fatalf("Z = %+v", a)
	}
}

// A storm in its calm window is still the same storm, so another scope tripping then gives no second notice; once
// every storm has ended, the next trip is a new notice.
func TestStormGateNoticesPastACalmStorm(t *testing.T) {
	ctx := context.Background()
	s := &memStorms{}
	tally := &stormTally{}
	for range 5 {
		s.created = append(s.created, created{rule: "A", at: t0})
	}
	if a, _ := testLimits.admit(ctx, s, "A", t0, tally); !a.held || !s.storms[0].notice {
		t.Fatalf("rule storm: %+v %+v", a, s.storms)
	}
	clock := t0.Add(testLimits.Window + time.Minute)
	for i := range 20 {
		s.created = append(s.created, created{rule: fmt.Sprintf("R%d", i), at: clock})
	}
	a, err := testLimits.admit(ctx, s, "Z", clock, tally)
	if err != nil || !a.held || len(s.storms) != 2 || s.storms[0].ended {
		t.Fatalf("global trip: %+v %v %+v", a, err, s.storms)
	}
	if s.storms[1].Scope != ScopeGlobal || s.storms[1].notice || s.notices() != 1 {
		t.Fatalf("global storm during another's calm window gave a second notice: %+v", s.storms[1])
	}
	// Both storms have been calm a full window after their holds: they end, and the next trip notices again.
	clock = clock.Add(2*testLimits.Window + time.Minute)
	for i := range 20 {
		s.created = append(s.created, created{rule: fmt.Sprintf("S%d", i), at: clock})
	}
	if a, err := testLimits.admit(ctx, s, "Z", clock, tally); err != nil || !a.held || a.stormID != 3 {
		t.Fatalf("trip after the storm ended: %+v %v", a, err)
	}
	if !s.storms[0].ended || !s.storms[1].ended || !s.storms[2].notice || s.notices() != 2 {
		t.Fatalf("storm after a fully ended one gave no notice: %+v", s.storms)
	}
}

func TestStormGateBusyAndErrors(t *testing.T) {
	s := &memStorms{busy: true}
	if _, err := testLimits.admit(context.Background(), s, "A", t0, &stormTally{}); !errors.Is(err, errStormBusy) {
		t.Fatalf("busy: %v", err)
	}
	for _, op := range []string{"lock", "end", "active", "count"} {
		s := &memStorms{failOn: op}
		if _, err := testLimits.admit(context.Background(), s, "A", t0, &stormTally{}); err == nil || errors.Is(err, errStormBusy) {
			t.Errorf("%s: err = %v", op, err)
		}
	}
}

// stormState runs processGroup over memState with the storm gate and an inbox that remembers deferrals.
type stormState struct {
	*memState
	storms   *memStorms
	limits   StormLimits
	clock    time.Time
	deferred map[int64]admission
	tally    *stormTally
}

// insert records the admission time the real insert writes, the now processGroup passes, not the test's clock.
func (s *stormState) insert(ctx context.Context, inc *Incident, now time.Time) (int64, error) {
	id, err := s.memState.insert(ctx, inc, now)
	if err == nil {
		s.storms.created = append(s.storms.created, created{rule: inc.Labels[ruleLabel], at: now})
	}
	return id, err
}

func (s *stormState) admit(ctx context.Context, rule string, now time.Time) (admission, error) {
	return s.limits.admit(ctx, s.storms, rule, now, s.tally)
}

func (s *stormState) deferEvent(_ context.Context, inboxID int64, a admission) error {
	s.deferred[inboxID] = a
	return nil
}

// pass processes every row not yet marked whose hold has ended, the way claim selects them.
func (s *stormState) pass(t *testing.T, events []Event) {
	t.Helper()
	var due []Event
	for _, ev := range events {
		if _, done := s.marked[ev.InboxID]; done {
			continue
		}
		if a, ok := s.deferred[ev.InboxID]; ok && a.until.After(s.clock) {
			continue
		}
		due = append(due, ev)
	}
	for _, g := range groupByFingerprint(due) {
		if _, _, err := processGroup(context.Background(), s, g, s.clock); err != nil {
			t.Fatal(err)
		}
	}
}

func alertEv(id int64, fp, rule, status string, start time.Time) Event {
	return Event{InboxID: id, Fingerprint: fp, Status: status, StartsAt: start, Labels: map[string]string{ruleLabel: rule}}
}

// Fifty alerts at once give a bounded number of incidents per window and one storm notice, and every row is
// eventually folded into an incident rather than dropped.
func TestStormFiftyAlerts(t *testing.T) {
	s := &stormState{memState: newMemState(), storms: &memStorms{}, limits: testLimits, clock: now, deferred: map[int64]admission{}, tally: &stormTally{}}
	var events []Event
	for i := range 50 {
		rule := fmt.Sprintf("R%d", i%25)
		events = append(events, alertEv(int64(i+1), fmt.Sprintf("fp%02d", i), rule, statusFiring, t0))
	}
	var perPass []int
	for range 6 {
		before := len(s.incidents)
		s.pass(t, events)
		perPass = append(perPass, len(s.incidents)-before)
		if len(s.marked)+countHeld(s) != 50 {
			t.Fatalf("rows lost: marked %d held %d", len(s.marked), countHeld(s))
		}
		s.clock = s.clock.Add(testLimits.Window)
	}
	if !reflect.DeepEqual(perPass, []int{20, 20, 10, 0, 0, 0}) {
		t.Fatalf("incidents per window = %v", perPass)
	}
	if len(s.marked) != 50 || len(s.incidents) != 50 {
		t.Fatalf("marked %d incidents %d", len(s.marked), len(s.incidents))
	}
	if s.storms.notices() != 1 || len(s.storms.storms) != 1 || s.storms.storms[0].Scope != ScopeGlobal {
		t.Fatalf("storms = %+v", s.storms.storms)
	}
	// One more pass after a calm window ends the storm.
	s.pass(t, []Event{alertEv(51, "late", "R0", statusFiring, t0)})
	if !s.storms.storms[0].ended {
		t.Fatal("storm not ended after a calm window")
	}
}

// A replay pass after a hold counts the incidents it admits itself, so it admits up to the limit and holds the rest
// again, extending the same storm.
func TestStormReplayAdmitsUpToLimit(t *testing.T) {
	limits := StormLimits{Window: 10 * time.Minute, RuleLimit: 2, GlobalLimit: 3}
	s := &stormState{memState: newMemState(), storms: &memStorms{}, limits: limits, clock: now, deferred: map[int64]admission{}, tally: &stormTally{}}
	var events []Event
	for i := range 8 {
		events = append(events, alertEv(int64(i+1), fmt.Sprintf("fp%d", i), "A", statusFiring, t0))
	}
	var perPass []int
	for range 4 {
		before := len(s.incidents)
		s.pass(t, events)
		perPass = append(perPass, len(s.incidents)-before)
		if len(s.marked)+countHeld(s) != 8 {
			t.Fatalf("rows lost: marked %d held %d", len(s.marked), countHeld(s))
		}
		s.clock = s.clock.Add(limits.Window + time.Minute)
	}
	if !reflect.DeepEqual(perPass, []int{2, 2, 2, 2}) {
		t.Fatalf("incidents per pass = %v; want each replay to stop at the rule limit", perPass)
	}
	if len(s.storms.storms) != 1 || s.storms.storms[0].trips != 3 || s.storms.notices() != 1 {
		t.Fatalf("storms = %+v", s.storms.storms[0])
	}
}

func countHeld(s *stormState) int {
	n := 0
	for id, a := range s.deferred {
		if _, done := s.marked[id]; !done && a.held {
			n++
		}
	}
	return n
}

// A held fingerprint keeps its later events with it, and events that only attach are never held.
func TestStormHoldsRestOfGroupOnly(t *testing.T) {
	s := &stormState{memState: newMemState(), storms: &memStorms{}, limits: StormLimits{Window: time.Minute, RuleLimit: 1, GlobalLimit: 1}, clock: now, deferred: map[int64]admission{}, tally: &stormTally{}}
	s.pass(t, []Event{alertEv(1, "aa", "A", statusFiring, t0)})
	end := at(time.Minute)
	events := []Event{
		alertEv(2, "aa", "A", statusFiring, t0),
		alertEv(3, "bb", "B", statusFiring, t0),
		{InboxID: 4, Fingerprint: "bb", Status: statusResolved, StartsAt: t0, EndsAt: &end, Labels: map[string]string{ruleLabel: "B"}},
	}
	s.pass(t, events)
	if id := s.marked[2]; id == nil || *id != 1 {
		t.Fatalf("attach to existing incident was held: %v", s.marked)
	}
	for _, id := range []int64{3, 4} {
		if _, ok := s.marked[id]; ok || !s.deferred[id].held {
			t.Fatalf("row %d not held with its fingerprint", id)
		}
	}
	s.clock = s.clock.Add(2 * time.Minute)
	s.pass(t, events)
	if inc := s.openFor("bb"); inc == nil || inc.State != StateResolved || len(s.marked) != 4 {
		t.Fatalf("held rows not replayed in order: %+v", inc)
	}
}

func TestProcessOnceStormBusyLeavesRowsPending(t *testing.T) {
	db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
		switch sql {
		case claimSQL:
			return [][]any{inboxRow(1, "aa", statusFiring, t0)}, nil
		case stormLockSQL:
			return [][]any{{false}}, nil
		}
		return nil, nil
	}}
	p, m := newTestProcessor(t, db, 1)
	p.storm = &testLimits
	st, err := p.ProcessOnce(context.Background())
	if err != nil || st.Contended != 1 || st.FailedGroups != 0 {
		t.Fatalf("stats = %+v %v", st, err)
	}
	want := []string{"begin", claimSQL, "savepoint", lockSQL, latestSQL, stormLockSQL, "rollback to savepoint", "commit"}
	if got := db.Log(); !reflect.DeepEqual(got, want) {
		t.Fatalf("statements:\n got %q\nwant %q", got, want)
	}
	if testutil.ToFloat64(m.storm.busy) != 1 || testutil.ToFloat64(m.errors.WithLabelValues(stageFingerprint)) != 0 {
		t.Fatal("busy not counted apart from errors")
	}
}

func TestProcessOnceStormHoldsAndReportsAfterCommit(t *testing.T) {
	var deferArgs []any
	var claimArgs []any
	var countArgs []any
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		switch sql {
		case claimSQL:
			claimArgs = args
			return [][]any{inboxRow(1, "aa", statusFiring, t0)}, nil
		case stormLockSQL:
			return [][]any{{true}}, nil
		case countCreatedSQL:
			countArgs = args
			return [][]any{{20, 1}}, nil
		case openStormSQL:
			return [][]any{{int64(3), true}}, nil
		case deferSQL:
			deferArgs = args
			return [][]any{{}}, nil
		}
		return nil, nil
	}}
	p, m := newTestProcessor(t, db, 10)
	p.storm = &testLimits
	st, err := p.ProcessOnce(context.Background())
	if err != nil || st.Deferred != 1 || len(st.Outcomes) != 0 {
		t.Fatalf("stats = %+v %v", st, err)
	}
	if !reflect.DeepEqual(claimArgs, []any{10, now}) {
		t.Fatalf("claim args = %v", claimArgs)
	}
	if len(countArgs) != 3 || countArgs[2] != now.UTC() {
		t.Fatalf("count args = %v; want the window measured from the replica's now", countArgs)
	}
	want := []string{"begin", claimSQL, "savepoint", lockSQL, latestSQL, stormLockSQL, endStormsSQL, activeStormsSQL, countCreatedSQL, openStormSQL, deferSQL, "release", "commit"}
	if got := db.Log(); !reflect.DeepEqual(got, want) {
		t.Fatalf("statements:\n got %q\nwant %q", got, want)
	}
	if !reflect.DeepEqual(deferArgs, []any{int64(1), now.Add(testLimits.Window), int64(3)}) {
		t.Fatalf("defer args = %v", deferArgs)
	}
	if testutil.ToFloat64(m.storm.notices) != 1 || testutil.ToFloat64(m.storm.trips.WithLabelValues(ScopeGlobal)) != 1 || testutil.ToFloat64(m.storm.deferred) != 1 {
		t.Fatal("storm metrics not recorded")
	}
	if testutil.ToFloat64(m.opened) != 0 {
		t.Fatal("held row counted as opened")
	}
}

// A storm opened in a batch that then fails is never reported, so a retried batch cannot notice twice.
func TestProcessOnceStormNotReportedOnRollback(t *testing.T) {
	db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
		switch sql {
		case claimSQL:
			return [][]any{inboxRow(1, "aa", statusFiring, t0)}, nil
		case stormLockSQL:
			return [][]any{{true}}, nil
		case countCreatedSQL:
			return [][]any{{20, 1}}, nil
		case openStormSQL:
			return [][]any{{int64(3), true}}, nil
		case deferSQL:
			return nil, errors.New("connection reset")
		}
		return nil, nil
	}}
	p, m := newTestProcessor(t, db, 10)
	p.storm = &testLimits
	st, err := p.ProcessOnce(context.Background())
	if err != nil || st.FailedGroups != 1 || st.Deferred != 0 {
		t.Fatalf("stats = %+v %v", st, err)
	}
	if testutil.ToFloat64(m.storm.notices) != 0 || testutil.ToFloat64(m.storm.deferred) != 0 {
		t.Fatal("rolled back storm reported")
	}
}

func TestNewProcessorValidatesStorm(t *testing.T) {
	m := NewMetrics(prometheus.NewRegistry())
	_, err := NewProcessor(Options{DB: &pgfake.DB{}, Metrics: m, Interval: time.Second, Storm: &StormLimits{Window: time.Minute, RuleLimit: 9, GlobalLimit: 3}})
	if err == nil {
		t.Fatal("invalid storm limits accepted")
	}
}

func TestRefreshStormsReadsTables(t *testing.T) {
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		if sql == stormGaugeSQL {
			if args[0] != now {
				return nil, errors.New("now not passed")
			}
			return [][]any{{int64(1), int64(2), int64(30)}}, nil
		}
		return nil, nil
	}}
	p, m := newTestProcessor(t, db, 10)
	p.refreshStorms(context.Background())
	if testutil.ToFloat64(m.storm.held) != 0 {
		t.Fatal("refreshed without storm limits")
	}
	p.storm = &testLimits
	p.refreshStorms(context.Background())
	if testutil.ToFloat64(m.storm.holding.WithLabelValues(ScopeGlobal)) != 1 || testutil.ToFloat64(m.storm.holding.WithLabelValues(ScopeRule)) != 2 || testutil.ToFloat64(m.storm.held) != 30 {
		t.Fatal("gauges not set")
	}
}

func TestStormSQLMatchesMigration(t *testing.T) {
	b, err := migrations.FS.ReadFile("0010_storm_limits.sql")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, want := range []string{
		"CREATE UNIQUE INDEX IF NOT EXISTS storms_one_active ON storms (scope, rule) WHERE ended_at IS NULL",
		"ADD COLUMN IF NOT EXISTS deferred_until ",
		"ADD COLUMN IF NOT EXISTS storm_id ",
		"ADD COLUMN IF NOT EXISTS admitted_at TIMESTAMPTZ;",
		"incidents_admitted_idx ON incidents (admitted_at) WHERE admitted_at IS NOT NULL",
		"inbox_deferred_idx ON inbox (deferred_until, id) WHERE processed_at IS NULL AND deferred_until IS NOT NULL",
		"inbox_ready_idx ON inbox (id) WHERE processed_at IS NULL AND deferred_until IS NULL",
		"DROP INDEX IF EXISTS inbox_unprocessed_idx;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("migration lacks %q", want)
		}
	}
	if strings.Contains(body, "SET DEFAULT") {
		t.Error("admitted_at must come only from the processor's clock, never a database default")
	}
	for _, col := range []string{"scope", "rule", "notice", "started_at", "hold_until", "calm_until", "trips", "ended_at"} {
		if !strings.Contains(body, "\n    "+col+" ") {
			t.Errorf("storms lacks column %s", col)
		}
	}
	// Each claim arm repeats its index's predicate, so the planner can use the partial index and skip held rows.
	for _, arm := range []string{
		"WHERE processed_at IS NULL AND deferred_until IS NOT NULL AND deferred_until <= $2\n    ORDER BY deferred_until, id",
		"WHERE processed_at IS NULL AND deferred_until IS NULL\n    ORDER BY id",
	} {
		if strings.Count(claimSQL, arm) != 1 {
			t.Errorf("claim lacks arm %q", arm)
		}
	}
	if !strings.Contains(insertSQL, "admitted_at") || !strings.Contains(countCreatedSQL, "admitted_at >") {
		t.Error("window count and insert must share admitted_at")
	}
	if !strings.Contains(stormLockSQL, "pg_try_advisory_xact_lock") {
		t.Error("storm lock must never wait, or it can deadlock with fingerprint locks")
	}
}
