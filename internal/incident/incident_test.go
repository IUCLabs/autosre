package incident

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

var (
	t0       = time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	now      = t0.Add(24 * time.Hour)
	cooldown = 30 * time.Minute
)

func at(d time.Duration) time.Time { return t0.Add(d) }
func ptr(t time.Time) *time.Time   { return &t }
func firing(start time.Time) Event {
	return Event{Fingerprint: "aa", Status: statusFiring, StartsAt: start, Labels: map[string]string{"alertname": "X"}}
}
func resolvedEv(start time.Time, end *time.Time) Event {
	return Event{Fingerprint: "aa", Status: statusResolved, StartsAt: start, EndsAt: end, Labels: map[string]string{"alertname": "X"}}
}

func openInc(episode time.Time) *Incident {
	return &Incident{ID: 7, Fingerprint: "aa", State: StateOpen, FirstStartsAt: t0, EpisodeStartsAt: episode}
}

func resolvedInc(episode, resolvedAt time.Time) *Incident {
	return &Incident{ID: 7, Fingerprint: "aa", State: StateResolved, FirstStartsAt: t0, EpisodeStartsAt: episode, ResolvedAt: ptr(resolvedAt)}
}

func TestApplyTransitions(t *testing.T) {
	end := at(10 * time.Minute)
	cases := []struct {
		name     string
		cur      *Incident
		ev       Event
		cooldown time.Duration
		want     Outcome
		// wantSame means Apply returned cur unchanged; otherwise check the fields below.
		wantSame     bool
		wantNew      bool
		wantState    string
		wantEpisode  time.Time
		wantResolved *time.Time
		wantReopens  int
	}{
		{name: "first fire opens", ev: firing(t0), want: Opened, wantNew: true, wantState: StateOpen, wantEpisode: t0},
		{name: "repeat fire attaches", cur: openInc(t0), ev: firing(t0), want: Attached, wantSame: true},
		{name: "older fire on open attaches without change", cur: openInc(at(time.Hour)), ev: firing(t0), want: Attached, wantSame: true},
		{name: "newer fire on open moves episode (resolve was missed)", cur: openInc(t0), ev: firing(at(time.Hour)), want: Attached, wantState: StateOpen, wantEpisode: at(time.Hour)},
		{name: "resolve closes with alert endsAt", cur: openInc(t0), ev: resolvedEv(t0, &end), want: Resolved, wantState: StateResolved, wantEpisode: t0, wantResolved: &end},
		{name: "resolve without endsAt uses now", cur: openInc(t0), ev: resolvedEv(t0, nil), want: Resolved, wantState: StateResolved, wantEpisode: t0, wantResolved: &now},
		{name: "late resolve of older episode leaves refire open", cur: openInc(at(time.Hour)), ev: resolvedEv(t0, &end), want: Ignored, wantSame: true},
		{name: "resolve of newer episode closes open incident", cur: openInc(t0), ev: resolvedEv(at(time.Hour), ptr(at(2*time.Hour))), want: Resolved, wantState: StateResolved, wantEpisode: at(time.Hour), wantResolved: ptr(at(2 * time.Hour))},
		{name: "late fire for resolved episode is ignored", cur: resolvedInc(t0, end), ev: firing(t0), want: Ignored, wantSame: true},
		{name: "late fire for older episode is ignored", cur: resolvedInc(at(time.Minute), end), ev: firing(t0), want: Ignored, wantSame: true},
		{name: "refire just inside cooldown reopens", cur: resolvedInc(t0, end), ev: firing(end.Add(cooldown - time.Millisecond)), want: Reopened, wantState: StateOpen, wantEpisode: end.Add(cooldown - time.Millisecond), wantReopens: 1},
		{name: "refire at cooldown boundary opens new", cur: resolvedInc(t0, end), ev: firing(end.Add(cooldown)), want: Opened, wantNew: true, wantState: StateOpen, wantEpisode: end.Add(cooldown)},
		{name: "refire after cooldown opens new", cur: resolvedInc(t0, end), ev: firing(end.Add(time.Hour)), want: Opened, wantNew: true, wantState: StateOpen, wantEpisode: end.Add(time.Hour)},
		{name: "refire overlapping the resolve reopens", cur: resolvedInc(t0, end), ev: firing(at(5 * time.Minute)), want: Reopened, wantState: StateOpen, wantEpisode: at(5 * time.Minute), wantReopens: 1},
		{name: "zero cooldown never reopens", cur: resolvedInc(t0, end), cooldown: -1, ev: firing(end.Add(time.Second)), want: Opened, wantNew: true, wantState: StateOpen, wantEpisode: end.Add(time.Second)},
		{name: "resolve first records a resolved incident", ev: resolvedEv(t0, &end), want: OpenedResolved, wantNew: true, wantState: StateResolved, wantEpisode: t0, wantResolved: &end},
		{name: "duplicate resolve is ignored", cur: resolvedInc(t0, end), ev: resolvedEv(t0, &end), want: Ignored, wantSame: true},
		{name: "older resolve on resolved is ignored", cur: resolvedInc(at(time.Minute), end), ev: resolvedEv(t0, &end), want: Ignored, wantSame: true},
		{name: "unseen episode resolved within cooldown folds in", cur: resolvedInc(t0, end), ev: resolvedEv(at(20*time.Minute), ptr(at(25*time.Minute))), want: ReopenedResolved, wantState: StateResolved, wantEpisode: at(20 * time.Minute), wantResolved: ptr(at(25 * time.Minute)), wantReopens: 1},
		{name: "unseen episode resolved after cooldown is a new incident", cur: resolvedInc(t0, end), ev: resolvedEv(end.Add(cooldown), ptr(end.Add(cooldown+time.Minute))), want: OpenedResolved, wantNew: true, wantState: StateResolved, wantEpisode: end.Add(cooldown), wantResolved: ptr(end.Add(cooldown + time.Minute))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cd := cooldown
			if tc.cooldown < 0 {
				cd = 0
			} else if tc.cooldown > 0 {
				cd = tc.cooldown
			}
			var before Incident
			if tc.cur != nil {
				before = *tc.cur.clone()
			}
			got, out := Apply(tc.cur, tc.ev, cd, now)
			if out != tc.want {
				t.Fatalf("outcome = %s, want %s", out, tc.want)
			}
			if tc.cur != nil && !reflect.DeepEqual(*tc.cur, before) {
				t.Fatalf("Apply modified cur: %+v -> %+v", before, *tc.cur)
			}
			if tc.wantSame {
				if got != tc.cur {
					t.Fatalf("want cur returned unchanged, got %+v", got)
				}
				return
			}
			if got == tc.cur {
				t.Fatal("want a changed incident, got cur itself")
			}
			if tc.wantNew != (got.ID == 0) {
				t.Fatalf("new incident = %v, want %v (id %d)", got.ID == 0, tc.wantNew, got.ID)
			}
			if tc.wantNew && !got.FirstStartsAt.Equal(tc.ev.StartsAt) {
				t.Fatalf("first_starts_at = %v, want %v", got.FirstStartsAt, tc.ev.StartsAt)
			}
			if got.State != tc.wantState || !got.EpisodeStartsAt.Equal(tc.wantEpisode) || got.ReopenCount != tc.wantReopens {
				t.Fatalf("got state=%s episode=%v reopens=%d, want %s %v %d", got.State, got.EpisodeStartsAt, got.ReopenCount, tc.wantState, tc.wantEpisode, tc.wantReopens)
			}
			if (got.ResolvedAt == nil) != (tc.wantResolved == nil) || (got.ResolvedAt != nil && !got.ResolvedAt.Equal(*tc.wantResolved)) {
				t.Fatalf("resolved_at = %v, want %v", got.ResolvedAt, tc.wantResolved)
			}
			if got.Labels["alertname"] != "X" && tc.want != Resolved {
				t.Fatalf("labels not carried: %v", got.Labels)
			}
		})
	}
}

func TestGroupByFingerprintOrdersByAlertTime(t *testing.T) {
	evs := []Event{
		{InboxID: 1, Fingerprint: "bb", Status: statusFiring, StartsAt: t0},
		{InboxID: 2, Fingerprint: "aa", Status: statusResolved, StartsAt: t0},
		{InboxID: 3, Fingerprint: "aa", Status: statusFiring, StartsAt: at(time.Hour)},
		{InboxID: 4, Fingerprint: "aa", Status: statusFiring, StartsAt: t0},
	}
	got := groupByFingerprint(evs)
	var ids [][]int64
	for _, g := range got {
		var row []int64
		for _, ev := range g {
			row = append(row, ev.InboxID)
		}
		ids = append(ids, row)
	}
	want := [][]int64{{4, 2, 3}, {1}}
	if lockKey("bb") < lockKey("aa") {
		want = [][]int64{{1}, {4, 2, 3}}
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("groups = %v, want %v (lock-key order, then starts_at, firing before resolved)", ids, want)
	}
}

// Sorting by fingerprint alone could take two colliding FNV keys in opposite orders on two replicas and deadlock.
func TestGroupByFingerprintOrdersByLockKey(t *testing.T) {
	var evs []Event
	for i := range 200 {
		evs = append(evs, Event{InboxID: int64(i), Fingerprint: fmt.Sprintf("%016x", i*7919), Status: statusFiring, StartsAt: t0})
	}
	groups := groupByFingerprint(evs)
	for i := 1; i < len(groups); i++ {
		a, b := groups[i-1][0].Fingerprint, groups[i][0].Fingerprint
		ka, kb := lockKey(a), lockKey(b)
		if ka > kb || (ka == kb && a >= b) {
			t.Fatalf("group %d (%s, key %d) sorted before %s (key %d)", i-1, a, ka, b, kb)
		}
	}
}

// memState models the incidents table and its one-open-per-fingerprint index.
type memState struct {
	incidents []*Incident
	marked    map[int64]*int64
	locks     []string
	failOn    string
	queued    map[int64]bool
}

func newMemState() *memState { return &memState{marked: map[int64]*int64{}, queued: map[int64]bool{}} }

func (m *memState) enqueueIssue(_ context.Context, incidentID int64, fired bool) error {
	if err := m.fail("enqueue"); err != nil {
		return err
	}
	if _, ok := m.queued[incidentID]; !ok {
		m.queued[incidentID] = fired
	}
	return nil
}

func (m *memState) fireIssue(_ context.Context, incidentID int64) error {
	if fired, ok := m.queued[incidentID]; ok && !fired {
		m.queued[incidentID] = true
	}
	return m.fail("fire")
}

func (m *memState) lock(_ context.Context, fp string) error {
	m.locks = append(m.locks, fp)
	return m.fail("lock")
}

func (m *memState) latest(_ context.Context, fp string) (*Incident, error) {
	for i := len(m.incidents) - 1; i >= 0; i-- {
		if m.incidents[i].Fingerprint == fp {
			return m.incidents[i].clone(), m.fail("latest")
		}
	}
	return nil, m.fail("latest")
}

func (m *memState) insert(_ context.Context, inc *Incident) (int64, error) {
	if err := m.fail("insert"); err != nil {
		return 0, err
	}
	if inc.State == StateOpen && m.openFor(inc.Fingerprint) != nil {
		return 0, errors.New("duplicate key value violates unique constraint incidents_one_open")
	}
	c := inc.clone()
	c.ID = int64(len(m.incidents) + 1)
	m.incidents = append(m.incidents, c)
	return c.ID, nil
}

func (m *memState) update(_ context.Context, inc *Incident) error {
	if err := m.fail("update"); err != nil {
		return err
	}
	if o := m.openFor(inc.Fingerprint); inc.State == StateOpen && o != nil && o.ID != inc.ID {
		return errors.New("duplicate key value violates unique constraint incidents_one_open")
	}
	m.incidents[inc.ID-1] = inc.clone()
	return nil
}

func (m *memState) markProcessed(_ context.Context, inboxID int64, incidentID *int64) error {
	if err := m.fail("mark"); err != nil {
		return err
	}
	var id *int64
	if incidentID != nil {
		v := *incidentID
		id = &v
	}
	m.marked[inboxID] = id
	return nil
}

func (m *memState) fail(op string) error {
	if m.failOn == op {
		return errors.New(op + " failed")
	}
	return nil
}

func (m *memState) openFor(fp string) *Incident {
	for _, inc := range m.incidents {
		if inc.Fingerprint == fp && inc.State == StateOpen {
			return inc
		}
	}
	return nil
}

// run feeds each batch through grouping and processGroup the way ProcessOnce does.
func (m *memState) run(t *testing.T, batches ...[]Event) map[Outcome]int {
	t.Helper()
	total := map[Outcome]int{}
	for _, b := range batches {
		for _, g := range groupByFingerprint(b) {
			counts, err := processGroup(context.Background(), m, g, cooldown, now)
			if err != nil {
				t.Fatal(err)
			}
			for o, n := range counts {
				total[o] += n
			}
		}
	}
	return total
}

func withID(ev Event, id int64) Event { ev.InboxID = id; return ev }

func TestProcessGroupSequences(t *testing.T) {
	end := at(5 * time.Minute)
	cases := []struct {
		name          string
		batches       [][]Event
		wantIncidents []string
		wantOutcomes  map[Outcome]int
	}{
		{
			name:          "resolve stored before fire in one batch",
			batches:       [][]Event{{withID(resolvedEv(t0, &end), 1), withID(firing(t0), 2)}},
			wantIncidents: []string{StateResolved},
			wantOutcomes:  map[Outcome]int{Opened: 1, Resolved: 1},
		},
		{
			name:          "resolve processed before late fire",
			batches:       [][]Event{{withID(resolvedEv(t0, &end), 1)}, {withID(firing(t0), 2)}},
			wantIncidents: []string{StateResolved},
			wantOutcomes:  map[Outcome]int{OpenedResolved: 1, Ignored: 1},
		},
		{
			name: "flap within cooldown stays one incident",
			batches: [][]Event{
				{withID(firing(t0), 1)},
				{withID(resolvedEv(t0, &end), 2)},
				{withID(firing(at(10*time.Minute)), 3)},
				{withID(firing(at(10*time.Minute)), 4)},
			},
			wantIncidents: []string{StateOpen},
			wantOutcomes:  map[Outcome]int{Opened: 1, Resolved: 1, Reopened: 1, Attached: 1},
		},
		{
			name: "refire after cooldown opens a second incident",
			batches: [][]Event{
				{withID(firing(t0), 1), withID(resolvedEv(t0, &end), 2)},
				{withID(firing(end.Add(time.Hour)), 3)},
			},
			wantIncidents: []string{StateResolved, StateOpen},
			wantOutcomes:  map[Outcome]int{Opened: 2, Resolved: 1},
		},
		{
			name: "late resolve of first episode does not close the second",
			batches: [][]Event{
				{withID(firing(t0), 1)},
				{withID(firing(at(2*time.Hour)), 2)},
				{withID(resolvedEv(t0, &end), 3)},
			},
			wantIncidents: []string{StateOpen},
			wantOutcomes:  map[Outcome]int{Opened: 1, Attached: 1, Ignored: 1},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMemState()
			got := m.run(t, tc.batches...)
			if !reflect.DeepEqual(got, tc.wantOutcomes) {
				t.Fatalf("outcomes = %v, want %v", got, tc.wantOutcomes)
			}
			var states []string
			for _, inc := range m.incidents {
				states = append(states, inc.State)
			}
			if !reflect.DeepEqual(states, tc.wantIncidents) {
				t.Fatalf("incidents = %v, want %v", states, tc.wantIncidents)
			}
			rows := 0
			for _, b := range tc.batches {
				rows += len(b)
			}
			if len(m.marked) != rows {
				t.Fatalf("marked %d inbox rows, want %d", len(m.marked), rows)
			}
			for id, inc := range m.marked {
				if inc == nil {
					t.Fatalf("inbox row %d not linked to an incident", id)
				}
			}
		})
	}
}

// Running the same events again must not create incidents or change outcomes beyond Ignored/Attached.
func TestProcessGroupIsIdempotent(t *testing.T) {
	end := at(5 * time.Minute)
	batch := []Event{withID(firing(t0), 1), withID(resolvedEv(t0, &end), 2)}
	m := newMemState()
	m.run(t, batch)
	again := m.run(t, batch)
	if len(m.incidents) != 1 || m.incidents[0].State != StateResolved {
		t.Fatalf("incidents = %+v", m.incidents)
	}
	if again[Opened]+again[Reopened]+again[Resolved]+again[OpenedResolved]+again[ReopenedResolved] != 0 {
		t.Fatalf("replay changed state: %v", again)
	}
}

func TestProcessGroupStopsOnStoreError(t *testing.T) {
	for _, op := range []string{"lock", "latest", "insert", "mark"} {
		t.Run(op, func(t *testing.T) {
			m := newMemState()
			m.failOn = op
			if _, err := processGroup(context.Background(), m, []Event{withID(firing(t0), 1)}, cooldown, now); err == nil {
				t.Fatal("want error")
			}
		})
	}
	m := newMemState()
	m.run(t, []Event{withID(firing(t0), 1)})
	m.failOn = "update"
	if _, err := processGroup(context.Background(), m, []Event{withID(resolvedEv(t0, nil), 2)}, cooldown, now); err == nil {
		t.Fatal("update error swallowed")
	}
}

// A late event from before the latest incident began belongs to an earlier incident, so it must not be linked to the latest one.
func TestProcessGroupIgnoredOlderEventIsUnlinked(t *testing.T) {
	end := at(5 * time.Minute)
	m := newMemState()
	m.run(t,
		[]Event{withID(firing(t0), 1), withID(resolvedEv(t0, &end), 2)},
		[]Event{withID(firing(end.Add(time.Hour)), 3), withID(resolvedEv(end.Add(time.Hour), ptr(end.Add(2*time.Hour))), 6)},
	)
	if len(m.incidents) != 2 {
		t.Fatalf("incidents = %d, want 2", len(m.incidents))
	}
	got := m.run(t, []Event{withID(firing(t0.Add(-time.Hour)), 4), withID(resolvedEv(t0, &end), 5)})
	if got[Ignored] != 2 {
		t.Fatalf("outcomes = %v, want both ignored", got)
	}
	if id := m.marked[4]; id != nil {
		t.Fatalf("row older than the latest incident linked to %d", *id)
	}
	if id := m.marked[5]; id != nil {
		t.Fatalf("late resolve of the first incident linked to %d", *id)
	}
	if id := m.marked[3]; id == nil || *id != 2 {
		t.Fatalf("refire row not linked to the second incident: %v", id)
	}
}

func TestProcessGroupQueuesOneIssuePerNewIncident(t *testing.T) {
	end := at(5 * time.Minute)
	m := newMemState()
	m.run(t,
		[]Event{withID(firing(t0), 1), withID(resolvedEv(t0, &end), 2)},
		[]Event{withID(firing(at(10*time.Minute)), 3)},
		[]Event{withID(firing(at(10*time.Minute)), 4)},
		[]Event{withID(resolvedEv(at(10*time.Minute), ptr(at(11*time.Minute))), 5)},
		[]Event{withID(resolvedEv(at(5*time.Hour), ptr(at(6*time.Hour))), 6)},
	)
	if want := map[int64]bool{1: true, 2: false}; !reflect.DeepEqual(m.queued, want) {
		t.Fatalf("queued = %v, want %v (reopen queues nothing; resolve-only incident queued as not fired)", m.queued, want)
	}
	m.failOn = "enqueue"
	if _, err := processGroup(context.Background(), m, []Event{withID(firing(at(9*time.Hour)), 7)}, cooldown, now); err == nil {
		t.Fatal("enqueue error swallowed; the incident would commit without its issue row")
	}
}

func TestProcessGroupReopenFiresResolveOnlyIssue(t *testing.T) {
	m := newMemState()
	m.run(t, []Event{withID(resolvedEv(t0, ptr(at(5*time.Minute))), 1)})
	if !reflect.DeepEqual(m.queued, map[int64]bool{1: false}) {
		t.Fatalf("queued = %v", m.queued)
	}
	if got := m.run(t, []Event{withID(firing(at(10*time.Minute)), 2)}); got[Reopened] != 1 {
		t.Fatalf("outcomes = %v, want reopened", got)
	}
	if !reflect.DeepEqual(m.queued, map[int64]bool{1: true}) {
		t.Fatalf("queued = %v; a refire must arm the resolve-only incident's issue", m.queued)
	}
	m.failOn = "fire"
	m.run(t, []Event{withID(resolvedEv(at(10*time.Minute), ptr(at(11*time.Minute))), 3)})
	if _, err := processGroup(context.Background(), m, []Event{withID(firing(at(20*time.Minute)), 4)}, cooldown, now); err == nil {
		t.Fatal("fire error swallowed; the reopen would commit with its issue still skipped")
	}
}
