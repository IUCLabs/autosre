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
	t0  = time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	now = t0.Add(24 * time.Hour)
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
	return &Incident{ID: 7, Fingerprint: "aa", State: StateOpen, FirstStartsAt: t0, EpisodeStartsAt: episode, TriageState: TriageNew}
}

func resolvedInc(episode, resolvedAt time.Time) *Incident {
	return &Incident{ID: 7, Fingerprint: "aa", State: StateResolved, FirstStartsAt: t0, EpisodeStartsAt: episode, ResolvedAt: ptr(resolvedAt), TriageState: TriageNew}
}

func triaged(inc *Incident, state string) *Incident { inc.TriageState = state; return inc }

func TestApplyTransitions(t *testing.T) {
	end := at(10 * time.Minute)
	month := 30 * 24 * time.Hour
	cases := []struct {
		name string
		cur  *Incident
		ev   Event
		want Outcome
		// wantSame means Apply returned cur unchanged; otherwise check the fields below.
		wantSame     bool
		wantNew      bool
		wantState    string
		wantEpisode  time.Time
		wantResolved *time.Time
		wantReopens  int
		wantRefires  int
	}{
		{name: "first fire opens", ev: firing(t0), want: Opened, wantNew: true, wantState: StateOpen, wantEpisode: t0},
		{name: "repeat fire attaches", cur: openInc(t0), ev: firing(t0), want: Attached, wantSame: true},
		{name: "older fire on open attaches without change", cur: openInc(at(time.Hour)), ev: firing(t0), want: Attached, wantSame: true},
		{name: "newer fire on open moves episode (resolve was missed)", cur: openInc(t0), ev: firing(at(time.Hour)), want: Attached, wantState: StateOpen, wantEpisode: at(time.Hour)},
		{name: "resolve uses alert endsAt", cur: openInc(t0), ev: resolvedEv(t0, &end), want: Resolved, wantState: StateResolved, wantEpisode: t0, wantResolved: &end},
		{name: "resolve without endsAt uses now", cur: openInc(t0), ev: resolvedEv(t0, nil), want: Resolved, wantState: StateResolved, wantEpisode: t0, wantResolved: &now},
		{name: "late resolve of older episode leaves refire firing", cur: openInc(at(time.Hour)), ev: resolvedEv(t0, &end), want: Ignored, wantSame: true},
		{name: "resolve of newer episode resolves firing incident", cur: openInc(t0), ev: resolvedEv(at(time.Hour), ptr(at(2*time.Hour))), want: Resolved, wantState: StateResolved, wantEpisode: at(time.Hour), wantResolved: ptr(at(2 * time.Hour))},
		{name: "late fire for resolved episode is ignored", cur: resolvedInc(t0, end), ev: firing(t0), want: Ignored, wantSame: true},
		{name: "late fire for older episode is ignored", cur: resolvedInc(at(time.Minute), end), ev: firing(t0), want: Ignored, wantSame: true},
		{name: "refire soon after resolve reopens", cur: resolvedInc(t0, end), ev: firing(end.Add(time.Minute)), want: Reopened, wantState: StateOpen, wantEpisode: end.Add(time.Minute), wantReopens: 1},
		{name: "refire a month after resolve still reopens while not closed", cur: resolvedInc(t0, end), ev: firing(end.Add(month)), want: Reopened, wantState: StateOpen, wantEpisode: end.Add(month), wantReopens: 1},
		{name: "refire overlapping the resolve reopens", cur: resolvedInc(t0, end), ev: firing(at(5 * time.Minute)), want: Reopened, wantState: StateOpen, wantEpisode: at(5 * time.Minute), wantReopens: 1},
		{name: "refire after closed opens new", cur: triaged(resolvedInc(t0, end), TriageClosed), ev: firing(end.Add(time.Minute)), want: Opened, wantNew: true, wantState: StateOpen, wantEpisode: end.Add(time.Minute)},
		{name: "late fire for closed episode is ignored", cur: triaged(resolvedInc(t0, end), TriageClosed), ev: firing(t0), want: Ignored, wantSame: true},
		{name: "new episode on a closed but firing incident opens new", cur: triaged(openInc(t0), TriageClosed), ev: firing(at(time.Hour)), want: Opened, wantNew: true, wantState: StateOpen, wantEpisode: at(time.Hour)},
		{name: "repeat fire on a closed but firing incident is ignored", cur: triaged(openInc(t0), TriageClosed), ev: firing(t0), want: Ignored, wantSame: true},
		{name: "resolve of a closed incident's own episode resolves it", cur: triaged(openInc(t0), TriageClosed), ev: resolvedEv(t0, &end), want: Resolved, wantState: StateResolved, wantEpisode: t0, wantResolved: &end},
		{name: "unseen episode resolved after closed is a new incident", cur: triaged(openInc(t0), TriageClosed), ev: resolvedEv(at(time.Hour), ptr(at(2*time.Hour))), want: OpenedResolved, wantNew: true, wantState: StateResolved, wantEpisode: at(time.Hour), wantResolved: ptr(at(2 * time.Hour))},
		{name: "resolve first records a resolved incident", ev: resolvedEv(t0, &end), want: OpenedResolved, wantNew: true, wantState: StateResolved, wantEpisode: t0, wantResolved: &end},
		{name: "duplicate resolve is ignored", cur: resolvedInc(t0, end), ev: resolvedEv(t0, &end), want: Ignored, wantSame: true},
		{name: "older resolve on resolved is ignored", cur: resolvedInc(at(time.Minute), end), ev: resolvedEv(t0, &end), want: Ignored, wantSame: true},
		{name: "unseen episode resolved folds into the open incident", cur: resolvedInc(t0, end), ev: resolvedEv(end.Add(month), ptr(end.Add(month+time.Minute))), want: ReopenedResolved, wantState: StateResolved, wantEpisode: end.Add(month), wantResolved: ptr(end.Add(month + time.Minute)), wantReopens: 1},
		{name: "wont_fix refire is counted", cur: triaged(resolvedInc(t0, end), TriageWontFix), ev: firing(end.Add(month)), want: RefiredWontFix, wantState: StateOpen, wantEpisode: end.Add(month), wantRefires: 1},
		{name: "wont_fix missed-resolve refire is counted", cur: triaged(openInc(t0), TriageWontFix), ev: firing(at(time.Hour)), want: RefiredWontFix, wantState: StateOpen, wantEpisode: at(time.Hour), wantRefires: 1},
		{name: "wont_fix resolve of a newer episode is counted", cur: triaged(openInc(t0), TriageWontFix), ev: resolvedEv(at(time.Hour), ptr(at(2*time.Hour))), want: RefiredWontFixResolved, wantState: StateResolved, wantEpisode: at(time.Hour), wantResolved: ptr(at(2 * time.Hour)), wantRefires: 1},
		{name: "wont_fix resolve of its own episode is not a refire", cur: triaged(openInc(t0), TriageWontFix), ev: resolvedEv(t0, &end), want: Resolved, wantState: StateResolved, wantEpisode: t0, wantResolved: &end},
		{name: "wont_fix unseen resolved episode is counted", cur: triaged(resolvedInc(t0, end), TriageWontFix), ev: resolvedEv(at(time.Hour), ptr(at(2*time.Hour))), want: RefiredWontFixResolved, wantState: StateResolved, wantEpisode: at(time.Hour), wantResolved: ptr(at(2 * time.Hour)), wantRefires: 1},
		{name: "wont_fix repeat of the same episode is not a refire", cur: triaged(openInc(t0), TriageWontFix), ev: firing(t0), want: Attached, wantSame: true},
		{name: "refire on another state is not counted as wont_fix", cur: triaged(resolvedInc(t0, end), TriageInvestigating), ev: firing(at(time.Hour)), want: Reopened, wantState: StateOpen, wantEpisode: at(time.Hour), wantReopens: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var before Incident
			if tc.cur != nil {
				before = *tc.cur.clone()
			}
			got, out := Apply(tc.cur, tc.ev, now)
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
			if tc.wantNew && (!got.FirstStartsAt.Equal(tc.ev.StartsAt) || got.TriageState != TriageNew || got.WontFixRefires != 0) {
				t.Fatalf("new incident first_starts_at=%v triage=%s refires=%d", got.FirstStartsAt, got.TriageState, got.WontFixRefires)
			}
			if !tc.wantNew && got.TriageState != tc.cur.TriageState {
				t.Fatalf("alert event changed triage state %s -> %s", tc.cur.TriageState, got.TriageState)
			}
			if got.State != tc.wantState || !got.EpisodeStartsAt.Equal(tc.wantEpisode) || got.ReopenCount != tc.wantReopens || got.WontFixRefires != tc.wantRefires {
				t.Fatalf("got state=%s episode=%v reopens=%d refires=%d, want %s %v %d %d", got.State, got.EpisodeStartsAt, got.ReopenCount, got.WontFixRefires, tc.wantState, tc.wantEpisode, tc.wantReopens, tc.wantRefires)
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

// memState models the incidents table and its one-not-closed-per-fingerprint index.
type memState struct {
	incidents []*Incident
	marked    map[int64]*int64
	locks     []string
	failOn    string
	healed    []int64
	closures  []string
	// recurs maps an incident id to the closed incident it recurs.
	recurs map[int64]int64
}

func newMemState() *memState { return &memState{marked: map[int64]*int64{}, recurs: map[int64]int64{}} }

func (m *memState) lock(_ context.Context, fp string) error {
	m.locks = append(m.locks, fp)
	return m.fail("lock")
}

func (m *memState) latest(_ context.Context, fp string) (*Incident, error) {
	if o := m.openFor(fp); o != nil {
		return o.clone(), m.fail("latest")
	}
	for i := len(m.incidents) - 1; i >= 0; i-- {
		if m.incidents[i].Fingerprint == fp {
			return m.incidents[i].clone(), m.fail("latest")
		}
	}
	return nil, m.fail("latest")
}

func (m *memState) insert(_ context.Context, inc *Incident, _ time.Time) (int64, error) {
	if err := m.fail("insert"); err != nil {
		return 0, err
	}
	if !inc.Closed() && m.openFor(inc.Fingerprint) != nil {
		return 0, errors.New("duplicate key value violates unique constraint incidents_one_active")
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
	if o := m.openFor(inc.Fingerprint); !inc.Closed() && o != nil && o.ID != inc.ID {
		return errors.New("duplicate key value violates unique constraint incidents_one_active")
	}
	if inc.TriageState != m.incidents[inc.ID-1].TriageState {
		return errors.New("processor wrote triage state")
	}
	m.incidents[inc.ID-1] = inc.clone()
	return nil
}

func (m *memState) healCreated(_ context.Context, id int64) error {
	m.healed = append(m.healed, id)
	return m.fail("heal")
}

func (m *memState) linkRecurrence(_ context.Context, id, prev int64) error {
	if err := m.fail("link"); err != nil {
		return err
	}
	if _, ok := m.recurs[id]; ok {
		return errors.New("duplicate key value violates unique constraint incident_links_one_recurrence_of")
	}
	if !m.incidents[prev-1].Closed() || m.incidents[prev-1].Fingerprint != m.incidents[id-1].Fingerprint {
		return errors.New("recurrence of an incident that is not the alert's closed one")
	}
	m.recurs[id] = prev
	return nil
}

func (m *memState) closeDuplicate(_ context.Context, id int64, reason string) error {
	if err := m.fail("close"); err != nil {
		return err
	}
	inc := m.incidents[id-1]
	if inc.TriageState != TriageDuplicate {
		return errors.New("closed an incident that is not a duplicate")
	}
	inc.TriageState = TriageClosed
	m.closures = append(m.closures, fmt.Sprintf("%d %s->%s %s", id, TriageDuplicate, TriageClosed, reason))
	return nil
}

func (m *memState) reopenFixed(_ context.Context, id int64, reason string) error {
	if err := m.fail("reopen"); err != nil {
		return err
	}
	inc := m.incidents[id-1]
	if inc.TriageState != TriageFixed {
		return errors.New("reopened an incident that is not fixed")
	}
	inc.TriageState = TriageInvestigating
	m.closures = append(m.closures, fmt.Sprintf("%d %s->%s %s", id, TriageFixed, TriageInvestigating, reason))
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
		if inc.Fingerprint == fp && !inc.Closed() {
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
			counts, _, err := processGroup(context.Background(), m, g, now)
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
			name: "flap stays one incident",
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
			name: "refire long after resolve attaches to the open incident",
			batches: [][]Event{
				{withID(firing(t0), 1), withID(resolvedEv(t0, &end), 2)},
				{withID(firing(end.Add(30*24*time.Hour)), 3)},
			},
			wantIncidents: []string{StateOpen},
			wantOutcomes:  map[Outcome]int{Opened: 1, Resolved: 1, Reopened: 1},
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

// A refire after closed opens a new incident; one reopened by a person then takes the refires, not the newer closed one.
func TestProcessGroupClosedAndReopened(t *testing.T) {
	end := at(5 * time.Minute)
	m := newMemState()
	m.run(t, []Event{withID(firing(t0), 1), withID(resolvedEv(t0, &end), 2)})
	m.incidents[0].TriageState = TriageClosed
	m.run(t, []Event{withID(firing(at(time.Hour)), 3), withID(resolvedEv(at(time.Hour), ptr(at(2*time.Hour))), 4)})
	if len(m.incidents) != 2 || m.incidents[1].TriageState != TriageNew {
		t.Fatalf("refire after closed: %+v", m.incidents)
	}
	if !reflect.DeepEqual(m.recurs, map[int64]int64{2: 1}) {
		t.Fatalf("recurrence links = %v, want 2 recurrence_of 1", m.recurs)
	}
	m.incidents[1].TriageState = TriageClosed
	m.incidents[0].TriageState = TriageInvestigating
	got := m.run(t, []Event{withID(firing(at(3*time.Hour)), 5)})
	if got[Reopened] != 1 || len(m.incidents) != 2 || m.incidents[0].State != StateOpen {
		t.Fatalf("refire did not attach to the reopened incident: %v %+v", got, m.incidents)
	}
}

// An incident closed while its alert still fires is resolved at the next episode's start, since that episode's incident
// would make the old episode's late resolve an ignored event.
func TestProcessGroupResolvesClosedFiringOnNewEpisode(t *testing.T) {
	for _, next := range []Event{firing(at(time.Hour)), resolvedEv(at(time.Hour), ptr(at(2*time.Hour)))} {
		t.Run(next.Status, func(t *testing.T) {
			m := newMemState()
			m.run(t, []Event{withID(firing(t0), 1)})
			m.incidents[0].TriageState = TriageClosed
			if same := m.run(t, []Event{withID(firing(t0), 2)}); same[Ignored] != 1 || m.incidents[0].State != StateOpen {
				t.Fatalf("repeat of the closed episode changed it: %v %+v", same, m.incidents[0])
			}
			_, closedResolved, err := processGroup(context.Background(), m, []Event{withID(next, 3)}, now)
			if err != nil || closedResolved != 1 {
				t.Fatalf("closed resolved = %d err = %v, want 1", closedResolved, err)
			}
			if len(m.incidents) != 2 || m.incidents[1].TriageState != TriageNew || *m.marked[3] != 2 {
				t.Fatalf("new episode: %+v", m.incidents)
			}
			old := m.incidents[0]
			if old.State != StateResolved || old.ResolvedAt == nil || !old.ResolvedAt.Equal(at(time.Hour)) || old.TriageState != TriageClosed {
				t.Fatalf("closed firing incident not resolved at the new episode's start: %+v", old)
			}
			if late := m.run(t, []Event{withID(resolvedEv(t0, ptr(at(3*time.Hour))), 4)}); late[Ignored] != 1 || !m.incidents[0].ResolvedAt.Equal(at(time.Hour)) {
				t.Fatalf("late resolve: %v %+v", late, m.incidents[0])
			}
		})
	}
}

// A wont_fix incident counts every refire and stays wont_fix; nothing new is opened.
func TestProcessGroupWontFixCountsRefires(t *testing.T) {
	m := newMemState()
	m.run(t, []Event{withID(firing(t0), 1), withID(resolvedEv(t0, ptr(at(time.Minute))), 2)})
	m.incidents[0].TriageState = TriageWontFix
	for i := range 3 {
		start := at(time.Duration(i+1) * 24 * time.Hour)
		m.run(t, []Event{withID(firing(start), int64(10+2*i)), withID(resolvedEv(start, ptr(start.Add(time.Minute))), int64(11+2*i))})
	}
	if len(m.incidents) != 1 || m.incidents[0].WontFixRefires != 3 || m.incidents[0].ReopenCount != 0 || m.incidents[0].TriageState != TriageWontFix {
		t.Fatalf("incidents = %+v", m.incidents)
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

// A refire on a duplicate closes it as autosre and opens a fresh incident, so the duplicate call does not absorb later refires.
func TestProcessGroupRefireOnDuplicateOpensNew(t *testing.T) {
	end := at(5 * time.Minute)
	m := newMemState()
	m.run(t, []Event{withID(firing(t0), 1)})
	m.incidents[0].TriageState = TriageDuplicate
	same := m.run(t, []Event{withID(firing(t0), 2), withID(resolvedEv(t0, &end), 3)})
	if same[Attached] != 1 || same[Resolved] != 1 || len(m.incidents) != 1 || len(m.closures) != 0 {
		t.Fatalf("own episode left the duplicate: %v %+v %v", same, m.incidents, m.closures)
	}
	got := m.run(t, []Event{withID(firing(at(time.Hour)), 4), withID(firing(at(2*time.Hour)), 5)})
	if got[Opened] != 1 || got[Attached] != 1 || len(m.incidents) != 2 {
		t.Fatalf("refire on duplicate: %v %+v", got, m.incidents)
	}
	if m.incidents[0].TriageState != TriageClosed || m.incidents[0].State != StateResolved || m.incidents[1].TriageState != TriageNew || m.incidents[1].State != StateOpen {
		t.Fatalf("incidents = %+v %+v", m.incidents[0], m.incidents[1])
	}
	if !reflect.DeepEqual(m.closures, []string{"1 duplicate->closed " + DuplicateRefireReason}) {
		t.Fatalf("closures = %v", m.closures)
	}
	if *m.marked[4] != 2 || *m.marked[5] != 2 {
		t.Fatal("refire rows not linked to the new incident")
	}

	if !reflect.DeepEqual(m.recurs, map[int64]int64{2: 1}) {
		t.Fatalf("incident opened after the closed duplicate not linked recurrence_of it: %v", m.recurs)
	}

	if r := m.incidents[0].ResolvedAt; r == nil || !r.Equal(end) {
		t.Fatalf("resolved duplicate's resolved_at changed: %v", r)
	}

	m.incidents[1].TriageState = TriageDuplicate
	if m.incidents[1].State != StateOpen {
		t.Fatal("want the second incident still firing")
	}
	if got := m.run(t, []Event{withID(resolvedEv(at(3*time.Hour), ptr(at(4*time.Hour))), 6)}); got[OpenedResolved] != 1 || len(m.incidents) != 3 || m.incidents[1].TriageState != TriageClosed {
		t.Fatalf("unseen resolved episode on duplicate: %v %+v", got, m.incidents)
	}
	if inc := m.incidents[1]; inc.State != StateResolved || inc.ResolvedAt == nil || !inc.ResolvedAt.Equal(at(3*time.Hour)) {
		t.Fatalf("firing duplicate closed on a new episode was not resolved at its start: %+v", inc)
	}
	if !reflect.DeepEqual(m.recurs, map[int64]int64{2: 1, 3: 2}) {
		t.Fatalf("recurrence links = %v", m.recurs)
	}
}

// Only an incident opened after a closed one is a recurrence: the first incident and refires that attach link nothing.
func TestProcessGroupRecurrenceOnlyAfterClosed(t *testing.T) {
	end := at(5 * time.Minute)
	m := newMemState()
	m.run(t, []Event{withID(firing(t0), 1), withID(resolvedEv(t0, &end), 2)})
	m.run(t, []Event{withID(firing(at(time.Hour)), 3)})
	m.incidents[0].TriageState = TriageWontFix
	m.run(t, []Event{withID(firing(at(2*time.Hour)), 4)})
	if len(m.incidents) != 1 || len(m.recurs) != 0 {
		t.Fatalf("linked without a closed predecessor: %+v %v", m.incidents, m.recurs)
	}
	m.incidents[0].TriageState = TriageClosed
	m.run(t, []Event{withID(firing(at(3*time.Hour)), 5), withID(firing(at(4*time.Hour)), 6)})
	if len(m.incidents) != 2 || !reflect.DeepEqual(m.recurs, map[int64]int64{2: 1}) {
		t.Fatalf("refire after closed: %+v %v", m.incidents, m.recurs)
	}
	m.run(t, []Event{withID(firing(at(3*time.Hour)), 7)})
	if !reflect.DeepEqual(m.recurs, map[int64]int64{2: 1}) {
		t.Fatalf("replay linked again: %v", m.recurs)
	}
}

// A new episode on a fixed incident means the fix did not hold: autosre moves it back to investigating and the episode
// attaches to it, while a repeat of the fixed episode leaves it fixed.
func TestProcessGroupRefireAfterFixed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first []Event
		next  Event
		want  Outcome
		state string
	}{
		{"resolved then refired", []Event{withID(firing(t0), 1), withID(resolvedEv(t0, ptr(at(time.Minute))), 2)}, firing(at(time.Hour)), Reopened, StateOpen},
		{"resolved then an unseen episode", []Event{withID(firing(t0), 1), withID(resolvedEv(t0, ptr(at(time.Minute))), 2)}, resolvedEv(at(time.Hour), ptr(at(2*time.Hour))), ReopenedResolved, StateResolved},
		{"still firing then a new episode", []Event{withID(firing(t0), 1)}, firing(at(time.Hour)), Attached, StateOpen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMemState()
			m.run(t, tc.first)
			m.incidents[0].TriageState = TriageFixed
			if same := m.run(t, []Event{withID(firing(t0), 5)}); len(m.closures) != 0 || m.incidents[0].TriageState != TriageFixed {
				t.Fatalf("own episode reopened the fixed incident: %v %v", same, m.closures)
			}
			got := m.run(t, []Event{withID(tc.next, 7)})
			if got[tc.want] != 1 || len(m.incidents) != 1 {
				t.Fatalf("outcomes = %v incidents = %+v", got, m.incidents)
			}
			if inc := m.incidents[0]; inc.TriageState != TriageInvestigating || inc.State != tc.state {
				t.Fatalf("incident = %+v", inc)
			}
			if !reflect.DeepEqual(m.closures, []string{"1 fixed->investigating " + FixedRefireReason}) {
				t.Fatalf("moves = %v", m.closures)
			}
			if *m.marked[7] != 1 {
				t.Fatal("refire not linked to the incident")
			}
		})
	}
}

// A failed reopen rolls the whole group back, so the event is retried rather than attached to a still fixed incident.
func TestProcessGroupRefireAfterFixedFailure(t *testing.T) {
	m := newMemState()
	m.run(t, []Event{withID(firing(t0), 1), withID(resolvedEv(t0, ptr(at(time.Minute))), 2)})
	m.incidents[0].TriageState = TriageFixed
	m.failOn = "reopen"
	if _, _, err := processGroup(context.Background(), m, []Event{withID(firing(at(time.Hour)), 3)}, now); err == nil {
		t.Fatal("reopen failure swallowed")
	}
	if _, ok := m.marked[3]; ok {
		t.Fatal("event marked processed after a failed reopen")
	}
}

// Incidents an old replica inserted during a rolling deploy get their creation event when the processor next touches them.
func TestProcessGroupHealsCreationEvent(t *testing.T) {
	m := newMemState()
	m.run(t, []Event{withID(firing(t0), 1)})
	if len(m.healed) != 0 {
		t.Fatalf("healed a new incident: %v", m.healed)
	}
	m.run(t, []Event{withID(firing(t0), 2)})
	if !reflect.DeepEqual(m.healed, []int64{1}) {
		t.Fatalf("healed = %v", m.healed)
	}
}

func TestProcessGroupStopsOnStoreError(t *testing.T) {
	for _, op := range []string{"lock", "latest", "insert", "mark"} {
		t.Run(op, func(t *testing.T) {
			m := newMemState()
			m.failOn = op
			if _, _, err := processGroup(context.Background(), m, []Event{withID(firing(t0), 1)}, now); err == nil {
				t.Fatal("want error")
			}
		})
	}
	m := newMemState()
	m.run(t, []Event{withID(firing(t0), 1)})
	m.failOn = "update"
	if _, _, err := processGroup(context.Background(), m, []Event{withID(resolvedEv(t0, nil), 2)}, now); err == nil {
		t.Fatal("update error swallowed")
	}
	m.incidents[0].TriageState = TriageClosed
	m.failOn = "link"
	if _, _, err := processGroup(context.Background(), m, []Event{withID(firing(at(time.Hour)), 3)}, now); err == nil {
		t.Fatal("link error swallowed")
	}
	m.incidents[0].TriageState = TriageNew
	m.failOn = "heal"
	if _, _, err := processGroup(context.Background(), m, []Event{withID(resolvedEv(t0, nil), 2)}, now); err == nil {
		t.Fatal("heal error swallowed")
	}
	m.incidents[0].TriageState = TriageDuplicate
	m.failOn = "close"
	if _, _, err := processGroup(context.Background(), m, []Event{withID(firing(at(time.Hour)), 3)}, now); err == nil {
		t.Fatal("close error swallowed")
	}
}

// A late event from before the latest incident began belongs to an earlier incident, so it must not be linked to the latest one.
func TestProcessGroupIgnoredOlderEventIsUnlinked(t *testing.T) {
	end := at(5 * time.Minute)
	m := newMemState()
	m.run(t, []Event{withID(firing(t0), 1), withID(resolvedEv(t0, &end), 2)})
	m.incidents[0].TriageState = TriageClosed
	m.run(t, []Event{withID(firing(end.Add(time.Hour)), 3), withID(resolvedEv(end.Add(time.Hour), ptr(end.Add(2*time.Hour))), 6)})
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
