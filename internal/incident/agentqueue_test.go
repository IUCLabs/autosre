package incident

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/pgfake"
	"github.com/IUCLabs/autosre/migrations"
)

var queueApprover = auth.Actor{Name: "ann", Class: auth.ClassHuman, Approver: true, Via: "wiki", Subject: "sub-ann"}

// queueModel keeps the waiting incidents (id = ref's letter) and their pins, and answers a move's statements as Postgres would.
type queueModel struct {
	waiting []int64
	pins    map[int64]int64
	pinBy   map[int64]string
	version int64
	notes   [][]any
	failOn  string
}

func qref(id int64) string { return "inc-q" + string(rune('a'+id-1)) }

func newQueueModel(waiting ...int64) *queueModel {
	return &queueModel{waiting: waiting, pins: map[int64]int64{}, pinBy: map[int64]string{}}
}

func (m *queueModel) order() []int64 {
	out := slices.Clone(m.waiting)
	sort.SliceStable(out, func(i, j int) bool {
		pi, iok := m.pins[out[i]]
		pj, jok := m.pins[out[j]]
		switch {
		case iok && jok:
			return pi < pj
		case iok != jok:
			return iok
		}
		return out[i] > out[j]
	})
	return out
}

func (m *queueModel) refs() []string {
	var out []string
	for _, id := range m.order() {
		out = append(out, qref(id))
	}
	return out
}

func (m *queueModel) pinned() []string {
	var out []string
	for _, id := range m.order() {
		if _, ok := m.pins[id]; ok {
			out = append(out, qref(id))
		}
	}
	return out
}

func (m *queueModel) handler(sql string, a []any) ([][]any, error) {
	if sql == m.failOn {
		return nil, errors.New("boom")
	}
	switch sql {
	case lockQueueSQL:
		return [][]any{{m.version}}, nil
	case lockIncidentSQL:
		for id := int64(1); id <= 26; id++ {
			if qref(id) == a[0] {
				return [][]any{{id, TriageNew}}, nil
			}
		}
		return nil, nil
	case queueIDsSQL:
		if !reflect.DeepEqual(a, []any{3600.0, MaxAutoAttempts}) {
			return nil, errors.New("queue ids args")
		}
		var rows [][]any
		for _, id := range m.order() {
			_, ok := m.pins[id]
			rows = append(rows, []any{id, qref(id), ok})
		}
		return rows, nil
	case prunePinsSQL:
		keep := a[1].([]int64)
		for id := range m.pins {
			if id == a[0] || !slices.Contains(keep, id) {
				delete(m.pins, id)
				delete(m.pinBy, id)
			}
		}
		return nil, nil
	case pinSQL:
		for i, id := range a[0].([]int64) {
			if _, ok := m.pins[id]; !ok {
				m.pinBy[id] = a[1].(string)
			}
			m.pins[id] = int64(i + 1)
		}
		return nil, nil
	case bumpQueueSQL:
		m.version++
		return [][]any{{m.version}}, nil
	case noteSQL:
		m.notes = append(m.notes, a)
		return nil, nil
	}
	return nil, errors.New("unexpected " + sql)
}

func (m *queueModel) store() (*TriageStore, *pgfake.DB) {
	db := &pgfake.DB{Handler: m.handler}
	return NewTriageStore(db), db
}

func (m *queueModel) move(t *testing.T, ref, before string) error {
	t.Helper()
	s, _ := m.store()
	v, err := s.MoveInQueue(context.Background(), QueueMove{Ref: ref, Before: before, Version: m.version, MaxAge: time.Hour, Actor: queueApprover})
	if err == nil && v != m.version {
		t.Fatalf("returned version %d, stored %d", v, m.version)
	}
	return err
}

func TestMoveInQueue(t *testing.T) {
	a, b, c, d, e := qref(1), qref(2), qref(3), qref(4), qref(5)
	m := newQueueModel(1, 2, 3, 4, 5)
	if got := m.refs(); !slices.Equal(got, []string{e, d, c, b, a}) {
		t.Fatalf("automatic order = %v, want newest first", got)
	}

	if err := m.move(t, b, e); err != nil {
		t.Fatal(err)
	}
	if got := m.refs(); !slices.Equal(got, []string{b, e, d, c, a}) || !slices.Equal(m.pinned(), []string{b}) {
		t.Fatalf("to top: order %v pinned %v", m.refs(), m.pinned())
	}
	if m.version != 1 || m.pinBy[2] != "ann" {
		t.Fatalf("version %d pinBy %v", m.version, m.pinBy)
	}
	if want := []any{int64(2), TriageNew, "ann", "human", "moved to position 1 of 5 in the agent queue", "wiki", "sub-ann", EventQueue}; !reflect.DeepEqual(m.notes[0], want) {
		t.Fatalf("note = %v", m.notes[0])
	}

	if err := m.move(t, a, c); err != nil {
		t.Fatal(err)
	}
	if got := m.refs(); !slices.Equal(got, []string{b, e, d, a, c}) || !slices.Equal(m.pinned(), []string{b, e, d, a}) {
		t.Fatalf("down: order %v pinned %v, want everything above the slot pinned", m.refs(), m.pinned())
	}

	if err := m.move(t, d, e); err != nil {
		t.Fatal(err)
	}
	if got := m.refs(); !slices.Equal(got, []string{b, d, e, a, c}) || !slices.Equal(m.pinned(), []string{b, d, e, a}) {
		t.Fatalf("up within pins: order %v pinned %v, pins below the slot stay", m.refs(), m.pinned())
	}

	if err := m.move(t, b, ""); err != nil {
		t.Fatal(err)
	}
	if got := m.refs(); !slices.Equal(got, []string{d, e, a, c, b}) || !slices.Equal(m.pinned(), []string{d, e, a, c, b}) {
		t.Fatalf("to end: order %v pinned %v", m.refs(), m.pinned())
	}
	if !strings.Contains(m.notes[len(m.notes)-1][4].(string), "position 5 of 5") {
		t.Fatalf("end note = %v", m.notes[len(m.notes)-1][4])
	}

	if err := m.move(t, e, e); err != nil || !slices.Equal(m.refs(), []string{d, e, a, c, b}) {
		t.Fatalf("before itself keeps the slot: %v %v", m.refs(), err)
	}
}

func TestMoveInQueueDropsStalePins(t *testing.T) {
	m := newQueueModel(1, 2, 3)
	m.pins = map[int64]int64{9: 1, 2: 2}
	if err := m.move(t, qref(1), qref(3)); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.pins[9]; ok {
		t.Fatal("pin of an incident that left the queue survived a move")
	}
	if got := m.pinned(); !slices.Equal(got, []string{qref(2), qref(1)}) || m.pins[2] != 1 || m.pins[1] != 2 {
		t.Fatalf("pinned %v positions %v, want renumbered 1..k", got, m.pins)
	}
}

func TestUnpinFromQueue(t *testing.T) {
	a, b, c, d := qref(1), qref(2), qref(3), qref(4)
	m := newQueueModel(1, 2, 3, 4)
	if err := m.move(t, a, d); err != nil {
		t.Fatal(err)
	}
	if err := m.move(t, b, d); err != nil {
		t.Fatal(err)
	}
	if got := m.refs(); !slices.Equal(got, []string{a, b, d, c}) {
		t.Fatalf("order %v", got)
	}
	s, _ := m.store()
	v, err := s.UnpinFromQueue(context.Background(), QueueMove{Ref: a, Before: d, Version: m.version, MaxAge: time.Hour, Actor: queueApprover})
	if err != nil || v != 3 {
		t.Fatalf("unpin: %d %v", v, err)
	}
	if got := m.refs(); !slices.Equal(got, []string{b, d, c, a}) || !slices.Equal(m.pinned(), []string{b}) || m.pins[2] != 1 {
		t.Fatalf("unpin: order %v pinned %v positions %v", got, m.pinned(), m.pins)
	}
	if got := m.notes[len(m.notes)-1][4]; got != "returned to the automatic order of the agent queue" {
		t.Fatalf("note = %v", got)
	}
	notes := len(m.notes)
	v, err = s.UnpinFromQueue(context.Background(), QueueMove{Ref: c, Version: m.version, MaxAge: time.Hour, Actor: queueApprover})
	if err != nil || v != 3 || m.version != 3 || len(m.notes) != notes {
		t.Fatalf("unpinning an unpinned incident must change nothing: %d %v %d", v, err, len(m.notes))
	}
	if err := m.move(t, b, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UnpinFromQueue(context.Background(), QueueMove{Ref: d, Version: m.version, MaxAge: time.Hour, Actor: queueApprover}); err != nil {
		t.Fatal(err)
	}
	if got := m.pinned(); !slices.Equal(got, []string{c, a, b}) {
		t.Fatalf("unpin keeps the other pins: %v", got)
	}
}

func TestMoveInQueueConflicts(t *testing.T) {
	m := newQueueModel(1, 2, 3)
	s, db := m.store()
	ctx := context.Background()
	mv := func(ref, before string, version int64, a auth.Actor) error {
		_, err := s.MoveInQueue(ctx, QueueMove{Ref: ref, Before: before, Version: version, MaxAge: time.Hour, Actor: a})
		return err
	}
	if err := mv(qref(1), "", 5, queueApprover); !errors.Is(err, ErrQueueChanged) {
		t.Fatalf("stale version: %v", err)
	}
	if err := mv(qref(4), "", 0, queueApprover); !errors.Is(err, ErrQueueChanged) {
		t.Fatalf("incident that left the queue: %v", err)
	}
	if err := mv("inc-nope", "", 0, queueApprover); !errors.Is(err, ErrQueueChanged) {
		t.Fatalf("unknown incident: %v", err)
	}
	if err := mv(qref(1), qref(5), 0, queueApprover); !errors.Is(err, ErrQueueChanged) {
		t.Fatalf("before left the queue: %v", err)
	}
	if m.version != 0 || len(m.pins) != 0 || len(m.notes) != 0 {
		t.Fatalf("a refused move wrote: v%d %v %v", m.version, m.pins, m.notes)
	}
	if log := db.Log(); log[len(log)-1] != "rollback" {
		t.Fatalf("refused move committed: %v", log)
	}

	for name, a := range map[string]auth.Actor{
		"human":    {Name: "carl", Class: auth.ClassHuman},
		"llm":      investigator,
		"system":   auth.System,
		"delegate": {Name: "wiki", Class: auth.ClassDelegate},
	} {
		before := len(db.Log())
		if err := mv(qref(1), "", 0, a); !errors.Is(err, ErrQueueForbidden) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := s.UnpinFromQueue(ctx, QueueMove{Ref: qref(1), Actor: a}); !errors.Is(err, ErrQueueForbidden) {
			t.Errorf("%s unpin: %v", name, err)
		}
		if len(db.Log()) != before {
			t.Errorf("%s touched the database", name)
		}
	}

	for _, sql := range []string{lockQueueSQL, lockIncidentSQL, queueIDsSQL, prunePinsSQL, pinSQL, bumpQueueSQL, noteSQL} {
		m := newQueueModel(1, 2)
		m.failOn = sql
		s, _ := m.store()
		if _, err := s.MoveInQueue(ctx, QueueMove{Ref: qref(1), Before: qref(2), MaxAge: time.Hour, Actor: queueApprover}); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Errorf("%s error: %v", sql, err)
		}
	}
}

// TestQueueLockOrder keeps every queue writer on one order, the queue state row before the incident row, so a move and an
// automatic run serialise without deadlocking.
func TestQueueLockOrder(t *testing.T) {
	before := func(t *testing.T, log []string, first, then string) {
		t.Helper()
		i, j := slices.Index(log, first), slices.Index(log, then)
		if i < 0 || j < 0 || i > j {
			t.Fatalf("want %q before %q in %v", first, then, log)
		}
	}
	m := newQueueModel(1, 2)
	s, db := m.store()
	if _, err := s.MoveInQueue(context.Background(), QueueMove{Ref: qref(1), Before: qref(2), MaxAge: time.Hour, Actor: queueApprover}); err != nil {
		t.Fatal(err)
	}
	before(t, db.Log(), lockQueueSQL, lockIncidentSQL)

	d := &invDB{}
	d.inserted = map[string][]any{}
	fdb := &pgfake.DB{Handler: d.handler}
	if _, _, err := NewTriageStore(fdb).RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "run-1", Status: RunQueued, Actor: auth.System, For: investigator}); err != nil {
		t.Fatal(err)
	}
	before(t, fdb.Log(), shareQueueSQL, lockIncidentSQL)
	if !strings.Contains(shareQueueSQL, "agent_queue_state FOR SHARE") || !strings.Contains(lockQueueSQL, "agent_queue_state FOR UPDATE") {
		t.Fatal("an automatic run must share the lock a move takes for update")
	}

	fdb = &pgfake.DB{Handler: d.handler}
	if _, _, err := NewTriageStore(fdb).RecordRun(context.Background(), RunUpdate{Ref: testRef, RunID: "run-2", Status: RunQueued, Actor: carl}); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(fdb.Log(), shareQueueSQL) {
		t.Fatal("a person's run must not wait on the queue")
	}
}

func TestQueueRead(t *testing.T) {
	var args = map[string][]any{}
	waiting := [][]any{
		{"inc-a", map[string]string{"alertname": "A"}, t0.In(time.FixedZone("x", 3600)), int64(4)},
		{"inc-b", map[string]string{}, t0, int64(9)},
		{"inc-c", map[string]string{}, t0, nil},
	}
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		args[sql] = a
		switch sql {
		case dbread.ReadOnlySQL, dbread.TimeoutSQL:
			return nil, nil
		case queueVersionSQL:
			return [][]any{{int64(7)}}, nil
		case queueWaitingSQL:
			return waiting[:min(len(waiting), a[2].(int))], nil
		case queueRunningSQL:
			return [][]any{{"inc-r", "run-1", RunRunning, nil, "investigator", true, t0, t0}}, nil
		case queueRecentSQL:
			return [][]any{{"inc-f", "run-2", RunFailed, "job gone", "investigator", false, t0, t0}}, nil
		}
		return nil, errors.New("unexpected " + sql)
	}}
	s := NewTriageStore(db)
	q, err := s.Queue(context.Background(), time.Hour, 2)
	if err != nil {
		t.Fatal(err)
	}
	want := AgentQueue{
		Waiting: []QueuedIncident{
			{Ref: "inc-a", Labels: map[string]string{"alertname": "A"}, CreatedAt: t0, Position: 1},
			{Ref: "inc-b", Labels: map[string]string{}, CreatedAt: t0, Position: 2},
		},
		WaitingTruncated: true,
		Running:          []QueueRun{{Ref: "inc-r", RunID: "run-1", Status: RunRunning, Actor: "investigator", JobStarted: true, CreatedAt: t0, UpdatedAt: t0}},
		Recent:           []QueueRun{{Ref: "inc-f", RunID: "run-2", Status: RunFailed, Error: "job gone", Actor: "investigator", CreatedAt: t0, UpdatedAt: t0}},
		Version:          7,
	}
	if !reflect.DeepEqual(q, want) {
		t.Fatalf("queue = %+v\nwant %+v", q, want)
	}
	if !reflect.DeepEqual(args[queueWaitingSQL], []any{3600.0, MaxAutoAttempts, 3}) ||
		!reflect.DeepEqual(args[queueRecentSQL], []any{QueueRecentAge.Seconds(), QueueRecentLimit}) {
		t.Fatalf("args = %v", args)
	}
	if want := []string{"begin", dbread.ReadOnlySQL, dbread.TimeoutSQL, queueVersionSQL, queueWaitingSQL, queueRunningSQL, queueRecentSQL, "commit"}; !reflect.DeepEqual(db.Log(), want) {
		t.Fatalf("log = %v", db.Log())
	}

	q, err = s.Queue(context.Background(), time.Hour, 3)
	if err != nil || q.WaitingTruncated || len(q.Waiting) != 3 || q.Waiting[2].Position != 0 {
		t.Fatalf("untruncated: %+v %v", q, err)
	}

	db.Handler = func(sql string, _ []any) ([][]any, error) {
		if sql == queueRunningSQL {
			return nil, errors.New("boom")
		}
		return [][]any{{int64(1)}}, nil
	}
	if _, err := s.Queue(context.Background(), time.Hour, 2); err == nil {
		t.Fatal("queue read error swallowed")
	}
}

func TestQueueSQLSharesThePredicate(t *testing.T) {
	for name, sql := range map[string]string{"uninvestigated": uninvestigatedSQL, "waiting": queueWaitingSQL, "move": queueIDsSQL} {
		if !strings.Contains(sql, waitingWhere) || !strings.Contains(sql, queueOrder) || !strings.Contains(sql, "LEFT JOIN agent_queue_pins p ON p.incident_id = i.id") {
			t.Errorf("%s query does not use the queue predicate and order", name)
		}
	}
	if !strings.Contains(queueRecentSQL, "r.automatic AND") || !strings.Contains(queueRunningSQL, "r.automatic AND") {
		t.Error("the queue lists only automatic runs")
	}
	b, err := migrations.FS.ReadFile("0016_agent_queue.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ON investigation_runs (updated_at DESC) WHERE automatic", "'recommendation', 'queue'", "INSERT INTO agent_queue_state"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("migration lacks %q", want)
		}
	}
}

func TestMayOrderQueue(t *testing.T) {
	for a, want := range map[auth.Actor]bool{
		queueApprover: true,
		{Name: "ann", Class: auth.ClassHuman, Approver: true}: true,
		{Name: "carl", Class: auth.ClassHuman}:                false,
		{Name: "x", Class: auth.ClassLLM, Approver: true}:     false,
		auth.System: false,
	} {
		if MayOrderQueue(a) != want {
			t.Errorf("MayOrderQueue(%+v) != %v", a, want)
		}
	}
}
