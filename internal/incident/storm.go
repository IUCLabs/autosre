package incident

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
)

// Storm scopes, stored in storms.scope.
const (
	ScopeRule   = "rule"
	ScopeGlobal = "global"
)

// ruleLabel names the alert rule a per-rule storm limit counts by.
const ruleLabel = "alertname"

// errStormBusy means another replica is deciding admissions; the fingerprint is left pending for the next pass.
var errStormBusy = errors.New("storm lock held by another transaction")

// StormLimits caps new incidents per rule and overall within Window.
type StormLimits struct {
	Window      time.Duration
	RuleLimit   int
	GlobalLimit int
}

// Validate reports limits that would hold everything or nothing.
func (l StormLimits) Validate() error {
	if l.Window <= 0 || l.RuleLimit < 1 || l.GlobalLimit < 1 {
		return errors.New("storm limits need a positive window and limits")
	}
	if l.RuleLimit > l.GlobalLimit {
		return fmt.Errorf("storm rule limit %d exceeds global limit %d", l.RuleLimit, l.GlobalLimit)
	}
	return nil
}

// admission is the storm gate's answer for one new incident; a held one is deferred until until.
type admission struct {
	held    bool
	until   time.Time
	stormID int64
}

type storm struct {
	ID        int64
	Scope     string
	HoldUntil time.Time
}

// stormEvent is a storm change kept until its transaction commits, so a rolled back notice is never logged.
type stormEvent struct {
	kind   string
	scope  string
	rule   string
	notice bool
	until  time.Time
}

const (
	stormOpened   = "opened"
	stormExtended = "extended"
	stormEnded    = "ended"
)

// stormTally is one fingerprint's storm work, merged into the batch only when its savepoint commits.
type stormTally struct {
	deferred int
	events   []stormEvent
}

// stormStore is the persistence the storm gate drives.
type stormStore interface {
	tryLock(ctx context.Context) (bool, error)
	endExpired(ctx context.Context, now time.Time) ([]string, error)
	active(ctx context.Context, rule string) ([]storm, error)
	// countCreated counts incidents admitted in the window before now; admission times are the processors' now, the
	// clock the holds use.
	countCreated(ctx context.Context, rule string, now time.Time, window time.Duration) (global, perRule int, err error)
	open(ctx context.Context, scope, rule string, now, hold, calm time.Time) (int64, bool, error)
	extend(ctx context.Context, id int64, hold, calm time.Time) error
}

// admit decides whether one new incident for rule may be created at now. A tripped limit holds new incidents for one
// window; a trip within a window after the hold ends extends the same storm, so a long storm gives one notice.
func (l StormLimits) admit(ctx context.Context, s stormStore, rule string, now time.Time, t *stormTally) (admission, error) {
	ok, err := s.tryLock(ctx)
	if err != nil {
		return admission{}, err
	}
	if !ok {
		return admission{}, errStormBusy
	}
	ended, err := s.endExpired(ctx, now)
	if err != nil {
		return admission{}, err
	}
	for _, scope := range ended {
		t.events = append(t.events, stormEvent{kind: stormEnded, scope: scope})
	}
	active, err := s.active(ctx, rule)
	if err != nil {
		return admission{}, err
	}
	var hold admission
	for _, st := range active {
		if st.HoldUntil.After(now) && st.HoldUntil.After(hold.until) {
			hold = admission{held: true, until: st.HoldUntil, stormID: st.ID}
		}
	}
	if hold.held {
		return hold, nil
	}
	global, perRule, err := s.countCreated(ctx, rule, now, l.Window)
	if err != nil {
		return admission{}, err
	}
	var tripped []string
	if global >= l.GlobalLimit {
		tripped = append(tripped, ScopeGlobal)
	}
	if perRule >= l.RuleLimit {
		tripped = append(tripped, ScopeRule)
	}
	if len(tripped) == 0 {
		return admission{}, nil
	}
	res := admission{held: true, until: now.Add(l.Window)}
	calm := res.until.Add(l.Window)
	for _, scope := range tripped {
		key := rule
		if scope == ScopeGlobal {
			key = ""
		}
		id, err := l.trip(ctx, s, active, scope, key, now, res.until, calm, t)
		if err != nil {
			return admission{}, err
		}
		if res.stormID == 0 {
			res.stormID = id
		}
	}
	return res, nil
}

func (l StormLimits) trip(ctx context.Context, s stormStore, active []storm, scope, rule string, now, hold, calm time.Time, t *stormTally) (int64, error) {
	for _, st := range active {
		if st.Scope == scope {
			if err := s.extend(ctx, st.ID, hold, calm); err != nil {
				return 0, err
			}
			t.events = append(t.events, stormEvent{kind: stormExtended, scope: scope, rule: rule, until: hold})
			return st.ID, nil
		}
	}
	id, notice, err := s.open(ctx, scope, rule, now, hold, calm)
	if err != nil {
		return 0, err
	}
	t.events = append(t.events, stormEvent{kind: stormOpened, scope: scope, rule: rule, notice: notice, until: hold})
	return id, nil
}

// stormLockClass keeps the storm lock apart from the fingerprint locks in the two-key advisory space.
const stormLockClass int32 = 0x73746f72

// stormLockSQL never waits, so a replica holding fingerprint locks can never deadlock on it.
const stormLockSQL = `SELECT pg_try_advisory_xact_lock($1::int4, 0)`

// endStormsSQL ends storms that have been calm for a full window since their hold.
const endStormsSQL = `UPDATE storms SET ended_at = calm_until WHERE ended_at IS NULL AND calm_until <= $1 RETURNING scope`

const activeStormsSQL = `SELECT id, scope, hold_until FROM storms
WHERE ended_at IS NULL AND ((scope = 'global' AND rule = '') OR (scope = 'rule' AND rule = $1))`

// countCreatedSQL counts on one clock: admitted_at is the processor's now when the incident was inserted, and the
// window ends at the processor's now, so a batch's own inserts always count whatever the database clock says.
const countCreatedSQL = `SELECT count(*), count(*) FILTER (WHERE coalesce(labels ->> 'alertname', '') = $2)
FROM incidents WHERE admitted_at > $3::timestamptz - make_interval(secs => $1)`

// openStormSQL makes the storm the notice only when every other storm has ended; one still in its calm window counts,
// so a scope first tripping as another's hold lapses does not give a second notice for the same storm.
const openStormSQL = `INSERT INTO storms (scope, rule, notice, started_at, hold_until, calm_until)
SELECT $1::text, $2::text, NOT EXISTS (SELECT 1 FROM storms WHERE ended_at IS NULL),
    $3::timestamptz, $4::timestamptz, $5::timestamptz
RETURNING id, notice`

const extendStormSQL = `UPDATE storms SET hold_until = $2, calm_until = $3, trips = trips + 1 WHERE id = $1 AND ended_at IS NULL`

const deferSQL = `UPDATE inbox SET deferred_until = $2, storm_id = $3 WHERE id = $1 AND processed_at IS NULL`

// stormGaugeSQL counts storms still holding and inbox rows they hold.
const stormGaugeSQL = `SELECT
    (SELECT count(*) FROM storms WHERE ended_at IS NULL AND hold_until > $1 AND scope = 'global'),
    (SELECT count(*) FROM storms WHERE ended_at IS NULL AND hold_until > $1 AND scope = 'rule'),
    (SELECT count(*) FROM inbox WHERE processed_at IS NULL AND deferred_until > $1)`

type pgStorms struct {
	tx pgx.Tx
}

func (s pgStorms) tryLock(ctx context.Context) (bool, error) {
	var ok bool
	err := s.tx.QueryRow(ctx, stormLockSQL, stormLockClass).Scan(&ok)
	return ok, err
}

func (s pgStorms) endExpired(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.tx.Query(ctx, endStormsSQL, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var scope string
		if err := rows.Scan(&scope); err != nil {
			return nil, err
		}
		out = append(out, scope)
	}
	return out, rows.Err()
}

func (s pgStorms) active(ctx context.Context, rule string) ([]storm, error) {
	rows, err := s.tx.Query(ctx, activeStormsSQL, rule)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storm
	for rows.Next() {
		var st storm
		if err := rows.Scan(&st.ID, &st.Scope, &st.HoldUntil); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s pgStorms) countCreated(ctx context.Context, rule string, now time.Time, window time.Duration) (int, int, error) {
	var g, r int
	err := s.tx.QueryRow(ctx, countCreatedSQL, window.Seconds(), rule, now.UTC()).Scan(&g, &r)
	return g, r, err
}

func (s pgStorms) open(ctx context.Context, scope, rule string, now, hold, calm time.Time) (int64, bool, error) {
	var id int64
	var notice bool
	err := s.tx.QueryRow(ctx, openStormSQL, scope, rule, now.UTC(), hold.UTC(), calm.UTC()).Scan(&id, &notice)
	return id, notice, err
}

func (s pgStorms) extend(ctx context.Context, id int64, hold, calm time.Time) error {
	tag, err := s.tx.Exec(ctx, extendStormSQL, id, hold.UTC(), calm.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("storm ended during extend")
	}
	return nil
}

func (s pgState) admit(ctx context.Context, rule string, now time.Time) (admission, error) {
	if s.storm == nil {
		return admission{}, nil
	}
	return s.storm.admit(ctx, pgStorms{tx: s.tx}, rule, now, s.tally)
}

func (s pgState) deferEvent(ctx context.Context, inboxID int64, a admission) error {
	if _, err := s.tx.Exec(ctx, deferSQL, inboxID, a.until.UTC(), a.stormID); err != nil {
		return err
	}
	if s.tally != nil {
		s.tally.deferred++
	}
	return nil
}

// reportStorms logs and counts committed storm changes; a rule name is an alert label value, so it is debug only.
func (p *Processor) reportStorms(st Stats) {
	m := p.metrics.storm
	m.deferred.Add(float64(st.Deferred))
	m.busy.Add(float64(st.Contended))
	for _, ev := range st.storms {
		switch ev.kind {
		case stormOpened:
			m.trips.WithLabelValues(ev.scope).Inc()
			if ev.notice {
				m.notices.Inc()
				p.log.Warn("incident storm: new incidents are held", "scope", ev.scope, "hold_until", ev.until,
					"window", p.storm.Window.String(), "rule_limit", p.storm.RuleLimit, "global_limit", p.storm.GlobalLimit)
			} else {
				p.log.Info("storm limit tripped during a storm", "scope", ev.scope, "hold_until", ev.until)
			}
		case stormExtended:
			m.trips.WithLabelValues(ev.scope).Inc()
			p.log.Info("storm hold extended", "scope", ev.scope, "hold_until", ev.until)
		case stormEnded:
			p.log.Info("incident storm ended", "scope", ev.scope)
		}
		if ev.rule != "" {
			p.log.Debug("storm rule", "kind", ev.kind, "rule", ev.rule)
		}
	}
	if st.Deferred > 0 {
		p.log.Debug("inbox rows held by storm limits", "rows", st.Deferred)
	}
}

// refreshStorms sets the storm gauges from the tables, so every replica reports the shared state.
func (p *Processor) refreshStorms(ctx context.Context) {
	if p.storm == nil {
		return
	}
	tctx, cancel := context.WithTimeout(ctx, processTimeout)
	defer cancel()
	var global, rule, held int64
	err := pgx.BeginFunc(tctx, p.db, func(tx pgx.Tx) error {
		return tx.QueryRow(tctx, stormGaugeSQL, p.now().UTC()).Scan(&global, &rule, &held)
	})
	if err != nil {
		if ctx.Err() == nil {
			p.log.Debug("storm count failed", "err", err)
		}
		return
	}
	p.metrics.storm.holding.WithLabelValues(ScopeGlobal).Set(float64(global))
	p.metrics.storm.holding.WithLabelValues(ScopeRule).Set(float64(rule))
	p.metrics.storm.held.Set(float64(held))
}

// stormMetrics are the storm gate's collectors.
type stormMetrics struct {
	notices  prometheus.Counter
	trips    *prometheus.CounterVec
	deferred prometheus.Counter
	busy     prometheus.Counter
	holding  *prometheus.GaugeVec
	held     prometheus.Gauge
}

func newStormMetrics(reg prometheus.Registerer) *stormMetrics {
	m := &stormMetrics{
		notices: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_storm_notices_total",
			Help: "Storms opened while no other storm was active; one per storm however many limits it trips.",
		}),
		trips: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_storm_trips_total",
			Help: "Storm limits tripped, opening or extending a storm, by scope (rule, global).",
		}, []string{"scope"}),
		deferred: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_storm_deferred_rows_total",
			Help: "Holds a storm placed on inbox rows instead of opening an incident; a row held again counts again, so this is not distinct rows.",
		}),
		busy: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_storm_lock_busy_total",
			Help: "Fingerprints left for the next pass because another replica held the storm lock.",
		}),
		holding: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "autosre_storms_holding",
			Help: "Storms whose hold is in force, by scope, read from the database after each processing pass.",
		}, []string{"scope"}),
		held: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "autosre_storm_held_rows",
			Help: "Unprocessed inbox rows waiting for a storm hold to end, read from the database after each processing pass.",
		}),
	}
	reg.MustRegister(m.notices, m.trips, m.deferred, m.busy, m.holding, m.held)
	for _, s := range []string{ScopeRule, ScopeGlobal} {
		m.trips.WithLabelValues(s)
		m.holding.WithLabelValues(s)
	}
	return m
}
