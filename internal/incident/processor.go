package incident

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
)

// DefaultBatchSize bounds how many inbox rows one transaction claims.
const DefaultBatchSize = 500

// processTimeout bounds one batch so a stuck database cannot pin row locks indefinitely.
const processTimeout = 30 * time.Second

// Options configures a Processor.
type Options struct {
	DB        Beginner
	Interval  time.Duration
	BatchSize int
	Metrics   *Metrics
	Log       *slog.Logger
	Now       func() time.Time
	// Storm caps new incidents; nil admits every one.
	Storm *StormLimits
}

// Processor folds unprocessed inbox rows into incidents; any number of replicas may run one.
type Processor struct {
	db       Beginner
	interval time.Duration
	batch    int
	metrics  *Metrics
	log      *slog.Logger
	now      func() time.Time
	storm    *StormLimits
}

// Stats describes one committed batch.
type Stats struct {
	Claimed      int
	FailedGroups int
	Outcomes     map[Outcome]int
	// ClosedResolved counts closed incidents still firing that a new episode resolved.
	ClosedResolved int
	// Deferred counts inbox rows a storm held back; Contended counts fingerprints left pending because another replica held the storm lock.
	Deferred  int
	Contended int
	storms    []stormEvent
}

// NewProcessor builds a Processor; it does nothing until Run.
func NewProcessor(opts Options) (*Processor, error) {
	if opts.DB == nil || opts.Metrics == nil {
		return nil, errors.New("incident processor needs a database and metrics")
	}
	if opts.Interval <= 0 {
		return nil, errors.New("incident interval must be positive")
	}
	if opts.Storm != nil {
		if err := opts.Storm.Validate(); err != nil {
			return nil, err
		}
	}
	p := &Processor{
		db:       opts.DB,
		interval: opts.Interval,
		batch:    opts.BatchSize,
		metrics:  opts.Metrics,
		log:      opts.Log,
		now:      opts.Now,
		storm:    opts.Storm,
	}
	if p.batch <= 0 {
		p.batch = DefaultBatchSize
	}
	if p.log == nil {
		p.log = slog.Default()
	}
	if p.now == nil {
		p.now = time.Now
	}
	return p, nil
}

// Run processes immediately, keeps going while batches come back full, then waits interval between passes.
func (p *Processor) Run(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		st, err := p.ProcessOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil && st.Claimed == p.batch && st.FailedGroups == 0 && st.Contended == 0 {
			continue
		}
		p.RefreshCounts(ctx)
		p.refreshStorms(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ProcessOnce claims one batch and commits it; a failing fingerprint is rolled back to its savepoint and retried next pass.
func (p *Processor) ProcessOnce(ctx context.Context) (Stats, error) {
	tctx, cancel := context.WithTimeout(ctx, processTimeout)
	defer cancel()
	now := p.now()
	var st Stats
	err := pgx.BeginFunc(tctx, p.db, func(tx pgx.Tx) error {
		st = Stats{Outcomes: map[Outcome]int{}}
		events, err := claim(tctx, tx, p.batch, now)
		if err != nil {
			return err
		}
		st.Claimed = len(events)
		for _, g := range groupByFingerprint(events) {
			if err := p.processSavepoint(tctx, tx, g, now, &st); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if ctx.Err() == nil {
			p.metrics.errors.WithLabelValues(stageBatch).Inc()
			p.log.Warn("incident batch failed")
			p.log.Debug("incident batch error", "err", err)
		}
		return Stats{}, err
	}
	p.metrics.record(st.Outcomes, st.ClosedResolved)
	p.reportStorms(st)
	p.metrics.errors.WithLabelValues(stageFingerprint).Add(float64(st.FailedGroups))
	if st.Claimed > 0 {
		p.log.Debug("incident batch committed", "claimed", st.Claimed, "failed_fingerprints", st.FailedGroups)
	}
	return st, nil
}

// RefreshCounts sets the firing and active-by-triage-state gauges from the table, since counters cannot tell what is still open.
func (p *Processor) RefreshCounts(ctx context.Context) {
	tctx, cancel := context.WithTimeout(ctx, processTimeout)
	defer cancel()
	active := map[string]int64{}
	var firing int64
	err := pgx.BeginFunc(tctx, p.db, func(tx pgx.Tx) error {
		rows, err := tx.Query(tctx, countSQL)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var state string
			var n, f int64
			if err := rows.Scan(&state, &n, &f); err != nil {
				return err
			}
			active[state] = n
			firing += f
		}
		return rows.Err()
	})
	if err != nil {
		if ctx.Err() == nil {
			p.log.Debug("incident count failed", "err", err)
		}
		return
	}
	p.metrics.firing.Set(float64(firing))
	for _, s := range activeStates() {
		p.metrics.active.WithLabelValues(s).Set(float64(active[s]))
	}
}

func (p *Processor) processSavepoint(ctx context.Context, tx pgx.Tx, events []Event, now time.Time, st *Stats) error {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	tally := &stormTally{}
	counts, closedResolved, err := processGroup(ctx, pgState{tx: sp, storm: p.storm, tally: tally}, events, now)
	if err != nil {
		if rbErr := sp.Rollback(ctx); rbErr != nil {
			return errors.Join(err, rbErr)
		}
		if errors.Is(err, errStormBusy) {
			st.Contended++
			p.log.Debug("storm lock busy; fingerprint left for the next pass", "rows", len(events))
			return nil
		}
		st.FailedGroups++
		p.log.Warn("incident processing failed for one fingerprint; its rows stay pending", "rows", len(events))
		p.log.Debug("incident fingerprint error", "fingerprint", events[0].Fingerprint, "err", err)
		return nil
	}
	if err := sp.Commit(ctx); err != nil {
		return err
	}
	for o, n := range counts {
		st.Outcomes[o] += n
	}
	st.ClosedResolved += closedResolved
	st.Deferred += tally.deferred
	st.storms = append(st.storms, tally.events...)
	return nil
}
