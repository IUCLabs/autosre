// Package poller follows the issues autosre created: it records closes and reopens, moves a will_fix incident whose
// issues are all closed to fixed, and closes a fixed incident whose alert has stayed resolved past the cooldown.
package poller

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/issue/provider"
)

const (
	// DefaultBatchSize bounds the provider calls of one pass, which keeps the poller well inside GitHub's hourly budget.
	DefaultBatchSize = 50
	// sweepLimit bounds the incidents one pass moves.
	sweepLimit  = 100
	callTimeout = time.Minute
	dbTimeout   = 30 * time.Second
)

// recordGrace bounds a record write once ctx is cancelled, inside the leader contract's 5s to return.
var recordGrace = 3 * time.Second

// Incidents makes the poller's system triage moves; *incident.TriageStore satisfies it.
type Incidents interface {
	ReadyToFix(ctx context.Context, limit int) ([]string, error)
	MarkFixed(ctx context.Context, ref string) (incident.View, bool, error)
	ReadyToClose(ctx context.Context, cooldown time.Duration, limit int) ([]string, error)
	CloseFixed(ctx context.Context, ref string, cooldown time.Duration) (incident.View, bool, error)
}

// Options configures a Poller.
type Options struct {
	Store     issue.PollStore
	Incidents Incidents
	// Providers may be nil, when no provider is configured: the poller then only closes fixed incidents.
	Providers *provider.Registry
	Interval  time.Duration
	// Cooldown is how long a fixed incident's alert must stay resolved before it is closed.
	Cooldown  time.Duration
	BatchSize int
	Metrics   *Metrics
	Log       *slog.Logger
}

// Poller is one plain loop, run on the leader only.
type Poller struct{ o Options }

// Stats describes one pass.
type Stats struct {
	Polled, Closed, Reopened, Ignored, Errors int
	Fixed, ClosedIncidents                    int
}

// New builds a Poller; it does nothing until Run.
func New(o Options) (*Poller, error) {
	if o.Store == nil || o.Incidents == nil || o.Metrics == nil {
		return nil, errors.New("issue poller needs a store, incidents and metrics")
	}
	if o.Interval <= 0 || o.Cooldown < 0 {
		return nil, errors.New("issue poller needs a positive interval and a cooldown of at least zero")
	}
	if o.BatchSize <= 0 {
		o.BatchSize = DefaultBatchSize
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Poller{o: o}, nil
}

// Run polls immediately and then every interval until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	t := time.NewTicker(p.o.Interval)
	defer t.Stop()
	for {
		p.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunOnce reads one batch of issue states, then makes the incident moves they and the alert states allow.
func (p *Poller) RunOnce(ctx context.Context) Stats {
	var st Stats
	p.pollIssues(ctx, &st)
	if ctx.Err() != nil {
		return st
	}
	st.Fixed = p.sweep(ctx, &st, incident.TriageFixed, StageFix,
		func(ctx context.Context) ([]string, error) { return p.o.Incidents.ReadyToFix(ctx, sweepLimit) },
		func(ctx context.Context, ref string) (bool, error) {
			_, changed, err := p.o.Incidents.MarkFixed(ctx, ref)
			return changed, err
		})
	st.ClosedIncidents = p.sweep(ctx, &st, incident.TriageClosed, StageClose,
		func(ctx context.Context) ([]string, error) {
			return p.o.Incidents.ReadyToClose(ctx, p.o.Cooldown, sweepLimit)
		},
		func(ctx context.Context, ref string) (bool, error) {
			_, changed, err := p.o.Incidents.CloseFixed(ctx, ref, p.o.Cooldown)
			return changed, err
		})
	return st
}

// readers lists the registered providers that can report issue status and are not rate limited.
func (p *Poller) readers() map[string]provider.StatusReader {
	out := map[string]provider.StatusReader{}
	if p.o.Providers == nil {
		return out
	}
	for _, n := range p.o.Providers.Names() {
		prov, _ := p.o.Providers.Get(n)
		if r, ok := prov.(provider.StatusReader); ok && prov.BlockedFor() == 0 {
			out[n] = r
		}
	}
	return out
}

func (p *Poller) pollIssues(ctx context.Context, st *Stats) {
	readers := p.readers()
	if len(readers) == 0 {
		return
	}
	names := make([]string, 0, len(readers))
	for n := range readers {
		names = append(names, n)
	}
	dctx, cancel := context.WithTimeout(ctx, dbTimeout)
	rows, err := p.o.Store.ClaimPoll(dctx, p.o.BatchSize, p.o.Interval/2, names)
	cancel()
	if err != nil {
		p.fail(ctx, st, StagePoll, "issue poll claim failed", err)
		return
	}
	limited := map[string]bool{}
	for _, t := range rows {
		if ctx.Err() != nil {
			return
		}
		if limited[t.Target.Provider] {
			continue
		}
		if p.pollOne(ctx, st, readers[t.Target.Provider], t) {
			limited[t.Target.Provider] = true
		}
	}
}

// pollOne reads and records one issue; it reports whether the provider rate limited the read.
func (p *Poller) pollOne(ctx context.Context, st *Stats, r provider.StatusReader, t issue.Tracked) bool {
	log := p.o.Log.With("issue_id", t.ID, "provider", t.Target.Provider)
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	s, err := r.IssueStatus(cctx, t.Target.Path, t.ExternalID)
	cancel()
	p.o.Metrics.polls.WithLabelValues(t.Target.Provider).Inc()
	st.Polled++
	if err != nil {
		var pErr *provider.Error
		limited := errors.As(err, &pErr) && pErr.RetryAfter > 0
		p.fail(ctx, st, StagePoll, "issue status read failed", err)
		return limited
	}
	dctx, dcancel := recordContext(ctx)
	defer dcancel()
	switch {
	case s.Closed && s.BySelf:
		p.o.Metrics.ignored.WithLabelValues(t.Target.Provider).Inc()
		st.Ignored++
		log.Debug("issue close by autosre's own app ignored")
	case s.Closed && (!t.Closed || reclosed(t, s)):
		ok, err := p.o.Store.RecordClosed(dctx, t.ID, s.ClosedAt, s.Reason)
		if err != nil {
			p.fail(ctx, st, StageRecord, "issue close not recorded", err)
			return false
		}
		if ok {
			p.o.Metrics.closes.WithLabelValues(t.Target.Provider).Inc()
			st.Closed++
			log.Info("issue closed", "reason", s.Reason)
		}
	case !s.Closed && t.Closed:
		ok, err := p.o.Store.RecordOpen(dctx, t.ID)
		if err != nil {
			p.fail(ctx, st, StageRecord, "issue reopen not recorded", err)
			return false
		}
		if ok {
			p.o.Metrics.reopens.WithLabelValues(t.Target.Provider).Inc()
			st.Reopened++
			log.Info("issue reopened")
		}
	}
	return false
}

// recordContext outlives ctx so a status already read is still recorded, but for at most recordGrace after cancellation.
func recordContext(ctx context.Context) (context.Context, context.CancelFunc) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbTimeout)
	var mu sync.Mutex
	var grace *time.Timer
	stop := context.AfterFunc(ctx, func() {
		mu.Lock()
		grace = time.AfterFunc(recordGrace, cancel)
		mu.Unlock()
	})
	return dctx, func() {
		stop()
		mu.Lock()
		if grace != nil {
			grace.Stop()
		}
		mu.Unlock()
		cancel()
	}
}

// reclosed reports a close later than the recorded one: the issue was reopened and closed again between polls. A
// deleted issue reports the read time as its close, so a deletion never moves a recorded close forward.
func reclosed(t issue.Tracked, s provider.Status) bool {
	return s.Reason != provider.ReasonDeleted && s.ClosedAt.After(t.ClosedAt)
}

// sweep moves every listed incident under its own locks; one that changed state since the listing is skipped quietly.
func (p *Poller) sweep(ctx context.Context, st *Stats, to, stage string, list func(context.Context) ([]string, error), move func(context.Context, string) (bool, error)) int {
	dctx, cancel := context.WithTimeout(ctx, dbTimeout)
	refs, err := list(dctx)
	cancel()
	if err != nil {
		p.fail(ctx, st, stage, "incident sweep failed", err)
		return 0
	}
	moved := 0
	for _, ref := range refs {
		if ctx.Err() != nil {
			return moved
		}
		dctx, cancel := context.WithTimeout(ctx, dbTimeout)
		changed, err := move(dctx, ref)
		cancel()
		switch {
		case errors.Is(err, incident.ErrStale) || errors.Is(err, incident.ErrNotReady):
			p.o.Log.Debug("incident no longer ready", "ref", ref, "to", to, "err", err)
		case err != nil:
			p.fail(ctx, st, stage, "incident move failed", err)
		case changed:
			moved++
			p.o.Metrics.transitions.WithLabelValues(to).Inc()
			p.o.Log.Info("incident moved by issue poller", "ref", ref, "to", to)
		}
	}
	return moved
}

func (p *Poller) fail(ctx context.Context, st *Stats, stage, msg string, err error) {
	if ctx.Err() != nil {
		return
	}
	st.Errors++
	p.o.Metrics.errors.WithLabelValues(stage).Inc()
	var pErr *provider.Error
	if errors.As(err, &pErr) && pErr.Status != 0 {
		p.o.Log.Warn(msg, "stage", stage, "status", pErr.Status)
	} else {
		p.o.Log.Warn(msg, "stage", stage)
	}
	p.o.Log.Debug(msg, "stage", stage, "err", err)
}
