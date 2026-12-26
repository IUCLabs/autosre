package issue

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

const (
	// DefaultBatchSize bounds how many rows one pass handles, so a backlog drains over several passes.
	DefaultBatchSize = 20
	// DefaultMaxAttempts bounds how often a row is tried before it is failed with stage attempts; rate-limit waits do not count.
	DefaultMaxAttempts = 20
	// StageAttempts marks a row failed because it ran out of attempts.
	StageAttempts = "attempts"
	// workTimeout bounds one row's provider calls; leaseDuration must exceed it so a live writer never loses its row mid-call.
	workTimeout   = 2 * time.Minute
	leaseDuration = 5 * time.Minute
	recordTimeout = 10 * time.Second
	retryBase     = 30 * time.Second
	retryMax      = time.Hour
	// searchSkew widens the marker search for clock difference between Postgres and the provider.
	searchSkew = 5 * time.Minute
)

// Options configures a Writer.
type Options struct {
	Store     Store
	Providers *provider.Registry
	// Label is added to every issue on providers that support labels.
	Label       string
	Interval    time.Duration
	BatchSize   int
	MaxAttempts int
	// BreakerFailures provider failures in a row open its circuit for BreakerCooldown.
	BreakerFailures int
	BreakerCooldown time.Duration
	Metrics         *Metrics
	Log             *slog.Logger
	Now             func() time.Time
}

// Writer turns pending issue rows into provider issues; any number of replicas may run one.
type Writer struct {
	o           Options
	workTimeout time.Duration
	circuits    *breakers
}

// NewWriter builds a Writer; it does nothing until Run.
func NewWriter(o Options) (*Writer, error) {
	if o.Store == nil || o.Providers == nil || o.Providers.Len() == 0 || o.Metrics == nil {
		return nil, errors.New("issue writer needs a store, at least one provider and metrics")
	}
	if o.Interval <= 0 || o.Label == "" {
		return nil, errors.New("issue writer needs a positive interval and a label")
	}
	if o.BatchSize <= 0 {
		o.BatchSize = DefaultBatchSize
	}
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = DefaultMaxAttempts
	}
	if o.BreakerFailures <= 0 {
		o.BreakerFailures = DefaultBreakerFailures
	}
	if o.BreakerCooldown <= 0 {
		o.BreakerCooldown = DefaultBreakerCooldown
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	circuits := newBreakers(o.BreakerFailures, o.BreakerCooldown, o.Providers.Names(), o.Metrics)
	return &Writer{o: o, workTimeout: workTimeout, circuits: circuits}, nil
}

// Run writes immediately and then every interval until ctx is cancelled.
func (w *Writer) Run(ctx context.Context) {
	t := time.NewTicker(w.o.Interval)
	defer t.Stop()
	for {
		w.RunOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		w.refreshPending(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunOnce claims and handles up to BatchSize rows one at a time, so each lease only has to cover one row's calls.
// A rate-limited provider's rows are left unclaimed for the rest of the pass, rather than spend their attempts against it; other providers carry on.
func (w *Writer) RunOnce(ctx context.Context) int {
	done := 0
	limited := map[string]bool{}
	for done < w.o.BatchSize && ctx.Err() == nil {
		exclude := w.blocked(limited)
		if len(exclude) == w.o.Providers.Len() {
			return done
		}
		token, err := leaseToken()
		if err != nil {
			w.o.Metrics.errors.WithLabelValues(provider.StageClaim).Inc()
			return done
		}
		jobs, err := w.o.Store.Claim(ctx, 1, leaseDuration, token, exclude)
		if err != nil {
			if ctx.Err() == nil {
				w.o.Metrics.errors.WithLabelValues(provider.StageClaim).Inc()
				w.o.Log.Warn("issue claim failed")
				w.o.Log.Debug("issue claim error", "err", err)
			}
			return done
		}
		if len(jobs) == 0 {
			return done
		}
		for _, j := range jobs {
			if w.handle(ctx, j, token) {
				limited[j.Target.Provider] = true
			}
			done++
		}
	}
	return done
}

// blocked lists registered providers that are rate limited now or were during this pass, or whose circuit is open.
func (w *Writer) blocked(limited map[string]bool) []string {
	var out []string
	now := w.o.Now()
	for _, n := range w.o.Providers.Names() {
		if p, _ := w.o.Providers.Get(n); limited[n] || p.BlockedFor() > 0 || !w.circuits.allow(n, now) {
			out = append(out, n)
		}
	}
	return out
}

func leaseToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// handle creates one row's issue, adopting an earlier attempt's issue when its marker is found; it reports whether the provider rate limited it.
func (w *Writer) handle(parent context.Context, j Job, token string) bool {
	ctx, cancel := context.WithTimeout(parent, w.workTimeout)
	defer cancel()
	log := w.o.Log.With("issue_id", j.ID, "ref", j.Ref, "provider", j.Target.Provider)

	p, ok := w.o.Providers.Get(j.Target.Provider)
	if !ok {
		// Retried rather than failed, so re-enabling the provider recovers the row.
		return w.fail(parent, log, j, token, provider.StageProvider, errors.New("provider not configured"))
	}
	if !RefRE.MatchString(j.Ref) || j.Title == "" || j.Body == "" {
		w.abandon(parent, log, j, token, provider.StageCreate)
		return false
	}

	// Any earlier attempt may have created the issue and died before recording it.
	if j.Attempts > 1 {
		id, found, err := p.FindByMarker(ctx, j.Target.Path, j.Ref, j.FirstAttemptAt.Add(-searchSkew))
		if err != nil {
			w.observe(parent, p.Name(), err)
			// A search cut short by shutdown or the work timeout never ran, so it must not cost the row its last chance.
			if w.exhausted(j) && retryAfter(err) == 0 && parent.Err() == nil && ctx.Err() == nil {
				w.o.Metrics.errors.WithLabelValues(provider.StageSearch).Inc()
				log.Debug("issue search error", "err", err)
				w.abandon(parent, log, j, token, StageAttempts)
				return false
			}
			return w.fail(parent, log, j, token, provider.StageSearch, err)
		}
		if found {
			w.observe(parent, p.Name(), nil)
			if w.record(parent, log, j, token, id) {
				w.o.Metrics.recovered.WithLabelValues(p.Name()).Inc()
				log.Info("issue recovered by marker", "external_id", id)
			}
			return false
		}
		if w.exhausted(j) {
			// The search answered, so the provider's health counts even though no create follows.
			w.observe(parent, p.Name(), nil)
		}
	}

	if w.exhausted(j) {
		w.abandon(parent, log, j, token, StageAttempts)
		return false
	}

	in := provider.Issue{Ref: j.Ref, Title: j.Title, Body: j.Body}
	if p.Capabilities().Labels {
		in.Labels = append([]string{w.o.Label}, slices.DeleteFunc(slices.Clone(j.Labels), func(l string) bool { return l == w.o.Label })...)
	}
	id, err := p.Create(ctx, j.Target.Path, in)
	w.observe(parent, p.Name(), err)
	if err != nil {
		return w.fail(parent, log, j, token, provider.StageCreate, err)
	}
	if w.record(parent, log, j, token, id) {
		w.o.Metrics.created.WithLabelValues(p.Name()).Inc()
		log.Info("issue created", "external_id", id)
	}
	return false
}

// record stores the external id; on failure the lease lapses and the next claim's marker search adopts the issue.
func (w *Writer) record(parent context.Context, log *slog.Logger, j Job, token, id string) bool {
	ok, err := w.o.Store.Created(w.recordCtx(parent), j.ID, token, id)
	if err != nil || !ok {
		w.recordFailed(log, errors.Join(err, leaseErr(ok)))
		return false
	}
	return true
}

func leaseErr(ok bool) error {
	if ok {
		return nil
	}
	return errLeaseLost
}

func (w *Writer) recordFailed(log *slog.Logger, err error) {
	w.o.Metrics.errors.WithLabelValues(provider.StageRecord).Inc()
	log.Warn("issue state not recorded; the row is retried after its lease expires")
	log.Debug("issue record error", "err", err)
}

// recordCtx outlives a timed-out provider call so its outcome can still be written.
func (w *Writer) recordCtx(parent context.Context) context.Context {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), recordTimeout)
	context.AfterFunc(ctx, cancel)
	return ctx
}

func (w *Writer) abandon(parent context.Context, log *slog.Logger, j Job, token, stage string) {
	ok, err := w.o.Store.Abandon(w.recordCtx(parent), j.ID, token, stage)
	if err != nil || !ok {
		w.recordFailed(log, errors.Join(err, leaseErr(ok)))
		return
	}
	w.o.Metrics.failed.WithLabelValues(j.Target.Provider).Inc()
	log.Warn("issue failed for good", "stage", stage, "attempt", j.Attempts)
}

// exhausted reports whether this claim is past the attempt cap; the marker search still runs first so an earlier create is adopted, not orphaned.
func (w *Writer) exhausted(j Job) bool { return j.Attempts > w.o.MaxAttempts }

func retryAfter(err error) time.Duration {
	var pErr *provider.Error
	if errors.As(err, &pErr) {
		return pErr.RetryAfter
	}
	return 0
}

func (w *Writer) fail(parent context.Context, log *slog.Logger, j Job, token, stage string, err error) bool {
	var pErr *provider.Error
	var wait time.Duration
	refund := stage == provider.StageProvider
	if errors.As(err, &pErr) {
		stage, wait = pErr.Stage, pErr.RetryAfter
		refund = refund || wait > 0
		if pErr.Permanent {
			w.o.Metrics.errors.WithLabelValues(stage).Inc()
			log.Debug("issue write error", "err", err)
			w.abandon(parent, log, j, token, stage)
			return false
		}
	}
	retryIn := max(Backoff(j.Attempts), wait)
	if stage == provider.StageProvider {
		// The refund keeps attempts flat, so Backoff would stay at retryBase; a missing provider only returns on a redeploy.
		retryIn = retryMax
	}
	w.o.Metrics.errors.WithLabelValues(stage).Inc()
	log.Warn("issue write failed; will retry", "stage", stage, "attempt", j.Attempts, "retry_in", retryIn.String())
	log.Debug("issue write error", "err", err)
	if ferr := w.o.Store.Failed(w.recordCtx(parent), j.ID, token, stage, retryIn, refund); ferr != nil {
		w.recordFailed(log, ferr)
	}
	return wait > 0
}

// Backoff doubles from retryBase per attempt, capped at retryMax.
func Backoff(attempts int) time.Duration {
	d := retryBase
	for i := 1; i < attempts && d < retryMax; i++ {
		d *= 2
	}
	return min(d, retryMax)
}

func (w *Writer) refreshPending(ctx context.Context) {
	n, err := w.o.Store.Pending(w.recordCtx(ctx))
	if err != nil {
		if ctx.Err() == nil {
			w.o.Log.Debug("pending issue count failed", "err", err)
		}
		return
	}
	w.o.Metrics.pending.Set(float64(n))
}
