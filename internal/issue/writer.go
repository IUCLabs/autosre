package issue

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"time"
)

const (
	// DefaultBatchSize bounds how many rows one pass handles, so a backlog drains over several passes.
	DefaultBatchSize = 20
	// workTimeout bounds one row's GitHub calls; leaseDuration must exceed it so a live writer never loses its row mid-call.
	workTimeout   = 2 * time.Minute
	leaseDuration = 5 * time.Minute
	recordTimeout = 10 * time.Second
	retryBase     = 30 * time.Second
	retryMax      = time.Hour
	// searchSkew widens the marker search for clock difference between Postgres and GitHub.
	searchSkew = 5 * time.Minute
)

// GitHub is the part of the API the writer needs; *Client satisfies it.
type GitHub interface {
	CreateIssue(ctx context.Context, repo string, in NewIssue) (int, error)
	FindByMarker(ctx context.Context, repo, marker string, since time.Time) (int, bool, error)
	BlockedFor() time.Duration
}

// Options configures a Writer.
type Options struct {
	Store             Store
	GitHub            GitHub
	Router            Router
	Label             string
	SummaryAnnotation string
	// OpenedResolved also writes issues for incidents recorded from a resolve alone.
	OpenedResolved bool
	Interval       time.Duration
	BatchSize      int
	Metrics        *Metrics
	Log            *slog.Logger
}

// Writer turns pending issue rows into GitHub issues; any number of replicas may run one.
type Writer struct {
	o Options
}

// NewWriter builds a Writer; it does nothing until Run.
func NewWriter(o Options) (*Writer, error) {
	if o.Store == nil || o.GitHub == nil || o.Metrics == nil {
		return nil, errors.New("issue writer needs a store, a github client and metrics")
	}
	if o.Interval <= 0 || o.Label == "" || o.Router.def == "" {
		return nil, errors.New("issue writer needs a positive interval, a label and a router")
	}
	if o.BatchSize <= 0 {
		o.BatchSize = DefaultBatchSize
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Writer{o: o}, nil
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
// It ends the pass at a rate limit, and claims nothing while one runs, rather than spend rows' attempts against it.
func (w *Writer) RunOnce(ctx context.Context) int {
	done := 0
	for done < w.o.BatchSize && ctx.Err() == nil && w.o.GitHub.BlockedFor() <= 0 {
		token, err := leaseToken()
		if err != nil {
			w.o.Metrics.errors.WithLabelValues(StageClaim).Inc()
			return done
		}
		jobs, err := w.o.Store.Claim(ctx, 1, leaseDuration, token)
		if err != nil {
			if ctx.Err() == nil {
				w.o.Metrics.errors.WithLabelValues(StageClaim).Inc()
				w.o.Log.Warn("issue claim failed")
				w.o.Log.Debug("issue claim error", "err", err)
			}
			return done
		}
		if len(jobs) == 0 {
			return done
		}
		for _, j := range jobs {
			limited := w.handle(ctx, j, token)
			done++
			if limited {
				return done
			}
		}
	}
	return done
}

func leaseToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// handle reports whether GitHub rate limited the row.
func (w *Writer) handle(parent context.Context, j Job, token string) bool {
	ctx, cancel := context.WithTimeout(parent, workTimeout)
	defer cancel()
	log := w.o.Log.With("incident_id", j.IncidentID, "ref", j.Ref)

	if !j.Fired && !w.o.OpenedResolved {
		ok, err := w.o.Store.Skipped(w.recordCtx(parent), j.IncidentID, token, SkipOpenedResolved)
		if err != nil {
			w.recordFailed(log, err)
			return false
		}
		if !ok {
			log.Info("issue refired before its skip was recorded; it is written once its lease expires")
			return false
		}
		w.o.Metrics.skipped.WithLabelValues(SkipOpenedResolved).Inc()
		return false
	}

	repo := j.Repo
	if repo == "" {
		r, reason := w.o.Router.Route(j.Annotations)
		ok, err := w.o.Store.SetRepo(w.recordCtx(parent), j.IncidentID, token, r)
		if err != nil || !ok {
			w.recordFailed(log, errors.Join(err, leaseErr(ok)))
			return false
		}
		if reason != "" {
			w.o.Metrics.fallback.WithLabelValues(reason).Inc()
			log.Info("issue routed to the default repo", "reason", reason, "repo", r)
		}
		repo = r
	}

	marker := Marker(j.Ref)
	// Any earlier attempt may have created the issue and died before recording it.
	if j.Attempts > 1 {
		n, found, err := w.o.GitHub.FindByMarker(ctx, repo, marker, j.FirstAttemptAt.Add(-searchSkew))
		if err != nil {
			return w.fail(parent, log, j, token, StageSearch, err)
		}
		if found {
			if w.record(parent, log, j, token, repo, n) {
				w.o.Metrics.recovered.Inc()
				log.Info("issue recovered by marker", "repo", repo, "number", n)
			}
			return false
		}
	}

	r, err := Render(j.Ref, j.Labels, j.Annotations, w.o.SummaryAnnotation)
	if err != nil {
		return w.fail(parent, log, j, token, StageCreate, err)
	}
	if r.SummaryDropped {
		w.o.Metrics.summaryDropped.Inc()
	}
	n, err := w.o.GitHub.CreateIssue(ctx, repo, NewIssue{Title: r.Title, Body: r.Body, Labels: []string{w.o.Label}})
	if err != nil {
		return w.fail(parent, log, j, token, StageCreate, err)
	}
	if w.record(parent, log, j, token, repo, n) {
		w.o.Metrics.created.Inc()
		log.Info("issue created", "repo", repo, "number", n)
	}
	return false
}

// record stores the issue number; on failure the lease lapses and the next claim's marker search adopts the issue.
func (w *Writer) record(parent context.Context, log *slog.Logger, j Job, token, repo string, n int) bool {
	ok, err := w.o.Store.Created(w.recordCtx(parent), j.IncidentID, token, repo, n)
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
	w.o.Metrics.errors.WithLabelValues(StageRecord).Inc()
	log.Warn("issue state not recorded; the row is retried after its lease expires")
	log.Debug("issue record error", "err", err)
}

// recordCtx outlives a timed-out GitHub call so its outcome can still be written.
func (w *Writer) recordCtx(parent context.Context) context.Context {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), recordTimeout)
	context.AfterFunc(ctx, cancel)
	return ctx
}

func (w *Writer) fail(parent context.Context, log *slog.Logger, j Job, token, stage string, err error) bool {
	var apiErr *APIError
	var wait time.Duration
	if errors.As(err, &apiErr) {
		stage, wait = apiErr.Stage, apiErr.RetryAfter
	}
	retryIn := max(Backoff(j.Attempts), wait)
	w.o.Metrics.errors.WithLabelValues(stage).Inc()
	log.Warn("issue write failed; will retry", "stage", stage, "attempt", j.Attempts, "retry_in", retryIn.String())
	log.Debug("issue write error", "err", err)
	if ferr := w.o.Store.Failed(w.recordCtx(parent), j.IncidentID, token, stage, retryIn); ferr != nil {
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
