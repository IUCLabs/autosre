// Package agentjob turns investigation runs into Kubernetes Jobs: on the leader it queues an automatic run for each new,
// firing incident that never had one that started, starts a Job for it (retrying a failed create until CreateWindow),
// and fails runs whose Job is gone, failed or past its deadline.
package agentjob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
)

// Reasons a run is failed with; each is also a value of the runs failed metric's reason label.
const (
	ReasonGone      = "gone"
	ReasonFailed    = "failed"
	ReasonCompleted = "completed"
	ReasonDeadline  = "deadline"
	ReasonCreate    = "create"
)

const (
	callTimeout = 30 * time.Second
	// handoverGrace bounds a write that outlives the leader context, well inside leader.LeaseDuration - RenewDeadline.
	handoverGrace = 2 * time.Second
	// deadlineGrace lets Kubernetes enforce activeDeadlineSeconds first; the controller only catches what it missed.
	deadlineGrace = 2 * time.Minute
	maxErrorText  = 200
	maxJobName    = 63
)

// Store is the run bookkeeping the controller needs; *incident.TriageStore satisfies it.
type Store interface {
	OpenRunsOf(ctx context.Context, a auth.Actor) ([]incident.OpenRun, error)
	Uninvestigated(ctx context.Context, maxAge time.Duration, limit int) ([]string, error)
	RecordRun(ctx context.Context, u incident.RunUpdate) (incident.Run, bool, error)
	MarkJobStarted(ctx context.Context, ref, runID string) error
}

// Options configure a Controller.
type Options struct {
	Store  Store
	Client kubernetes.Interface
	Spec   Spec
	// Actor is the llm actor whose token the agent holds; the runs autosre queued for it are the controller's to start and reap.
	Actor          auth.Actor
	MaxConcurrent  int
	MaxIncidentAge time.Duration
	Interval       time.Duration
	// CreateWindow is how long a queued run may wait for its Job to be created before it is failed; zero derives it from Interval.
	CreateWindow time.Duration
	// OrphanGrace is how long a still-active Job of a closed run may run on, so its pod can exit; zero derives it from Interval.
	OrphanGrace time.Duration
	Metrics     *Metrics
	Log         *slog.Logger
	Now         func() time.Time
	NewRunID    func() (string, error)
}

// Controller is one plain loop, run on the leader only; its state is a hint a new leader rebuilds.
type Controller struct {
	o Options
	// createErrs holds the API reason of each open run's last failed Job create.
	createErrs map[runKey]string
	// createFailing is set while the last Job create failed; no new incident is queued until a create succeeds.
	createFailing bool
	// orphans holds when a still-active Job was first seen without an open run.
	orphans map[string]time.Time
}

// runKey names a run: run ids are unique only within an incident.
type runKey struct{ ref, runID string }

// Stats describes one pass.
type Stats struct {
	Open, Started, Failed, Deleted, Errors int
}

// New validates o; the controller does nothing until Run.
func New(o Options) (*Controller, error) {
	if o.Store == nil || o.Client == nil || o.Metrics == nil {
		return nil, errors.New("agent jobs need a store, a kubernetes client and metrics")
	}
	if o.Actor.Class != auth.ClassLLM || o.Actor.Via != "" || o.Actor.Subject != "" {
		return nil, errors.New("agent jobs run as a configured llm actor")
	}
	if o.Interval <= 0 || o.MaxConcurrent < 1 || o.MaxIncidentAge <= 0 || o.Spec.Timeout < time.Second {
		return nil, errors.New("agent jobs need a positive interval, concurrency, incident age and timeout")
	}
	if o.Spec.Namespace == "" || o.Spec.Image == "" || o.Spec.CCProxyImage == "" {
		return nil, errors.New("agent jobs need a namespace, an agent image and a ccproxy image")
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.NewRunID == nil {
		o.NewRunID = NewRunID
	}
	if o.CreateWindow <= 0 {
		o.CreateWindow = max(4*o.Interval, 2*time.Minute)
	}
	if o.OrphanGrace <= 0 {
		o.OrphanGrace = max(2*o.Interval, time.Minute)
	}
	o.Log = o.Log.With("component", "agent-jobs")
	return &Controller{o: o, createErrs: map[runKey]string{}, orphans: map[string]time.Time{}}, nil
}

// NewRunID returns a random run id; with JobPrefix it is a 28-character DNS label.
func NewRunID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "run-" + hex.EncodeToString(b), nil
}

// Run reconciles immediately and then every interval until ctx is cancelled.
func (c *Controller) Run(ctx context.Context) {
	t := time.NewTicker(c.o.Interval)
	defer t.Stop()
	for {
		c.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *Controller) jobs() jobClient { return c.o.Client.BatchV1().Jobs(c.o.Spec.Namespace) }

type jobClient interface {
	List(ctx context.Context, opts metav1.ListOptions) (*batchv1.JobList, error)
	Create(ctx context.Context, j *batchv1.Job, opts metav1.CreateOptions) (*batchv1.Job, error)
	Delete(ctx context.Context, name string, opts metav1.DeleteOptions) error
}

// Tick reconciles open runs against their Jobs, then starts runs for new incidents up to the concurrency cap.
// A failed Job create leaves its run queued for the next tick to retry, and no new incident is queued until a create,
// or with no queued run left to retry a dry-run create, succeeds.
func (c *Controller) Tick(ctx context.Context) Stats {
	var st Stats
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	runs, err := c.o.Store.OpenRunsOf(cctx, c.o.Actor)
	cancel()
	if err != nil {
		c.error(ctx, &st, StageRuns, "read open runs failed", err)
		return st
	}
	cctx, cancel = context.WithTimeout(ctx, callTimeout)
	list, err := c.jobs().List(cctx, metav1.ListOptions{LabelSelector: Selector})
	cancel()
	if err != nil {
		c.error(ctx, &st, StageList, "list jobs failed", err)
		return st
	}
	byRun := map[runKey]*batchv1.Job{}
	for i := range list.Items {
		l := list.Items[i].Labels
		byRun[runKey{l[LabelIncident], l[LabelRunID]}] = &list.Items[i]
	}
	open := map[runKey]bool{}
	blocked := false
	for _, r := range runs {
		if ctx.Err() != nil {
			return st
		}
		k := runKey{r.Ref, r.RunID}
		open[k] = true
		job := byRun[k]
		if job != nil && !r.JobStarted && !c.markStarted(ctx, &st, r.Ref, r.RunID) {
			st.Open++
			continue
		}
		if job == nil && r.Status == incident.RunQueued && len(JobName(r.RunID)) > maxJobName {
			c.fail(ctx, &st, r, ReasonCreate, "run id is too long for a job name")
			continue
		}
		if job == nil && r.Status == incident.RunQueued && !r.JobStarted && c.o.Now().Before(r.CreatedAt.Add(c.o.CreateWindow)) {
			st.Open++
			if !blocked && !c.create(ctx, &st, r.RunID, r.Ref) {
				blocked = true
			}
			continue
		}
		reason, text := c.verdict(r, job)
		if reason == "" {
			st.Open++
			continue
		}
		if c.fail(ctx, &st, r, reason, text) && job != nil && !finished(job) {
			c.delete(ctx, &st, job)
		}
	}
	for id := range c.createErrs {
		if !open[id] {
			delete(c.createErrs, id)
		}
	}
	if !c.sweep(ctx, &st, byRun, open) {
		return st
	}
	c.o.Metrics.open.Set(float64(st.Open))
	if slots := c.o.MaxConcurrent - st.Open; slots > 0 && !blocked && (!c.createFailing || c.probe(ctx, &st)) {
		c.start(ctx, &st, slots)
	}
	return st
}

// sweep deletes a still-active Job whose run a person failed or the agent closed early, once it has outlived
// OrphanGrace; a finished Job is left to its TTL so its pod logs stay readable. It reports false once ctx is done.
func (c *Controller) sweep(ctx context.Context, st *Stats, byRun map[runKey]*batchv1.Job, open map[runKey]bool) bool {
	seen := map[string]bool{}
	for id, job := range byRun {
		if ctx.Err() != nil {
			return false
		}
		uid := string(job.UID)
		if open[id] || finished(job) || job.DeletionTimestamp != nil {
			continue
		}
		seen[uid] = true
		since, ok := c.orphans[uid]
		if !ok {
			c.orphans[uid] = c.o.Now()
			continue
		}
		if c.o.Now().Sub(since) >= c.o.OrphanGrace && c.delete(ctx, st, job) {
			delete(c.orphans, uid)
		}
	}
	for uid := range c.orphans {
		if !seen[uid] {
			delete(c.orphans, uid)
		}
	}
	return true
}

// verdict says why an open run must fail, or nothing while its Job is still working on it.
func (c *Controller) verdict(r incident.OpenRun, job *batchv1.Job) (reason, text string) {
	switch {
	case job == nil && c.createErrs[runKey{r.Ref, r.RunID}] != "":
		return ReasonCreate, "could not create the investigation job: " + c.createErrs[runKey{r.Ref, r.RunID}]
	case job == nil:
		return ReasonGone, "investigation job is gone"
	case condition(job, batchv1.JobFailed) != nil:
		cond := condition(job, batchv1.JobFailed)
		return ReasonFailed, truncate(fmt.Sprintf("investigation job failed: %s", cond.Reason))
	case condition(job, batchv1.JobComplete) != nil:
		return ReasonCompleted, "investigation job finished without finishing the run"
	case c.o.Now().After(started(r, job).Add(c.o.Spec.Timeout + deadlineGrace)):
		return ReasonDeadline, fmt.Sprintf("investigation passed its %s deadline", c.o.Spec.Timeout)
	}
	return "", ""
}

// started is when the run's deadline counts from: its Job's creation, which a retried create can put after the run's.
func started(r incident.OpenRun, job *batchv1.Job) time.Time {
	if t := job.CreationTimestamp.Time; t.After(r.CreatedAt) {
		return t
	}
	return r.CreatedAt
}

func condition(job *batchv1.Job, t batchv1.JobConditionType) *batchv1.JobCondition {
	for i := range job.Status.Conditions {
		if cond := &job.Status.Conditions[i]; cond.Type == t && cond.Status == corev1.ConditionTrue {
			return cond
		}
	}
	return nil
}

func finished(job *batchv1.Job) bool {
	return condition(job, batchv1.JobFailed) != nil || condition(job, batchv1.JobComplete) != nil
}

func truncate(s string) string {
	if len(s) > maxErrorText {
		return s[:maxErrorText]
	}
	return s
}

// fail closes an open run as autosre; a run the agent finished meanwhile stays as it is. It reports whether the run is closed.
func (c *Controller) fail(ctx context.Context, st *Stats, r incident.OpenRun, reason, text string) bool {
	cctx, cancel := detached(ctx)
	defer cancel()
	_, changed, err := c.o.Store.RecordRun(cctx, incident.RunUpdate{Ref: r.Ref, RunID: r.RunID, Status: incident.RunFailed, Error: text, Actor: auth.System})
	switch {
	case errors.Is(err, incident.ErrRunFinished):
		return true
	case err != nil:
		c.error(ctx, st, StageFail, "fail run failed", err, "run_id", r.RunID)
		return false
	}
	if changed {
		st.Failed++
		c.o.Metrics.failed.WithLabelValues(reason).Inc()
		c.o.Log.Info("failed investigation run", "run_id", r.RunID, "incident", r.Ref, "reason", reason)
	}
	return true
}

// detached lets a write already under way finish after ctx is cancelled, for at most handoverGrace more.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), callTimeout)
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(handoverGrace, cancel) })
	return cctx, func() {
		stop()
		cancel()
	}
}

func (c *Controller) delete(ctx context.Context, st *Stats, job *batchv1.Job) bool {
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	err := c.jobs().Delete(cctx, job.Name, metav1.DeleteOptions{
		PropagationPolicy: ptr.To(metav1.DeletePropagationBackground),
		Preconditions:     &metav1.Preconditions{UID: &job.UID},
	})
	if err != nil && !apierrors.IsNotFound(err) {
		c.error(ctx, st, StageDelete, "delete job failed", err, "job", job.Name)
		return false
	}
	st.Deleted++
	c.o.Metrics.deleted.Inc()
	return true
}

// start queues a run for each of up to slots uninvestigated incidents and creates its Job, stopping at the first failed create.
func (c *Controller) start(ctx context.Context, st *Stats, slots int) {
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	refs, err := c.o.Store.Uninvestigated(cctx, c.o.MaxIncidentAge, slots)
	cancel()
	if err != nil {
		c.error(ctx, st, StageRuns, "read uninvestigated incidents failed", err)
		return
	}
	for _, ref := range refs {
		if ctx.Err() != nil || !c.startOne(ctx, st, ref) {
			return
		}
	}
}

// startOne queues a run for ref and creates its Job; it reports false only when the create failed.
func (c *Controller) startOne(ctx context.Context, st *Stats, ref string) bool {
	runID, err := c.o.NewRunID()
	if err != nil || !incident.RunIDRE.MatchString(runID) || len(JobName(runID)) > maxJobName {
		c.error(ctx, st, StageQueue, "make run id failed", err)
		return true
	}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	_, _, err = c.o.Store.RecordRun(cctx, incident.RunUpdate{Ref: ref, RunID: runID, Status: incident.RunQueued, Actor: auth.System, For: c.o.Actor})
	cancel()
	switch {
	case errors.Is(err, incident.ErrRunExists):
		c.o.Log.Debug("incident got a run meanwhile", "incident", ref)
		return true
	case err != nil:
		c.error(ctx, st, StageQueue, "queue run failed", err, "incident", ref)
		return true
	}
	return c.create(ctx, st, runID, ref)
}

// create makes runID's Job; one that already exists is the run's. A failure is kept so the run, once past
// CreateWindow, is failed with its reason.
func (c *Controller) create(ctx context.Context, st *Stats, runID, ref string) bool {
	k := runKey{ref, runID}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	_, err := c.jobs().Create(cctx, c.o.Spec.Job(runID, ref), metav1.CreateOptions{})
	cancel()
	if err != nil && !apierrors.IsAlreadyExists(err) {
		c.createErrs[k] = createReason(err)
		c.createFailing = true
		c.error(ctx, st, StageCreate, "create job failed", err, "run_id", runID)
		return false
	}
	delete(c.createErrs, k)
	c.createFailing = false
	c.markStarted(ctx, st, ref, runID)
	if err != nil {
		c.o.Log.Debug("investigation job already exists", "run_id", runID, "incident", ref, "job", JobName(runID))
		return true
	}
	st.Started++
	c.o.Metrics.created.Inc()
	c.o.Log.Info("started investigation job", "run_id", runID, "incident", ref, "job", JobName(runID))
	return true
}

func createReason(err error) string {
	if reason := string(apierrors.ReasonForError(err)); reason != "" {
		return reason
	}
	return "unknown"
}

// probe dry-runs a Job create while creates are failing and no queued run was left to retry, so the outage ends
// without queueing, and so spending, a new incident. It reports whether creates work again.
func (c *Controller) probe(ctx context.Context, st *Stats) bool {
	runID, err := c.o.NewRunID()
	if err != nil {
		c.error(ctx, st, StageQueue, "make run id failed", err)
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	_, err = c.jobs().Create(cctx, c.o.Spec.Job(runID, "probe"), metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
	cancel()
	if err != nil && !apierrors.IsAlreadyExists(err) {
		c.error(ctx, st, StageCreate, "dry-run create job failed; queueing no new incident", err)
		return false
	}
	c.createFailing = false
	c.o.Log.Info("job creates work again")
	return true
}

// markStarted records that the run's Job exists, so a run that fails from here on is not retried; a failed write is
// repeated next tick while the Job is listed, and the run is not judged until it succeeds. It reports whether it did.
func (c *Controller) markStarted(ctx context.Context, st *Stats, ref, runID string) bool {
	cctx, cancel := detached(ctx)
	defer cancel()
	if err := c.o.Store.MarkJobStarted(cctx, ref, runID); err != nil {
		c.error(ctx, st, StageMark, "mark job started failed", err, "run_id", runID)
		return false
	}
	return true
}

func (c *Controller) error(ctx context.Context, st *Stats, stage, msg string, err error, kv ...any) {
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return
	}
	st.Errors++
	c.o.Metrics.errors.WithLabelValues(stage).Inc()
	// API status errors name the object and verb; transport and database errors can carry hosts, so only debug sees them.
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		c.o.Log.Warn(msg, append(kv, "err", err)...)
		return
	}
	c.o.Log.Warn(msg+"; set log_level=debug for details", kv...)
	c.o.Log.Debug(msg, append(kv, "err", err)...)
}
