// Package agentjob turns investigation runs into Kubernetes Jobs: on the leader it queues a run for each new, firing
// incident that never had one, starts a Job for it, and fails runs whose Job is gone, failed or past its deadline.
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
	// deadlineGrace lets Kubernetes enforce activeDeadlineSeconds first; the controller only catches what it missed.
	deadlineGrace = 2 * time.Minute
	maxErrorText  = 200
)

// Store is the run bookkeeping the controller needs; *incident.TriageStore satisfies it.
type Store interface {
	OpenRunsOf(ctx context.Context, a auth.Actor) ([]incident.OpenRun, error)
	Uninvestigated(ctx context.Context, maxAge time.Duration, limit int) ([]string, error)
	RecordRun(ctx context.Context, u incident.RunUpdate) (incident.Run, bool, error)
}

// Options configure a Controller.
type Options struct {
	Store  Store
	Client kubernetes.Interface
	Spec   Spec
	// Actor is the llm actor whose token the agent holds; its runs are the controller's to start and reap.
	Actor          auth.Actor
	MaxConcurrent  int
	MaxIncidentAge time.Duration
	Interval       time.Duration
	Metrics        *Metrics
	Log            *slog.Logger
	Now            func() time.Time
	NewRunID       func() (string, error)
}

// Controller is one plain loop, run on the leader only.
type Controller struct{ o Options }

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
	o.Log = o.Log.With("component", "agent-jobs")
	return &Controller{o: o}, nil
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
	byRun := map[string]*batchv1.Job{}
	for i := range list.Items {
		byRun[list.Items[i].Labels[LabelRunID]] = &list.Items[i]
	}
	open := map[string]bool{}
	for _, r := range runs {
		open[r.RunID] = true
		job := byRun[r.RunID]
		reason, text := c.verdict(r, job)
		if reason == "" {
			st.Open++
			continue
		}
		if c.fail(ctx, &st, r, reason, text) && job != nil && !finished(job) {
			c.delete(ctx, &st, job)
		}
	}
	// A running Job whose run was failed by a person or finished early has nothing left to write to.
	for id, job := range byRun {
		if !open[id] && !finished(job) && job.DeletionTimestamp == nil {
			c.delete(ctx, &st, job)
		}
	}
	c.o.Metrics.open.Set(float64(st.Open))
	if slots := c.o.MaxConcurrent - st.Open; slots > 0 {
		c.start(ctx, &st, slots)
	}
	return st
}

// verdict says why an open run must fail, or nothing while its Job is still working on it.
func (c *Controller) verdict(r incident.OpenRun, job *batchv1.Job) (reason, text string) {
	switch {
	case job == nil:
		return ReasonGone, "investigation job is gone"
	case condition(job, batchv1.JobFailed) != nil:
		cond := condition(job, batchv1.JobFailed)
		return ReasonFailed, truncate(fmt.Sprintf("investigation job failed: %s", cond.Reason))
	case condition(job, batchv1.JobComplete) != nil:
		return ReasonCompleted, "investigation job finished without finishing the run"
	case c.o.Now().After(r.CreatedAt.Add(c.o.Spec.Timeout + deadlineGrace)):
		return ReasonDeadline, fmt.Sprintf("investigation passed its %s deadline", c.o.Spec.Timeout)
	}
	return "", ""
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
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), callTimeout)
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

func (c *Controller) delete(ctx context.Context, st *Stats, job *batchv1.Job) {
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	err := c.jobs().Delete(cctx, job.Name, metav1.DeleteOptions{
		PropagationPolicy: ptr.To(metav1.DeletePropagationBackground),
		Preconditions:     &metav1.Preconditions{UID: &job.UID},
	})
	if err != nil && !apierrors.IsNotFound(err) {
		c.error(ctx, st, StageDelete, "delete job failed", err, "job", job.Name)
		return
	}
	st.Deleted++
	c.o.Metrics.deleted.Inc()
}

// start queues a run for each of up to slots uninvestigated incidents and creates its Job.
func (c *Controller) start(ctx context.Context, st *Stats, slots int) {
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	refs, err := c.o.Store.Uninvestigated(cctx, c.o.MaxIncidentAge, slots)
	cancel()
	if err != nil {
		c.error(ctx, st, StageRuns, "read uninvestigated incidents failed", err)
		return
	}
	for _, ref := range refs {
		if ctx.Err() != nil {
			return
		}
		c.startOne(ctx, st, ref)
	}
}

func (c *Controller) startOne(ctx context.Context, st *Stats, ref string) {
	runID, err := c.o.NewRunID()
	if err != nil || !incident.RunIDRE.MatchString(runID) || len(JobName(runID)) > 63 {
		c.error(ctx, st, StageQueue, "make run id failed", err)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	_, _, err = c.o.Store.RecordRun(cctx, incident.RunUpdate{Ref: ref, RunID: runID, Status: incident.RunQueued, Actor: auth.System, For: c.o.Actor})
	cancel()
	if err != nil {
		c.error(ctx, st, StageQueue, "queue run failed", err, "incident", ref)
		return
	}
	cctx, cancel = context.WithTimeout(ctx, callTimeout)
	_, err = c.jobs().Create(cctx, c.o.Spec.Job(runID, ref), metav1.CreateOptions{})
	cancel()
	if err != nil && !apierrors.IsAlreadyExists(err) {
		c.error(ctx, st, StageCreate, "create job failed", err, "run_id", runID)
		c.fail(ctx, st, incident.OpenRun{Ref: ref, RunID: runID}, ReasonCreate, "could not create the investigation job")
		return
	}
	st.Started++
	c.o.Metrics.created.Inc()
	c.o.Log.Info("started investigation job", "run_id", runID, "incident", ref, "job", JobName(runID))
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
