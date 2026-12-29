package agentjob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
)

const ns = "autosre"

var (
	agent = auth.Actor{Name: "autosre-agent", Class: auth.ClassLLM}
	now   = time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
)

type fakeStore struct {
	open      []incident.OpenRun
	refs      []string
	limit     int
	updates   []incident.RunUpdate
	recordErr func(incident.RunUpdate) error
	openErr   error
}

func (s *fakeStore) OpenRunsOf(_ context.Context, a auth.Actor) ([]incident.OpenRun, error) {
	if a != agent {
		return nil, fmt.Errorf("open runs of %v", a)
	}
	return s.open, s.openErr
}

func (s *fakeStore) Uninvestigated(_ context.Context, maxAge time.Duration, limit int) ([]string, error) {
	if maxAge != 24*time.Hour {
		return nil, fmt.Errorf("max age %s", maxAge)
	}
	s.limit = limit
	return s.refs[:min(limit, len(s.refs))], nil
}

func (s *fakeStore) RecordRun(_ context.Context, u incident.RunUpdate) (incident.Run, bool, error) {
	s.updates = append(s.updates, u)
	if s.recordErr != nil {
		if err := s.recordErr(u); err != nil {
			return incident.Run{}, false, err
		}
	}
	return incident.Run{RunID: u.RunID, Status: u.Status}, true, nil
}

func testSpec() Spec {
	res, err := Resources("250m", "512Mi", "1", "1Gi")
	if err != nil {
		panic(err)
	}
	return Spec{
		Namespace: ns, Image: "example.org/autosre:v1", ServiceAccount: "autosre-agent", Timeout: 15 * time.Minute,
		APIURL: "http://autosre:8080", TokenSecret: "autosre-agent-token", Resources: res,
		CCProxyImage: "ghcr.io/iuclabs/ccproxy:v0.1.0", CCProxyURL: "https://ccproxy.example.org", CCProxyRole: "autosre",
		VaultAddr: "https://vault.example.org", VaultK8sMount: "kubernetes", VaultK8sRole: "autosre-agent", CCProxyOIDCRole: "ccproxy",
		LLMModel: "sonnet", LLMTimeout: 5 * time.Minute, LLMMaxTurns: 10, LLMMaxBudgetUSD: 1.5,
	}
}

func newController(t *testing.T, s *fakeStore, objs ...runtime.Object) (*Controller, *fake.Clientset, *Metrics) {
	t.Helper()
	client := fake.NewClientset(objs...)
	m := NewMetrics(prometheus.NewRegistry())
	n := 0
	c, err := New(Options{
		Store: s, Client: client, Spec: testSpec(), Actor: agent, MaxConcurrent: 3, MaxIncidentAge: 24 * time.Hour,
		Interval: time.Second, Metrics: m, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return now },
		NewRunID: func() (string, error) {
			n++
			return fmt.Sprintf("run-%016x", n), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, client, m
}

func job(runID string, conds ...batchv1.JobConditionType) *batchv1.Job {
	j := testSpec().Job(runID, "inc-00000000000000aa")
	j.UID = "uid-" + "x"
	for _, c := range conds {
		j.Status.Conditions = append(j.Status.Conditions, batchv1.JobCondition{Type: c, Status: corev1.ConditionTrue, Reason: "DeadlineExceeded"})
	}
	return j
}

func jobNames(t *testing.T, client *fake.Clientset) []string {
	t.Helper()
	l, err := client.BatchV1().Jobs(ns).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, j := range l.Items {
		out = append(out, j.Name)
	}
	slices.Sort(out)
	return out
}

func TestTickStartsRunsUpToTheCap(t *testing.T) {
	s := &fakeStore{
		open: []incident.OpenRun{{Ref: "inc-00000000000000aa", RunID: "run-a", Status: incident.RunRunning, CreatedAt: now.Add(-time.Minute)}},
		refs: []string{"inc-0000000000000001", "inc-0000000000000002", "inc-0000000000000003"},
	}
	c, client, m := newController(t, s, job("run-a"))
	st := c.Tick(context.Background())
	if st.Open != 1 || st.Started != 2 || st.Failed != 0 || st.Errors != 0 || s.limit != 2 {
		t.Fatalf("stats %+v limit %d", st, s.limit)
	}
	want := []incident.RunUpdate{
		{Ref: "inc-0000000000000001", RunID: "run-0000000000000001", Status: incident.RunQueued, Actor: auth.System, For: agent},
		{Ref: "inc-0000000000000002", RunID: "run-0000000000000002", Status: incident.RunQueued, Actor: auth.System, For: agent},
	}
	if !slices.Equal(s.updates, want) {
		t.Fatalf("updates = %+v", s.updates)
	}
	if got := jobNames(t, client); !slices.Equal(got, []string{"autosre-run-0000000000000001", "autosre-run-0000000000000002", "autosre-run-a"}) {
		t.Fatalf("jobs = %v", got)
	}
	if testutil.ToFloat64(m.created) != 2 || testutil.ToFloat64(m.open) != 1 {
		t.Fatal("metrics not updated")
	}
}

func TestTickAtCapStartsNothing(t *testing.T) {
	var open []incident.OpenRun
	var jobs []runtime.Object
	for _, id := range []string{"run-a", "run-b", "run-c"} {
		open = append(open, incident.OpenRun{Ref: "inc-00000000000000aa", RunID: id, Status: incident.RunQueued, CreatedAt: now})
		jobs = append(jobs, job(id))
	}
	s := &fakeStore{open: open, refs: []string{"inc-0000000000000001"}}
	c, client, _ := newController(t, s, jobs...)
	if st := c.Tick(context.Background()); st.Open != 3 || st.Started != 0 || len(s.updates) != 0 || s.limit != 0 {
		t.Fatalf("at cap: %+v %v", st, s.updates)
	}
	if n := len(jobNames(t, client)); n != 3 {
		t.Fatalf("jobs = %d", n)
	}
}

func TestTickFailsRunsWhoseJobIsDone(t *testing.T) {
	old := now.Add(-time.Hour)
	s := &fakeStore{open: []incident.OpenRun{
		{Ref: "inc-00000000000000aa", RunID: "run-gone", Status: incident.RunRunning, CreatedAt: now},
		{Ref: "inc-00000000000000aa", RunID: "run-failed", Status: incident.RunRunning, CreatedAt: now},
		{Ref: "inc-00000000000000aa", RunID: "run-done", Status: incident.RunRunning, CreatedAt: now},
		{Ref: "inc-00000000000000aa", RunID: "run-late", Status: incident.RunRunning, CreatedAt: old},
		{Ref: "inc-00000000000000aa", RunID: "run-ok", Status: incident.RunRunning, CreatedAt: now.Add(-14 * time.Minute)},
	}}
	c, client, m := newController(t, s, job("run-failed", batchv1.JobFailed), job("run-done", batchv1.JobComplete), job("run-late"), job("run-ok"))
	st := c.Tick(context.Background())
	if st.Failed != 4 || st.Open != 1 || st.Deleted != 1 || st.Started != 0 || s.limit != 2 {
		t.Fatalf("stats %+v limit %d", st, s.limit)
	}
	got := map[string]string{}
	for _, u := range s.updates {
		if u.Status != incident.RunFailed || u.Actor != auth.System || u.For != (auth.Actor{}) {
			t.Fatalf("update %+v", u)
		}
		got[u.RunID] = u.Error
	}
	want := map[string]string{
		"run-gone":   "investigation job is gone",
		"run-failed": "investigation job failed: DeadlineExceeded",
		"run-done":   "investigation job finished without finishing the run",
		"run-late":   "investigation passed its 15m0s deadline",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("failures = %v", got)
	}
	if names := jobNames(t, client); !slices.Equal(names, []string{"autosre-run-done", "autosre-run-failed", "autosre-run-ok"}) {
		t.Fatalf("only the late job is deleted; jobs = %v", names)
	}
	for _, r := range []string{ReasonGone, ReasonFailed, ReasonCompleted, ReasonDeadline} {
		if testutil.ToFloat64(m.failed.WithLabelValues(r)) != 1 {
			t.Errorf("failed{%s} not counted", r)
		}
	}
}

func TestTickRaceWithFinishingAgentIsBenign(t *testing.T) {
	s := &fakeStore{
		open:      []incident.OpenRun{{Ref: "inc-00000000000000aa", RunID: "run-a", Status: incident.RunRunning, CreatedAt: now}},
		recordErr: func(incident.RunUpdate) error { return incident.ErrRunFinished },
	}
	c, _, _ := newController(t, s, job("run-a", batchv1.JobComplete))
	if st := c.Tick(context.Background()); st.Failed != 0 || st.Errors != 0 {
		t.Fatalf("a run the agent closed first is not an error: %+v", st)
	}
}

func TestTickDeletesRunningJobsOfClosedRunsAfterGrace(t *testing.T) {
	failedJob := job("run-failed", batchv1.JobFailed)
	failedJob.UID = "uid-failed"
	c, client, m := newController(t, &fakeStore{}, job("run-closed"), job("run-finished", batchv1.JobComplete), failedJob)
	all := []string{"autosre-run-closed", "autosre-run-failed", "autosre-run-finished"}
	if st := c.Tick(context.Background()); st.Deleted != 0 || st.Failed != 0 {
		t.Fatalf("a job whose run just closed may still be exiting: %+v", st)
	}
	c.o.Now = func() time.Time { return now.Add(c.o.OrphanGrace - time.Second) }
	if st := c.Tick(context.Background()); st.Deleted != 0 {
		t.Fatalf("deleted inside the grace: %+v", st)
	}
	if names := jobNames(t, client); !slices.Equal(names, all) {
		t.Fatalf("jobs = %v", names)
	}
	c.o.Now = func() time.Time { return now.Add(c.o.OrphanGrace) }
	if st := c.Tick(context.Background()); st.Deleted != 1 || st.Failed != 0 {
		t.Fatalf("stats %+v", st)
	}
	if names := jobNames(t, client); !slices.Equal(names, []string{"autosre-run-failed", "autosre-run-finished"}) {
		t.Fatalf("finished jobs are left to their TTL; jobs = %v", names)
	}
	if testutil.ToFloat64(m.deleted) != 1 || len(c.orphans) != 0 {
		t.Fatalf("delete not counted or orphan kept: %v", c.orphans)
	}
}

func TestTickForgetsOrphanThatFinishes(t *testing.T) {
	j := job("run-closed")
	c, client, _ := newController(t, &fakeStore{}, j)
	c.Tick(context.Background())
	if len(c.orphans) != 1 {
		t.Fatalf("orphans = %v", c.orphans)
	}
	j.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}}
	if _, err := client.BatchV1().Jobs(ns).UpdateStatus(context.Background(), j, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	c.o.Now = func() time.Time { return now.Add(time.Hour) }
	if st := c.Tick(context.Background()); st.Deleted != 0 || len(c.orphans) != 0 {
		t.Fatalf("finished orphan deleted or kept: %+v %v", st, c.orphans)
	}
}

func TestTickDoesNotRecreateExistingJob(t *testing.T) {
	s := &fakeStore{open: []incident.OpenRun{{Ref: "inc-00000000000000aa", RunID: "run-a", Status: incident.RunQueued, CreatedAt: now}}}
	c, client, _ := newController(t, s, job("run-a"))
	var creates int
	client.PrependReactor("create", "jobs", func(k8stesting.Action) (bool, runtime.Object, error) {
		creates++
		return false, nil, nil
	})
	for range 3 {
		c.Tick(context.Background())
	}
	if creates != 0 || len(s.updates) != 0 {
		t.Fatalf("creates %d updates %+v", creates, s.updates)
	}

	s = &fakeStore{refs: []string{"inc-0000000000000001"}}
	c, client, _ = newController(t, s)
	client.PrependReactor("create", "jobs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Group: "batch", Resource: "jobs"}, "x")
	})
	if st := c.Tick(context.Background()); st.Started != 1 || st.Failed != 0 || len(s.updates) != 1 {
		t.Fatalf("an existing job is the run's job: %+v %+v", st, s.updates)
	}
}

func forbidCreates(client *fake.Clientset, creates *int) {
	client.PrependReactor("create", "jobs", func(k8stesting.Action) (bool, runtime.Object, error) {
		*creates++
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "x", errors.New("rbac"))
	})
}

func TestTickLeavesRunQueuedWhenJobCreateFails(t *testing.T) {
	s := &fakeStore{refs: []string{"inc-0000000000000001", "inc-0000000000000002"}}
	c, client, m := newController(t, s)
	var creates int
	forbidCreates(client, &creates)
	st := c.Tick(context.Background())
	if st.Started != 0 || st.Failed != 0 || st.Errors != 1 || creates != 1 {
		t.Fatalf("stats %+v creates %d", st, creates)
	}
	if len(s.updates) != 1 || s.updates[0].Status != incident.RunQueued {
		t.Fatalf("a failed create must leave the run queued and start nothing more: %+v", s.updates)
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(StageCreate)) != 1 || c.createErrs["run-0000000000000001"] != "Forbidden" {
		t.Fatalf("create error not kept: %v", c.createErrs)
	}

	s.open = []incident.OpenRun{{Ref: "inc-0000000000000001", RunID: "run-0000000000000001", Status: incident.RunQueued, CreatedAt: now}}
	s.updates, s.limit = nil, 0
	if st := c.Tick(context.Background()); st.Open != 1 || st.Errors != 1 || creates != 2 || len(s.updates) != 0 || s.limit != 0 {
		t.Fatalf("a still-failing retry must start nothing: %+v creates %d updates %+v limit %d", st, creates, s.updates, s.limit)
	}

	c.o.Now = func() time.Time { return now.Add(c.o.CreateWindow) }
	s.refs = nil
	st = c.Tick(context.Background())
	if st.Failed != 1 || creates != 2 || len(s.updates) != 1 || s.updates[0].Status != incident.RunFailed ||
		s.updates[0].Error != "could not create the investigation job: Forbidden" {
		t.Fatalf("a queued run past the window fails with the create reason: %+v %+v", st, s.updates)
	}
	if testutil.ToFloat64(m.failed.WithLabelValues(ReasonCreate)) != 1 {
		t.Fatal("create failure not counted")
	}
	s.open = nil
	c.Tick(context.Background())
	if len(c.createErrs) != 0 {
		t.Fatalf("create errors of closed runs kept: %v", c.createErrs)
	}
}

func TestTickCreatesJobForQueuedRunWithoutOne(t *testing.T) {
	s := &fakeStore{open: []incident.OpenRun{
		{Ref: "inc-00000000000000aa", RunID: "run-a", Status: incident.RunQueued, CreatedAt: now.Add(-time.Minute)},
		{Ref: "inc-00000000000000aa", RunID: "run-old", Status: incident.RunQueued, CreatedAt: now.Add(-time.Hour)},
	}}
	c, client, m := newController(t, s)
	st := c.Tick(context.Background())
	if st.Open != 1 || st.Started != 1 || st.Failed != 1 || st.Errors != 0 {
		t.Fatalf("stats %+v", st)
	}
	if names := jobNames(t, client); !slices.Equal(names, []string{"autosre-run-a"}) {
		t.Fatalf("jobs = %v", names)
	}
	if len(s.updates) != 1 || s.updates[0].RunID != "run-old" || s.updates[0].Error != "investigation job is gone" {
		t.Fatalf("updates %+v", s.updates)
	}
	if testutil.ToFloat64(m.created) != 1 || testutil.ToFloat64(m.failed.WithLabelValues(ReasonGone)) != 1 {
		t.Fatal("metrics not updated")
	}
}

func TestTickSkipsIncidentThatGotARun(t *testing.T) {
	s := &fakeStore{refs: []string{"inc-0000000000000001", "inc-0000000000000002"}, recordErr: func(u incident.RunUpdate) error {
		if u.Ref == "inc-0000000000000001" {
			return incident.ErrRunExists
		}
		return nil
	}}
	c, client, _ := newController(t, s)
	if st := c.Tick(context.Background()); st.Started != 1 || st.Errors != 0 {
		t.Fatalf("stats %+v", st)
	}
	if names := jobNames(t, client); !slices.Equal(names, []string{"autosre-run-0000000000000002"}) {
		t.Fatalf("jobs = %v", names)
	}
}

func TestTickStopsReconcilingOnceCancelled(t *testing.T) {
	var open []incident.OpenRun
	for _, id := range []string{"run-a", "run-b", "run-c"} {
		open = append(open, incident.OpenRun{Ref: "inc-00000000000000aa", RunID: id, Status: incident.RunRunning, CreatedAt: now})
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &fakeStore{open: open, refs: []string{"inc-0000000000000001"}, recordErr: func(incident.RunUpdate) error {
		cancel()
		return nil
	}}
	c, _, _ := newController(t, s)
	c.Tick(ctx)
	if len(s.updates) != 1 {
		t.Fatalf("kept writing after the leader context was cancelled: %+v", s.updates)
	}
}

func TestDetachedOutlivesCancelOnlyBriefly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cctx, done := detached(ctx)
	defer done()
	cancel()
	if cctx.Err() != nil {
		t.Fatal("a write under way is cut off at once")
	}
	select {
	case <-cctx.Done():
	case <-time.After(handoverGrace + 2*time.Second):
		t.Fatal("a write outlived the handover grace")
	}
	if handoverGrace >= 5*time.Second {
		t.Fatal("handover grace must stay inside the lease handover window")
	}
}

func TestDeadlineCountsFromJobCreation(t *testing.T) {
	s := &fakeStore{open: []incident.OpenRun{{Ref: "inc-00000000000000aa", RunID: "run-a", Status: incident.RunRunning, CreatedAt: now.Add(-20 * time.Minute)}}}
	j := job("run-a")
	j.CreationTimestamp = metav1.NewTime(now.Add(-time.Minute))
	c, _, _ := newController(t, s, j)
	if st := c.Tick(context.Background()); st.Open != 1 || st.Failed != 0 {
		t.Fatalf("a late-created job got the run's deadline: %+v", st)
	}
}

func TestTickStopsOnReadErrors(t *testing.T) {
	s := &fakeStore{openErr: errors.New("db down"), refs: []string{"inc-0000000000000001"}}
	c, client, m := newController(t, s)
	if st := c.Tick(context.Background()); st.Errors != 1 || len(s.updates) != 0 {
		t.Fatalf("stats %+v", st)
	}
	if testutil.ToFloat64(m.errors.WithLabelValues(StageRuns)) != 1 {
		t.Fatal("runs error not counted")
	}
	s.openErr = nil
	client.PrependReactor("list", "jobs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("api down")
	})
	if st := c.Tick(context.Background()); st.Errors != 1 || len(s.updates) != 0 {
		t.Fatalf("list failure must start nothing: %+v %v", st, s.updates)
	}
}

func TestTickSkipsIncidentWhenQueueFails(t *testing.T) {
	s := &fakeStore{refs: []string{"inc-0000000000000001", "inc-0000000000000002"}, recordErr: func(u incident.RunUpdate) error {
		if u.Ref == "inc-0000000000000001" {
			return incident.ErrTooMany
		}
		return nil
	}}
	c, client, _ := newController(t, s)
	if st := c.Tick(context.Background()); st.Started != 1 || st.Errors != 1 {
		t.Fatalf("stats %+v", st)
	}
	if names := jobNames(t, client); !slices.Equal(names, []string{"autosre-run-0000000000000002"}) {
		t.Fatalf("jobs = %v", names)
	}
}

func TestNewValidates(t *testing.T) {
	base := Options{Store: &fakeStore{}, Client: fake.NewClientset(), Spec: testSpec(), Actor: agent, MaxConcurrent: 1,
		MaxIncidentAge: time.Hour, Interval: time.Second, Metrics: NewMetrics(prometheus.NewRegistry())}
	if _, err := New(base); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Options){
		"no store":    func(o *Options) { o.Store = nil },
		"no client":   func(o *Options) { o.Client = nil },
		"human actor": func(o *Options) { o.Actor = auth.Actor{Name: "carl", Class: auth.ClassHuman} },
		"system":      func(o *Options) { o.Actor = auth.System },
		"no cap":      func(o *Options) { o.MaxConcurrent = 0 },
		"no image":    func(o *Options) { o.Spec.Image = "" },
		"no ccproxy":  func(o *Options) { o.Spec.CCProxyImage = "" },
		"no ns":       func(o *Options) { o.Spec.Namespace = "" },
	} {
		o := base
		mut(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNewRunIDMakesAJobName(t *testing.T) {
	a, err := NewRunID()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewRunID()
	if a == b || !incident.RunIDRE.MatchString(a) || len(JobName(a)) > 63 || !incident.RunIDRE.MatchString(JobName(a)) {
		t.Fatalf("run ids %q %q", a, b)
	}
}

func TestRunStopsWithContext(t *testing.T) {
	c, _, _ := newController(t, &fakeStore{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
