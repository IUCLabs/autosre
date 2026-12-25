package leader

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	clienttesting "k8s.io/client-go/testing"
)

const (
	testNS    = "autosre"
	testLease = "autosre"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newElector(t *testing.T, client kubernetes.Interface, id string) (*Elector, *Metrics) {
	t.Helper()
	m := NewMetrics(prometheus.NewRegistry())
	e, err := New(Options{
		Client:        client,
		Namespace:     testNS,
		Name:          testLease,
		Identity:      id,
		LeaseDuration: time.Second, // the Lease stores whole seconds
		RenewDeadline: 500 * time.Millisecond,
		RetryPeriod:   50 * time.Millisecond,
		Metrics:       m,
		Log:           quietLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, m
}

// task counts how many copies are running and signals each start.
type task struct {
	running atomic.Int32
	starts  chan struct{}
}

func newTask() *task { return &task{starts: make(chan struct{}, 16)} }

func (k *task) run(ctx context.Context) {
	k.running.Add(1)
	defer k.running.Add(-1)
	k.starts <- struct{}{}
	<-ctx.Done()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func start(e *Elector) (cancel func(), done <-chan struct{}) {
	ctx, c := context.WithCancel(context.Background())
	d := make(chan struct{})
	go func() {
		defer close(d)
		e.Run(ctx)
	}()
	return c, d
}

func holder(t *testing.T, client kubernetes.Interface) string {
	t.Helper()
	l, err := client.CoordinationV1().Leases(testNS).Get(context.Background(), testLease, metav1.GetOptions{})
	if err != nil || l.Spec.HolderIdentity == nil {
		return ""
	}
	return *l.Spec.HolderIdentity
}

func TestDisabledRunsTasksUntilCancelled(t *testing.T) {
	m := NewMetrics(prometheus.NewRegistry())
	e, err := New(Options{Metrics: m, Log: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	a, b := newTask(), newTask()
	e.Add("a", a.run)
	e.Add("b", b.run)
	cancel, done := start(e)
	<-a.starts
	<-b.starts
	if !e.IsLeader() || testutil.ToFloat64(m.leader) != 1 {
		t.Fatal("disabled election must report leader")
	}
	cancel()
	<-done
	if a.running.Load() != 0 || b.running.Load() != 0 {
		t.Fatal("tasks still running after Run returned")
	}
	if e.IsLeader() || testutil.ToFloat64(m.leader) != 0 {
		t.Fatal("leader gauge not cleared on shutdown")
	}
}

func TestAcquiresLeaseRunsTasksAndReleasesOnCancel(t *testing.T) {
	client := fake.NewClientset()
	e, m := newElector(t, client, "pod-a")
	k := newTask()
	e.Add("k", k.run)
	cancel, done := start(e)
	<-k.starts
	if got := holder(t, client); got != "pod-a" {
		t.Fatalf("lease holder = %q, want pod-a", got)
	}
	if testutil.ToFloat64(m.leader) != 1 || testutil.ToFloat64(m.acquired) != 1 {
		t.Fatal("leader metrics not set")
	}
	cancel()
	<-done
	if k.running.Load() != 0 {
		t.Fatal("task still running after Run returned")
	}
	if got := holder(t, client); got != "" {
		t.Fatalf("lease not released on shutdown, holder %q", got)
	}
	if testutil.ToFloat64(m.leader) != 0 || testutil.ToFloat64(m.lost) != 0 {
		t.Fatal("shutdown must clear the gauge without counting a loss")
	}
}

func TestOnlyOneReplicaLeadsAndStandbyTakesOver(t *testing.T) {
	client := fake.NewClientset()
	a, _ := newElector(t, client, "pod-a")
	b, _ := newElector(t, client, "pod-b")
	k := newTask()
	a.Add("k", k.run)
	b.Add("k", k.run)

	cancelA, doneA := start(a)
	<-k.starts
	cancelB, doneB := start(b)
	defer func() { cancelB(); <-doneB }()

	// Several retry periods pass with pod-b campaigning against a live lease.
	time.Sleep(300 * time.Millisecond)
	if n := k.running.Load(); n != 1 || b.IsLeader() {
		t.Fatalf("running copies = %d, standby leader = %v", n, b.IsLeader())
	}

	cancelA()
	<-doneA
	<-k.starts
	waitFor(t, "pod-b to lead", b.IsLeader)
	if got := holder(t, client); got != "pod-b" {
		t.Fatalf("lease holder = %q, want pod-b", got)
	}
	if n := k.running.Load(); n != 1 {
		t.Fatalf("running copies after handover = %d", n)
	}
}

func TestStolenLeaseStopsTasksThenRecampaigns(t *testing.T) {
	client := fake.NewClientset()
	// The fake tracker ignores resourceVersion, so once the lease is stolen refuse pod-a's stale writes as the API server would.
	var stolen atomic.Bool
	client.PrependReactor("update", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
		if stolen.Load() {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, testLease, errors.New("stale"))
		}
		return false, nil, nil
	})
	e, m := newElector(t, client, "pod-a")
	k := newTask()
	e.Add("k", k.run)
	cancel, done := start(e)
	defer func() { cancel(); <-done }()
	<-k.starts

	l, err := client.CoordinationV1().Leases(testNS).Get(context.Background(), testLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other := "pod-z"
	l.Spec.HolderIdentity = &other
	now := metav1.NewMicroTime(time.Now())
	l.Spec.RenewTime = &now
	if _, err := client.CoordinationV1().Leases(testNS).Update(context.Background(), l, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	stolen.Store(true)

	waitFor(t, "tasks to stop", func() bool { return k.running.Load() == 0 && !e.IsLeader() })
	stolen.Store(false)
	if testutil.ToFloat64(m.lost) != 1 {
		t.Fatalf("lost = %v, want 1", testutil.ToFloat64(m.lost))
	}
	// pod-z never renews, so pod-a takes the lease back once it expires.
	<-k.starts
	waitFor(t, "re-election", e.IsLeader)
	if testutil.ToFloat64(m.acquired) != 2 {
		t.Fatalf("acquired = %v, want 2", testutil.ToFloat64(m.acquired))
	}
}

func TestNewRejectsBadSettings(t *testing.T) {
	m := NewMetrics(prometheus.NewRegistry())
	client := fake.NewClientset()
	cases := map[string]Options{
		"no log":         {Metrics: m},
		"no metrics":     {Log: quietLog()},
		"no identity":    {Client: client, Namespace: testNS, Name: testLease, Metrics: m, Log: quietLog()},
		"no namespace":   {Client: client, Name: testLease, Identity: "a", Metrics: m, Log: quietLog()},
		"renew >= lease": {Client: client, Namespace: testNS, Name: testLease, Identity: "a", LeaseDuration: time.Second, RenewDeadline: time.Second, Metrics: m, Log: quietLog()},
	}
	for name, opts := range cases {
		if _, err := New(opts); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestClientModes(t *testing.T) {
	inCluster := func() (*rest.Config, error) { return &rest.Config{Host: "https://10.0.0.1:443"}, nil }
	outside := func() (*rest.Config, error) { return nil, rest.ErrNotInCluster }

	if c, err := Client(ModeDisabled, inCluster); err != nil || c != nil {
		t.Fatalf("disabled: client %v err %v", c, err)
	}
	if c, err := Client(ModeAuto, outside); err != nil || c != nil {
		t.Fatalf("auto outside a cluster: client %v err %v", c, err)
	}
	if c, err := Client(ModeAuto, inCluster); err != nil || c == nil {
		t.Fatalf("auto in cluster: client %v err %v", c, err)
	}
	if _, err := Client(ModeEnabled, outside); !errors.Is(err, rest.ErrNotInCluster) {
		t.Fatalf("enabled outside a cluster: err %v", err)
	}
	if _, err := Client("sometimes", inCluster); err == nil {
		t.Fatal("unknown mode: want error")
	}
}

func TestNamespace(t *testing.T) {
	read := func(ns string, err error) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if p != ServiceAccountNamespaceFile {
				t.Fatalf("read %q", p)
			}
			return []byte(ns), err
		}
	}
	if ns, err := Namespace("over", read("", errors.New("unused"))); err != nil || ns != "over" {
		t.Fatalf("override: %q %v", ns, err)
	}
	if ns, err := Namespace("", read("autosre\n", nil)); err != nil || ns != "autosre" {
		t.Fatalf("file: %q %v", ns, err)
	}
	if _, err := Namespace("", read("", errors.New("missing"))); err == nil {
		t.Fatal("missing file: want error")
	}
	if _, err := Namespace("", read("  \n", nil)); err == nil {
		t.Fatal("empty file: want error")
	}
}

func TestIdentity(t *testing.T) {
	host := func(h string, err error) func() (string, error) { return func() (string, error) { return h, err } }
	if id, err := Identity("pod-a", host("", errors.New("unused"))); err != nil || id != "pod-a" {
		t.Fatalf("override: %q %v", id, err)
	}
	if id, err := Identity("", host("autosre-7d9-x", nil)); err != nil || id != "autosre-7d9-x" {
		t.Fatalf("hostname: %q %v", id, err)
	}
	if _, err := Identity("", host("", errors.New("no host"))); err == nil {
		t.Fatal("no hostname: want error")
	}
}
