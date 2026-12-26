// Package leader runs tasks on one replica at a time, chosen by a
// coordination.k8s.io Lease, while the rest of the process runs everywhere.
package leader

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

// Election modes.
const (
	ModeAuto     = "auto"
	ModeEnabled  = "enabled"
	ModeDisabled = "disabled"
)

// Modes lists the accepted election modes.
var Modes = []string{ModeAuto, ModeEnabled, ModeDisabled}

// Lease timings. Tasks are cancelled RenewDeadline after the last successful renew, so they have
// LeaseDuration - RenewDeadline to return before a standby can take the Lease.
const (
	DefaultLeaseDuration = 15 * time.Second
	DefaultRenewDeadline = 10 * time.Second
	DefaultRetryPeriod   = 2 * time.Second
)

// ServiceAccountNamespaceFile holds the pod's namespace in-cluster.
const ServiceAccountNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// Task is a leader-only loop; it must return promptly once ctx is done.
type Task func(ctx context.Context)

// Options configure an Elector.
type Options struct {
	// Client is nil to disable election: tasks then run for as long as Run does.
	Client    kubernetes.Interface
	Namespace string
	Name      string
	Identity  string
	// Zero timings take the defaults.
	LeaseDuration time.Duration
	RenewDeadline time.Duration
	RetryPeriod   time.Duration
	Metrics       *Metrics
	Log           *slog.Logger
}

type namedTask struct {
	name string
	run  Task
}

// Elector runs its tasks only while this replica holds the Lease.
type Elector struct {
	opts   Options
	log    *slog.Logger
	tasks  []namedTask
	mu     sync.Mutex
	leader bool
}

// New validates opts; with a Client it checks the Lease settings up front.
func New(opts Options) (*Elector, error) {
	if opts.Log == nil {
		return nil, errors.New("leader: log is required")
	}
	if opts.Metrics == nil {
		return nil, errors.New("leader: metrics are required")
	}
	if opts.LeaseDuration == 0 {
		opts.LeaseDuration = DefaultLeaseDuration
	}
	if opts.RenewDeadline == 0 {
		opts.RenewDeadline = DefaultRenewDeadline
	}
	if opts.RetryPeriod == 0 {
		opts.RetryPeriod = DefaultRetryPeriod
	}
	e := &Elector{opts: opts, log: opts.Log.With("component", "leader")}
	if opts.Client != nil {
		if opts.Namespace == "" || opts.Name == "" || opts.Identity == "" {
			return nil, errors.New("leader: namespace, lease name and identity are required")
		}
		if _, err := e.elector(func(context.Context) {}, func() {}); err != nil {
			return nil, fmt.Errorf("leader: %w", err)
		}
	}
	return e, nil
}

// Add registers a task to run while leading; call it before Run.
func (e *Elector) Add(name string, run Task) {
	e.tasks = append(e.tasks, namedTask{name: name, run: run})
}

// Enabled reports whether a Lease decides leadership.
func (e *Elector) Enabled() bool { return e.opts.Client != nil }

// IsLeader reports whether this replica's tasks are running.
func (e *Elector) IsLeader() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.leader
}

// Run blocks until ctx is done, campaigning again after every lost Lease; tasks have stopped when it returns.
func (e *Elector) Run(ctx context.Context) {
	if e.opts.Client == nil {
		e.lead(ctx)
		return
	}
	e.log.Info("campaigning for lease", "namespace", e.opts.Namespace, "lease", e.opts.Name, "identity", e.opts.Identity)
	for ctx.Err() == nil {
		e.campaign(ctx)
		if ctx.Err() == nil {
			e.opts.Metrics.lost.Inc()
			e.log.Warn("lost lease; leader-only tasks stopped")
			select {
			case <-ctx.Done():
			case <-time.After(e.opts.RetryPeriod):
			}
		}
	}
}

// campaign runs one client-go election round and waits for the leading tasks it started.
func (e *Elector) campaign(ctx context.Context) {
	var (
		mu      sync.Mutex
		stopped bool
		wg      sync.WaitGroup
	)
	lock := e.lock()
	idle := make(chan struct{})
	lock.idle, lock.shutdown = idle, ctx.Done()
	round, endRound := context.WithCancel(ctx)
	defer endRound()
	// OnStartedLeading runs in a goroutine client-go does not wait for, so register it before the round ends or skip it.
	started := func(lctx context.Context) {
		defer close(idle)
		mu.Lock()
		if stopped {
			mu.Unlock()
			return
		}
		wg.Add(1)
		mu.Unlock()
		defer wg.Done()
		// client-go cancels lctx only after its release call, which a hung API server can hold past LeaseDuration.
		tctx, cancel := context.WithCancel(lctx)
		defer cancel()
		go e.watchRenewals(tctx, cancel, lock)
		e.lead(tctx)
		// The tasks have stopped: end the round so the Lease is released rather than held with nothing running.
		endRound()
	}
	le, err := e.electorWith(lock, started, func() {})
	if err != nil {
		// New already built one from the same settings.
		e.log.Error("leader election misconfigured", "err", err)
		<-ctx.Done()
		return
	}
	le.Run(round)
	mu.Lock()
	stopped = true
	mu.Unlock()
	wg.Wait()
}

// watchRenewals cancels the tasks once RenewDeadline passes without a successful renew.
func (e *Elector) watchRenewals(ctx context.Context, cancel context.CancelFunc, lock *renewLock) {
	for {
		left := time.Until(lock.lastRenew().Add(e.opts.RenewDeadline))
		if left <= 0 {
			e.log.Warn("lease not renewed within the renew deadline; stopping leader-only tasks")
			cancel()
			return
		}
		t := time.NewTimer(left)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func (e *Elector) lock() *renewLock {
	return &renewLock{Interface: &resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Namespace: e.opts.Namespace, Name: e.opts.Name},
		Client:     e.opts.Client.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{Identity: e.opts.Identity},
	}}
}

func (e *Elector) elector(started func(context.Context), stopped func()) (*leaderelection.LeaderElector, error) {
	return e.electorWith(e.lock(), started, stopped)
}

func (e *Elector) electorWith(lock resourcelock.Interface, started func(context.Context), stopped func()) (*leaderelection.LeaderElector, error) {
	return leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:            lock,
		LeaseDuration:   e.opts.LeaseDuration,
		RenewDeadline:   e.opts.RenewDeadline,
		RetryPeriod:     e.opts.RetryPeriod,
		ReleaseOnCancel: true,
		Name:            e.opts.Name,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: started,
			OnStoppedLeading: stopped,
		},
	})
}

// lead runs every task until ctx is done and waits for them all.
func (e *Elector) lead(ctx context.Context) {
	e.setLeader(true)
	defer e.setLeader(false)
	if e.Enabled() {
		e.log.Info("acquired lease; starting leader-only tasks", "tasks", len(e.tasks))
	}
	var wg sync.WaitGroup
	for _, t := range e.tasks {
		wg.Go(func() {
			t.run(ctx)
			if ctx.Err() == nil {
				e.log.Debug("leader-only task returned early", "task", t.name)
			}
		})
	}
	wg.Wait()
	<-ctx.Done()
}

// renewLock records when the last successful write of our record was sent; a standby's expiry clock starts no earlier.
// It also holds client-go's release until the tasks have stopped, unless the process is shutting down.
type renewLock struct {
	resourcelock.Interface
	idle     <-chan struct{}
	shutdown <-chan struct{}
	mu       sync.Mutex
	last     time.Time
}

func (l *renewLock) Create(ctx context.Context, r resourcelock.LeaderElectionRecord) error {
	sent := time.Now()
	err := l.Interface.Create(ctx, r)
	l.renewed(sent, err)
	return err
}

func (l *renewLock) Update(ctx context.Context, r resourcelock.LeaderElectionRecord) error {
	if r.HolderIdentity == "" && l.idle != nil {
		select {
		case <-l.idle:
		case <-l.shutdown:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	sent := time.Now()
	err := l.Interface.Update(ctx, r)
	l.renewed(sent, err)
	return err
}

func (l *renewLock) renewed(sent time.Time, err error) {
	if err != nil {
		return
	}
	l.mu.Lock()
	l.last = sent
	l.mu.Unlock()
}

func (l *renewLock) lastRenew() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last
}

func (e *Elector) setLeader(v bool) {
	e.mu.Lock()
	e.leader = v
	e.mu.Unlock()
	if v {
		e.opts.Metrics.leader.Set(1)
		e.opts.Metrics.acquired.Inc()
	} else {
		e.opts.Metrics.leader.Set(0)
	}
}

// Client returns the Lease client for mode: nil when election is off, or auto mode runs outside a cluster.
func Client(mode string, inCluster func() (*rest.Config, error)) (kubernetes.Interface, error) {
	switch mode {
	case ModeDisabled:
		return nil, nil
	case ModeAuto, ModeEnabled:
	default:
		return nil, fmt.Errorf("leader: unknown mode %q", mode)
	}
	cfg, err := inCluster()
	switch {
	case err == nil:
	case mode == ModeAuto && errors.Is(err, rest.ErrNotInCluster):
		return nil, nil
	case errors.Is(err, rest.ErrNotInCluster):
		return nil, fmt.Errorf("leader election enabled but no in-cluster config: %w", err)
	default:
		return nil, fmt.Errorf("leader election: in-cluster config: %w", err)
	}
	// Bound each Lease call so one hung request cannot use a whole renew deadline or stall shutdown's release.
	cfg.Timeout = DefaultRenewDeadline / 2
	return kubernetes.NewForConfig(rest.AddUserAgent(cfg, "autosre-leader-election"))
}

// Namespace returns override, else the service account's namespace.
func Namespace(override string, readFile func(string) ([]byte, error)) (string, error) {
	if override != "" {
		return override, nil
	}
	b, err := readFile(ServiceAccountNamespaceFile)
	if err != nil {
		return "", errors.New("leader election namespace unknown: set leader_election_namespace")
	}
	ns := strings.TrimSpace(string(b))
	if ns == "" {
		return "", errors.New("leader election namespace unknown: service account namespace file is empty")
	}
	return ns, nil
}

// Identity returns override (the downward-API pod name), else the hostname, which Kubernetes sets to the pod name.
func Identity(override string, hostname func() (string, error)) (string, error) {
	if override != "" {
		return override, nil
	}
	h, err := hostname()
	if err != nil || h == "" {
		return "", errors.New("leader election identity unknown: set AUTOSRE_POD_NAME")
	}
	return h, nil
}
