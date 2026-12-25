package issue

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/issue/provider/providertest"
)

func failWhile(down *atomic.Bool) func(int) *providertest.Result {
	return func(int) *providertest.Result {
		if down.Load() {
			return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 502}}
		}
		return nil
	}
}

// Consecutive failures open the circuit: the provider's rows wait out the cooldown, one probe is tried, and a
// failed probe reopens it while a good one lets the backlog through. Other providers carry on throughout.
func TestWriterCircuitOpensProbesAndCloses(t *testing.T) {
	h := newHarness()
	var down atomic.Bool
	down.Store(true)
	h.gh.OnCreate(failWhile(&down))
	h.gh.OnSearch(failWhile(&down))
	w, m := h.writer(t, func(o *Options) { o.BreakerFailures = 5; o.BreakerCooldown = 5 * time.Minute })
	for range 8 {
		h.store.add(ghTarget, "t")
	}
	h.store.add(wikiTarget, "w")
	state := func() float64 { return testutil.ToFloat64(m.breakerState.WithLabelValues("github")) }
	trips := func() float64 { return testutil.ToFloat64(m.breakerTrips.WithLabelValues("github")) }

	w.RunOnce(context.Background())
	if h.gh.Creates() != 5 || h.wiki.Total() != 1 {
		t.Fatalf("creates %d wiki %d; want 5 calls before the circuit opens and wiki unaffected", h.gh.Creates(), h.wiki.Total())
	}
	if state() != circuitOpen || trips() != 1 {
		t.Fatalf("state %v trips %v", state(), trips())
	}

	h.clock.Advance(time.Minute)
	w.RunOnce(context.Background())
	if h.gh.Creates() != 5 || h.gh.Searches() != 0 || !slices.Contains(h.store.excluded[len(h.store.excluded)-1], "github") {
		t.Fatal("open circuit still called the provider")
	}

	h.clock.Advance(5 * time.Minute)
	w.RunOnce(context.Background())
	if calls := h.gh.Creates() + h.gh.Searches(); calls != 6 {
		t.Fatalf("half-open made %d calls in all, want one probe", calls)
	}
	if state() != circuitOpen || trips() != 2 {
		t.Fatalf("failed probe: state %v trips %v", state(), trips())
	}

	down.Store(false)
	h.clock.Advance(5 * time.Minute)
	w.RunOnce(context.Background())
	if state() != circuitClosed || len(h.gh.All(ghTarget.Path)) != 8 {
		t.Fatalf("after recovery: state %v issues %d", state(), len(h.gh.All(ghTarget.Path)))
	}
}

// A permanent refusal means the provider answered, so it never opens the circuit.
func TestWriterCircuitIgnoresPermanentErrors(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(func(int) *providertest.Result {
		return &providertest.Result{Err: &provider.Error{Stage: provider.StageCreate, Status: 422, Permanent: true}}
	})
	w, m := h.writer(t, func(o *Options) { o.BreakerFailures = 2 })
	for range 6 {
		h.store.add(ghTarget, "t")
	}
	w.RunOnce(context.Background())
	if h.gh.Creates() != 6 || testutil.ToFloat64(m.breakerTrips.WithLabelValues("github")) != 0 {
		t.Fatalf("creates %d trips %v", h.gh.Creates(), testutil.ToFloat64(m.breakerTrips.WithLabelValues("github")))
	}
}

func TestBreakersCountConsecutiveFailures(t *testing.T) {
	m := NewMetrics(prometheus.NewRegistry())
	bs := newBreakers(3, time.Minute, []string{"github"}, m)
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	bs.failure("github", t0)
	bs.failure("github", t0)
	if bs.success("github") {
		t.Fatal("success on a closed circuit reported a change")
	}
	bs.failure("github", t0)
	if bs.failure("github", t0) || !bs.allow("github", t0) {
		t.Fatal("a success did not reset the streak")
	}
	if !bs.failure("github", t0) || bs.allow("github", t0.Add(59*time.Second)) {
		t.Fatal("third failure in a row did not open the circuit")
	}
	if !bs.allow("github", t0.Add(time.Minute)) || testutil.ToFloat64(m.breakerState.WithLabelValues("github")) != circuitHalfOpen {
		t.Fatal("cooldown did not half-open the circuit")
	}
	if !bs.success("github") || testutil.ToFloat64(m.breakerState.WithLabelValues("github")) != circuitClosed {
		t.Fatal("good probe did not close the circuit")
	}
}

func TestCircuitFailureClassifies(t *testing.T) {
	live := context.Background()
	stopped, cancel := context.WithCancel(live)
	cancel()
	cases := []struct {
		ctx  context.Context
		err  error
		want bool
	}{
		{live, &provider.Error{Stage: provider.StageCreate, Status: 502}, true},
		{live, &provider.Error{Stage: provider.StageToken, Status: 401}, true},
		{live, context.DeadlineExceeded, true},
		{live, &provider.Error{Stage: provider.StageCreate, Status: 429, RetryAfter: time.Minute}, false},
		{live, &provider.Error{Stage: provider.StageCreate, Status: 422, Permanent: true}, false},
		{stopped, errors.New("context canceled"), false},
	}
	for i, c := range cases {
		if got := circuitFailure(c.ctx, c.err); got != c.want {
			t.Errorf("case %d: circuitFailure = %v, want %v", i, got, c.want)
		}
	}
}

func TestNewWriterBreakerDefaults(t *testing.T) {
	h := newHarness()
	w, m := h.writer(t, nil)
	if w.circuits.threshold != DefaultBreakerFailures || w.circuits.cooldown != DefaultBreakerCooldown {
		t.Fatalf("defaults = %d %s", w.circuits.threshold, w.circuits.cooldown)
	}
	if testutil.CollectAndCount(m.breakerState) != 2 {
		t.Fatal("circuit state not exported for every provider")
	}
}

// A host whose search works but whose create fails must still trip: a found-nothing search is not a row's success.
func TestWriterCircuitTripsWhenOnlyCreateFails(t *testing.T) {
	h := newHarness()
	var down atomic.Bool
	down.Store(true)
	h.gh.OnCreate(failWhile(&down))
	w, m := h.writer(t, func(o *Options) { o.BreakerFailures = 3; o.BreakerCooldown = 5 * time.Minute })
	for range 6 {
		r := h.store.add(ghTarget, "t")
		r.Attempts, r.FirstAttemptAt = 1, h.clock.Now()
	}
	state := func() float64 { return testutil.ToFloat64(m.breakerState.WithLabelValues("github")) }
	trips := func() float64 { return testutil.ToFloat64(m.breakerTrips.WithLabelValues("github")) }

	w.RunOnce(context.Background())
	if h.gh.Searches() != 3 || h.gh.Creates() != 3 || state() != circuitOpen || trips() != 1 {
		t.Fatalf("searches %d creates %d state %v trips %v; want the circuit open after 3 failed creates", h.gh.Searches(), h.gh.Creates(), state(), trips())
	}

	h.clock.Advance(5 * time.Minute)
	w.RunOnce(context.Background())
	if h.gh.Searches() != 4 || h.gh.Creates() != 4 {
		t.Fatalf("searches %d creates %d; want one half-open probe", h.gh.Searches(), h.gh.Creates())
	}
	if state() != circuitOpen || trips() != 2 {
		t.Fatalf("probe with search ok and create failing: state %v trips %v, want reopened", state(), trips())
	}
}

// answerQueue makes the fake's creates return errs in order, then succeed.
func answerQueue(errs ...error) func(int) *providertest.Result {
	return func(n int) *providertest.Result {
		if n > len(errs) {
			return nil
		}
		return &providertest.Result{Err: errs[n-1]}
	}
}

var (
	errDown    = &provider.Error{Stage: provider.StageCreate, Status: 502}
	errRefused = &provider.Error{Stage: provider.StageCreate, Status: 422, Permanent: true}
)

// A permanent refusal is the provider answering, so failures either side of it are not consecutive.
func TestWriterCircuitPermanentAnswerBreaksStreak(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(answerQueue(errDown, errDown, errRefused, errDown))
	w, m := h.writer(t, func(o *Options) { o.BreakerFailures = 3 })
	for range 4 {
		h.store.add(ghTarget, "t")
	}
	w.RunOnce(context.Background())
	if h.gh.Creates() != 4 || testutil.ToFloat64(m.breakerTrips.WithLabelValues("github")) != 0 {
		t.Fatalf("creates %d trips %v; want the refusal to reset the streak", h.gh.Creates(), testutil.ToFloat64(m.breakerTrips.WithLabelValues("github")))
	}
}

// A half-open probe answered with a permanent refusal closes the circuit rather than leaving it half-open.
func TestWriterCircuitHalfOpenPermanentAnswerCloses(t *testing.T) {
	h := newHarness()
	h.gh.OnCreate(answerQueue(errRefused, errDown))
	w, m := h.writer(t, func(o *Options) { o.BreakerFailures = 3; o.BreakerCooldown = 5 * time.Minute })
	for range 3 {
		w.circuits.failure("github", h.clock.Now())
	}
	h.clock.Advance(5 * time.Minute)
	for range 2 {
		h.store.add(ghTarget, "t")
	}
	w.RunOnce(context.Background())
	state := testutil.ToFloat64(m.breakerState.WithLabelValues("github"))
	trips := testutil.ToFloat64(m.breakerTrips.WithLabelValues("github"))
	if h.gh.Creates() != 2 || state != circuitClosed || trips != 1 {
		t.Fatalf("creates %d state %v trips %v; want the refused probe to close the circuit", h.gh.Creates(), state, trips)
	}
}

// A half-open probe whose row is past its attempts still searched; the answered search closes the circuit.
func TestWriterCircuitExhaustedSearchCloses(t *testing.T) {
	h := newHarness()
	w, m := h.writer(t, func(o *Options) { o.MaxAttempts = 1; o.BreakerFailures = 3; o.BreakerCooldown = 5 * time.Minute })
	for range 3 {
		w.circuits.failure("github", h.clock.Now())
	}
	h.clock.Advance(5 * time.Minute)
	r := h.store.add(ghTarget, "t")
	r.Attempts, r.FirstAttemptAt = 1, h.clock.Now()
	w.RunOnce(context.Background())
	state := testutil.ToFloat64(m.breakerState.WithLabelValues("github"))
	if h.gh.Searches() != 1 || h.gh.Creates() != 0 || h.store.row(1).state != "failed" {
		t.Fatalf("searches %d creates %d row %+v; want one search and the row failed", h.gh.Searches(), h.gh.Creates(), h.store.row(1))
	}
	if state != circuitClosed {
		t.Fatalf("state %v; want the answered search to close the circuit", state)
	}
}
