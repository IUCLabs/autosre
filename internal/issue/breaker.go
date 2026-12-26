package issue

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

const (
	// DefaultBreakerFailures is how many provider failures in a row open a provider's circuit.
	DefaultBreakerFailures = 5
	// DefaultBreakerCooldown is how long an open circuit sends nothing before one probe.
	DefaultBreakerCooldown = 5 * time.Minute
)

// Circuit states, exported as the autosre_issues_breaker_state gauge value.
const (
	circuitClosed   = 0
	circuitOpen     = 1
	circuitHalfOpen = 2
)

// breaker is one provider's circuit: consecutive failures open it for a cooldown, then a single row is tried as a probe.
type breaker struct {
	state    int
	failures int
	until    time.Time
}

// allow reports whether the provider may be called now, moving an open circuit past its cooldown to half-open.
func (b *breaker) allow(now time.Time) bool {
	if b.state == circuitOpen {
		if now.Before(b.until) {
			return false
		}
		b.state = circuitHalfOpen
	}
	return true
}

// breakers holds every provider's circuit; the writer handles one row at a time, so half-open admits one probe.
type breakers struct {
	mu        sync.Mutex
	threshold int
	cooldown  time.Duration
	byName    map[string]*breaker
	m         *Metrics
}

func newBreakers(threshold int, cooldown time.Duration, names []string, m *Metrics) *breakers {
	bs := &breakers{threshold: threshold, cooldown: cooldown, byName: map[string]*breaker{}, m: m}
	for _, n := range names {
		bs.byName[n] = &breaker{}
		m.breakerState.WithLabelValues(n).Set(circuitClosed)
		m.breakerTrips.WithLabelValues(n)
	}
	return bs
}

func (bs *breakers) get(name string) *breaker {
	b, ok := bs.byName[name]
	if !ok {
		b = &breaker{}
		bs.byName[name] = b
	}
	return b
}

func (bs *breakers) allow(name string, now time.Time) bool {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	b := bs.get(name)
	ok := b.allow(now)
	bs.m.breakerState.WithLabelValues(name).Set(float64(b.state))
	return ok
}

// success closes the circuit; it reports whether it was open or half-open.
func (bs *breakers) success(name string) bool {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	b := bs.get(name)
	b.failures = 0
	if b.state == circuitClosed {
		return false
	}
	b.state = circuitClosed
	bs.m.breakerState.WithLabelValues(name).Set(circuitClosed)
	return true
}

// failure counts one failure and reports whether it opened the circuit; a failed probe reopens it at once.
func (bs *breakers) failure(name string, now time.Time) bool {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	b := bs.get(name)
	b.failures++
	if b.state != circuitHalfOpen && b.failures < bs.threshold {
		return false
	}
	b.state, b.failures, b.until = circuitOpen, 0, now.Add(bs.cooldown)
	bs.m.breakerState.WithLabelValues(name).Set(circuitOpen)
	bs.m.breakerTrips.WithLabelValues(name).Inc()
	return true
}

// circuitFailure reports whether err says the provider is unhealthy: not a rate limit (waited out separately),
// not a permanent refusal of one row (the provider answered), and not our own shutdown.
func circuitFailure(parent context.Context, err error) bool {
	if parent.Err() != nil {
		return false
	}
	var pErr *provider.Error
	if errors.As(err, &pErr) && (pErr.RetryAfter > 0 || pErr.Permanent) {
		return false
	}
	return true
}

// answered reports whether err is the provider refusing one row for good: it answered, so it counts as healthy.
func answered(parent context.Context, err error) bool {
	var pErr *provider.Error
	return parent.Err() == nil && errors.As(err, &pErr) && pErr.Permanent && pErr.RetryAfter == 0
}

// observe feeds one provider call's outcome to its circuit and logs a change; a permanent refusal is a success, so it
// breaks a failure streak and closes a half-open circuit.
func (w *Writer) observe(parent context.Context, name string, err error) {
	if err == nil || answered(parent, err) {
		if w.circuits.success(name) {
			w.o.Log.Info("issue provider circuit closed", "provider", name)
		}
		return
	}
	if !circuitFailure(parent, err) {
		return
	}
	if w.circuits.failure(name, w.o.Now()) {
		w.o.Log.Warn("issue provider circuit open; its rows wait", "provider", name, "cooldown", w.circuits.cooldown.String())
	}
}
