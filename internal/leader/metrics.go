package leader

import "github.com/prometheus/client_golang/prometheus"

// Metrics are the elector's Prometheus collectors.
type Metrics struct {
	leader   prometheus.Gauge
	acquired prometheus.Counter
	lost     prometheus.Counter
}

// NewMetrics registers the leader collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		leader: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "autosre_leader",
			Help: "1 while this replica runs the leader-only tasks (always 1 with leader election disabled).",
		}),
		acquired: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_leader_acquired_total",
			Help: "Times this replica became leader and started the leader-only tasks.",
		}),
		lost: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_leader_lost_total",
			Help: "Times this replica stopped leading while still running, such as a failed Lease renewal.",
		}),
	}
	reg.MustRegister(m.leader, m.acquired, m.lost)
	return m
}
