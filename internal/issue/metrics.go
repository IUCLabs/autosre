package issue

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Metrics are the issue writer's Prometheus collectors.
type Metrics struct {
	created   *prometheus.CounterVec
	recovered *prometheus.CounterVec
	failed    *prometheus.CounterVec
	errors    *prometheus.CounterVec
	pending   prometheus.Gauge

	breakerState *prometheus.GaugeVec
	breakerTrips *prometheus.CounterVec
}

// NewMetrics registers the issue collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		created: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issues_created_total",
			Help: "Issues created, by provider.",
		}, []string{"provider"}),
		recovered: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issues_recovered_total",
			Help: "Issues found by their hidden marker after an earlier attempt's outcome was lost, and recorded instead of created again, by provider.",
		}, []string{"provider"}),
		failed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issues_failed_total",
			Help: "Issues given up on after an error resending cannot fix, by provider.",
		}, []string{"provider"}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issues_errors_total",
			Help: "Issue writer failures, by stage (claim, token, search, create, record, provider).",
		}, []string{"stage"}),
		pending: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "autosre_issues_pending",
			Help: "Issue rows still waiting to be written, read from the database after each pass.",
		}),
	}
	m.breakerState = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "autosre_issues_breaker_state",
		Help: "Issue provider circuit on this replica, by provider: 0 closed, 1 open (no calls until the cooldown ends), 2 half-open (one probe).",
	}, []string{"provider"})
	m.breakerTrips = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "autosre_issues_breaker_trips_total",
		Help: "Times an issue provider circuit opened, by provider.",
	}, []string{"provider"})
	reg.MustRegister(m.created, m.recovered, m.failed, m.errors, m.pending, m.breakerState, m.breakerTrips)
	for _, s := range []string{provider.StageClaim, provider.StageToken, provider.StageSearch, provider.StageCreate, provider.StageRecord, provider.StageProvider} {
		m.errors.WithLabelValues(s)
	}
	return m
}
