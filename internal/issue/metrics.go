package issue

import "github.com/prometheus/client_golang/prometheus"

// SkipOpenedResolved marks an incident recorded from a resolve alone, which never fired while autosre watched.
const SkipOpenedResolved = "opened_resolved"

// Metrics are the issue writer's Prometheus collectors.
type Metrics struct {
	created        prometheus.Counter
	recovered      prometheus.Counter
	errors         *prometheus.CounterVec
	skipped        *prometheus.CounterVec
	fallback       *prometheus.CounterVec
	summaryDropped prometheus.Counter
	pending        prometheus.Gauge
}

// NewMetrics registers the issue collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		created: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_issues_created_total",
			Help: "GitHub issues created for incidents.",
		}),
		recovered: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_issues_recovered_total",
			Help: "Issues found by their hidden marker after an earlier attempt's outcome was lost, and recorded instead of created again.",
		}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issues_errors_total",
			Help: "Issue writer failures, by stage (claim, token, search, create, record).",
		}, []string{"stage"}),
		skipped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issues_skipped_total",
			Help: "Incidents deliberately given no issue, by reason.",
		}, []string{"reason"}),
		fallback: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issues_repo_fallback_total",
			Help: "Issues routed to the default repo, by why the rule annotation was not used (missing, invalid, not_allowed).",
		}, []string{"reason"}),
		summaryDropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_issues_summary_dropped_total",
			Help: "Public summaries left out of an issue because they could carry a label value, hostname, address or link.",
		}),
		pending: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "autosre_issues_pending",
			Help: "Issue rows still waiting to be written, read from the database after each pass.",
		}),
	}
	reg.MustRegister(m.created, m.recovered, m.errors, m.skipped, m.fallback, m.summaryDropped, m.pending)
	for _, s := range []string{StageClaim, StageToken, StageSearch, StageCreate, StageRecord} {
		m.errors.WithLabelValues(s)
	}
	m.skipped.WithLabelValues(SkipOpenedResolved)
	for _, r := range []string{FallbackMissing, FallbackInvalid, FallbackNotAllowed} {
		m.fallback.WithLabelValues(r)
	}
	return m
}
