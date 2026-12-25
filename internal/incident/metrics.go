package incident

import "github.com/prometheus/client_golang/prometheus"

const (
	stageBatch       = "batch"
	stageFingerprint = "fingerprint"
)

// Metrics are the incident processor's Prometheus collectors.
type Metrics struct {
	open      prometheus.Gauge
	opened    prometheus.Counter
	reopened  prometheus.Counter
	resolved  prometheus.Counter
	errors    *prometheus.CounterVec
	processed *prometheus.CounterVec
}

// NewMetrics registers the incident collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		open: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "autosre_incidents_open",
			Help: "Incidents whose triage state is not closed, read from the database after each processing pass.",
		}),
		opened: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_incidents_opened_total",
			Help: "Incidents created, including ones whose resolve arrived first.",
		}),
		reopened: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_incidents_reopened_total",
			Help: "Resolved, not closed incidents whose alert fired again; refires on wont_fix incidents are not counted.",
		}),
		resolved: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_incidents_resolved_total",
			Help: "Incidents whose alert resolved.",
		}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_incidents_processing_errors_total",
			Help: "Incident processing failures, by stage (batch: nothing committed; fingerprint: one fingerprint's rows left for the next pass).",
		}, []string{"stage"}),
		processed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_incidents_inbox_rows_processed_total",
			Help: "Inbox rows folded into incidents, by outcome.",
		}, []string{"outcome"}),
	}
	reg.MustRegister(m.open, m.opened, m.reopened, m.resolved, m.errors, m.processed)
	for _, s := range []string{stageBatch, stageFingerprint} {
		m.errors.WithLabelValues(s)
	}
	for o := Ignored; o <= RefiredWontFixResolved; o++ {
		m.processed.WithLabelValues(o.String())
	}
	return m
}

func (m *Metrics) record(outcomes map[Outcome]int) {
	for o, n := range outcomes {
		f := float64(n)
		m.processed.WithLabelValues(o.String()).Add(f)
		switch o {
		case Opened:
			m.opened.Add(f)
		case Reopened:
			m.reopened.Add(f)
		case Resolved:
			m.resolved.Add(f)
		case OpenedResolved:
			m.opened.Add(f)
			m.resolved.Add(f)
		case ReopenedResolved:
			m.reopened.Add(f)
			m.resolved.Add(f)
		case RefiredWontFixResolved:
			m.resolved.Add(f)
		}
	}
}
