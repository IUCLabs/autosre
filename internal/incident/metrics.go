package incident

import "github.com/prometheus/client_golang/prometheus"

const (
	stageBatch       = "batch"
	stageFingerprint = "fingerprint"
)

// Metrics are the incident processor's Prometheus collectors.
type Metrics struct {
	firing    prometheus.Gauge
	active    *prometheus.GaugeVec
	opened    prometheus.Counter
	reopened  prometheus.Counter
	resolved  prometheus.Counter
	errors    *prometheus.CounterVec
	processed *prometheus.CounterVec
	storm     *stormMetrics
}

// NewMetrics registers the incident collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		firing: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "autosre_incidents_firing",
			Help: "Incidents whose alert is firing, read from the database after each processing pass.",
		}),
		active: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "autosre_incidents_active",
			Help: "Incidents not yet closed, by triage state, read from the database after each processing pass.",
		}, []string{"triage_state"}),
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
			Help: "Incidents whose alert resolved, including closed ones still firing that the next episode resolved.",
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
	reg.MustRegister(m.firing, m.active, m.opened, m.reopened, m.resolved, m.errors, m.processed)
	m.storm = newStormMetrics(reg)
	for _, s := range []string{stageBatch, stageFingerprint} {
		m.errors.WithLabelValues(s)
	}
	for _, s := range activeStates() {
		m.active.WithLabelValues(s)
	}
	for o := Ignored; o <= RefiredWontFixResolved; o++ {
		m.processed.WithLabelValues(o.String())
	}
	return m
}

func (m *Metrics) record(outcomes map[Outcome]int, closedResolved int) {
	m.resolved.Add(float64(closedResolved))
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

func activeStates() []string {
	out := make([]string, 0, len(TriageStates)-1)
	for _, s := range TriageStates {
		if s != TriageClosed {
			out = append(out, s)
		}
	}
	return out
}
