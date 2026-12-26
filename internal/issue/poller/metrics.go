package poller

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Error stages of the poller's errors metric.
const (
	StagePoll   = provider.StagePoll
	StageRecord = provider.StageRecord
	StageFix    = "fix"
	StageClose  = "close"
)

// Metrics are the issue poller's Prometheus collectors.
type Metrics struct {
	polls       *prometheus.CounterVec
	closes      *prometheus.CounterVec
	reopens     *prometheus.CounterVec
	ignored     *prometheus.CounterVec
	errors      *prometheus.CounterVec
	transitions *prometheus.CounterVec
}

// NewMetrics registers the poller collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		polls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issue_poller_polls_total",
			Help: "Issue status reads sent to a provider, by provider.",
		}, []string{"provider"}),
		closes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issue_poller_closes_total",
			Help: "Issue closes recorded, by provider.",
		}, []string{"provider"}),
		reopens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issue_poller_reopens_total",
			Help: "Recorded issue closes cleared because the issue was reopened, by provider.",
		}, []string{"provider"}),
		ignored: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issue_poller_ignored_total",
			Help: "Issue closes ignored because autosre's own App made them, by provider.",
		}, []string{"provider"}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issue_poller_errors_total",
			Help: "Issue poller failures, by stage (poll, record, fix, close).",
		}, []string{"stage"}),
		transitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_issue_poller_transitions_total",
			Help: "Incident triage moves the issue poller made, by target state.",
		}, []string{"to"}),
	}
	reg.MustRegister(m.polls, m.closes, m.reopens, m.ignored, m.errors, m.transitions)
	for _, s := range []string{StagePoll, StageRecord, StageFix, StageClose} {
		m.errors.WithLabelValues(s)
	}
	for _, s := range []string{incident.TriageFixed, incident.TriageClosed} {
		m.transitions.WithLabelValues(s)
	}
	return m
}
