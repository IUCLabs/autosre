package agentjob

import "github.com/prometheus/client_golang/prometheus"

// Error stages of the errors metric.
const (
	StageRuns   = "runs"
	StageList   = "list"
	StageFail   = "fail"
	StageDelete = "delete"
	StageQueue  = "queue"
	StageCreate = "create"
	StageMark   = "mark"
)

// Metrics are the agent job controller's Prometheus collectors.
type Metrics struct {
	open    prometheus.Gauge
	created prometheus.Counter
	deleted prometheus.Counter
	failed  *prometheus.CounterVec
	errors  *prometheus.CounterVec
}

// NewMetrics registers the controller collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		open: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "autosre_agent_open_runs",
			Help: "Open investigation runs of the agent actor whose Job is still working, at the last pass.",
		}),
		created: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_agent_jobs_created_total",
			Help: "Investigation Jobs the controller created; adopting one that already existed is not counted.",
		}),
		deleted: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "autosre_agent_jobs_deleted_total",
			Help: "Investigation Jobs deleted because their run was closed or failed.",
		}),
		failed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_agent_runs_failed_total",
			Help: "Investigation runs autosre failed, by reason (gone, failed, completed, deadline, create).",
		}, []string{"reason"}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_agent_errors_total",
			Help: "Agent job controller failures, by stage (runs, list, fail, delete, queue, create, mark).",
		}, []string{"stage"}),
	}
	reg.MustRegister(m.open, m.created, m.deleted, m.failed, m.errors)
	for _, r := range []string{ReasonGone, ReasonFailed, ReasonCompleted, ReasonDeadline, ReasonCreate} {
		m.failed.WithLabelValues(r)
	}
	for _, s := range []string{StageRuns, StageList, StageFail, StageDelete, StageQueue, StageCreate, StageMark} {
		m.errors.WithLabelValues(s)
	}
	return m
}
