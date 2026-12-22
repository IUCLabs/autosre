package inbox

import (
	"context"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics are the inbox's Prometheus collectors.
type Metrics struct {
	received        *prometheus.CounterVec
	stored          *prometheus.CounterVec
	duplicate       *prometheus.CounterVec
	storeErrors     *prometheus.CounterVec
	skipped         *prometheus.CounterVec
	rejected        *prometheus.CounterVec
	pollErrors      *prometheus.CounterVec
	pollLastSuccess *prometheus.GaugeVec
	webhookDuration *prometheus.HistogramVec
}

// NewMetrics registers the inbox collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		received: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_inbox_alerts_received_total",
			Help: "Alerts received, by source.",
		}, []string{"source"}),
		stored: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_inbox_alerts_stored_total",
			Help: "Alerts stored as a new inbox row, by source.",
		}, []string{"source"}),
		duplicate: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_inbox_alerts_duplicate_total",
			Help: "Alerts matching an existing inbox row, by source.",
		}, []string{"source"}),
		storeErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_inbox_store_errors_total",
			Help: "Batches that failed to store, by source.",
		}, []string{"source"}),
		skipped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_inbox_alerts_skipped_total",
			Help: "Alerts skipped as malformed or unstorable while the rest of the batch was kept, by source.",
		}, []string{"source"}),
		rejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_inbox_webhook_rejected_total",
			Help: "Webhook requests rejected before storing, by reason.",
		}, []string{"reason"}),
		pollErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_inbox_poll_errors_total",
			Help: "Failed Alertmanager polls, by target index.",
		}, []string{"target"}),
		pollLastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "autosre_inbox_poll_last_success_timestamp_seconds",
			Help: "Unix time of the last successful poll, by target index.",
		}, []string{"target"}),
		webhookDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "autosre_inbox_webhook_duration_seconds",
			Help:    "Webhook handling time, by response code.",
			Buckets: prometheus.DefBuckets,
		}, []string{"code"}),
	}
	reg.MustRegister(m.received, m.stored, m.duplicate, m.storeErrors, m.skipped, m.rejected, m.pollErrors, m.pollLastSuccess, m.webhookDuration)
	for _, s := range []Source{SourceWebhook, SourcePoll} {
		m.received.WithLabelValues(string(s))
		m.stored.WithLabelValues(string(s))
		m.duplicate.WithLabelValues(string(s))
		m.storeErrors.WithLabelValues(string(s))
		m.skipped.WithLabelValues(string(s))
	}
	for _, r := range []string{reasonUnauthorized, reasonTooLarge, reasonInvalid} {
		m.rejected.WithLabelValues(r)
	}
	return m
}

// put stores alerts and records the outcome; received counts even when the store fails.
func (m *Metrics) put(ctx context.Context, store Store, src Source, alerts []Alert) (Result, error) {
	m.received.WithLabelValues(string(src)).Add(float64(len(alerts)))
	res, err := store.Put(ctx, src, alerts)
	if err != nil {
		m.storeErrors.WithLabelValues(string(src)).Inc()
		return Result{}, err
	}
	m.stored.WithLabelValues(string(src)).Add(float64(res.Stored))
	m.duplicate.WithLabelValues(string(src)).Add(float64(res.Duplicate))
	return res, nil
}
