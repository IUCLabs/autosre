package inbox

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// WebhookPath is where Alertmanager's webhook_config url must point.
const WebhookPath = "/api/v1/alertmanager"

// webhookVersion is the payload version Alertmanager v0.31.0 sends (notify/webhook Message.Version).
const webhookVersion = "4"

// webhookReadTimeout stops a slow client holding a handler while trickling the body.
const webhookReadTimeout = 30 * time.Second

const (
	reasonUnauthorized = "unauthorized"
	reasonTooLarge     = "too_large"
	reasonInvalid      = "invalid"
)

// WebhookOptions configures the webhook handler.
type WebhookOptions struct {
	Token        string
	MaxBodyBytes int64
	Store        Store
	Metrics      *Metrics
	Log          *slog.Logger
}

// Webhook receives Alertmanager webhook notifications.
type Webhook struct {
	tokenSum [sha256.Size]byte
	maxBody  int64
	store    Store
	metrics  *Metrics
	log      *slog.Logger
}

// NewWebhook builds the handler; opts.Token must be non-empty.
func NewWebhook(opts WebhookOptions) (*Webhook, error) {
	if opts.Token == "" {
		return nil, errors.New("webhook token is empty")
	}
	if opts.Store == nil || opts.Metrics == nil {
		return nil, errors.New("webhook needs a store and metrics")
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	return &Webhook{
		tokenSum: sha256.Sum256([]byte(opts.Token)),
		maxBody:  opts.MaxBodyBytes,
		store:    opts.Store,
		metrics:  opts.Metrics,
		log:      log,
	}, nil
}

// webhookMessage is notify/webhook.Message embedding template.Data at v0.31.0.
type webhookMessage struct {
	Version         string            `json:"version"`
	GroupKey        string            `json:"groupKey"`
	TruncatedAlerts uint64            `json:"truncatedAlerts"`
	Status          string            `json:"status"`
	Receiver        string            `json:"receiver"`
	Alerts          []json.RawMessage `json:"alerts"`
}

func (h *Webhook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	code := h.serve(w, r)
	h.metrics.webhookDuration.WithLabelValues(strconv.Itoa(code)).Observe(time.Since(start).Seconds())
}

func (h *Webhook) serve(w http.ResponseWriter, r *http.Request) int {
	if !h.authorized(r) {
		h.metrics.rejected.WithLabelValues(reasonUnauthorized).Inc()
		w.Header().Set("WWW-Authenticate", `Bearer realm="autosre"`)
		return reply(w, http.StatusUnauthorized, "unauthorized")
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(webhookReadTimeout))

	var msg webhookMessage
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, h.maxBody))
	if err := dec.Decode(&msg); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			h.metrics.rejected.WithLabelValues(reasonTooLarge).Inc()
			return reply(w, http.StatusRequestEntityTooLarge, "body too large")
		}
		return h.invalid(w, "body is not a JSON object")
	}
	if dec.More() {
		return h.invalid(w, "trailing data after JSON object")
	}
	alerts, skipped, err := parseWebhook(msg)
	if err != nil {
		return h.invalid(w, err.Error())
	}
	if msg.TruncatedAlerts > 0 {
		h.log.Warn("webhook payload truncated by alertmanager; poll will backfill", "truncated", msg.TruncatedAlerts)
	}
	if skipped > 0 {
		h.metrics.skipped.WithLabelValues(string(SourceWebhook)).Add(float64(skipped))
		h.log.Warn("webhook skipped unstorable alerts", "skipped", skipped)
	}
	if len(alerts) == 0 {
		return reply(w, http.StatusOK, "ok")
	}

	res, err := h.metrics.put(r.Context(), h.store, SourceWebhook, alerts)
	if err != nil {
		h.log.Warn("inbox store failed", "source", SourceWebhook, "alerts", len(alerts))
		h.log.Debug("inbox store error", "err", err)
		return reply(w, http.StatusServiceUnavailable, "store failed")
	}
	h.log.Debug("webhook stored", "alerts", len(alerts), "stored", res.Stored, "duplicate", res.Duplicate)
	return reply(w, http.StatusOK, "ok")
}

func (h *Webhook) authorized(r *http.Request) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || got == "" {
		return false
	}
	sum := sha256.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(sum[:], h.tokenSum[:]) == 1
}

func (h *Webhook) invalid(w http.ResponseWriter, why string) int {
	h.metrics.rejected.WithLabelValues(reasonInvalid).Inc()
	h.log.Info("webhook rejected", "reason", why)
	return reply(w, http.StatusBadRequest, why)
}

// parseWebhook rejects the batch on a malformed alert but skips unstorable ones, since a 4xx would also drop resolves the poll cannot recover.
func parseWebhook(msg webhookMessage) ([]Alert, int, error) {
	if msg.Version != webhookVersion {
		return nil, 0, fmt.Errorf("version must be %q", webhookVersion)
	}
	if msg.Status != StatusFiring && msg.Status != StatusResolved {
		return nil, 0, errors.New("status must be firing or resolved")
	}
	if len(msg.Alerts) == 0 {
		return nil, 0, errors.New("alerts are empty")
	}
	out := make([]Alert, 0, len(msg.Alerts))
	skipped := 0
	for i, raw := range msg.Alerts {
		var aj alertJSON
		if err := json.Unmarshal(raw, &aj); err != nil {
			return nil, 0, fmt.Errorf("alerts[%d] is not a valid alert", i)
		}
		var status string
		if err := json.Unmarshal(aj.Status, &status); err != nil {
			return nil, 0, fmt.Errorf("alerts[%d]: status must be a string", i)
		}
		a, err := aj.toAlert(status, raw)
		if errors.Is(err, errUnstorable) {
			skipped++
			continue
		}
		if err != nil {
			return nil, 0, fmt.Errorf("alerts[%d]: %w", i, err)
		}
		out = append(out, a)
	}
	return out, skipped, nil
}

func reply(w http.ResponseWriter, code int, body string) int {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = fmt.Fprintln(w, body)
	return code
}
