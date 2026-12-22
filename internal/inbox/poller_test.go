package inbox

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// localServer binds 127.0.0.1 explicitly and is closed when the test ends.
func localServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h, ReadHeaderTimeout: time.Second}}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func newTestPoller(t *testing.T, store Store, urls []string, log *slog.Logger) (*Poller, *Metrics) {
	t.Helper()
	m, _ := newMetrics()
	if log == nil {
		log = quietLog()
	}
	p, err := NewPoller(PollerOptions{URLs: urls, Interval: 20 * time.Millisecond, Timeout: time.Second, Store: store, Metrics: m, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return p, m
}

func TestParseGettableAlertsFixture(t *testing.T) {
	alerts, skipped, err := parseGettableAlerts(readFixture(t, "v2_alerts.json"))
	if err != nil || skipped != 0 {
		t.Fatalf("err=%v skipped=%d", err, skipped)
	}
	if len(alerts) != 2 {
		t.Fatalf("got %d alerts", len(alerts))
	}
	a := alerts[0]
	if a.Status != StatusFiring || a.Fingerprint != "3f6c2a1b9e8d7c60" || a.Labels["alertname"] != "CNPGClusterUnhealthy" {
		t.Fatalf("unexpected alert %+v", a)
	}
	if a.EndsAt == nil || a.GeneratorURL == "" || !strings.Contains(string(a.Raw), `"receivers"`) {
		t.Fatalf("fields lost: %+v", a)
	}
	if alerts[1].GeneratorURL != "" || alerts[1].Annotations == nil {
		t.Fatalf("optional fields mishandled: %+v", alerts[1])
	}
}

// The same episode seen by webhook (nanoseconds) and poll (milliseconds) must share a key.
func TestPollAndWebhookAgreeOnKey(t *testing.T) {
	polled, _, err := parseGettableAlerts(readFixture(t, "v2_alerts.json"))
	if err != nil {
		t.Fatal(err)
	}
	var msg webhookMessage
	if err := json.Unmarshal(readFixture(t, "webhook_v4.json"), &msg); err != nil {
		t.Fatal(err)
	}
	hooked, err := parseWebhook(msg)
	if err != nil {
		t.Fatal(err)
	}
	if polled[0].Key() != hooked[0].Key() {
		t.Fatalf("poll key %+v != webhook key %+v", polled[0].Key(), hooked[0].Key())
	}
}

func TestParseGettableAlertsSkipsMalformed(t *testing.T) {
	body := `[{"fingerprint":"zz","startsAt":"2026-12-21T10:00:00Z","labels":{"a":"b"}},42,
		{"fingerprint":"ab","startsAt":"2026-12-21T10:00:00Z","labels":{"a":"b"},"status":{"state":"active"}}]`
	alerts, skipped, err := parseGettableAlerts([]byte(body))
	if err != nil || len(alerts) != 1 || skipped != 2 {
		t.Fatalf("alerts=%d skipped=%d err=%v", len(alerts), skipped, err)
	}
	if _, _, err := parseGettableAlerts([]byte(`{"error":"x"}`)); err == nil {
		t.Fatal("non-array accepted")
	}
}

func TestPollerToleratesFailingTarget(t *testing.T) {
	var gotQuery atomic.Value
	good := localServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/prefix/api/v2/alerts" {
			http.NotFound(w, r)
			return
		}
		gotQuery.Store(r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(readFixture(t, "v2_alerts.json"))
	}))
	bad := localServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	var logs bytes.Buffer
	s := newFakeStore()
	p, m := newTestPoller(t, s, []string{bad.URL, good.URL + "/prefix/"}, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))

	p.PollOnce(context.Background())

	if s.len() != 2 {
		t.Fatalf("stored %d, want 2 from the healthy target", s.len())
	}
	if testutil.ToFloat64(m.pollErrors.WithLabelValues("0")) != 1 || testutil.ToFloat64(m.pollErrors.WithLabelValues("1")) != 0 {
		t.Fatal("poll errors not counted per target")
	}
	if testutil.ToFloat64(m.pollLastSuccess.WithLabelValues("1")) == 0 {
		t.Fatal("last success not recorded")
	}
	q, _ := url.ParseQuery(gotQuery.Load().(string))
	if q.Get("silenced") != "false" || q.Get("inhibited") != "false" {
		t.Fatalf("query = %v, want silenced and inhibited excluded", q)
	}
	host := strings.TrimPrefix(bad.URL, "http://")
	if strings.Contains(logs.String(), host) || !strings.Contains(logs.String(), "alertmanager poll failed") {
		t.Fatalf("want a warning without the target address: %q", logs.String())
	}

	p.PollOnce(context.Background())
	if testutil.ToFloat64(m.duplicate.WithLabelValues("poll")) != 2 {
		t.Fatal("second poll should only find duplicates")
	}
}

func TestPollerTimeoutCountsAsError(t *testing.T) {
	release := make(chan struct{})
	slow := localServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release) })
	m, _ := newMetrics()
	p, err := NewPoller(PollerOptions{URLs: []string{slow.URL}, Interval: time.Second, Timeout: 50 * time.Millisecond, Store: newFakeStore(), Metrics: m, Log: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	p.PollOnce(context.Background())
	if testutil.ToFloat64(m.pollErrors.WithLabelValues("0")) != 1 {
		t.Fatal("timeout not counted")
	}
}

func TestPollerRunStopsOnCancel(t *testing.T) {
	var hits atomic.Int32
	srv := localServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("[]"))
	}))
	p, m := newTestPoller(t, newFakeStore(), []string{srv.URL}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()

	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if hits.Load() < 2 {
		t.Fatal("poller did not repeat on its interval")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if testutil.ToFloat64(m.pollErrors.WithLabelValues("0")) != 0 {
		t.Fatal("cancellation counted as a poll error")
	}
}

func TestPollerRunWithoutTargetsReturns(t *testing.T) {
	p, _ := newTestPoller(t, newFakeStore(), nil, nil)
	done := make(chan struct{})
	go func() { p.Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run with no targets blocked")
	}
}

func TestNewPollerRejectsBadURL(t *testing.T) {
	m, _ := newMetrics()
	if _, err := NewPoller(PollerOptions{URLs: []string{"am:9093"}, Interval: time.Second, Timeout: time.Second, Store: newFakeStore(), Metrics: m}); err == nil {
		t.Fatal("scheme-less URL accepted")
	}
}

func TestAlertsURLReceiver(t *testing.T) {
	got, err := alertsURL("http://am:9093", "autosre|other")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(got)
	if u.Path != "/api/v2/alerts" || u.Query().Get("receiver") != "autosre|other" {
		t.Fatalf("url = %s", got)
	}
}
