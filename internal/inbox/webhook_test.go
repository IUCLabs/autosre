package inbox

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

const testToken = "0123456789abcdef-test"

func newTestWebhook(t *testing.T, store Store, maxBody int64, log *slog.Logger) (*Webhook, *Metrics) {
	t.Helper()
	m, _ := newMetrics()
	if log == nil {
		log = quietLog()
	}
	h, err := NewWebhook(WebhookOptions{Token: testToken, MaxBodyBytes: maxBody, Store: store, Metrics: m, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return h, m
}

func post(h http.Handler, auth string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, WebhookPath, bytes.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestWebhookAuth(t *testing.T) {
	body := readFixture(t, "webhook_v4.json")
	cases := map[string]string{
		"missing":      "",
		"wrong token":  "Bearer not-the-token-at-all",
		"prefix only":  "Bearer " + testToken[:8],
		"basic scheme": "Basic " + testToken,
		"empty bearer": "Bearer ",
	}
	for name, auth := range cases {
		t.Run(name, func(t *testing.T) {
			s := newFakeStore()
			h, m := newTestWebhook(t, s, 1<<20, nil)
			rec := post(h, auth, body)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("code = %d, want 401", rec.Code)
			}
			if rec.Header().Get("WWW-Authenticate") == "" {
				t.Fatal("401 without WWW-Authenticate")
			}
			if s.puts != 0 {
				t.Fatal("unauthorised request reached the store")
			}
			if testutil.ToFloat64(m.rejected.WithLabelValues(reasonUnauthorized)) != 1 {
				t.Fatal("rejection not counted")
			}
		})
	}
}

func TestWebhookStoresValidPayload(t *testing.T) {
	s := newFakeStore()
	h, m := newTestWebhook(t, s, 1<<20, nil)
	rec := post(h, "Bearer "+testToken, readFixture(t, "webhook_v4.json"))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d body=%q", rec.Code, rec.Body.String())
	}
	if s.len() != 2 {
		t.Fatalf("stored %d alerts, want 2", s.len())
	}
	start := time.Date(2026, 12, 21, 10, 15, 30, 123000000, time.UTC)
	k := Key{Fingerprint: "3f6c2a1b9e8d7c60", Status: StatusFiring, StartsAt: start}
	if s.srcs[k] != SourceWebhook {
		t.Fatalf("firing alert not stored under %+v: %v", k, s.rows)
	}
	if _, ok := s.rows[Key{Fingerprint: "a1b2c3d4e5f60718", Status: StatusResolved, StartsAt: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}]; !ok {
		t.Fatal("resolved alert missing")
	}

	if rec := post(h, "Bearer "+testToken, readFixture(t, "webhook_v4.json")); rec.Code != http.StatusOK {
		t.Fatalf("repeat code = %d", rec.Code)
	}
	if s.len() != 2 || testutil.ToFloat64(m.duplicate.WithLabelValues("webhook")) != 2 {
		t.Fatal("repeat notification created rows instead of duplicates")
	}
	if testutil.ToFloat64(m.received.WithLabelValues("webhook")) != 4 {
		t.Fatal("received not counted")
	}
	if testutil.CollectAndCount(m.webhookDuration) != 1 {
		t.Fatal("duration not observed")
	}
}

func TestWebhookKeepsRawAndNormalisesFields(t *testing.T) {
	var got []Alert
	store := storeFunc(func(alerts []Alert) error { got = alerts; return nil })
	h, _ := newTestWebhook(t, store, 1<<20, nil)
	if rec := post(h, "Bearer "+testToken, readFixture(t, "webhook_v4.json")); rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	if got[0].EndsAt != nil {
		t.Fatalf("zero endsAt should be nil, got %v", got[0].EndsAt)
	}
	if got[1].EndsAt == nil || !got[1].EndsAt.Equal(time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("resolved endsAt = %v", got[1].EndsAt)
	}
	if got[1].Annotations == nil || got[0].Annotations["summary"] == "" {
		t.Fatal("annotations not carried")
	}
	if !strings.Contains(string(got[0].Raw), `"generatorURL"`) {
		t.Fatalf("raw alert not kept: %s", got[0].Raw)
	}
}

type storeFunc func([]Alert) error

func (f storeFunc) Put(_ context.Context, _ Source, alerts []Alert) (Result, error) {
	return Result{Stored: len(alerts)}, f(alerts)
}

func TestWebhookRejectsBadBodies(t *testing.T) {
	valid := string(readFixture(t, "webhook_v4.json"))
	cases := map[string]struct {
		body string
		max  int64
		want int
	}{
		"oversized":         {body: valid, max: 1024, want: http.StatusRequestEntityTooLarge},
		"not json":          {body: "hello", want: http.StatusBadRequest},
		"array":             {body: "[]", want: http.StatusBadRequest},
		"trailing data":     {body: valid + "{}", want: http.StatusBadRequest},
		"wrong version":     {body: strings.Replace(valid, `"version": "4"`, `"version": "3"`, 1), want: http.StatusBadRequest},
		"bad group status":  {body: strings.Replace(valid, `"status": "firing",`+"\n  \"alerts\"", `"status": "pending",`+"\n  \"alerts\"", 1), want: http.StatusBadRequest},
		"no alerts":         {body: `{"version":"4","status":"firing","alerts":[]}`, want: http.StatusBadRequest},
		"bad fingerprint":   {body: strings.Replace(valid, "3f6c2a1b9e8d7c60", "NOT-HEX", 1), want: http.StatusBadRequest},
		"empty fingerprint": {body: strings.Replace(valid, `"3f6c2a1b9e8d7c60"`, `""`, 1), want: http.StatusBadRequest},
		"bad alert status":  {body: strings.Replace(valid, `"status": "resolved"`, `"status": "gone"`, 1), want: http.StatusBadRequest},
		"zero startsAt":     {body: strings.Replace(valid, "2026-12-21T09:00:00Z", "0001-01-01T00:00:00Z", 1), want: http.StatusBadRequest},
		"no labels":         {body: `{"version":"4","status":"firing","alerts":[{"status":"firing","labels":{},"startsAt":"2026-12-21T09:00:00Z","fingerprint":"ab"}]}`, want: http.StatusBadRequest},
		"alert not object":  {body: `{"version":"4","status":"firing","alerts":[42]}`, want: http.StatusBadRequest},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.max == 0 {
				tc.max = 1 << 20
			}
			s := newFakeStore()
			h, m := newTestWebhook(t, s, tc.max, nil)
			rec := post(h, "Bearer "+testToken, []byte(tc.body))
			if rec.Code != tc.want {
				t.Fatalf("code = %d, want %d (%s)", rec.Code, tc.want, rec.Body.String())
			}
			if s.puts != 0 {
				t.Fatal("rejected body reached the store")
			}
			reason := reasonInvalid
			if tc.want == http.StatusRequestEntityTooLarge {
				reason = reasonTooLarge
			}
			if testutil.ToFloat64(m.rejected.WithLabelValues(reason)) != 1 {
				t.Fatalf("rejection %q not counted", reason)
			}
		})
	}
}

func TestWebhookSkipsUnstorableAlerts(t *testing.T) {
	valid := string(readFixture(t, "webhook_v4.json"))
	body := strings.Replace(valid, `"namespace": "media"`, `"namespace": "me\u0000dia"`, 1)
	s := newFakeStore()
	var logs bytes.Buffer
	h, m := newTestWebhook(t, s, 1<<20, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if rec := post(h, "Bearer "+testToken, []byte(body)); rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200 so the valid alert is kept", rec.Code)
	}
	if s.len() != 1 || testutil.ToFloat64(m.skipped.WithLabelValues("webhook")) != 1 {
		t.Fatalf("stored %d, skipped %v; want 1 and 1", s.len(), testutil.ToFloat64(m.skipped.WithLabelValues("webhook")))
	}
	if !strings.Contains(logs.String(), "skipped unstorable alerts") || strings.Contains(logs.String(), "media") {
		t.Fatalf("unexpected logs: %q", logs.String())
	}

	only := `{"version":"4","status":"firing","alerts":[{"status":"firing","labels":{"a":"\u0000"},"startsAt":"2026-12-21T09:00:00Z","fingerprint":"ab"}]}`
	s2 := newFakeStore()
	h2, _ := newTestWebhook(t, s2, 1<<20, nil)
	if rec := post(h2, "Bearer "+testToken, []byte(only)); rec.Code != http.StatusOK || s2.puts != 0 {
		t.Fatalf("all-unstorable batch: code=%d puts=%d, want 200 without a store call", rec.Code, s2.puts)
	}
}

func TestWebhookStoreFailureIs5xx(t *testing.T) {
	s := newFakeStore()
	s.err = errors.New("failed to connect to host=db.internal user=autosre")
	var logs bytes.Buffer
	h, m := newTestWebhook(t, s, 1<<20, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	rec := post(h, "Bearer "+testToken, readFixture(t, "webhook_v4.json"))
	if rec.Code/100 != 5 {
		t.Fatalf("code = %d, want 5xx so Alertmanager retries", rec.Code)
	}
	if testutil.ToFloat64(m.storeErrors.WithLabelValues("webhook")) != 1 {
		t.Fatal("store error not counted")
	}
	if strings.Contains(logs.String(), "db.internal") {
		t.Fatalf("database error logged above debug: %q", logs.String())
	}
}

func TestWebhookNeverLogsTokenOrLabels(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h, _ := newTestWebhook(t, newFakeStore(), 1<<20, log)
	post(h, "Bearer wrong-"+testToken, nil)
	post(h, "Bearer "+testToken, readFixture(t, "webhook_v4.json"))
	post(h, "Bearer "+testToken, []byte(strings.Replace(string(readFixture(t, "webhook_v4.json")), "3f6c2a1b9e8d7c60", "litellm", 1)))
	for _, secret := range []string{testToken, "litellm", "CNPGClusterUnhealthy"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("logs contain %q: %s", secret, logs.String())
		}
	}
}

func TestNewWebhookRequiresToken(t *testing.T) {
	m, _ := newMetrics()
	if _, err := NewWebhook(WebhookOptions{Store: newFakeStore(), Metrics: m}); err == nil {
		t.Fatal("empty token accepted")
	}
}
