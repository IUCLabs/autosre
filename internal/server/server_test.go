package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeDB struct{ err error }

func (f fakeDB) Ping(context.Context) error { return f.err }

func newTestServer(db Pinger) *Server {
	return New(Options{
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		Version:         "v1.2.3",
		DB:              db,
		ShutdownTimeout: 5 * time.Second,
	})
}

func get(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestHealthzIgnoresDatabase(t *testing.T) {
	rec := get(t, newTestServer(fakeDB{err: errors.New("down")}).Handler(), http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d, want 200: liveness must not restart pods for a database outage", rec.Code)
	}
}

func TestReadyz(t *testing.T) {
	cases := map[string]struct {
		db   Pinger
		want int
	}{
		"db up":   {db: fakeDB{}, want: http.StatusOK},
		"db down": {db: fakeDB{err: errors.New("refused")}, want: http.StatusServiceUnavailable},
		"no db":   {db: nil, want: http.StatusOK},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := get(t, newTestServer(tc.db).Handler(), http.MethodGet, "/readyz")
			if rec.Code != tc.want {
				t.Fatalf("readyz = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestReadyzKeepsDatabaseErrorAtDebug(t *testing.T) {
	var buf bytes.Buffer
	s := New(Options{
		Log: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})),
		DB:  fakeDB{err: errors.New("failed to connect to host=db.internal user=autosre")},
	})
	get(t, s.Handler(), http.MethodGet, "/readyz")
	if !strings.Contains(buf.String(), "database unreachable") {
		t.Fatalf("missing readiness warning: %q", buf.String())
	}
	if strings.Contains(buf.String(), "db.internal") {
		t.Fatalf("database error logged above debug: %q", buf.String())
	}
}

func TestReadyzFailsWhileDraining(t *testing.T) {
	s := newTestServer(fakeDB{})
	s.draining.Store(true)
	if rec := get(t, s.Handler(), http.MethodGet, "/readyz"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz while draining = %d, want 503", rec.Code)
	}
}

func TestMetricsExposeBuildInfo(t *testing.T) {
	rec := get(t, newTestServer(nil).Handler(), http.MethodGet, "/metrics")
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`autosre_build_info{version="v1.2.3"} 1`, "go_goroutines"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestRoutesRejectWrongMethodAndPath(t *testing.T) {
	h := newTestServer(nil).Handler()
	if rec := get(t, h, http.MethodPost, "/healthz"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d, want 405", rec.Code)
	}
	if rec := get(t, h, http.MethodGet, "/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("GET /nope = %d, want 404", rec.Code)
	}
}

func TestServeFailsReadinessDuringDelayThenShutsDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		DB:              fakeDB{},
		ShutdownDelay:   time.Second,
		ShutdownTimeout: 5 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	// Kubelet probes open a new connection each time.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}
	base := "http://" + ln.Addr().String()
	status := func(path string) (int, error) {
		resp, err := client.Get(base + path)
		if err != nil {
			return 0, err
		}
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}

	if code, err := status("/readyz"); err != nil || code != http.StatusOK {
		cancel()
		t.Fatalf("live readyz = %d, %v; want 200", code, err)
	}

	cancel()
	var code int
	for deadline := time.Now().Add(500 * time.Millisecond); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if code, err = status("/readyz"); err != nil {
			t.Fatalf("readyz during shutdown delay: %v; listener must keep serving", err)
		}
		if code == http.StatusServiceUnavailable {
			break
		}
	}
	if code != http.StatusServiceUnavailable {
		t.Fatalf("readyz during shutdown delay = %d, want 503", code)
	}
	if code, err := status("/healthz"); err != nil || code != http.StatusOK {
		t.Errorf("healthz during shutdown delay = %d, %v; want 200", code, err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil on graceful shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the shutdown delay")
	}
	if _, err := status("/healthz"); err == nil {
		t.Error("listener still accepting after shutdown")
	}
}

func TestServeWithoutDelayShutsDownPromptly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer(fakeDB{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve with zero delay did not return promptly")
	}
	if !s.draining.Load() {
		t.Error("server did not mark itself draining")
	}
}

func TestServeReportsListenerFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	err = newTestServer(nil).Serve(context.Background(), ln)
	if err == nil {
		t.Fatal("Serve on a closed listener returned nil")
	}
}

func TestHandleMountsRoute(t *testing.T) {
	s := newTestServer(fakeDB{})
	s.Handle("POST /api/v1/thing", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	h := s.Handler()
	if rec := get(t, h, http.MethodPost, "/api/v1/thing"); rec.Code != http.StatusAccepted {
		t.Fatalf("mounted route = %d, want 202", rec.Code)
	}
	if rec := get(t, h, http.MethodGet, "/api/v1/thing"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method = %d, want 405", rec.Code)
	}
	if rec := get(t, h, http.MethodGet, "/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("built-in route lost: %d", rec.Code)
	}
}
