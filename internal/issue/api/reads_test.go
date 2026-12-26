package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/issue"
)

// slowList holds each list until released and records the deadline it saw.
type slowList struct {
	Store
	entered  chan time.Duration
	release  chan struct{}
	err      error
	deadline bool
}

func (s *slowList) List(ctx context.Context, _ issue.ListFilter) ([]issue.Summary, error) {
	dl, ok := ctx.Deadline()
	s.deadline = ok
	s.entered <- time.Until(dl)
	<-s.release
	return []issue.Summary{}, s.err
}

func newSlowList(t *testing.T, s *slowList, gate *dbread.Gate) http.Handler {
	t.Helper()
	h, err := NewHandler(Options{Tokens: testTokens(t), Targets: &issue.Targets{}, Store: s, Reads: gate, Metrics: NewMetrics(prometheus.NewRegistry()),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux.Handle)
	return mux
}

func listReq(h http.Handler) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, CreatePath, nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	h.ServeHTTP(rec, req)
	return rec
}

// A list past the read cap waits, then returns 503 with Retry-After without reaching the store; the one inside has a deadline.
func TestListIsBoundedAndCapped(t *testing.T) {
	s := &slowList{entered: make(chan time.Duration, 2), release: make(chan struct{})}
	h := newSlowList(t, s, dbread.NewGate(1, 100*time.Millisecond))
	first := make(chan *httptest.ResponseRecorder)
	go func() { first <- listReq(h) }()
	if d := <-s.entered; !s.deadline || d <= 0 || d > 100*time.Millisecond {
		t.Fatalf("list deadline = %v %v", d, s.deadline)
	}
	rec := listReq(h)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || len(s.entered) != 0 {
		t.Fatalf("list past the cap: %d %s", rec.Code, rec.Body)
	}
	close(s.release)
	if rec := <-first; rec.Code != http.StatusOK {
		t.Fatalf("first list: %d %s", rec.Code, rec.Body)
	}
}

func TestListTimeoutIs503(t *testing.T) {
	s := &slowList{entered: make(chan time.Duration, 1), release: make(chan struct{}), err: context.DeadlineExceeded}
	close(s.release)
	rec := listReq(newSlowList(t, s, nil))
	var e errorBody
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || e.Error == "store failed" {
		t.Fatalf("timeout: %d %s", rec.Code, rec.Body)
	}
}
