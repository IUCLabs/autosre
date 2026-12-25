package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/issue"
)

// slowStore holds each read until released and records the deadline every read saw.
type slowStore struct {
	Store
	entered   chan struct{}
	release   chan struct{}
	deadlines chan time.Duration
	err       error
}

func (s *slowStore) seen(ctx context.Context) error {
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(time.Hour)
	}
	s.deadlines <- time.Until(dl)
	s.entered <- struct{}{}
	<-s.release
	return s.err
}

func (s *slowStore) List(ctx context.Context, _ incident.Filter) ([]incident.View, error) {
	return []incident.View{}, s.seen(ctx)
}

func (s *slowStore) Get(ctx context.Context, r string, also func(context.Context, pgx.Tx) error) (incident.Detail, error) {
	if err := s.seen(ctx); err != nil {
		return incident.Detail{}, err
	}
	return incident.Detail{View: incident.View{Ref: r}}, also(ctx, nil)
}

type deadlineIssues struct{ deadlines chan time.Duration }

func (d deadlineIssues) ListIn(ctx context.Context, _ pgx.Tx, _ issue.ListFilter) ([]issue.Summary, error) {
	dl, _ := ctx.Deadline()
	d.deadlines <- time.Until(dl)
	return []issue.Summary{}, nil
}

func newSlowHandler(t *testing.T, s *slowStore, gate *dbread.Gate) (http.Handler, chan time.Duration) {
	t.Helper()
	tokens, err := auth.NewTokens(map[string]auth.Actor{llmTok: {Name: "investigator", Class: auth.ClassLLM}})
	if err != nil {
		t.Fatal(err)
	}
	issueDeadlines := make(chan time.Duration, 4)
	h, err := NewHandler(Options{Tokens: tokens, Store: s, Issues: deadlineIssues{issueDeadlines}, Reads: gate, Metrics: NewMetrics(prometheus.NewRegistry()),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux.Handle)
	return mux, issueDeadlines
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+llmTok)
	h.ServeHTTP(rec, req)
	return rec
}

// Reads past the gate's slots wait, then fail fast with 503 and Retry-After instead of taking another pool connection;
// every read the store sees carries the gate's deadline, and the detail's issue read runs under the same one.
func TestReadsAreBoundedAndCapped(t *testing.T) {
	s := &slowStore{entered: make(chan struct{}, 4), release: make(chan struct{}), deadlines: make(chan time.Duration, 4)}
	h, issueDeadlines := newSlowHandler(t, s, dbread.NewGate(1, 100*time.Millisecond))
	first := make(chan *httptest.ResponseRecorder)
	go func() { first <- get(h, "/api/v1/incidents/"+ref) }()
	<-s.entered
	if d := <-s.deadlines; d <= 0 || d > 100*time.Millisecond {
		t.Fatalf("detail read deadline = %v", d)
	}
	for _, p := range []string{ListPath + "?q=disk", "/api/v1/incidents/" + otherRef} {
		rec := get(h, p)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("%s past the cap: %d %s", p, rec.Code, rec.Body)
		}
	}
	if len(s.entered) != 0 {
		t.Fatal("a read past the cap reached the store")
	}
	close(s.release)
	if rec := <-first; rec.Code != http.StatusOK {
		t.Fatalf("first read: %d %s", rec.Code, rec.Body)
	}
	if d := <-issueDeadlines; d > 100*time.Millisecond {
		t.Fatalf("detail issues read deadline = %v", d)
	}
	if rec := get(h, ListPath); rec.Code != http.StatusOK {
		t.Fatalf("a freed slot was not reused: %d", rec.Code)
	}
	if d := <-s.deadlines; d <= 0 || d > 100*time.Millisecond {
		t.Fatalf("list read deadline = %v", d)
	}
}

// A read the server or the deadline cut short is a 503 the caller may retry, not a store failure.
func TestReadTimeoutIs503(t *testing.T) {
	release := make(chan struct{})
	close(release)
	s := &slowStore{entered: make(chan struct{}, 4), release: release, deadlines: make(chan time.Duration, 4), err: context.DeadlineExceeded}
	h, _ := newSlowHandler(t, s, nil)
	for _, p := range []string{ListPath, "/api/v1/incidents/" + ref} {
		rec := get(h, p)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body)
		}
	}
}
