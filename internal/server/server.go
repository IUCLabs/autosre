// Package server is autosre's HTTP surface: probes, Prometheus metrics and
// endpoints other packages mount.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// readyTimeout bounds each readiness check so a hung database cannot stall
// the kubelet probe past its own timeout.
const readyTimeout = 2 * time.Second

// Pinger reports whether a dependency is reachable; *pgxpool.Pool satisfies it.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Options configures a Server.
type Options struct {
	Log             *slog.Logger
	Version         string
	DB              Pinger
	ShutdownDelay   time.Duration
	ShutdownTimeout time.Duration
}

// Server serves the probes and metrics endpoints.
type Server struct {
	log             *slog.Logger
	db              Pinger
	registry        *prometheus.Registry
	shutdownDelay   time.Duration
	shutdownTimeout time.Duration
	draining        atomic.Bool
	routes          []route
}

type route struct {
	pattern string
	handler http.Handler
}

// New builds a Server with its own metrics registry.
func New(opts Options) *Server {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	buildInfo := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "autosre_build_info",
		Help: "Build information; always 1.",
	}, []string{"version"})
	buildInfo.WithLabelValues(opts.Version).Set(1)
	reg.MustRegister(buildInfo)

	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		log:             log,
		db:              opts.DB,
		registry:        reg,
		shutdownDelay:   opts.ShutdownDelay,
		shutdownTimeout: opts.ShutdownTimeout,
	}
}

// Registry is where later packages register their collectors.
func (s *Server) Registry() *prometheus.Registry { return s.registry }

// Handle adds an endpoint; call it before Serve or Handler.
func (s *Server) Handle(pattern string, h http.Handler) {
	s.routes = append(s.routes, route{pattern: pattern, handler: h})
}

// Handler routes the server's endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, r := range s.routes {
		mux.Handle(r.pattern, r.handler)
	}
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.registry, promhttp.HandlerOpts{Registry: s.registry}))
	return mux
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeText(w, http.StatusOK, "ok")
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if s.draining.Load() {
		writeText(w, http.StatusServiceUnavailable, "shutting down")
		return
	}
	if s.db != nil {
		ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
		defer cancel()
		if err := s.db.Ping(ctx); err != nil {
			s.log.Warn("readiness: database unreachable")
			s.log.Debug("readiness: database ping failed", "err", err)
			writeText(w, http.StatusServiceUnavailable, "database unreachable")
			return
		}
	}
	writeText(w, http.StatusOK, "ok")
}

func writeText(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = fmt.Fprintln(w, body)
}

// Serve serves on ln until ctx is cancelled, then fails readiness while still
// serving for the shutdown delay, then drains within the shutdown timeout.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	s.log.Info("http server listening", "addr", ln.Addr().String())

	select {
	case err := <-errc:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
	}

	s.draining.Store(true)
	s.log.Info("shutting down", "delay", s.shutdownDelay, "timeout", s.shutdownTimeout)
	if s.shutdownDelay > 0 {
		select {
		case err := <-errc:
			return fmt.Errorf("http server: %w", err)
		case <-time.After(s.shutdownDelay):
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server: %w", err)
	}
	return nil
}
