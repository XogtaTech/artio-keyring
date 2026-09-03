package obs

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/xogtatech/keyring/core/obs/health"
	"github.com/xogtatech/keyring/core/obs/metrics"
)

// Admin returns the handler for an operations listener: /metrics for
// Prometheus, /live and /ready for an orchestrator.
//
// These live on their own listener rather than the API's because the API
// listener is the one that faces callers, and on a service that fronts card
// data the fewer unauthenticated paths it has the better. A separate port
// can be bound to the pod network and never exposed, which is where a
// scraper and a kubelet both live anyway.
func Admin(reg *metrics.Registry, ready *health.Checker) http.Handler {
	if reg == nil {
		reg = metrics.Default
	}
	if ready == nil {
		ready = health.New()
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", reg.Handler())
	mux.Handle("GET /live", health.Live())
	mux.Handle("GET /ready", ready.Ready())
	return mux
}

// ServeAdmin starts the operations listener in the background and returns a
// function that stops it. An empty addr means no listener, and the returned
// stop is then a no-op, so a caller can wire it unconditionally.
func ServeAdmin(addr string, h http.Handler, log *slog.Logger) (stop func(context.Context), err error) {
	if addr == "" {
		return func(context.Context) {}, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if log != nil {
		srv.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelWarn)
		log.Info("admin listening", "addr", ln.Addr().String(), "paths", "/metrics /live /ready")
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && log != nil {
			log.Error("admin listener stopped", "error", err)
		}
	}()
	return func(ctx context.Context) { _ = srv.Shutdown(ctx) }, nil
}
