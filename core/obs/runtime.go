package obs

import (
	"context"
	"errors"
	"log/slog"
	"os"

	"github.com/xogtatech/artio-keyring/core/obs/health"
	"github.com/xogtatech/artio-keyring/core/obs/logx"
	"github.com/xogtatech/artio-keyring/core/obs/metrics"
	"github.com/xogtatech/artio-keyring/core/obs/trace"
)

// Runtime is the observability a service process carries: its logger, its
// metrics registry, its tracer and its readiness checks, plus the admin
// listener that exposes the last three.
type Runtime struct {
	Log     *slog.Logger
	Metrics *metrics.Registry
	Tracer  *trace.Provider
	Ready   *health.Checker

	adminAddr string
	stopAdmin func(context.Context)
}

// RuntimeConfig configures NewRuntime. Every field but Service may be empty.
type RuntimeConfig struct {
	// Service names the process in logs and traces.
	Service string
	// LogLevel and LogFormat as for logx.ParseLevel and logx.ParseFormat;
	// empty falls back to LOG_LEVEL and LOG_FORMAT, then to info and JSON.
	LogLevel  string
	LogFormat string
	// AdminAddr is where /metrics, /live and /ready are served; empty means
	// no admin listener. Falls back to ADMIN_ADDR.
	AdminAddr string
	// Version is stamped on every log line and trace when set.
	Version string
}

// NewRuntime builds the logger, registry, tracer and checker. Tracing is
// configured from the OTEL_* environment and is silently off without an
// endpoint; that is logged once at startup so an operator who expected
// traces can see why there are none.
func NewRuntime(cfg RuntimeConfig) *Runtime {
	level := cfg.LogLevel
	if level == "" {
		level = os.Getenv("LOG_LEVEL")
	}
	format := cfg.LogFormat
	if format == "" {
		format = os.Getenv("LOG_FORMAT")
	}
	var attrs []slog.Attr
	if cfg.Version != "" {
		attrs = append(attrs, slog.String("version", cfg.Version))
	}
	log := logx.New(os.Stderr, logx.Options{
		Service: cfg.Service,
		Level:   logx.ParseLevel(level),
		Format:  logx.ParseFormat(format),
		Attrs:   attrs,
	})

	var res []trace.Attr
	if cfg.Version != "" {
		res = append(res, trace.Attr{Key: "service.version", Value: cfg.Version})
	}
	tp, err := trace.FromEnv(cfg.Service, trace.WithResource(res...))
	if errors.Is(err, trace.ErrNoEndpoint) {
		log.Debug("tracing is off: no OTEL_EXPORTER_OTLP_ENDPOINT")
	} else if err != nil {
		log.Warn("tracing is off", "error", err)
	}

	admin := cfg.AdminAddr
	if admin == "" {
		admin = os.Getenv("ADMIN_ADDR")
	}
	return &Runtime{
		Log:       log,
		Metrics:   metrics.Default,
		Tracer:    tp,
		Ready:     health.New(),
		adminAddr: admin,
		stopAdmin: func(context.Context) {},
	}
}

// Options returns the middleware options for the API listener.
func (r *Runtime) Options() Options {
	return Options{Metrics: metrics.NewHTTP(r.Metrics), Tracer: r.Tracer, RequestID: true}
}

// ServeAdmin starts the admin listener, if one is configured.
func (r *Runtime) ServeAdmin() error {
	stop, err := ServeAdmin(r.adminAddr, Admin(r.Metrics, r.Ready), r.Log)
	if err != nil {
		return err
	}
	r.stopAdmin = stop
	return nil
}

// Shutdown stops the admin listener and flushes traces. Call it on the way
// out of main so the last spans are not lost.
func (r *Runtime) Shutdown(ctx context.Context) {
	r.stopAdmin(ctx)
	if err := r.Tracer.Shutdown(ctx); err != nil {
		r.Log.Warn("flushing traces", "error", err)
	}
}
