// Package logx builds the structured logger every service uses.
//
// Lines are JSON so a collector can index them without a parser per service,
// and every line carries the request id and trace id from its context, which
// is what makes "show me everything about this one request" a query rather
// than a grep across timestamps.
package logx

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/xogtatech/artio-keyring/core/obs/trace"
	"github.com/xogtatech/artio-keyring/core/reqid"
)

// Format selects the line encoding.
type Format int

// Line encodings.
const (
	JSON Format = iota
	Text
)

// Options configure New.
type Options struct {
	// Service is stamped on every line as "service".
	Service string
	// Level filters; defaults to Info.
	Level slog.Leveler
	// Format defaults to JSON.
	Format Format
	// Attrs are stamped on every line, for things like a version or a run id.
	Attrs []slog.Attr
}

// New returns a logger writing to w.
func New(w io.Writer, o Options) *slog.Logger {
	level := o.Level
	if level == nil {
		level = slog.LevelInfo
	}
	ho := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	if o.Format == Text {
		h = slog.NewTextHandler(w, ho)
	} else {
		h = slog.NewJSONHandler(w, ho)
	}
	attrs := append([]slog.Attr(nil), o.Attrs...)
	if o.Service != "" {
		attrs = append([]slog.Attr{slog.String("service", o.Service)}, attrs...)
	}
	if len(attrs) > 0 {
		h = h.WithAttrs(attrs)
	}
	return slog.New(Handler{h})
}

// FromEnv returns a logger to stderr configured by LOG_LEVEL
// (debug|info|warn|error) and LOG_FORMAT (json|text).
func FromEnv(service string, attrs ...slog.Attr) *slog.Logger {
	return New(os.Stderr, Options{
		Service: service,
		Level:   ParseLevel(os.Getenv("LOG_LEVEL")),
		Format:  ParseFormat(os.Getenv("LOG_FORMAT")),
		Attrs:   attrs,
	})
}

// ParseLevel reads a level name; unknown or empty means Info.
func ParseLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}

// ParseFormat reads a format name; unknown or empty means JSON.
func ParseFormat(s string) Format {
	if strings.EqualFold(strings.TrimSpace(s), "text") {
		return Text
	}
	return JSON
}

// Handler adds request_id, trace_id and span_id from the record's context.
// It wraps any slog.Handler.
type Handler struct{ slog.Handler }

// Handle stamps the correlation ids and delegates.
func (h Handler) Handle(ctx context.Context, r slog.Record) error {
	if id := reqid.FromContext(ctx); id != "" {
		r.AddAttrs(slog.String("request_id", id))
	}
	if id := trace.TraceIDFromContext(ctx); id != "" {
		r.AddAttrs(slog.String("trace_id", id), slog.String("span_id", trace.SpanIDFromContext(ctx)))
	}
	return h.Handler.Handle(ctx, r)
}

// WithAttrs keeps the wrapper.
func (h Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return Handler{h.Handler.WithAttrs(attrs)}
}

// WithGroup keeps the wrapper.
func (h Handler) WithGroup(name string) slog.Handler {
	return Handler{h.Handler.WithGroup(name)}
}
