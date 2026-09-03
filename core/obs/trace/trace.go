// Package trace is a small OpenTelemetry-compatible tracer.
//
// It speaks the two things the rest of the tracing world agrees on: the W3C
// traceparent header for propagation between processes, and OTLP over HTTP
// for delivery to a collector. Anything that accepts OTLP — the OpenTelemetry
// Collector, Jaeger, Tempo, the hosted vendors — accepts what this emits.
//
// It exists rather than importing the OpenTelemetry SDK for the same reason
// the metrics package exists: two of the services that need it forbid
// third-party code in their core, and the SDK's dependency graph is large.
// The surface here is deliberately narrow — start a span, set attributes,
// record an error, end it — because that is the whole of what a request path
// needs. Sampling is all-or-nothing per process, configured by the presence
// of an exporter; a service that wants head sampling should do it at the
// collector, where it can be changed without a redeploy.
package trace

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// TraceID identifies a whole trace.
type TraceID [16]byte

// SpanID identifies one span within a trace.
type SpanID [8]byte

// String renders lowercase hex, as traceparent and OTLP JSON both want.
func (t TraceID) String() string { return hex.EncodeToString(t[:]) }

// String renders lowercase hex.
func (s SpanID) String() string { return hex.EncodeToString(s[:]) }

// IsZero reports whether the id is unset.
func (t TraceID) IsZero() bool { return t == TraceID{} }

// IsZero reports whether the id is unset.
func (s SpanID) IsZero() bool { return s == SpanID{} }

// SpanContext is what crosses a process boundary.
type SpanContext struct {
	TraceID TraceID
	SpanID  SpanID
	Sampled bool
}

// Valid reports whether the context names a real span.
func (c SpanContext) Valid() bool { return !c.TraceID.IsZero() && !c.SpanID.IsZero() }

// Kind is the OpenTelemetry span kind.
type Kind int

// Span kinds, numbered as OTLP numbers them.
const (
	KindInternal Kind = 1
	KindServer   Kind = 2
	KindClient   Kind = 3
	KindProducer Kind = 4
	KindConsumer Kind = 5
)

// Attr is one attribute. Value may be string, bool, int, int64, float64, or
// anything else, which is rendered with fmt.
type Attr struct {
	Key   string
	Value any
}

// Status is the OTLP status code.
type Status int

// Span status values, numbered as OTLP numbers them.
const (
	StatusUnset Status = 0
	StatusOK    Status = 1
	StatusError Status = 2
)

// Span is one timed operation.
type Span struct {
	p      *Provider
	sc     SpanContext
	parent SpanID
	name   string
	kind   Kind
	start  time.Time

	mu     sync.Mutex
	end    time.Time
	attrs  []Attr
	status Status
	msg    string
	ended  bool
}

// Context returns the span's identity, for propagation.
func (s *Span) Context() SpanContext {
	if s == nil {
		return SpanContext{}
	}
	return s.sc
}

// Set records an attribute. Setting after End is ignored.
func (s *Span) Set(key string, value any) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.ended {
		s.attrs = append(s.attrs, Attr{key, value})
	}
	s.mu.Unlock()
}

// SetName renames the span. An HTTP server span learns its route only after
// the mux has dispatched, which is after the span started.
func (s *Span) SetName(name string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.ended {
		s.name = name
	}
	s.mu.Unlock()
}

// Error marks the span failed and records the error's text. A nil error is
// a no-op, so callers can write s.Error(err) unconditionally on the way out.
func (s *Span) Error(err error) {
	if s == nil || err == nil {
		return
	}
	s.mu.Lock()
	if !s.ended {
		s.status = StatusError
		s.msg = err.Error()
		s.attrs = append(s.attrs, Attr{"error.message", err.Error()})
	}
	s.mu.Unlock()
}

// OK marks the span explicitly successful.
func (s *Span) OK() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.ended && s.status == StatusUnset {
		s.status = StatusOK
	}
	s.mu.Unlock()
}

// End completes the span and hands it to the exporter. Ending twice is a
// no-op.
func (s *Span) End() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	s.end = time.Now()
	s.mu.Unlock()
	if s.p != nil {
		s.p.enqueue(s)
	}
}

// Duration is how long the span took, or how long it has run so far.
func (s *Span) Duration() time.Duration {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return s.end.Sub(s.start)
	}
	return time.Since(s.start)
}

type spanKey struct{}
type remoteKey struct{}

// ContextWithSpan attaches a span as the current one.
func ContextWithSpan(ctx context.Context, s *Span) context.Context {
	return context.WithValue(ctx, spanKey{}, s)
}

// SpanFromContext returns the current span, or nil.
func SpanFromContext(ctx context.Context) *Span {
	s, _ := ctx.Value(spanKey{}).(*Span)
	return s
}

// ContextWithRemote records a parent that lives in another process, as
// extracted from an inbound request.
func ContextWithRemote(ctx context.Context, sc SpanContext) context.Context {
	return context.WithValue(ctx, remoteKey{}, sc)
}

// ContextOf returns the span context to propagate from ctx: the current
// span's if there is one, else a remote parent's, else zero.
func ContextOf(ctx context.Context) SpanContext {
	if s := SpanFromContext(ctx); s != nil {
		return s.sc
	}
	sc, _ := ctx.Value(remoteKey{}).(SpanContext)
	return sc
}

// TraceIDFromContext returns the current trace id as hex, or "".
func TraceIDFromContext(ctx context.Context) string {
	sc := ContextOf(ctx)
	if sc.TraceID.IsZero() {
		return ""
	}
	return sc.TraceID.String()
}

// SpanIDFromContext returns the current span id as hex, or "".
func SpanIDFromContext(ctx context.Context) string {
	sc := ContextOf(ctx)
	if sc.SpanID.IsZero() {
		return ""
	}
	return sc.SpanID.String()
}

// Exporter delivers finished spans somewhere.
type Exporter interface {
	Export(ctx context.Context, spans []*Span) error
}

// Provider creates spans for one service and batches them to an exporter.
//
// A nil *Provider is usable: it creates spans that carry ids and propagate,
// and drops them on End. That lets every code path be instrumented without
// checking whether tracing is configured.
type Provider struct {
	service  string
	resource []Attr
	exp      Exporter
	batch    int
	interval time.Duration

	mu     sync.Mutex
	buf    []*Span
	closed bool
	wake   chan struct{}
	done   chan struct{}

	// Dropped counts spans discarded because the buffer was full. Exposed
	// so a service can turn it into a metric.
	dropped uint64
}

// Option configures a Provider.
type Option func(*Provider)

// WithResource adds attributes describing the process, sent with every
// batch. service.name is always set from the service argument.
func WithResource(attrs ...Attr) Option {
	return func(p *Provider) { p.resource = append(p.resource, attrs...) }
}

// WithBatch sets how many spans trigger a flush (default 256) and how long
// a partial batch waits (default 5s).
func WithBatch(size int, interval time.Duration) Option {
	return func(p *Provider) {
		if size > 0 {
			p.batch = size
		}
		if interval > 0 {
			p.interval = interval
		}
	}
}

// New returns a provider. With a nil exporter the provider is a no-op that
// still mints ids.
func New(service string, exp Exporter, opts ...Option) *Provider {
	p := &Provider{service: service, exp: exp, batch: 256, interval: 5 * time.Second}
	for _, o := range opts {
		o(p)
	}
	if exp != nil {
		p.wake = make(chan struct{}, 1)
		p.done = make(chan struct{})
		go p.loop()
	}
	return p
}

// Service returns the configured service name.
func (p *Provider) Service() string {
	if p == nil {
		return ""
	}
	return p.service
}

// Enabled reports whether spans go anywhere.
func (p *Provider) Enabled() bool { return p != nil && p.exp != nil }

// Dropped returns how many spans were discarded for lack of buffer.
func (p *Provider) Dropped() uint64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dropped
}

const maxBuffered = 4096

func (p *Provider) enqueue(s *Span) {
	if p == nil || p.exp == nil {
		return
	}
	p.mu.Lock()
	if p.closed || len(p.buf) >= maxBuffered {
		p.dropped++
		p.mu.Unlock()
		return
	}
	p.buf = append(p.buf, s)
	full := len(p.buf) >= p.batch
	p.mu.Unlock()
	if full {
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

func (p *Provider) loop() {
	defer close(p.done)
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case _, ok := <-p.wake:
			if !ok {
				p.flush(context.Background())
				return
			}
		}
		p.flush(context.Background())
	}
}

func (p *Provider) flush(ctx context.Context) error {
	p.mu.Lock()
	batch := p.buf
	p.buf = nil
	p.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	return p.exp.Export(ctx, batch)
}

// Flush exports everything buffered so far.
func (p *Provider) Flush(ctx context.Context) error {
	if p == nil || p.exp == nil {
		return nil
	}
	return p.flush(ctx)
}

// Shutdown flushes and stops the background loop. A single-run tool must
// call this before exiting or its last spans are lost.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil || p.exp == nil {
		return nil
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	close(p.wake)
	select {
	case <-p.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// Start begins a span. The parent is the current span in ctx, or a remote
// parent, or none, in which case a new trace begins. The returned context
// carries the new span.
func (p *Provider) Start(ctx context.Context, name string, kind Kind, attrs ...Attr) (context.Context, *Span) {
	parent := ContextOf(ctx)
	s := &Span{p: p, name: name, kind: kind, start: time.Now(), attrs: attrs}
	if parent.Valid() {
		s.sc.TraceID = parent.TraceID
		s.parent = parent.SpanID
		s.sc.Sampled = parent.Sampled || p.Enabled()
	} else {
		s.sc.TraceID = newTraceID()
		s.sc.Sampled = p.Enabled()
	}
	s.sc.SpanID = newSpanID()
	return ContextWithSpan(ctx, s), s
}

func newTraceID() (t TraceID) {
	for t.IsZero() {
		if _, err := rand.Read(t[:]); err != nil {
			// crypto/rand does not fail in practice; a zero id is visibly
			// absent rather than silently wrong, so leave it and let the
			// loop's guard give up after one more try.
			t[0] = 1
		}
	}
	return t
}

func newSpanID() (s SpanID) {
	for s.IsZero() {
		if _, err := rand.Read(s[:]); err != nil {
			s[0] = 1
		}
	}
	return s
}

// ErrNoEndpoint is returned by FromEnv when tracing is not configured.
var ErrNoEndpoint = errors.New("trace: no OTLP endpoint configured")

// NameOf returns a span's current name. Exposed for tests and exporters.
func NameOf(s *Span) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

// StatusOf returns a span's status. Exposed for tests and exporters.
func StatusOf(s *Span) Status {
	if s == nil {
		return StatusUnset
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}
