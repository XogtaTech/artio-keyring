// Copied from artio-ingest/artio-obs; keep the copies identical. This module carries
// no third-party code, so it cannot depend on that one.
// Package obs composes the request-scoped instrumentation every HTTP service
// applies: a request id, a server span, and request metrics.
//
// The three are one middleware rather than three because of how net/http
// hands the matched route back. ServeMux writes the pattern onto the
// *Request it dispatches, and http.Request.WithContext returns a copy — so
// a middleware that attaches a context and then reads r.Pattern from its
// own variable reads an empty string. Composing here means the context is
// attached once and the pattern read from the request the mux actually saw.
package obs

import (
	"net/http"
	"strconv"
	"time"

	"github.com/xogtatech/artio-keyring/core/obs/metrics"
	"github.com/xogtatech/artio-keyring/core/obs/trace"
	"github.com/xogtatech/artio-keyring/core/reqid"
)

// Options select what the middleware does. Nil fields are skipped.
type Options struct {
	// Metrics records http_requests_total, http_request_duration_seconds
	// and http_requests_in_flight.
	Metrics *metrics.HTTP
	// Tracer starts a server span per request. A nil provider still
	// propagates ids; see trace.Provider.
	Tracer *trace.Provider
	// RequestID attaches and echoes X-Request-Id.
	RequestID bool
}

// Middleware wraps next.
func Middleware(next http.Handler, o Options) http.Handler {
	var inflight metrics.Gauge
	if o.Metrics != nil {
		inflight = o.Metrics.InFlight.With()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var id string
		if o.RequestID {
			id = reqid.FromRequest(r)
			w.Header().Set(reqid.Header, id)
			ctx = reqid.WithContext(ctx, id)
		}
		var span *trace.Span
		if o.Tracer != nil {
			if sc, ok := trace.Extract(r.Header); ok {
				ctx = trace.ContextWithRemote(ctx, sc)
			}
			ctx, span = o.Tracer.Start(ctx, r.Method, trace.KindServer,
				trace.Attr{Key: "http.request.method", Value: r.Method},
				trace.Attr{Key: "url.path", Value: r.URL.Path},
			)
			if id != "" {
				span.Set("request.id", id)
			}
			defer span.End()
		}
		if o.Metrics != nil {
			inflight.Inc()
			defer inflight.Dec()
		}
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		start := time.Now()
		r = r.WithContext(ctx)
		next.ServeHTTP(sw, r)
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		if o.Metrics != nil {
			o.Metrics.Requests.With(r.Method, route, strconv.Itoa(sw.code)).Inc()
			o.Metrics.Duration.With(r.Method, route).Observe(time.Since(start).Seconds())
		}
		if span != nil {
			if r.Pattern != "" {
				span.SetName(r.Pattern)
				span.Set("http.route", r.Pattern)
			}
			span.Set("http.response.status_code", sw.code)
			if sw.code >= 500 {
				span.Error(httpStatusError(sw.code))
			}
		}
	})
}

type httpStatusError int

func (e httpStatusError) Error() string { return "http status " + strconv.Itoa(int(e)) }

type statusWriter struct {
	http.ResponseWriter
	code  int
	wrote bool
}

func (s *statusWriter) WriteHeader(code int) {
	if !s.wrote {
		s.code = code
		s.wrote = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	s.wrote = true
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
