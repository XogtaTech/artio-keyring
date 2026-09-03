package metrics

import (
	"net/http"
	"strconv"
	"time"
)

// HTTP holds the request metrics every service exposes the same way, so one
// dashboard row works for all of them.
type HTTP struct {
	Requests *CounterVec   // http_requests_total{method,route,code}
	Duration *HistogramVec // http_request_duration_seconds{method,route}
	InFlight *GaugeVec     // http_requests_in_flight{}
}

// NewHTTP registers the request metrics on r. It is safe to call more than
// once per registry.
func NewHTTP(r *Registry) *HTTP {
	return &HTTP{
		Requests: r.NewCounter("http_requests_total", "HTTP requests served, by method, route and status code.", "method", "route", "code"),
		Duration: r.NewHistogram("http_request_duration_seconds", "HTTP request latency in seconds, by method and route.", nil, "method", "route"),
		InFlight: r.NewGauge("http_requests_in_flight", "HTTP requests currently being served."),
	}
}

// Middleware records every request against the HTTP metrics.
//
// The route label is the ServeMux pattern that matched, not the raw path, so
// a path carrying an identifier does not mint a series per identifier. That
// is also why the label is read after the handler returns: the mux fills
// r.Pattern in as it dispatches, and this wrapper sits outside the mux.
func (h *HTTP) Middleware(next http.Handler) http.Handler {
	inflight := h.InFlight.With()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inflight.Inc()
		defer inflight.Dec()
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(sw, r)
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		h.Requests.With(r.Method, route, strconv.Itoa(sw.code)).Inc()
		h.Duration.With(r.Method, route).Observe(time.Since(start).Seconds())
	})
}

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

// Flush passes streaming through to the underlying writer when it supports it.
func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
