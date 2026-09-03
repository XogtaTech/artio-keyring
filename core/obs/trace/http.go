package trace

import (
	"net/http"
	"os"
	"strconv"
)

// Middleware starts a server span for every request, continuing an inbound
// trace when the caller sent one.
//
// The span is named after the route pattern, filled in after the handler
// returns because that is when the mux has set it. Until then the name is
// the method alone, which is what a span that never matched a route keeps.
func Middleware(p *Provider, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if sc, ok := Extract(r.Header); ok {
			ctx = ContextWithRemote(ctx, sc)
		}
		ctx, span := p.Start(ctx, r.Method, KindServer,
			Attr{"http.request.method", r.Method},
			Attr{"url.path", r.URL.Path},
		)
		defer span.End()
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		// WithContext copies the request, and the mux stamps the matched
		// pattern on the copy it is handed — so read it from that copy.
		r = r.WithContext(ctx)
		next.ServeHTTP(sw, r)
		route := r.Pattern
		if route != "" {
			span.SetName(route)
			span.Set("http.route", route)
		}
		span.Set("http.response.status_code", sw.code)
		if sw.code >= 500 {
			span.Error(errStatus(sw.code))
		}
	})
}

type errStatus int

func (e errStatus) Error() string { return "http status " + strconv.Itoa(int(e)) }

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

// Transport wraps an http.RoundTripper so every outbound call gets a client
// span and carries traceparent. A nil base means http.DefaultTransport.
func Transport(p *Provider, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return roundTripper{p: p, base: base}
}

type roundTripper struct {
	p      *Provider
	base   http.RoundTripper
	parent SpanContext
}

func (t roundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx := r.Context()
	if !ContextOf(ctx).Valid() && t.parent.Valid() {
		ctx = ContextWithRemote(ctx, t.parent)
	}
	ctx, span := t.p.Start(ctx, r.Method+" "+r.URL.Host, KindClient,
		Attr{"http.request.method", r.Method},
		Attr{"server.address", r.URL.Host},
		Attr{"url.path", r.URL.Path},
	)
	defer span.End()
	r = r.Clone(ctx)
	Inject(ctx, r.Header)
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		span.Error(err)
		return nil, err
	}
	span.Set("http.response.status_code", resp.StatusCode)
	if resp.StatusCode >= 500 {
		span.Error(errStatus(resp.StatusCode))
	}
	return resp, nil
}

// TransportUnder is Transport for a process whose requests are made with
// contexts that carry no span — a CLI whose library code never saw the
// context the trace lives in. Requests whose context has no span are
// parented to parent instead, so they still land in the caller's trace.
func TransportUnder(p *Provider, base http.RoundTripper, parent SpanContext) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return roundTripper{p: p, base: base, parent: parent}
}

// ParentFromEnv reads the W3C traceparent a parent process handed down in
// the TRACEPARENT environment variable, the convention command-line tools
// use in place of a header.
func ParentFromEnv() (SpanContext, bool) {
	return Parse(os.Getenv("TRACEPARENT"))
}
