package obs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/xogtatech/artio-keyring/core/obs/metrics"
	"github.com/xogtatech/artio-keyring/core/obs/trace"
	"github.com/xogtatech/artio-keyring/core/reqid"
)

type memExporter struct {
	mu    sync.Mutex
	spans []*trace.Span
}

func (m *memExporter) Export(_ context.Context, s []*trace.Span) error {
	m.mu.Lock()
	m.spans = append(m.spans, s...)
	m.mu.Unlock()
	return nil
}

func TestComposedMiddlewareSeesTheRouteForMetricsAndSpans(t *testing.T) {
	reg := metrics.NewRegistry()
	exp := &memExporter{}
	tp := trace.New("svc", exp)
	mux := http.NewServeMux()
	var gotID, gotTrace string
	mux.HandleFunc("POST /v1/tokenize", func(w http.ResponseWriter, r *http.Request) {
		gotID = reqid.FromContext(r.Context())
		gotTrace = trace.TraceIDFromContext(r.Context())
		w.WriteHeader(http.StatusCreated)
	})
	srv := httptest.NewServer(Middleware(mux, Options{Metrics: metrics.NewHTTP(reg), Tracer: tp, RequestID: true}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tokenize", nil)
	req.Header.Set(reqid.Header, "0123456789abcdef0123456789abcdef")
	req.Header.Set(trace.Traceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tp.Shutdown(context.Background())

	if gotID != "0123456789abcdef0123456789abcdef" || resp.Header.Get(reqid.Header) != gotID {
		t.Fatalf("request id: handler saw %q, response carried %q", gotID, resp.Header.Get(reqid.Header))
	}
	if gotTrace != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("handler saw trace %q", gotTrace)
	}
	out := reg.String()
	if !strings.Contains(out, `http_requests_total{method="POST",route="POST /v1/tokenize",code="201"} 1`) {
		t.Fatalf("metrics did not see the route:\n%s", out)
	}
	if len(exp.spans) != 1 || exp.spans[0].Context().TraceID.String() != gotTrace {
		t.Fatalf("spans %d", len(exp.spans))
	}
}

func TestComposedMiddlewareWithNothingEnabledIsTransparent(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("hi")) })
	rec := httptest.NewRecorder()
	Middleware(mux, Options{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Body.String() != "hi" || rec.Header().Get(reqid.Header) != "" {
		t.Fatalf("%q %q", rec.Body.String(), rec.Header())
	}
}

func TestAdminServesMetricsLiveAndReady(t *testing.T) {
	reg := metrics.NewRegistry()
	reg.NewGauge("up", "").With().Set(1)
	stop, err := ServeAdmin("127.0.0.1:0", Admin(reg, nil), nil)
	if err == nil {
		stop(context.Background())
	}
	srv := httptest.NewServer(Admin(reg, nil))
	defer srv.Close()
	for path, want := range map[string]string{"/metrics": "up 1\n", "/live": `"alive"`, "/ready": `"ready": true`} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 4096)
		n, _ := resp.Body.Read(b)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b[:n]), want) {
			t.Errorf("%s: %d %q", path, resp.StatusCode, b[:n])
		}
	}
	if stop, err := ServeAdmin("", nil, nil); err != nil || stop == nil {
		t.Fatal("empty addr should be a no-op, not an error")
	}
}

func TestRuntimeWiresLoggerTracerRegistryAndAdmin(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("ADMIN_ADDR", "")
	rt := NewRuntime(RuntimeConfig{Service: "svc", AdminAddr: "127.0.0.1:0", Version: "9"})
	if rt.Log == nil || rt.Metrics == nil || rt.Ready == nil || rt.Tracer.Enabled() {
		t.Fatalf("runtime %+v", rt)
	}
	if err := rt.ServeAdmin(); err != nil {
		t.Fatal(err)
	}
	o := rt.Options()
	if o.Metrics == nil || !o.RequestID {
		t.Fatalf("options %+v", o)
	}
	rt.Shutdown(context.Background())
}
