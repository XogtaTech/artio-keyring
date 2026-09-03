package trace

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestTraceparentRoundTrip(t *testing.T) {
	sc, ok := Parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if !ok {
		t.Fatal("valid header rejected")
	}
	if sc.TraceID.String() != "4bf92f3577b34da6a3ce929d0e0e4736" || sc.SpanID.String() != "00f067aa0ba902b7" || !sc.Sampled {
		t.Fatalf("parsed %+v", sc)
	}
	if got := Format(sc); got != "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" {
		t.Fatalf("format %q", got)
	}
	for _, bad := range []string{
		"",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",      // missing flags
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",   // zero trace id
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",   // zero span id
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",   // forbidden version
		"00-4bf92f3577b34da6a3ce929d0e0e47zz-00f067aa0ba902b7-01",   // not hex
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x", // v00 with extra field
	} {
		if _, ok := Parse(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	// A future version with extra fields is accepted, per the spec.
	if _, ok := Parse("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-future"); !ok {
		t.Error("rejected a future-version header")
	}
}

type memExporter struct {
	mu    sync.Mutex
	spans []*Span
}

func (m *memExporter) Export(_ context.Context, s []*Span) error {
	m.mu.Lock()
	m.spans = append(m.spans, s...)
	m.mu.Unlock()
	return nil
}

func (m *memExporter) names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, s := range m.spans {
		out = append(out, s.name)
	}
	return out
}

func TestChildSpansShareTheTraceAndNameTheirParent(t *testing.T) {
	exp := &memExporter{}
	p := New("svc", exp)
	ctx, root := p.Start(context.Background(), "run", KindInternal)
	_, child := p.Start(ctx, "extract", KindInternal)
	child.End()
	root.End()
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(exp.spans) != 2 {
		t.Fatalf("exported %d spans", len(exp.spans))
	}
	if child.sc.TraceID != root.sc.TraceID {
		t.Fatal("child is in a different trace")
	}
	if child.parent != root.sc.SpanID {
		t.Fatal("child does not name root as parent")
	}
	if !root.parent.IsZero() {
		t.Fatal("root has a parent")
	}
	if !root.sc.Sampled {
		t.Fatal("a span from an enabled provider is not marked sampled")
	}
}

func TestNilProviderMintsIdsAndDropsSpans(t *testing.T) {
	var p *Provider
	ctx, s := p.Start(context.Background(), "x", KindInternal)
	if !s.Context().Valid() {
		t.Fatal("no ids from a nil provider")
	}
	if s.Context().Sampled {
		t.Fatal("nil provider marked a span sampled")
	}
	if TraceIDFromContext(ctx) == "" {
		t.Fatal("trace id not in context")
	}
	s.Set("k", "v")
	s.Error(errors.New("boom"))
	s.End()
	s.End()
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestOTLPExporterEncodesPerSpec(t *testing.T) {
	var got map[string]any
	coll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/traces" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("bad request %s %s", r.URL.Path, r.Header.Get("Content-Type"))
		}
		if r.Header.Get("Authorization") != "Bearer tkn" {
			t.Errorf("header not forwarded")
		}
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Error(err)
		}
	}))
	defer coll.Close()

	p := New("keyvault", &OTLP{URL: coll.URL + "/v1/traces", Headers: map[string]string{"Authorization": "Bearer tkn"}},
		WithResource(Attr{"deployment.environment", "test"}))
	ctx, root := p.Start(context.Background(), "root", KindServer)
	_, child := p.Start(ctx, "child", KindClient, Attr{"n", 3}, Attr{"f", 1.5}, Attr{"b", true}, Attr{"big", int64(1) << 40})
	child.Error(errors.New("refused"))
	child.End()
	root.OK()
	root.End()
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	rs := got["resourceSpans"].([]any)[0].(map[string]any)
	resAttrs := rs["resource"].(map[string]any)["attributes"].([]any)
	if resAttrs[0].(map[string]any)["key"] != "service.name" || resAttrs[0].(map[string]any)["value"].(map[string]any)["stringValue"] != "keyvault" {
		t.Fatalf("resource %v", resAttrs)
	}
	if resAttrs[1].(map[string]any)["key"] != "deployment.environment" {
		t.Fatalf("resource attrs %v", resAttrs)
	}
	spans := rs["scopeSpans"].([]any)[0].(map[string]any)["spans"].([]any)
	if len(spans) != 2 {
		t.Fatalf("%d spans", len(spans))
	}
	c := spans[0].(map[string]any) // child ended first
	r := spans[1].(map[string]any)
	if c["name"] != "child" || r["name"] != "root" {
		t.Fatalf("order %v %v", c["name"], r["name"])
	}
	if len(c["traceId"].(string)) != 32 || len(c["spanId"].(string)) != 16 {
		t.Fatalf("ids are not hex: %v %v", c["traceId"], c["spanId"])
	}
	if c["parentSpanId"] != r["spanId"] {
		t.Fatal("child's parentSpanId is not root's spanId")
	}
	if _, has := r["parentSpanId"]; has {
		t.Fatal("root carries a parentSpanId")
	}
	if c["kind"].(float64) != 3 || r["kind"].(float64) != 2 {
		t.Fatalf("kinds %v %v", c["kind"], r["kind"])
	}
	if _, isString := c["startTimeUnixNano"].(string); !isString {
		t.Fatal("timestamps must be strings in OTLP JSON")
	}
	st := c["status"].(map[string]any)
	if st["code"].(float64) != 2 || st["message"] != "refused" {
		t.Fatalf("status %v", st)
	}
	if r["status"].(map[string]any)["code"].(float64) != 1 {
		t.Fatal("root status not OK")
	}
	attrs := map[string]map[string]any{}
	for _, a := range c["attributes"].([]any) {
		m := a.(map[string]any)
		attrs[m["key"].(string)] = m["value"].(map[string]any)
	}
	if attrs["n"]["intValue"] != "3" || attrs["big"]["intValue"] != "1099511627776" {
		t.Fatalf("ints must be strings: %v %v", attrs["n"], attrs["big"])
	}
	if attrs["f"]["doubleValue"].(float64) != 1.5 || attrs["b"]["boolValue"] != true {
		t.Fatalf("attrs %v", attrs)
	}
	if attrs["error.message"]["stringValue"] != "refused" {
		t.Fatalf("error attr %v", attrs["error.message"])
	}
}

func TestMiddlewareContinuesInboundTraceAndNamesByRoute(t *testing.T) {
	exp := &memExporter{}
	p := New("svc", exp)
	mux := http.NewServeMux()
	var seen SpanContext
	mux.HandleFunc("POST /v1/encrypt", func(w http.ResponseWriter, r *http.Request) {
		seen = ContextOf(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /boom", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "x", http.StatusInternalServerError)
	})
	srv := httptest.NewServer(Middleware(p, mux))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/encrypt", nil)
	req.Header.Set(Traceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, _ = http.Get(srv.URL + "/boom")
	resp.Body.Close()
	resp, _ = http.Get(srv.URL + "/nothing")
	resp.Body.Close()
	p.Shutdown(context.Background())

	if seen.TraceID.String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("handler saw trace %s, not the caller's", seen.TraceID)
	}
	if seen.SpanID.String() == "00f067aa0ba902b7" {
		t.Fatal("handler saw the caller's span id rather than a new server span")
	}
	names := exp.names()
	if len(names) != 3 || names[0] != "POST /v1/encrypt" || names[1] != "GET /boom" || names[2] != "GET" {
		t.Fatalf("span names %v", names)
	}
	if exp.spans[0].parent.String() != "00f067aa0ba902b7" {
		t.Fatal("server span does not name the caller's span as parent")
	}
	if exp.spans[1].status != StatusError {
		t.Fatal("a 500 did not mark the span failed")
	}
	if exp.spans[0].status == StatusError {
		t.Fatal("a 200 marked the span failed")
	}
}

func TestTransportInjectsTraceparentAndRecordsAClientSpan(t *testing.T) {
	var inbound string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inbound = r.Header.Get(Traceparent)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer up.Close()
	exp := &memExporter{}
	p := New("svc", exp)
	ctx, root := p.Start(context.Background(), "root", KindInternal)
	c := &http.Client{Transport: Transport(p, nil)}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, up.URL+"/v1/fetch", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	root.End()
	p.Shutdown(context.Background())

	sc, ok := Parse(inbound)
	if !ok {
		t.Fatalf("upstream got traceparent %q", inbound)
	}
	if sc.TraceID != root.sc.TraceID {
		t.Fatal("outbound call is in a different trace")
	}
	if len(exp.spans) != 2 || exp.spans[0].kind != KindClient {
		t.Fatalf("spans %v", exp.names())
	}
	if exp.spans[0].sc.SpanID != sc.SpanID {
		t.Fatal("injected span id is not the client span's")
	}
	if exp.spans[0].status != StatusError {
		t.Fatal("a 502 from upstream did not mark the client span failed")
	}
}

func TestBatchFlushesOnSizeAndOnInterval(t *testing.T) {
	exp := &memExporter{}
	p := New("svc", exp, WithBatch(2, 50*time.Millisecond))
	for i := 0; i < 3; i++ {
		_, s := p.Start(context.Background(), "s", KindInternal)
		s.End()
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		exp.mu.Lock()
		n := len(exp.spans)
		exp.mu.Unlock()
		if n == 3 {
			p.Shutdown(context.Background())
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("only %d of 3 spans exported", len(exp.names()))
}

func TestFromEnvIsANoopWithoutAnEndpoint(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	p, err := FromEnv("svc")
	if !errors.Is(err, ErrNoEndpoint) || p.Enabled() {
		t.Fatalf("p.Enabled=%v err=%v", p.Enabled(), err)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318/")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "a=1, b=2")
	t.Setenv("OTEL_SERVICE_NAME", "renamed")
	p, err = FromEnv("svc")
	if err != nil || !p.Enabled() || p.Service() != "renamed" {
		t.Fatalf("p=%+v err=%v", p, err)
	}
	o := p.exp.(*OTLP)
	if o.URL != "http://collector:4318/v1/traces" || o.Headers["a"] != "1" || o.Headers["b"] != "2" {
		t.Fatalf("exporter %+v", o)
	}
	p.Shutdown(context.Background())
}

func TestTransportUnderParentsSpanlessRequestsToTheEnvParent(t *testing.T) {
	var inbound string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inbound = r.Header.Get(Traceparent)
	}))
	defer up.Close()
	t.Setenv("TRACEPARENT", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	parent, ok := ParentFromEnv()
	if !ok {
		t.Fatal("ParentFromEnv")
	}
	exp := &memExporter{}
	p := New("tool", exp)
	c := &http.Client{Transport: TransportUnder(p, nil, parent)}
	resp, err := c.Get(up.URL) // a context with no span at all
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	p.Shutdown(context.Background())
	sc, ok := Parse(inbound)
	if !ok || sc.TraceID != parent.TraceID {
		t.Fatalf("upstream saw %q, want the env parent's trace", inbound)
	}
	if exp.spans[0].parent != parent.SpanID {
		t.Fatal("client span is not a child of the env parent")
	}
}
