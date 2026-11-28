package metrics

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCounterGaugeHistogramRenderInTextFormat(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("jobs_total", "Jobs run.", "outcome")
	c.With("ok").Add(3)
	c.With("failed").Inc()
	g := r.NewGauge("queue_depth", "Items waiting.")
	g.With().Set(7)
	g.With().Dec()
	h := r.NewHistogram("step_seconds", "Step latency.", []float64{1, 5}, "step")
	h.With("extract").Observe(0.5)
	h.With("extract").Observe(3)
	h.With("extract").Observe(30)

	want := strings.Join([]string{
		"# HELP jobs_total Jobs run.",
		"# TYPE jobs_total counter",
		`jobs_total{outcome="ok"} 3`,
		`jobs_total{outcome="failed"} 1`,
		"# HELP queue_depth Items waiting.",
		"# TYPE queue_depth gauge",
		"queue_depth 6",
		"# HELP step_seconds Step latency.",
		"# TYPE step_seconds histogram",
		`step_seconds_bucket{step="extract",le="1"} 1`,
		`step_seconds_bucket{step="extract",le="5"} 2`,
		`step_seconds_bucket{step="extract",le="+Inf"} 3`,
		`step_seconds_sum{step="extract"} 33.5`,
		`step_seconds_count{step="extract"} 3`,
		"",
	}, "\n")
	if got := r.String(); got != want {
		t.Fatalf("exposition mismatch\n got:\n%s\nwant:\n%s", got, want)
	}
}

func TestHistogramBucketsAreCumulativeAndBoundaryInclusive(t *testing.T) {
	r := NewRegistry()
	h := r.NewHistogram("x", "", []float64{1, 2}).With()
	h.Observe(1) // exactly on a boundary lands in that bucket, per Prometheus
	h.Observe(2)
	h.Observe(2.5)
	out := r.String()
	for _, line := range []string{`x_bucket{le="1"} 1`, `x_bucket{le="2"} 2`, `x_bucket{le="+Inf"} 3`, "x_count 3"} {
		if !strings.Contains(out, line+"\n") {
			t.Errorf("missing %q in\n%s", line, out)
		}
	}
}

func TestLabelValuesAreEscaped(t *testing.T) {
	r := NewRegistry()
	r.NewCounter("c", "", "l").With("a\"b\\c\nd").Inc()
	if !strings.Contains(r.String(), `c{l="a\"b\\c\nd"} 1`) {
		t.Fatalf("unescaped: %s", r.String())
	}
}

func TestEmptyFamiliesAreNotRendered(t *testing.T) {
	r := NewRegistry()
	r.NewCounter("never_used", "")
	if r.String() != "" {
		t.Fatalf("rendered a family with no series: %q", r.String())
	}
}

func TestRegistrationIsIdempotentButKindMismatchPanics(t *testing.T) {
	r := NewRegistry()
	a := r.NewCounter("c", "", "l")
	b := r.NewCounter("c", "", "l")
	a.With("x").Inc()
	if b.With("x").Value() != 1 {
		t.Fatal("second registration did not share the family")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("re-registering c as a gauge did not panic")
		}
	}()
	r.NewGauge("c", "", "l")
}

func TestInvalidNamesPanic(t *testing.T) {
	r := NewRegistry()
	for _, bad := range []string{"has-dash", "1starts", ""} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("name %q accepted", bad)
				}
			}()
			r.NewCounter(bad, "")
		}()
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("label __x accepted")
			}
		}()
		r.NewCounter("ok", "", "__x")
	}()
	func() {
		defer func() {
			if recover() == nil {
				t.Error("histogram label le accepted")
			}
		}()
		r.NewHistogram("h", "", nil, "le")
	}()
}

func TestCounterRefusesToDecrease(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("negative Add did not panic")
		}
	}()
	NewRegistry().NewCounter("c", "").With().Add(-1)
}

func TestMiddlewareLabelsByRoutePatternNotPath(t *testing.T) {
	r := NewRegistry()
	h := NewHTTP(r)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/subject/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /v1/fail", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusBadGateway) })
	srv := httptest.NewServer(h.Middleware(mux))
	defer srv.Close()

	for _, id := range []string{"a", "b", "c"} {
		resp, err := http.Get(srv.URL + "/v1/subject/" + id)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	resp, _ := http.Post(srv.URL+"/v1/fail", "text/plain", nil)
	resp.Body.Close()
	resp, _ = http.Get(srv.URL + "/nowhere")
	resp.Body.Close()

	out := r.String()
	for _, line := range []string{
		`http_requests_total{method="GET",route="GET /v1/subject/{id}",code="204"} 3`,
		`http_requests_total{method="POST",route="POST /v1/fail",code="502"} 1`,
		`http_requests_total{method="GET",route="unmatched",code="404"} 1`,
		`http_request_duration_seconds_count{method="GET",route="GET /v1/subject/{id}"} 3`,
		`http_requests_in_flight 0`,
	} {
		if !strings.Contains(out, line+"\n") {
			t.Errorf("missing %q in\n%s", line, out)
		}
	}
	if strings.Contains(out, `/v1/subject/a`) {
		t.Fatal("a raw path leaked into a label")
	}
}

func TestHandlerServesTextFormat(t *testing.T) {
	r := NewRegistry()
	r.NewGauge("up", "").With().Set(1)
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != ContentType {
		t.Fatalf("content type %q", ct)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "up 1\n") {
		t.Fatalf("body %q", b)
	}
	resp, _ = http.Post(srv.URL, "text/plain", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST got %d", resp.StatusCode)
	}
}

func TestPushPutsToTheGroupedPushgatewayPath(t *testing.T) {
	var gotMethod, gotPath, gotBody string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotMethod, gotPath = req.Method, req.URL.Path
		b, _ := io.ReadAll(req.Body)
		gotBody = string(b)
	}))
	defer gw.Close()
	r := NewRegistry()
	r.NewCounter("rows_total", "").With().Add(42)
	if err := r.Push(context.Background(), gw.URL, "artio-run", map[string]string{"pipeline": "claims/daily", "instance": ""}); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPut {
		t.Fatalf("method %s, want PUT so the group is replaced", gotMethod)
	}
	if want := "/metrics/job/artio-run/instance@base64/=/pipeline@base64/Y2xhaW1zL2RhaWx5"; gotPath != want {
		t.Fatalf("path %q, want %q", gotPath, want)
	}
	if !strings.Contains(gotBody, "rows_total 42\n") {
		t.Fatalf("body %q", gotBody)
	}
}

func TestPushReportsGatewayRefusal(t *testing.T) {
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bad label", http.StatusBadRequest)
	}))
	defer gw.Close()
	err := NewRegistry().Push(context.Background(), gw.URL, "j", nil)
	if err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "bad label") {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteFileIsAtomic(t *testing.T) {
	r := NewRegistry()
	r.NewGauge("g", "").With().Set(2)
	path := filepath.Join(t.TempDir(), "run.prom")
	if err := r.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "# HELP g \n# TYPE g gauge\ng 2\n" {
		t.Fatalf("file %q", b)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
}

func TestZeroValuesRecordNowhereWithoutPanicking(t *testing.T) {
	var c Counter
	var g Gauge
	var h Histogram
	c.Inc()
	c.Add(2)
	g.Set(1)
	g.Inc()
	g.Dec()
	h.Observe(1)
	if c.Value() != 0 || g.Value() != 0 || h.Count() != 0 || h.Sum() != 0 {
		t.Fatal("zero values reported a value")
	}
}
