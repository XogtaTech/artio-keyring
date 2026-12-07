package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
)

// Every route, including the ungated ones, carries a request id and lands
// in the request metrics under its pattern rather than its path.
func TestRoutesCarryRequestIdsAndRouteMetrics(t *testing.T) {
	_, store := testServiceWithStore(t)
	if err := store.LoadIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	reg := metrics.NewRegistry()
	h := Routes(Options{
		Store: store, RestrictedCapability: "test-cap", APIToken: testToken,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: reg,
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	subReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/subject?subject=nobody", nil)
	subReq.Header.Set("authorization", testToken)
	subReq.Header.Set("x-restricted-capability", "test-cap")
	resp, err := http.DefaultClient.Do(subReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(resp.Header.Get("X-Request-Id")) != 32 {
		t.Fatalf("no request id echoed: %q", resp.Header.Get("X-Request-Id"))
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/holds", nil)
	req.Header.Set("authorization", testToken)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("holds without capability: %d", resp.StatusCode)
	}
	for _, path := range []string{"/healthz", "/livez", "/live", "/readyz", "/ready"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}

	out := reg.String()
	for _, line := range []string{
		`http_requests_total{method="GET",route="GET /v1/subject",code="200"} 1`,
		`http_requests_total{method="GET",route="GET /v1/holds",code="403"} 1`,
		`artio_keyring_refusals_total{reason="capability"} 1`,
	} {
		if !strings.Contains(out, line+"\n") {
			t.Errorf("missing %q in\n%s", line, out)
		}
	}
	if strings.Contains(out, "subject=nobody") {
		t.Fatal("a query string leaked into a metric label")
	}
}

func TestReadinessNamesItsComponents(t *testing.T) {
	_, store := testServiceWithStore(t)
	if err := store.LoadIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	Readiness(store).Ready().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	var rep struct {
		Ready      bool                      `json:"ready"`
		Components map[string]map[string]any `json:"components"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"index", "database", "kek_coverage"} {
		if _, ok := rep.Components[c]; !ok {
			t.Errorf("component %s missing from %s", c, rec.Body.String())
		}
	}
	if rec.Code != http.StatusOK || !rep.Ready {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}
