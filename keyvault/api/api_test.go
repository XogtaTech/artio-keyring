package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/pgschema"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

func testServiceWithStore(t *testing.T) (http.Handler, *pgstore.Store) {
	t.Helper()
	return testServiceSized(t, 0, nil)
}

// testServiceSized is testServiceWithStore with the pool capped at poolMax
// connections (zero leaves pgx's default) and the options adjusted by tweak.
func testServiceSized(t *testing.T, poolMax int32, tweak func(*Options)) (http.Handler, *pgstore.Store) {
	t.Helper()
	dsn := os.Getenv("ARTIO_KEYRING_TEST_DSN")
	if dsn == "" {
		t.Skip("ARTIO_KEYRING_TEST_DSN is not set; run `make test-db` first")
	}
	ctx := context.Background()
	schema := "t_" + strings.ToLower(strings.NewReplacer("/", "_", "-", "_").Replace(t.Name()))

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"DROP SCHEMA IF EXISTS " + schema + " CASCADE",
		"CREATE SCHEMA " + schema,
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	admin.Close()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	if poolMax > 0 {
		cfg.MaxConns, cfg.MinConns = poolMax, 0
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, pgschema.SQL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		a, err := pgxpool.New(context.Background(), dsn)
		if err != nil {
			return
		}
		defer a.Close()
		_, _ = a.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
	})

	mk := func(label string) *subjectkey.Set {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		k, err := subjectkey.NewKEK(raw, 1, label)
		if err != nil {
			t.Fatal(err)
		}
		set, err := subjectkey.NewSet(k)
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	store, err := pgstore.New(pgstore.Options{
		Pool: pool, Operational: mk("operational"), Restricted: mk("restricted"),
		Classes:     pgstore.Classes{"aml": 2555, "kyc": 1825},
		SkipRepGate: true, SkipRepReason: "single-node test database",
	})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{
		Store: store, RestrictedCapability: "test-cap", APIToken: testToken,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if tweak != nil {
		tweak(&o)
	}
	return Routes(o), store
}

// testService is testServiceWithStore for the tests that only drive the API.
func testService(t *testing.T) http.Handler {
	t.Helper()
	h, _ := testServiceWithStore(t)
	return h
}

func call(t *testing.T, h http.Handler, method, path, body, cap string) (int, map[string]any) {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
	}
	r.Header.Set("authorization", testToken)
	if cap != "" {
		r.Header.Set("x-restricted-capability", cap)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// Positional, and expressed through the endpoint that replaced the key path:
// under determinism "subject" the same subject sealing the same value must give
// the same ciphertext in both positions, and two different subjects must not.
func TestEncryptIsPositionalAcrossSubjects(t *testing.T) {
	h := testService(t)
	code, body := call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["a:1","b:2","a:1"],`+
			`"values":["same","same","same"],"determinism":"subject"}`, "")
	if code != 200 {
		t.Fatalf("got %d: %v", code, body)
	}
	vals, _ := body["values"].([]any)
	if len(vals) != 3 {
		t.Fatalf("values = %v, want three", vals)
	}
	if vals[0] != vals[2] {
		t.Errorf("a:1 sealed the same value two different ways: %v and %v", vals[0], vals[2])
	}
	if vals[0] == vals[1] {
		t.Error("two different subjects produced the same ciphertext for one value")
	}
	stats, _ := body["stats"].(map[string]any)
	if stats["values"] != float64(3) {
		t.Errorf("values stat = %v, want 3", stats["values"])
	}
}

// The whole product in one test: two source systems, one person, one erasure.
func TestErasureCoversEveryIdentityAndDataset(t *testing.T) {
	h := testService(t)

	call(t, h, "POST", "/v1/encrypt", `{"dataset":"hard_txn","subjects":["mainframe:400"],"values":["v0"]}`, "")
	call(t, h, "POST", "/v1/encrypt", `{"dataset":"claim_10m","subjects":["patient:1234"],"values":["v0"]}`, "")

	for _, sub := range []string{"mainframe:400", "patient:1234"} {
		code, body := call(t, h, "POST", "/v1/link", fmt.Sprintf(
			`{"subject":%q,"master":"MC:70400","authority":"MDM","reference":"MDM-1"}`, sub), "test-cap")
		if code != 200 {
			t.Fatalf("link %s: %d %v", sub, code, body)
		}
	}

	code, att := call(t, h, "POST", "/v1/erase",
		`{"subject":"MC:70400","reason":"GDPR Art.17 DSR-8812"}`, "test-cap")
	if code != 200 {
		t.Fatalf("erase: %d %v", code, att)
	}
	if ids, _ := att["identities_covered"].([]any); len(ids) != 3 {
		t.Errorf("identities_covered = %v, want three", att["identities_covered"])
	}
	if ds, _ := att["datasets_affected"].([]any); len(ds) != 2 {
		t.Errorf("datasets_affected = %v, want both", att["datasets_affected"])
	}

	// MC:70400 never held a key of its own. Every identifier must still refuse.
	for _, sub := range []string{"MC:70400", "mainframe:400", "patient:1234"} {
		code, body := call(t, h, "POST", "/v1/encrypt",
			fmt.Sprintf(`{"dataset":"hard_txn","subjects":[%q],"values":["v0"]}`, sub), "")
		if code != http.StatusGone {
			t.Errorf("re-mint %s: got %d (%v), want 410", sub, code, body)
		}
	}
}

func TestSubjectProbeIsReadOnly(t *testing.T) {
	h := testService(t)

	code, body := call(t, h, "GET", "/v1/subject?subject=customer:999", "", "test-cap")
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	if body["state"] != "unknown" {
		t.Errorf("state = %v, want unknown", body["state"])
	}

	// If the probe had minted, this would report the subject as already known.
	_, keys := call(t, h, "POST", "/v1/encrypt", `{"dataset":"d","subjects":["customer:999"],"values":["v0"]}`, "")
	stats, _ := keys["stats"].(map[string]any)
	if stats["minted"] != float64(1) {
		t.Errorf("minted = %v after a probe, want 1 — the probe created the subject", stats["minted"])
	}
}

func TestLinkRequiresTheCapability(t *testing.T) {
	h := testService(t)
	call(t, h, "POST", "/v1/encrypt", `{"dataset":"d","subjects":["a:1"],"values":["v0"]}`, "")

	if code, _ := call(t, h, "POST", "/v1/link",
		`{"subject":"a:1","master":"MC:1","authority":"MDM","reference":"M-1"}`, ""); code != 403 {
		t.Errorf("no capability: got %d, want 403", code)
	}
	if code, _ := call(t, h, "POST", "/v1/link",
		`{"subject":"a:1","master":"MC:1","authority":"MDM","reference":"M-1"}`, "wrong"); code != 403 {
		t.Errorf("wrong capability: got %d, want 403", code)
	}
}

// A refusal has to say what to do about it. A load that stops every night on
// the same subject is an operational problem, not a mystery.
func TestErasedSubjectRefusalIsActionable(t *testing.T) {
	h := testService(t)
	call(t, h, "POST", "/v1/encrypt", `{"dataset":"d","subjects":["a:1"],"values":["v0"]}`, "")
	call(t, h, "POST", "/v1/erase", `{"subject":"a:1","reason":"DSR-1"}`, "test-cap")

	code, body := call(t, h, "POST", "/v1/encrypt", `{"dataset":"d","subjects":["a:1"],"values":["v0"]}`, "")
	if code != http.StatusGone {
		t.Fatalf("got %d", code)
	}
	for _, k := range []string{"error", "subject", "erased_at", "remediation"} {
		if _, ok := body[k]; !ok {
			t.Errorf("refusal omits %q: %v", k, body)
		}
	}
}

func TestEraseRequiresAReason(t *testing.T) {
	h := testService(t)
	call(t, h, "POST", "/v1/encrypt", `{"dataset":"d","subjects":["a:1"],"values":["v0"]}`, "")
	if code, _ := call(t, h, "POST", "/v1/erase", `{"subject":"a:1","reason":"  "}`, "test-cap"); code != 400 {
		t.Errorf("got %d, want 400", code)
	}
	if code, _ := call(t, h, "POST", "/v1/erase", `{"subject":"nope:1","reason":"x"}`, "test-cap"); code != 404 {
		t.Errorf("unknown subject: got %d, want 404", code)
	}
}

func TestMalformedRequests(t *testing.T) {
	h := testService(t)
	for _, tc := range []struct{ method, path, body, cap string }{
		{"POST", "/v1/encrypt", `{`, ""},
		{"POST", "/v1/erase", `not json`, "test-cap"},
		{"POST", "/v1/link", `{`, "test-cap"},
		{"GET", "/v1/subject", "", "test-cap"},
	} {
		if code, _ := call(t, h, tc.method, tc.path, tc.body, tc.cap); code != 400 {
			t.Errorf("%s %s: got %d, want 400", tc.method, tc.path, code)
		}
	}
}

// The AML case: a person asks to be erased while a retention obligation is
// still running. Operational access goes; the retained copy does not; and the
// attestation says which, because one silent about it would be a false
// statement.
func TestErasureUnderHoldIsReportedHonestly(t *testing.T) {
	h := testService(t)

	call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"aml_txn","subjects":["customer:1"],"values":["v0"],"retention_class":"aml"}`, "")

	code, att := call(t, h, "POST", "/v1/erase",
		`{"subject":"customer:1","reason":"GDPR Art.17 DSR-1"}`, "test-cap")
	if code != 200 {
		t.Fatalf("erase: %d %v", code, att)
	}
	retained, _ := att["retained"].(map[string]any)
	if retained == nil || retained["under_hold"] != true {
		t.Fatalf("retained = %v, want under_hold true", att["retained"])
	}
	if retained["class"] != "aml" {
		t.Errorf("class = %v", retained["class"])
	}

	// Operational access is gone.
	if code, _ := call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"aml_txn","subjects":["customer:1"],"values":["v0"]}`, ""); code != http.StatusGone {
		t.Errorf("operational key survived: got %d", code)
	}

	// The investigation path still works, and needs the capability.
	if code, _ := call(t, h, "POST", "/v1/investigate",
		`{"subject":"customer:1","authority":"FIU","reference":"SAR-1"}`, ""); code != 403 {
		t.Errorf("investigate without the capability: got %d, want 403", code)
	}
	code, inv := call(t, h, "POST", "/v1/investigate",
		`{"subject":"customer:1","authority":"FIU","reference":"SAR-1"}`, "test-cap")
	if code != 200 {
		t.Fatalf("investigate: %d %v", code, inv)
	}
	if inv["key"] == nil || inv["key_id"] == nil {
		t.Error("the investigation returned no key")
	}

	// And the obligation refuses an early purge.
	if code, _ := call(t, h, "POST", "/v1/purge",
		`{"subject":"customer:1","reason":"tidying"}`, "test-cap"); code != http.StatusConflict {
		t.Errorf("purge of a live hold: got %d, want 409", code)
	}
}

// A class the deployment does not recognise is refused rather than defaulted.
func TestUnknownRetentionClassIsRefusedOverTheWire(t *testing.T) {
	h := testService(t)
	code, body := call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["a:1"],"values":["v0"],"retention_class":"sox"}`, "")
	if code != 400 {
		t.Errorf("got %d, want 400: %v", code, body)
	}
}

func TestHoldsNeedsTheCapability(t *testing.T) {
	h := testService(t)
	if code, _ := call(t, h, "GET", "/v1/holds", "", ""); code != 403 {
		t.Errorf("got %d, want 403", code)
	}
	if code, _ := call(t, h, "GET", "/v1/holds?within_days=x", "", "test-cap"); code != 400 {
		t.Errorf("bad within_days: got %d, want 400", code)
	}
}

// Every route that reads or mutates an identity sits behind the capability.
// Erasure is the most destructive operation the vault has — it destroys a
// person's keys permanently — and it was once the only such route left open,
// reachable by anyone with network access to the listener. The subject lookup
// is here too: ungated it is an enumeration oracle for key ids and group
// membership. This test names every one of them, so a route added without a
// gate fails here rather than in production.
func TestIdentityRoutesRequireTheCapability(t *testing.T) {
	h := testService(t)
	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/v1/decrypt", `{"subject":"a:1","ciphertext":"x"}`},
		{"GET", "/v1/subject?subject=a:1", ""},
		{"POST", "/v1/link", `{"subject":"a:1","master":"MC:1","authority":"MDM","reference":"M-1"}`},
		{"POST", "/v1/erase", `{"subject":"a:1","reason":"r"}`},
		{"GET", "/v1/rotation", ""},
		{"POST", "/v1/rotate", `{"from":1}`},
		{"GET", "/v1/holds", ""},
		{"POST", "/v1/investigate", `{"subject":"a:1","authority":"FIU","reference":"SAR-1"}`},
		{"POST", "/v1/purge", `{"subject":"a:1"}`},
	} {
		if code, _ := call(t, h, tc.method, tc.path, tc.body, ""); code != 403 {
			t.Errorf("%s %s with no capability: got %d, want 403", tc.method, tc.path, code)
		}
		if code, _ := call(t, h, tc.method, tc.path, tc.body, "wrong"); code != 403 {
			t.Errorf("%s %s with the wrong capability: got %d, want 403", tc.method, tc.path, code)
		}
	}
}
