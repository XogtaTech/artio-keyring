package api

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/keyvault/reveal"
)

var revealKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key -- test only: a throwaway RS256 signing key for the test's tokens; 2048 bits is RS256's minimum
	if err != nil {
		panic(err)
	}
	return k
}()

const revealIss = "https://orchestra.test/identity"

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func workloadToken(t *testing.T, sub string) string {
	t.Helper()
	return workloadTokenForRun(t, sub, "run-9")
}

func workloadTokenForRun(t *testing.T, sub, run string) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1"})
	c, _ := json.Marshal(map[string]any{
		"iss": revealIss, "aud": "artio-keyring", "sub": sub, "run_id": run,
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	in := b64u(h) + "." + b64u(c)
	d := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, revealKey, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64u(sig)
}

func testRevealPolicy(t *testing.T) *reveal.Policy {
	t.Helper()
	dir := t.TempDir()
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "k1", "n": b64u(revealKey.N.Bytes()),
		"e": b64u(big.NewInt(int64(revealKey.E)).Bytes()),
	}}})
	_ = os.WriteFile(filepath.Join(dir, "jwks.json"), jwks, 0o644)
	pol, _ := json.Marshal(map[string]any{
		"issuers": []map[string]string{{"issuer": revealIss, "jwks_file": "jwks.json"}},
		"grants": []map[string]any{{
			"id": "kyc-review", "principal": "risk/kyc-review", "purposes": []string{"kyc-review"},
			"columns": []string{"raw.customer.email"}, "classes": []string{"pii"},
			"max_rows_per_request": 3, "max_rows": 5,
			"not_after": time.Now().Add(time.Hour).Format(time.RFC3339),
		}},
	})
	path := filepath.Join(dir, "policy.json")
	_ = os.WriteFile(path, pol, 0o600)
	p, err := reveal.Load(path, reveal.Options{Audience: "artio-keyring"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func revealCall(t *testing.T, h http.Handler, bearer string, body any) (int, map[string]any) {
	t.Helper()
	return revealCallTo(t, h, "/v1/reveal/decrypt", bearer, body)
}

func revealCallTo(t *testing.T, h http.Handler, path, bearer string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	if bearer != "" {
		r.Header.Set("authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func revealLines(t *testing.T, log string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "reveal" {
			out = append(out, m)
		}
	}
	return out
}

// The engine's path end to end inside the vault: encrypt as the extract does,
// then read back with a workload identity and a grant, never the API token or
// the restricted capability.
func TestRevealDecryptsUnderAGrantAndAudits(t *testing.T) {
	var audit syncBuffer
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = testRevealPolicy(t)
		o.Logger = slog.New(slog.NewJSONHandler(&audit, nil))
	})
	code, enc := call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"raw.customer","subjects":["customer:1","customer:2"],`+
			`"values":["ada@example.test","grace@example.test"]}`, "")
	if code != 200 {
		t.Fatalf("encrypt: %d %v", code, enc)
	}
	sealed := enc["values"].([]any)
	body := map[string]any{
		"purpose": "kyc-review", "column": "raw.customer.email", "class": "pii", "query_id": "q-7",
		"subjects": []string{"customer:1", "customer:2"}, "values": sealed,
	}

	code, out := revealCall(t, h, workloadToken(t, "risk/kyc-review"), body)
	if code != 200 {
		t.Fatalf("reveal: %d %v", code, out)
	}
	vals := out["values"].([]any)
	if vals[0] != "ada@example.test" || vals[1] != "grace@example.test" {
		t.Fatalf("values %v", vals)
	}

	// Refusals: no identity, the API token is not an identity, a stranger, the
	// wrong purpose, over the per-request ceiling, and then the window spent.
	wrongPurpose := map[string]any{}
	for k, v := range body {
		wrongPurpose[k] = v
	}
	wrongPurpose["purpose"] = "marketing"
	four := map[string]any{}
	for k, v := range body {
		four[k] = v
	}
	four["subjects"] = []string{"customer:1", "customer:2", "customer:1", "customer:2"}
	four["values"] = []any{sealed[0], sealed[1], sealed[0], sealed[1]}
	cases := []struct {
		name, bearer string
		body         map[string]any
		code         int
		reason       string
	}{
		{"no identity", "", body, 401, "identity"},
		{"api token", testToken, body, 401, "identity"},
		{"stranger", workloadToken(t, "marketing/campaigns"), body, 403, "no-grant"},
		{"purpose", workloadToken(t, "risk/kyc-review"), wrongPurpose, 403, "purpose"},
		{"request limit", workloadToken(t, "risk/kyc-review"), four, 403, "request-limit"},
	}
	for _, c := range cases {
		code, out := revealCall(t, h, c.bearer, c.body)
		if code != c.code || out["reason"] != c.reason || out["values"] != nil {
			t.Errorf("%s: %d %v, want %d %s", c.name, code, out, c.code, c.reason)
		}
	}
	// 2 of 5 spent; 2 more fit, the next 2 do not.
	if code, out := revealCall(t, h, workloadToken(t, "risk/kyc-review"), body); code != 200 {
		t.Fatalf("second reveal: %d %v", code, out)
	}
	if code, out := revealCall(t, h, workloadToken(t, "risk/kyc-review"), body); code != 403 || out["reason"] != "volume" {
		t.Fatalf("volume: %d %v", code, out)
	}

	lines := revealLines(t, audit.String())
	if len(lines) != 8 {
		t.Fatalf("%d reveal lines, want 8", len(lines))
	}
	first := lines[0]
	for k, v := range map[string]any{
		"op": "decrypt", "outcome": "allowed", "principal": "risk/kyc-review", "purpose": "kyc-review",
		"column": "raw.customer.email", "class": "pii", "grant": "kyc-review", "run_id": "run-9",
		"query_id": "q-7", "requested": 2.0, "distinct": 2.0, "returned": 2.0,
	} {
		if first[k] != v {
			t.Errorf("audit %s = %v, want %v", k, first[k], v)
		}
	}
	if raw := audit.String(); strings.Contains(raw, "example.test") || strings.Contains(raw, "customer:1") ||
		strings.Contains(raw, sealed[0].(string)) {
		t.Error("the audit stream carries a value, a subject or a ciphertext")
	}
}

func TestRevealFailsClosedOnErasureAndUnknownSubjects(t *testing.T) {
	h, _ := testServiceSized(t, 0, func(o *Options) { o.Reveal = testRevealPolicy(t) })
	_, enc := call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"raw.customer","subjects":["customer:5"],"values":["x@example.test"]}`, "")
	sealed := enc["values"].([]any)
	if code, _ := call(t, h, "POST", "/v1/erase",
		`{"subject":"customer:5","reason":"DSR test"}`, "test-cap"); code != 200 {
		t.Fatalf("erase: %d", code)
	}
	req := func(subject string) map[string]any {
		return map[string]any{"purpose": "kyc-review", "column": "raw.customer.email", "class": "pii",
			"subjects": []string{subject}, "values": sealed}
	}
	code, out := revealCall(t, h, workloadToken(t, "risk/kyc-review"), req("customer:5"))
	if code != http.StatusGone || out["values"] != nil || strings.Contains(out["error"].(string), "customer:5") {
		t.Fatalf("erased: %d %v", code, out)
	}
	code, out = revealCall(t, h, workloadToken(t, "risk/kyc-review"), req("customer:404"))
	if code != http.StatusNotFound || out["values"] != nil {
		t.Fatalf("unknown: %d %v", code, out)
	}
}

func TestRevealIsNotRoutedWithoutAPolicy(t *testing.T) {
	h := testService(t)
	code, _ := revealCall(t, h, workloadToken(t, "risk/kyc-review"), map[string]any{})
	if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", code)
	}
}

// The check answers from the grant and opens and charges nothing: the
// grant's five values are all still there after any number of checks.
func TestRevealCheckAnswersFromTheGrant(t *testing.T) {
	var audit syncBuffer
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = testRevealPolicy(t)
		o.Logger = slog.New(slog.NewJSONHandler(&audit, nil))
	})
	who := workloadToken(t, "risk/kyc-review")
	ask := map[string]any{"purpose": "kyc-review", "column": "raw.customer.email", "class": "pii"}
	for i := 0; i < 20; i++ {
		code, out := revealCallTo(t, h, "/v1/reveal/check", who, ask)
		if code != 200 {
			t.Fatalf("check %d: %d %v", i, code, out)
		}
		if i == 0 {
			for k, v := range map[string]any{
				"allowed": true, "grant": "kyc-review", "principal": "risk/kyc-review",
				"purpose": "kyc-review", "column": "raw.customer.email", "class": "pii",
				"max_rows": 5.0, "max_rows_per_request": 3.0, "remaining": 5.0, "approvers": 0.0,
			} {
				if out[k] != v {
					t.Errorf("check %s = %v, want %v", k, out[k], v)
				}
			}
			if _, err := time.Parse(time.RFC3339, out["not_after"].(string)); err != nil {
				t.Errorf("not_after %v", out["not_after"])
			}
		}
	}

	// A reveal spends two; the check shows three left.
	code, enc := call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"raw.customer","subjects":["customer:1","customer:2"],"values":["a@example.test","b@example.test"]}`, "")
	if code != 200 {
		t.Fatalf("encrypt: %d", code)
	}
	if code, out := revealCall(t, h, who, map[string]any{
		"purpose": "kyc-review", "column": "raw.customer.email", "class": "pii",
		"subjects": []string{"customer:1", "customer:2"}, "values": enc["values"],
	}); code != 200 {
		t.Fatalf("reveal: %d %v", code, out)
	}
	if _, out := revealCallTo(t, h, "/v1/reveal/check", who, ask); out["remaining"] != 3.0 {
		t.Fatalf("remaining %v", out["remaining"])
	}

	other := map[string]any{"purpose": "marketing", "column": "raw.customer.email", "class": "pii"}
	cases := []struct {
		name, bearer string
		body         map[string]any
		code         int
		reason       string
		grant        any
	}{
		{"no identity", "", ask, 401, "identity", nil},
		{"api token", testToken, ask, 401, "identity", nil},
		{"stranger", workloadToken(t, "marketing/campaigns"), ask, 403, "no-grant", ""},
		{"purpose", who, other, 403, "purpose", "kyc-review"},
		{"column", who, map[string]any{"purpose": "kyc-review", "column": "raw.customer.phone", "class": "pii"}, 403, "column", "kyc-review"},
		{"unknown field", who, map[string]any{"purpose": "kyc-review", "column": "c", "class": "pii", "values": []string{}}, 400, "malformed", nil},
	}
	for _, c := range cases {
		code, out := revealCallTo(t, h, "/v1/reveal/check", c.bearer, c.body)
		if code != c.code || out["reason"] != c.reason || out["allowed"] != nil || out["grant"] != c.grant {
			t.Errorf("%s: %d %v, want %d %s grant %v", c.name, code, out, c.code, c.reason, c.grant)
		}
	}

	ops := map[string]int{}
	for _, l := range revealLines(t, audit.String()) {
		ops[l["op"].(string)+"/"+l["outcome"].(string)]++
	}
	if ops["check/allowed"] != 21 || ops["check/refused"] != 6 || ops["decrypt/allowed"] != 1 {
		t.Fatalf("audit ops %v", ops)
	}
}
