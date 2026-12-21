package api

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/sealed"
	"github.com/xogtatech/artio-keyring/keyvault/reveal"
	"github.com/xogtatech/artio-keyring/keyvault/revealstate"
)

// Keyring's reveal path has what Custody's has: an optional rate, bulk_above
// per run, a sealed bulk export bound to the grant's recipients, and grant
// counters in the vault's own database.

func kycGrant() map[string]any {
	return map[string]any{
		"id": "kyc-review", "principal": "risk/kyc-review", "purposes": []string{"kyc-review"},
		"columns": []string{"raw.customer.email"}, "classes": []string{"pii"},
		"max_rows_per_request": 100, "max_rows": 1000,
		"not_after": time.Now().Add(time.Hour).Format(time.RFC3339),
	}
}

// policyWith writes a reveal policy with extra top-level fields over state.
func policyWith(t *testing.T, extra map[string]any, state reveal.State, grants ...map[string]any) *reveal.Policy {
	t.Helper()
	dir := t.TempDir()
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "k1", "n": b64u(revealKey.N.Bytes()),
		"e": b64u(big.NewInt(int64(revealKey.E)).Bytes()),
	}}})
	_ = os.WriteFile(filepath.Join(dir, "jwks.json"), jwks, 0o644)
	doc := map[string]any{
		"issuers": []map[string]string{{"issuer": revealIss, "jwks_file": "jwks.json"}},
		"grants":  grants,
	}
	for k, v := range extra {
		doc[k] = v
	}
	pol, _ := json.Marshal(doc)
	path := filepath.Join(dir, "policy.json")
	_ = os.WriteFile(path, pol, 0o600)
	p, err := reveal.Load(path, reveal.Options{Audience: "artio-keyring", State: state})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// encryptEmails protects n values for customers 1..n and returns the
// request body that reads them back.
func encryptEmails(t *testing.T, h http.Handler, n int) map[string]any {
	t.Helper()
	subjects := make([]string, n)
	values := make([]string, n)
	for i := range subjects {
		subjects[i] = "customer:" + itoa(i+1)
		values[i] = "person" + itoa(i+1) + "@example.test"
	}
	raw, _ := json.Marshal(map[string]any{"dataset": "raw.customer", "subjects": subjects, "values": values})
	code, enc := call(t, h, "POST", "/v1/encrypt", string(raw), "")
	if code != 200 {
		t.Fatalf("encrypt: %d %v", code, enc)
	}
	return map[string]any{
		"purpose": "kyc-review", "column": "raw.customer.email", "class": "pii",
		"subjects": subjects, "values": enc["values"],
	}
}

func slice(body map[string]any, n int) map[string]any {
	out := map[string]any{}
	for k, v := range body {
		out[k] = v
	}
	out["subjects"] = body["subjects"].([]string)[:n]
	out["values"] = body["values"].([]any)[:n]
	return out
}

// A grant may carry a rate; Keyring applies it as Custody does (429 with
// Retry-After). It stays optional: a grant without one is not refused.
func TestRevealRateIsOptionalAndApplied(t *testing.T) {
	g := kycGrant()
	g["rate_per_second"] = 1
	g["burst"] = 2
	h, _ := testServiceSized(t, 0, func(o *Options) { o.Reveal = policyWith(t, nil, nil, g) })
	body := encryptEmails(t, h, 2)
	who := workloadToken(t, "risk/kyc-review")
	if code, out := revealCall(t, h, who, body); code != 200 {
		t.Fatalf("within the burst: %d %v", code, out)
	}
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/v1/reveal/decrypt", bytes.NewReader(raw))
	r.Header.Set("authorization", "Bearer "+who)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("retry-after") == "" {
		t.Fatalf("over the rate: %d %s", w.Code, w.Body)
	}
	// No rate on the grant: no rate refusal.
	h2, _ := testServiceSized(t, 0, func(o *Options) { o.Reveal = policyWith(t, nil, nil, kycGrant()) })
	body2 := encryptEmails(t, h2, 2)
	for i := 0; i < 5; i++ {
		if code, out := revealCall(t, h2, who, body2); code != 200 {
			t.Fatalf("no rate, request %d: %d %v", i, code, out)
		}
	}
}

// bulk_above holds a run on /v1/reveal/decrypt: past it, values leave only
// through the sealed export.
func TestRevealBulkAboveHoldsARun(t *testing.T) {
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = policyWith(t, map[string]any{"bulk_above": 3}, nil, kycGrant())
	})
	body := encryptEmails(t, h, 2)
	who := workloadToken(t, "risk/kyc-review") // run-9
	if code, out := revealCall(t, h, who, body); code != 200 {
		t.Fatalf("first: %d %v", code, out)
	}
	code, out := revealCall(t, h, who, body)
	if code != 403 || out["reason"] != "bulk" || !strings.Contains(out["error"].(string), "/v1/reveal/export") {
		t.Fatalf("above bulk_above: %d %v", code, out)
	}
	if code, out := revealCall(t, h, who, slice(body, 1)); code != 200 {
		t.Fatalf("to bulk_above: %d %v", code, out)
	}
}

func recipient(t *testing.T) (hpke.PrivateKey, []byte) {
	t.Helper()
	k, err := sealed.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k, k.PublicKey().Bytes()
}

func exportCall(t *testing.T, h http.Handler, bearer string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/v1/reveal/export", bytes.NewReader(raw))
	if bearer != "" {
		r.Header.Set("authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The sealed export: only to a key the grant names, two approvers above
// bulk_above, the grant's volume charged, and an artifact only the
// recipient opens, holding the values in order.
func TestRevealExportIsSealedToTheGrantsRecipient(t *testing.T) {
	priv, pub := recipient(t)
	_, otherPub := recipient(t)
	approved := kycGrant()
	approved["approved_by"] = []string{"alice", "bob"}
	approved["max_rows"] = 12
	approved["recipients"] = []string{reveal.RecipientFingerprint(pub)}
	solo := kycGrant()
	solo["id"] = "solo"
	solo["principal"] = "risk/solo"
	solo["recipients"] = []string{hex.EncodeToString(pub)}
	var audit syncBuffer
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = policyWith(t, map[string]any{"bulk_above": 3}, nil, approved, solo)
		o.Logger = slog.New(slog.NewJSONHandler(&audit, nil))
	})
	body := encryptEmails(t, h, 5)
	body["recipient_key"] = hex.EncodeToString(pub)
	body["recipient_name"] = "kyc-vendor"
	body["ttl_seconds"] = 3600
	who := workloadToken(t, "risk/kyc-review")

	// To another key: refused before anything is charged or opened.
	other := map[string]any{}
	for k, v := range body {
		other[k] = v
	}
	other["recipient_key"] = hex.EncodeToString(otherPub)
	if w := exportCall(t, h, who, other); w.Code != 403 || !strings.Contains(w.Body.String(), `"reason":"recipient"`) {
		t.Fatalf("unbound recipient: %d %s", w.Code, w.Body)
	}

	// Five values: above bulk_above (3), which an export does not answer to
	// once the grant names two approvers.
	w := exportCall(t, h, who, body)
	if w.Code != 200 || w.Header().Get("content-type") != "application/octet-stream" {
		t.Fatalf("export: %d %s", w.Code, w.Body)
	}
	var rows []string
	m, err := sealed.Open(bytes.NewReader(w.Body.Bytes()), priv, func(row []byte) error {
		var v string
		if err := json.Unmarshal(row, &v); err != nil {
			return err
		}
		rows = append(rows, v)
		return nil
	})
	if err != nil {
		t.Fatalf("the recipient could not open the export: %v", err)
	}
	if len(rows) != 5 || rows[0] != "person1@example.test" || rows[4] != "person5@example.test" {
		t.Fatalf("rows %v", rows)
	}
	if m.Recipient != reveal.RecipientFingerprint(pub) || m.Requester != "risk/kyc-review" || m.Rows != 5 ||
		strings.Join(m.Approvals, ",") != "alice,bob" || m.ExpiresAt.Sub(m.CreatedAt) != time.Hour {
		t.Fatalf("manifest %+v", m)
	}
	if w.Result().Trailer.Get("X-Rows") != "5" {
		t.Errorf("trailer %v", w.Result().Trailer)
	}
	otherPriv, _ := recipient(t)
	if _, err := sealed.Open(bytes.NewReader(w.Body.Bytes()), otherPriv, func([]byte) error { return nil }); err == nil {
		t.Fatal("another key opened the export")
	}

	// The window is charged with the whole export: 5 of 12, then 10, then
	// the next 5 are over.
	if w := exportCall(t, h, who, body); w.Code != 200 {
		t.Fatalf("second export: %d", w.Code)
	}
	if w := exportCall(t, h, who, body); w.Code != 403 || !strings.Contains(w.Body.String(), `"reason":"volume"`) {
		t.Fatalf("over volume: %d %s", w.Code, w.Body)
	}

	// No approvers: above bulk_above refused, at it allowed.
	soloWho := workloadToken(t, "risk/solo")
	if w := exportCall(t, h, soloWho, body); w.Code != 403 || !strings.Contains(w.Body.String(), `"reason":"approval"`) {
		t.Fatalf("unapproved above bulk_above: %d %s", w.Code, w.Body)
	}
	small := slice(body, 3)
	if w := exportCall(t, h, soloWho, small); w.Code != 200 {
		t.Fatalf("unapproved at bulk_above: %d %s", w.Code, w.Body)
	}

	// The caller's mistakes are refused before anything is charged.
	for name, mut := range map[string]func(map[string]any){
		"not hex":       func(b map[string]any) { b["recipient_key"] = "zz" },
		"classical key": func(b map[string]any) { b["recipient_key"] = strings.Repeat("ab", 32) },
		"long label":    func(b map[string]any) { b["recipient_name"] = strings.Repeat("n", 129) },
		"mismatched":    func(b map[string]any) { b["subjects"] = []string{"customer:1"} },
		"approvals":     func(b map[string]any) { b["approvals"] = []string{"mallory", "eve"} },
	} {
		b := map[string]any{}
		for k, v := range small {
			b[k] = v
		}
		mut(b)
		if w := exportCall(t, h, soloWho, b); w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if w := exportCall(t, h, "", body); w.Code != 401 {
		t.Errorf("no identity: %d", w.Code)
	}
	if raw := audit.String(); strings.Contains(raw, "example.test") || strings.Contains(raw, "customer:1") {
		t.Error("the audit stream carries a value or a subject")
	}
	var exportLines int
	for _, l := range revealLines(t, audit.String()) {
		if l["op"] == "export" {
			exportLines++
		}
	}
	if exportLines == 0 {
		t.Error("no export audit lines")
	}
}

// statePool opens a pool on the schema testServiceSized made for this test.
func statePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(os.Getenv("ARTIO_KEYRING_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "t_" + strings.ToLower(strings.NewReplacer("/", "_", "-", "_").Replace(t.Name()))
	p, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

type dbState struct{ s *revealstate.Store }

func (d dbState) Charge(ctx context.Context, c reveal.Charge) (reveal.Outcome, error) {
	o, err := d.s.Charge(ctx, revealstate.Charge(c))
	return reveal.Outcome(o), err
}
func (d dbState) Refund(ctx context.Context, r reveal.Refund) error {
	return d.s.Refund(ctx, revealstate.Refund(r))
}
func (d dbState) Used(ctx context.Context, g string, w time.Duration, now time.Time) (int64, error) {
	return d.s.Used(ctx, g, w, now)
}

// Two artio-keyringd instances over one database, each with its own policy
// and its own pool: one ceiling, one run count, and a restarted instance
// resumes them.
func TestRevealCountersAreSharedThroughTheDatabase(t *testing.T) {
	g := kycGrant()
	g["max_rows"] = 6
	h1, st := testServiceSized(t, 0, nil)
	instance := func() http.Handler {
		rs, err := revealstate.New(statePool(t))
		if err != nil {
			t.Fatal(err)
		}
		if err := rs.Ping(context.Background()); err != nil {
			t.Fatal(err)
		}
		return Routes(Options{
			Store: st, RestrictedCapability: "test-cap", APIToken: testToken,
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Reveal: policyWith(t, map[string]any{"bulk_above": 4}, dbState{rs}, g),
		})
	}
	a, b := instance(), instance()
	body := encryptEmails(t, h1, 3)
	who := workloadToken(t, "risk/kyc-review") // run-9
	if code, out := revealCall(t, a, who, body); code != 200 {
		t.Fatalf("a: %d %v", code, out)
	}
	// run-9, and the grant, are at 3 of 4 on every instance.
	if code, out := revealCall(t, b, who, slice(body, 2)); code != 403 || out["reason"] != "bulk" {
		t.Fatalf("b, bulk_above across instances: %d %v", code, out)
	}
	if code, out := revealCall(t, b, who, slice(body, 1)); code != 200 {
		t.Fatalf("b, to bulk_above: %d %v", code, out)
	}
	// A restarted instance: the grant has revealed its 4 in the clear, so
	// another run is refused too.
	c := instance()
	who2 := workloadTokenForRun(t, "risk/kyc-review", "run-10")
	if code, out := revealCall(t, c, who2, slice(body, 1)); code != 403 || out["reason"] != "bulk" {
		t.Fatalf("restarted, the grant's bulk_above: %d %v", code, out)
	}
	if code, out := revealCall(t, a, who2, slice(body, 1)); code != 403 || out["reason"] != "bulk" {
		t.Fatalf("a, the grant's bulk_above spent elsewhere: %d %v", code, out)
	}
}

type downState struct{}

func (downState) Charge(context.Context, reveal.Charge) (reveal.Outcome, error) {
	return reveal.Outcome{}, errors.New("database unreachable")
}
func (downState) Used(context.Context, string, time.Duration, time.Time) (int64, error) {
	return 0, errors.New("database unreachable")
}
func (downState) Refund(context.Context, reveal.Refund) error {
	return errors.New("database unreachable")
}

// Counters that cannot be read are not ceilings: 503, nothing opened.
func TestRevealFailsClosedWithoutItsCounters(t *testing.T) {
	h, _ := testServiceSized(t, 0, func(o *Options) { o.Reveal = policyWith(t, nil, downState{}, kycGrant()) })
	body := encryptEmails(t, h, 1)
	who := workloadToken(t, "risk/kyc-review")
	if code, out := revealCall(t, h, who, body); code != 503 || out["reason"] != "state" || out["values"] != nil {
		t.Fatalf("decrypt: %d %v", code, out)
	}
	if code, out := revealCallTo(t, h, "/v1/reveal/check", who,
		map[string]any{"purpose": "kyc-review", "column": "raw.customer.email", "class": "pii"}); code != 503 {
		t.Fatalf("check: %d %v", code, out)
	}
}
