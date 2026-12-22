package reveal

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key -- test only: a throwaway RS256 signing key for the test's tokens; 2048 bits is RS256's minimum
	if err != nil {
		panic(err)
	}
	return k
}()

const testIss = "https://issuer.test"

// recipientPub and otherPub are two MLKEM768-X25519 export recipients.
var recipientPub, otherPub = func() ([]byte, []byte) {
	gen := func() []byte {
		k, err := hpke.MLKEM768X25519().GenerateKey()
		if err != nil {
			panic(err)
		}
		return k.PublicKey().Bytes()
	}
	return gen(), gen()
}()

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signWith(t *testing.T, alg string, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": "k1"})
	c, _ := json.Marshal(claims)
	in := enc(h) + "." + enc(c)
	switch alg {
	case "RS256":
		d := sha256.Sum256([]byte(in))
		sig, err := rsa.SignPKCS1v15(rand.Reader, testKey, crypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return in + "." + enc(sig)
	case "HS256":
		m := hmac.New(sha256.New, []byte("guessable"))
		m.Write([]byte(in))
		return in + "." + enc(m.Sum(nil))
	default:
		return in + "."
	}
}

func claimsFor(sub string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": testIss, "aud": "artio-custody", "sub": sub,
		"exp": now.Add(10 * time.Minute).Unix(), "nbf": now.Unix(),
		"run_id": "run-7", "project": "payments", "job": "recon",
	}
}

func writeJWKS(t *testing.T, dir string) {
	t.Helper()
	doc := map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
		"n": enc(testKey.N.Bytes()), "e": enc(big.NewInt(int64(testKey.E)).Bytes()),
	}}}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(dir, "jwks.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func baseGrant() map[string]any {
	return map[string]any{
		"id": "recon", "principal": "payments/recon", "purposes": []string{"chargeback"},
		"columns": []string{"raw.card_txn.card_number"}, "classes": []string{"pci"},
		"max_rows_per_request": 100, "max_rows": 250, "window": "1h",
		"rate_per_second": 1000, "not_after": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		"cde_attested": true,
	}
}

func loadPolicy(t *testing.T, grants []map[string]any, o Options) (*Policy, error) {
	t.Helper()
	return loadPolicyWith(t, nil, grants, o)
}

// loadPolicyWith adds top-level policy fields (bulk_above, …) to the file.
func loadPolicyWith(t *testing.T, extra map[string]any, grants []map[string]any, o Options) (*Policy, error) {
	t.Helper()
	dir := t.TempDir()
	writeJWKS(t, dir)
	doc := map[string]any{
		"issuers": []map[string]string{{"issuer": testIss, "jwks_file": "jwks.json"}},
		"grants":  grants,
	}
	for k, v := range extra {
		doc[k] = v
	}
	b, _ := json.Marshal(doc)
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if o.Audience == "" {
		o.Audience = "artio-custody"
	}
	return Load(path, o)
}

func mustPolicy(t *testing.T, grants ...map[string]any) *Policy {
	t.Helper()
	p, err := loadPolicy(t, grants, Options{RequireCDE: true, RequireRate: true})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifyAcceptsAGoodToken(t *testing.T) {
	p := mustPolicy(t, baseGrant())
	id, err := p.Verifier.Verify(signWith(t, "RS256", claimsFor("payments/recon")))
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != "payments/recon" || id.RunID != "run-7" || id.Job != "payments/recon" || id.Issuer != testIss {
		t.Fatalf("identity %+v", id)
	}
}

func TestVerifyRefusesWhatItMust(t *testing.T) {
	p := mustPolicy(t, baseGrant())
	expired := claimsFor("x")
	expired["exp"] = time.Now().Add(-5 * time.Minute).Unix()
	future := claimsFor("x")
	future["nbf"] = time.Now().Add(10 * time.Minute).Unix()
	otherAud := claimsFor("x")
	otherAud["aud"] = "artio-keyring"
	otherIss := claimsFor("x")
	otherIss["iss"] = "https://elsewhere.test"
	noExp := claimsFor("x")
	delete(noExp, "exp")
	noSub := claimsFor("")
	good := signWith(t, "RS256", claimsFor("x"))
	tampered := good[:strings.LastIndex(good, ".")-4] + "AAAA" + good[strings.LastIndex(good, "."):]

	cases := map[string]string{
		"none":         signWith(t, "none", claimsFor("x")),
		"hs256":        signWith(t, "HS256", claimsFor("x")),
		"expired":      signWith(t, "RS256", expired),
		"not yet":      signWith(t, "RS256", future),
		"audience":     signWith(t, "RS256", otherAud),
		"issuer":       signWith(t, "RS256", otherIss),
		"no expiry":    signWith(t, "RS256", noExp),
		"no subject":   signWith(t, "RS256", noSub),
		"tampered":     tampered,
		"empty":        "",
		"not a JWS":    "abc.def",
		"garbage b64":  "!!.!!.!!",
		"huge":         strings.Repeat("a", 20000),
		"audience arr": "",
	}
	arr := claimsFor("x")
	arr["aud"] = []string{"artio-keyring", "other"}
	cases["audience arr"] = signWith(t, "RS256", arr)
	for name, tok := range cases {
		if _, err := p.Verifier.Verify(tok); !errors.Is(err, ErrIdentity) {
			t.Errorf("%s: got %v, want ErrIdentity", name, err)
		}
	}
	// A list audience that includes ours is accepted.
	arr["aud"] = []string{"other", "artio-custody"}
	if _, err := p.Verifier.Verify(signWith(t, "RS256", arr)); err != nil {
		t.Errorf("audience list including ours: %v", err)
	}
}

func TestPolicyRefusesUnboundedOrUnapprovedGrants(t *testing.T) {
	mutate := func(f func(g map[string]any)) map[string]any {
		g := baseGrant()
		f(g)
		return g
	}
	cases := map[string]map[string]any{
		"no not_after":      mutate(func(g map[string]any) { delete(g, "not_after") }),
		"no max_rows":       mutate(func(g map[string]any) { delete(g, "max_rows") }),
		"no per-request":    mutate(func(g map[string]any) { delete(g, "max_rows_per_request") }),
		"no purpose":        mutate(func(g map[string]any) { g["purposes"] = []string{} }),
		"bad purpose":       mutate(func(g map[string]any) { g["purposes"] = []string{"Charge Back"} }),
		"no column":         mutate(func(g map[string]any) { g["columns"] = []string{} }),
		"no class":          mutate(func(g map[string]any) { g["classes"] = []string{} }),
		"not attested":      mutate(func(g map[string]any) { g["cde_attested"] = false }),
		"no rate":           mutate(func(g map[string]any) { delete(g, "rate_per_second") }),
		"bulk one approver": mutate(func(g map[string]any) { g["max_rows"] = 5_000_000; g["approved_by"] = []string{"alice"} }),
		"bulk self-approved": mutate(func(g map[string]any) {
			g["max_rows"] = 5_000_000
			g["approved_by"] = []string{"alice", "payments/recon"}
		}),
		"bad window": mutate(func(g map[string]any) { g["window"] = "soon" }),
	}
	for name, g := range cases {
		if _, err := loadPolicy(t, []map[string]any{g}, Options{RequireCDE: true, RequireRate: true}); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	bulk := baseGrant()
	bulk["max_rows"] = 5_000_000
	bulk["approved_by"] = []string{"alice", "bob"}
	if _, err := loadPolicy(t, []map[string]any{bulk}, Options{RequireCDE: true, RequireRate: true}); err != nil {
		t.Errorf("approved bulk grant: %v", err)
	}
	// Keyring does not require attestation or a rate.
	plain := baseGrant()
	delete(plain, "cde_attested")
	delete(plain, "rate_per_second")
	if _, err := loadPolicy(t, []map[string]any{plain}, Options{Audience: "artio-keyring"}); err != nil {
		t.Errorf("keyring grant: %v", err)
	}
}

func reason(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return "<" + errString(err) + ">"
}

func errString(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}

func TestAuthorizeChecksEveryTerm(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	g := baseGrant()
	p, err := loadPolicy(t, []map[string]any{g}, Options{RequireCDE: true, RequireRate: true, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	who := Identity{Subject: "payments/recon"}
	ok := Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci", Rows: 100}

	if grant, err := p.Authorize(t.Context(), who, ok); err != nil || grant != "recon" {
		t.Fatalf("allowed request: %v %v", grant, err)
	}
	cases := []struct {
		name string
		id   Identity
		req  Request
		want string
	}{
		{"stranger", Identity{Subject: "someone/else"}, ok, ReasonNoGrant},
		{"purpose", who, Request{Purpose: "marketing", Column: ok.Column, Class: "pci", Rows: 1}, ReasonPurpose},
		{"column", who, Request{Purpose: "chargeback", Column: "raw.card_txn.cvv", Class: "pci", Rows: 1}, ReasonColumn},
		{"class", who, Request{Purpose: "chargeback", Column: ok.Column, Class: "pii", Rows: 1}, ReasonClass},
		{"request limit", who, Request{Purpose: "chargeback", Column: ok.Column, Class: "pci", Rows: 101}, ReasonRequestLimit},
		{"bound purpose", Identity{Subject: "payments/recon", Purpose: "fraud"}, ok, ReasonPurpose},
		{"malformed", who, Request{Purpose: "", Column: ok.Column, Class: "pci", Rows: 1}, ReasonMalformed},
	}
	for _, c := range cases {
		if _, err := p.Authorize(t.Context(), c.id, c.req); reason(err) != c.want {
			t.Errorf("%s: got %s, want %s", c.name, reason(err), c.want)
		}
	}
	// 100 spent of 250: a second 100 fits, a third does not.
	if _, err := p.Authorize(t.Context(), who, ok); err != nil {
		t.Fatalf("second request: %v", err)
	}
	if _, err := p.Authorize(t.Context(), who, ok); reason(err) != ReasonVolume {
		t.Fatalf("volume: got %s", reason(err))
	}
	// The window rolls over.
	now = now.Add(time.Hour + 2*time.Minute) // a window and a slot
	if _, err := p.Authorize(t.Context(), who, ok); err != nil {
		t.Fatalf("after the window: %v", err)
	}
	// Past not_after.
	now = now.Add(48 * time.Hour)
	if _, err := p.Authorize(t.Context(), who, ok); reason(err) != ReasonExpired {
		t.Fatalf("expired grant: got %s", reason(err))
	}
}

func TestAuthorizeRateLimits(t *testing.T) {
	now := time.Now()
	g := baseGrant()
	g["rate_per_second"] = 10
	g["burst"] = 100
	g["max_rows"] = 10000
	p, err := loadPolicy(t, []map[string]any{g}, Options{RequireCDE: true, RequireRate: true,
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	who := Identity{Subject: "payments/recon"}
	req := Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci", Rows: 100}
	if _, err := p.Authorize(t.Context(), who, req); err != nil {
		t.Fatal(err)
	}
	_, err = p.Authorize(t.Context(), who, req)
	var r *Refusal
	if !errors.As(err, &r) || r.Reason != ReasonRate || r.RetryAfter <= 0 {
		t.Fatalf("rate: %v", err)
	}
	now = now.Add(10 * time.Second)
	if _, err := p.Authorize(t.Context(), who, req); err != nil {
		t.Fatalf("after refill: %v", err)
	}
}

func TestClosestGrantNamesTheRefusal(t *testing.T) {
	a := baseGrant()
	a["id"] = "a"
	b := baseGrant()
	b["id"] = "b"
	b["purposes"] = []string{"fraud-review"}
	b["columns"] = []string{"*"}
	p := mustPolicy(t, a, b)
	// Purpose matches b only; column "*" matches; class does not.
	_, err := p.Authorize(t.Context(), Identity{Subject: "payments/recon"},
		Request{Purpose: "fraud-review", Column: "x.y", Class: "pii", Rows: 1})
	var r *Refusal
	if !errors.As(err, &r) || r.Reason != ReasonClass || r.Grant != "b" {
		t.Fatalf("got %+v", err)
	}
	// And "*" allows any column of the listed class.
	if g, err := p.Authorize(t.Context(), Identity{Subject: "payments/recon"},
		Request{Purpose: "fraud-review", Column: "x.y", Class: "pci", Rows: 1}); err != nil || g != "b" {
		t.Fatalf("wildcard column: %v %v", g, err)
	}
}

func TestRefusalErrorsNeverCarryValues(t *testing.T) {
	r := &Refusal{Reason: ReasonVolume, Detail: "x"}
	if !errors.Is(r, ErrRefused) {
		t.Fatal("refusal does not wrap ErrRefused")
	}
}

func TestCheckChargesNothing(t *testing.T) {
	now := time.Now()
	p, err := loadPolicy(t, []map[string]any{baseGrant()}, Options{RequireCDE: true, RequireRate: true,
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	who := Identity{Subject: "payments/recon"}
	req := Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci", Rows: 100}
	// Asking, however often and however large, spends nothing: not the
	// volume, not the rate, and the per-request ceiling is not consulted.
	for i := 0; i < 1000; i++ {
		info, err := p.Check(t.Context(), who, Request{Purpose: req.Purpose, Column: req.Column, Class: req.Class, Rows: 1_000_000})
		if err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
		if info.ID != "recon" || info.Remaining != 250 || info.MaxRows != 250 || info.MaxRowsPerRequest != 100 ||
			info.Principal != "payments/recon" || info.NotAfter.IsZero() {
			t.Fatalf("check %d: %+v", i, info)
		}
	}
	// The grant's full 250 is still there: 100 + 100 fit, the third does not.
	for i := 0; i < 2; i++ {
		if _, err := p.Authorize(t.Context(), who, req); err != nil {
			t.Fatalf("authorize %d after checks: %v", i, err)
		}
	}
	if info, err := p.Check(t.Context(), who, req); err != nil || info.Remaining != 50 {
		t.Fatalf("remaining after 200 spent: %+v %v", info, err)
	}
	if _, err := p.Authorize(t.Context(), who, req); reason(err) != ReasonVolume {
		t.Fatalf("volume: %s", reason(err))
	}
	// The window rolls over and the remaining count with it.
	now = now.Add(time.Hour + 2*time.Minute) // a window and a slot
	if info, err := p.Check(t.Context(), who, req); err != nil || info.Remaining != 250 {
		t.Fatalf("remaining after the window: %+v %v", info, err)
	}
}

func TestCheckRefusesAsAuthorizeDoes(t *testing.T) {
	now := time.Now()
	g := baseGrant()
	g["approved_by"] = []string{"alice", "Alice", "payments/recon", "bob"}
	p, err := loadPolicy(t, []map[string]any{g}, Options{RequireCDE: true, RequireRate: true,
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	who := Identity{Subject: "payments/recon"}
	col := "raw.card_txn.card_number"
	info, err := p.Check(t.Context(), who, Request{Purpose: "chargeback", Column: col, Class: "pci"})
	if err != nil || len(info.Approvers) != 2 {
		t.Fatalf("approvers (distinct, not the principal): %+v %v", info, err)
	}
	cases := []struct {
		name string
		id   Identity
		req  Request
		want string
	}{
		{"no grant", Identity{Subject: "someone/else"}, Request{Purpose: "chargeback", Column: col, Class: "pci"}, ReasonNoGrant},
		{"purpose", who, Request{Purpose: "marketing", Column: col, Class: "pci"}, ReasonPurpose},
		{"column", who, Request{Purpose: "chargeback", Column: "raw.card_txn.cvv", Class: "pci"}, ReasonColumn},
		{"class", who, Request{Purpose: "chargeback", Column: col, Class: "pii"}, ReasonClass},
		{"bound purpose", Identity{Subject: "payments/recon", Purpose: "fraud"},
			Request{Purpose: "chargeback", Column: col, Class: "pci"}, ReasonPurpose},
		{"malformed", who, Request{Column: col, Class: "pci"}, ReasonMalformed},
	}
	for _, c := range cases {
		info, err := p.Check(t.Context(), c.id, c.req)
		if reason(err) != c.want || info != nil {
			t.Errorf("%s: got %s %+v, want %s", c.name, reason(err), info, c.want)
		}
		if _, aerr := p.Authorize(t.Context(), c.id, c.req); reason(aerr) != reason(err) {
			t.Errorf("%s: Check says %s, Authorize says %s", c.name, reason(err), reason(aerr))
		}
	}
	// A bound purpose that matches is allowed.
	if _, err := p.Check(t.Context(), Identity{Subject: "payments/recon", Purpose: "chargeback"},
		Request{Purpose: "chargeback", Column: col, Class: "pci"}); err != nil {
		t.Errorf("bound purpose matching: %v", err)
	}
	now = now.Add(48 * time.Hour)
	var r *Refusal
	if _, err := p.Check(t.Context(), who, Request{Purpose: "chargeback", Column: col, Class: "pci"}); !errors.As(err, &r) ||
		r.Reason != ReasonExpired || r.Grant != "recon" {
		t.Fatalf("expired: %v", err)
	}
}

// bulk_above holds a run (across grants, since a run is the identity's) and
// a grant (across runs, over its window): past either, values leave only
// through the sealed export.
func TestBulkAboveCountsPerRunAndPerGrant(t *testing.T) {
	now := time.Now()
	g := baseGrant()
	g["max_rows"] = 10000
	other := baseGrant()
	other["id"], other["columns"] = "recon-2", []string{"raw.card_txn.card_number_2"}
	load := func() *Policy {
		p, err := loadPolicyWith(t, map[string]any{"bulk_above": 150}, []map[string]any{g, other},
			Options{RequireCDE: true, RequireRate: true, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := load()
	if p.BulkAbove() != 150 {
		t.Fatalf("bulk_above %d", p.BulkAbove())
	}
	req := func(col string, rows int) Request {
		return Request{Purpose: "chargeback", Column: col, Class: "pci", Rows: rows, CountRun: true}
	}
	col, col2 := "raw.card_txn.card_number", "raw.card_txn.card_number_2"
	runA := Identity{Issuer: testIss, Subject: "payments/recon", RunID: "a", Expires: now.Add(10 * time.Minute)}
	runB := Identity{Issuer: testIss, Subject: "payments/recon", RunID: "b", Expires: now.Add(10 * time.Minute)}
	if _, err := p.Authorize(t.Context(), runA, req(col, 100)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Authorize(t.Context(), runA, req(col, 50)); err != nil {
		t.Fatalf("up to the threshold: %v", err)
	}
	var r *Refusal
	if _, err := p.Authorize(t.Context(), runA, req(col, 1)); !errors.As(err, &r) || r.Reason != ReasonBulk ||
		!strings.Contains(r.Detail, "above 150 per run, or per grant") || !strings.Contains(r.Detail, "/v1/reveal/export") {
		t.Fatalf("above the threshold: %v", err)
	}
	// Another run on the same grant: the grant has revealed its 150 in the
	// clear this window, so it is refused too; the refusals spent nothing.
	if _, err := p.Authorize(t.Context(), runB, req(col, 1)); reason(err) != ReasonBulk {
		t.Fatalf("second run on the grant: %s", reason(err))
	}
	if info, _ := p.Check(t.Context(), runA, req(col, 1)); info.Remaining != 10000-150 {
		t.Fatalf("remaining %d, want %d", info.Remaining, 10000-150)
	}
	// The run is held across grants: run a has revealed 150 and the other
	// grant's clear count is untouched, but the run's is not.
	if _, err := p.Authorize(t.Context(), runA, req(col2, 1)); reason(err) != ReasonBulk {
		t.Fatalf("run a on another grant: %s", reason(err))
	}
	if _, err := p.Authorize(t.Context(), runB, req(col2, 100)); err != nil {
		t.Fatalf("run b on another grant: %v", err)
	}
	// Without run_id the token's jti names the run.
	p = load()
	now = now.Add(time.Hour + 2*time.Minute)
	j1 := Identity{Issuer: testIss, Subject: "payments/recon", JTI: "j1", Expires: now.Add(10 * time.Minute)}
	if _, err := p.Authorize(t.Context(), j1, req(col, 100)); err != nil {
		t.Fatalf("jti run: %v", err)
	}
	if _, err := p.Authorize(t.Context(), j1, req(col2, 100)); reason(err) != ReasonBulk {
		t.Fatalf("jti run above: %s", reason(err))
	}
	// Once the window has passed and the token expired, the run and the
	// grant start again.
	now = now.Add(time.Hour + 2*time.Minute)
	j1.Expires = now.Add(10 * time.Minute)
	if _, err := p.Authorize(t.Context(), j1, req(col, 150)); err == nil {
		t.Fatal("150 in one request is above max_rows_per_request")
	}
	if _, err := p.Authorize(t.Context(), j1, req(col, 100)); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestBulkAboveDefaultsToTheExportThreshold(t *testing.T) {
	p := mustPolicy(t, baseGrant())
	if p.BulkAbove() != DefaultBulkAbove || DefaultBulkAbove != 10_000 {
		t.Fatalf("bulk_above %d", p.BulkAbove())
	}
	if _, err := loadPolicyWith(t, map[string]any{"bulk_above": -1}, []map[string]any{baseGrant()},
		Options{RequireCDE: true, RequireRate: true}); err == nil {
		t.Fatal("negative bulk_above loaded")
	}
}

func TestExportSkipsTheRequestCeilingRateAndRunButNotVolume(t *testing.T) {
	now := time.Now()
	g := baseGrant()
	g["max_rows"] = 1000
	g["rate_per_second"] = 1
	g["burst"] = 1
	g["approved_by"] = []string{"alice", "bob"}
	g["recipients"] = []string{RecipientFingerprint(recipientPub)}
	unapproved := baseGrant()
	unapproved["id"] = "solo"
	unapproved["principal"] = "payments/solo"
	unapproved["max_rows"] = 1000
	unapproved["recipients"] = []string{hex.EncodeToString(recipientPub)}
	p, err := loadPolicyWith(t, map[string]any{"bulk_above": 300}, []map[string]any{g, unapproved},
		Options{RequireCDE: true, RequireRate: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	who := Identity{Subject: "payments/recon", RunID: "r", Expires: now.Add(time.Minute)}
	exp := Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci",
		Rows: 600, Export: true, CountRun: true, RecipientKey: recipientPub}
	if g, err := p.Authorize(t.Context(), who, exp); err != nil || g != "recon" {
		t.Fatalf("export above per-request, rate and bulk_above: %v %v", g, err)
	}
	if got := p.Approvers("recon"); len(got) != 2 {
		t.Fatalf("approvers %v", got)
	}
	if _, err := p.Authorize(t.Context(), who, exp); reason(err) != ReasonVolume {
		t.Fatalf("volume still bounds exports: %s", reason(err))
	}
	// Above bulk_above an export needs two approvers on the grant.
	solo := Identity{Subject: "payments/solo"}
	exp.Rows = 301
	if _, err := p.Authorize(t.Context(), solo, exp); reason(err) != ReasonApproval {
		t.Fatalf("unapproved export: %s", reason(err))
	}
	exp.Rows = 300
	if _, err := p.Authorize(t.Context(), solo, exp); err != nil {
		t.Fatalf("unapproved export at the threshold: %v", err)
	}
}

// An export is sealed only to a key the grant names, by key or fingerprint;
// any other key, or a grant naming none, is refused before anything is
// charged.
func TestExportRecipientIsBoundToTheGrant(t *testing.T) {
	g := baseGrant()
	g["recipients"] = []string{RecipientFingerprint(recipientPub)}
	none := baseGrant()
	none["id"] = "none"
	none["principal"] = "payments/none"
	p := mustPolicy(t, g, none)
	exp := Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci", Rows: 10, Export: true}

	who := Identity{Subject: "payments/recon"}
	for name, key := range map[string][]byte{"another key": otherPub, "no key": nil} {
		exp.RecipientKey = key
		if _, err := p.Authorize(t.Context(), who, exp); reason(err) != ReasonRecipient {
			t.Fatalf("%s: %s", name, reason(err))
		}
	}
	if info, _ := p.Check(t.Context(), who, Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci"}); info.Remaining != 250 {
		t.Fatalf("a refused export was charged: remaining %d", info.Remaining)
	}
	exp.RecipientKey = recipientPub
	if _, err := p.Authorize(t.Context(), who, exp); err != nil {
		t.Fatalf("the grant's own recipient: %v", err)
	}
	if _, err := p.Authorize(t.Context(), Identity{Subject: "payments/none"}, exp); reason(err) != ReasonRecipient {
		t.Fatalf("a grant naming no recipients exported: %s", reason(err))
	}

	for _, bad := range []string{"sha256:abc", "deadbeef", "not hex"} {
		g := baseGrant()
		g["recipients"] = []string{bad}
		if _, err := loadPolicy(t, []map[string]any{g}, Options{RequireCDE: true, RequireRate: true}); err == nil {
			t.Fatalf("recipient %q loaded", bad)
		}
	}
}

// The counters are the State's, not the Policy's: a policy loaded again over
// the same State (a restart) keeps them, and two policies over one State (two
// replicas) share one ceiling and one run count.
func TestCountersLiveInTheState(t *testing.T) {
	now := time.Now()
	state := NewMemoryState()
	g := baseGrant()
	g["max_rows"] = 400
	g["max_rows_per_request"] = 1000
	g["rate_per_second"] = 1_000_000
	load := func() *Policy {
		p, err := loadPolicyWith(t, map[string]any{"bulk_above": 300}, []map[string]any{g},
			Options{RequireCDE: true, RequireRate: true, State: state, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	req := func(rows int, run bool) Request {
		return Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci", Rows: rows, CountRun: run}
	}
	a := Identity{Issuer: testIss, Subject: "payments/recon", RunID: "a", Expires: now.Add(time.Hour)}

	first := load()
	if _, err := first.Authorize(t.Context(), a, req(200, true)); err != nil {
		t.Fatal(err)
	}
	restarted := load()
	if info, _ := restarted.Check(t.Context(), a, req(1, true)); info.Remaining != 200 {
		t.Fatalf("after a restart: remaining %d, want 200", info.Remaining)
	}
	replica := load()
	// The run is at 200 of 300 on either replica.
	if _, err := replica.Authorize(t.Context(), a, req(101, true)); reason(err) != ReasonBulk {
		t.Fatalf("bulk_above across replicas: %s", reason(err))
	}
	if _, err := restarted.Authorize(t.Context(), a, req(100, true)); err != nil {
		t.Fatalf("up to bulk_above: %v", err)
	}
	b := Identity{Issuer: testIss, Subject: "payments/recon", RunID: "b", Expires: now.Add(time.Hour)}
	// The grant has revealed 300 of its 300 in the clear, on any replica.
	if _, err := replica.Authorize(t.Context(), b, req(1, true)); reason(err) != ReasonBulk {
		t.Fatalf("the grant's bulk_above across replicas: %s", reason(err))
	}
	// 300 of 400 spent across three policies; the ceiling is one ceiling.
	if _, err := first.Authorize(t.Context(), b, req(101, false)); reason(err) != ReasonVolume {
		t.Fatalf("volume across replicas: %s", reason(err))
	}
}

type brokenState struct{}

func (brokenState) Charge(context.Context, Charge) (Outcome, error) {
	return Outcome{}, errors.New("database unreachable")
}
func (brokenState) Used(context.Context, string, time.Duration, time.Time) (int64, error) {
	return 0, errors.New("database unreachable")
}
func (brokenState) Refund(context.Context, Refund) error {
	return errors.New("database unreachable")
}

// A ceiling that cannot be checked is not one: an unreachable State refuses
// with an error that is not a policy refusal.
func TestUnreachableStateFailsClosed(t *testing.T) {
	p, err := loadPolicy(t, []map[string]any{baseGrant()}, Options{RequireCDE: true, RequireRate: true, State: brokenState{}})
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci", Rows: 1}
	g, err := p.Authorize(t.Context(), Identity{Subject: "payments/recon"}, req)
	var r *Refusal
	if err == nil || g != "" || errors.As(err, &r) {
		t.Fatalf("unreachable state: grant %q, err %v", g, err)
	}
	if _, err := p.Check(t.Context(), Identity{Subject: "payments/recon"}, req); err == nil || errors.As(err, &r) {
		t.Fatalf("check with unreachable state: %v", err)
	}
}

// Caller strings are bounded printable text, and every audit string is
// capped whatever reaches it.
func TestCallerStringsAreBounded(t *testing.T) {
	for s, want := range map[string]bool{
		"raw.card_txn.card_number":     true,
		"":                             false,
		strings.Repeat("a", 129):       false,
		"q\n{\"outcome\":\"allowed\"}": false,
		"q\x00":                        false,
		"\xff":                         false,
		"spaces are fine":              true,
	} {
		if got := CallerText(s, MaxLabelLength); got != want {
			t.Errorf("CallerText(%.20q) = %v", s, got)
		}
	}
	var buf strings.Builder
	Record(t.Context(), slog.New(slog.NewJSONHandler(&buf, nil)), Event{QueryID: strings.Repeat("x", 100_000)})
	if buf.Len() > 4096 || !strings.Contains(buf.String(), "(truncated)") {
		t.Fatalf("audit line of %d bytes", buf.Len())
	}
}

// MemoryState, like the database, refuses a charge whose ceilings are zero:
// zero is never "no ceiling".
func TestStateRefusesZeroCeilings(t *testing.T) {
	m := NewMemoryState()
	ok := Charge{Grant: "g", Rows: 1, Max: 10, Window: time.Hour, ClearMax: 10, MaxFailed: 10, Now: time.Now()}
	if _, err := m.Charge(t.Context(), ok); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Charge){
		"max":    func(c *Charge) { c.Max = 0 },
		"clear":  func(c *Charge) { c.ClearMax = 0 },
		"failed": func(c *Charge) { c.MaxFailed = 0 },
		"export": func(c *Charge) { c.Export, c.ExportMax = true, 0 },
	} {
		c := ok
		mut(&c)
		if _, err := m.Charge(t.Context(), c); err == nil {
			t.Errorf("%s: a zero ceiling was charged", name)
		}
	}
}

// ctxState is a MemoryState whose Refund does what a database or HTTP State
// does with a cancelled context: refuses to run.
type ctxState struct{ *MemoryState }

func (s ctxState) Refund(ctx context.Context, r Refund) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("a refund ran without a deadline of its own")
	}
	return s.MemoryState.Refund(ctx, r)
}

// A caller that cancels mid-reveal does not leave its grant charged: the
// refund runs on its own bounded context, not the request's.
func TestRefundOutlivesACancelledCaller(t *testing.T) {
	now := time.Now()
	g := baseGrant()
	g["max_rows"] = 10
	g["max_rows_per_request"] = 10
	p, err := loadPolicy(t, []map[string]any{g},
		Options{RequireCDE: true, RequireRate: true, State: ctxState{NewMemoryState()}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{Issuer: testIss, Subject: "payments/recon", RunID: "a", Expires: now.Add(time.Hour)}
	req := Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci", Rows: 10}

	ctx, cancel := context.WithCancel(t.Context())
	spend, err := p.AuthorizeSpend(ctx, id, req)
	if err != nil {
		t.Fatal(err)
	}
	cancel() // the client goes away mid-reveal
	if err := p.Refund(ctx, spend, 10, false); err != nil {
		t.Fatalf("refund after the caller cancelled: %v", err)
	}
	if _, err := p.Authorize(t.Context(), id, req); err != nil {
		t.Fatalf("the grant stayed charged for a cancelled reveal: %v", err)
	}
}

// R4-2: the window's clock is the state's own. A charge stamped two hours
// ahead neither prunes what the real window holds nor lands where the real
// window does not count it. (The Postgres store's test of the same name runs
// against a database.)
func TestFutureNowCannotPruneTheWindow(t *testing.T) {
	m := NewMemoryState()
	now := time.Now()
	c := Charge{Grant: "g", Rows: 100, Max: 100, Window: time.Hour, ClearMax: 1000, MaxFailed: 1000, Now: now}
	if out, err := m.Charge(t.Context(), c); err != nil || out.Refused != "" {
		t.Fatalf("first charge: %v %v", out, err)
	}
	for _, skew := range []time.Duration{2 * time.Hour, -2 * time.Hour} {
		c.Rows, c.Now = 81, now.Add(skew)
		if out, err := m.Charge(t.Context(), c); err != nil || out.Refused != RefusedVolume {
			t.Fatalf("a charge stamped %v off: %v %v; want refused %q", skew, out, err, RefusedVolume)
		}
	}
	if used, err := m.Used(t.Context(), "g", time.Hour, now.Add(2*time.Hour)); err != nil || used != 100 {
		t.Fatalf("used %d, %v read with a time two hours ahead; want 100", used, err)
	}
}

// R4-3: a grant's window only lengthens. Charges naming different windows
// (replicas with mixed configuration) never reset or prune what it has used.
func TestWindowChangeCannotResetTheCeiling(t *testing.T) {
	m := NewMemoryState()
	now := time.Now()
	c := Charge{Grant: "g", Rows: 100, Max: 100, Window: time.Hour, ClearMax: 1000, MaxFailed: 1000, Now: now}
	if out, err := m.Charge(t.Context(), c); err != nil || out.Refused != "" {
		t.Fatalf("first charge: %v %v", out, err)
	}
	for i, w := range []time.Duration{2 * time.Hour, time.Hour, 30 * time.Minute, 2 * time.Hour, time.Hour} {
		c.Rows, c.Window = 1, w
		if out, err := m.Charge(t.Context(), c); err != nil || out.Refused != RefusedVolume {
			t.Fatalf("charge %d with a %v window: %v %v; want refused %q", i, w, out, err, RefusedVolume)
		}
		if used, err := m.Used(t.Context(), "g", w, now); err != nil || used != 100 {
			t.Fatalf("used %d, %v with a %v window; want 100", used, err, w)
		}
	}
}

// A refund gives back what its charge took though the grant's window was
// lengthened in between (another replica, a new configuration): it credits
// the slot the charge was made in, not a slot of the window's new length.
func TestRefundSurvivesALengthenedWindow(t *testing.T) {
	now := time.Now()
	state := NewMemoryStateOn(func() time.Time { return now })
	load := func(window string) *Policy {
		g := baseGrant()
		g["window"] = window
		p, err := loadPolicy(t, []map[string]any{g},
			Options{RequireCDE: true, RequireRate: true, State: state, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	short, long := load("1h"), load("2h")
	id := Identity{Issuer: testIss, Subject: "payments/recon", RunID: "a", Expires: now.Add(time.Hour)}
	req := func(rows int) Request {
		return Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci", Rows: rows}
	}
	spend, err := short.AuthorizeSpend(t.Context(), id, req(10))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := long.Authorize(t.Context(), id, req(1)); err != nil {
		t.Fatal(err)
	}
	if err := short.Refund(t.Context(), spend, 10, false); err != nil {
		t.Fatal(err)
	}
	if info, _ := long.Check(t.Context(), id, req(1)); info.Remaining != 249 {
		t.Fatalf("remaining %d after the refund; want 249 (the refund was lost)", info.Remaining)
	}
	// A second refund of the same spend gives nothing more back.
	if err := short.Refund(t.Context(), spend, 10, false); err != nil {
		t.Fatal(err)
	}
	if info, _ := long.Check(t.Context(), id, req(1)); info.Remaining != 249 {
		t.Fatalf("remaining %d after a second refund; want 249", info.Remaining)
	}
}

// A grant's window is at most MaxWindow: a longer one is refused when the
// policy loads, by name, rather than overflowing the slot arithmetic.
func TestPolicyRefusesAnOverlongWindow(t *testing.T) {
	g := baseGrant()
	g["window"] = (MaxWindow + time.Hour).String()
	if _, err := loadPolicy(t, []map[string]any{g}, Options{RequireCDE: true, RequireRate: true}); !errors.Is(err, ErrWindowTooLong) {
		t.Fatalf("a window of %s loaded: %v; want ErrWindowTooLong", g["window"], err)
	}
	g["window"] = MaxWindow.String()
	if _, err := loadPolicy(t, []map[string]any{g}, Options{RequireCDE: true, RequireRate: true}); err != nil {
		t.Fatalf("a window of MaxWindow: %v", err)
	}
	c := Charge{Grant: "g", Rows: 1, Max: 1, Window: MaxWindow + time.Microsecond, ClearMax: 1, MaxFailed: 1, Now: time.Now()}
	if _, err := NewMemoryState().Charge(t.Context(), c); !errors.Is(err, ErrWindowTooLong) {
		t.Fatalf("MemoryState charged a window of %s: %v", c.Window, err)
	}
}
