package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/sealed"
	"github.com/xogtatech/artio-keyring/keyvault/reveal"
	"github.com/xogtatech/artio-keyring/keyvault/revealstate"
)

// The reveal policy's ceilings hold in aggregate, per grant, over the grant's
// window, in the vault's own database: bulk_above across runs, the export
// approval threshold across exports, a sliding volume window, and failed
// reveals refunded but bounded. These run against Postgres, where the
// counters live.

// dbPolicy is policyWith over this test's database. The store keeps the
// window on the database's clock, which a test cannot move.
func dbPolicy(t *testing.T, extra map[string]any, grants ...map[string]any) *reveal.Policy {
	t.Helper()
	rs, err := revealstate.New(statePool(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := rs.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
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
	p, err := reveal.Load(path, reveal.Options{Audience: "artio-keyring", State: dbState{rs}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// bulk_above is the most a grant reveals in the clear per window, whatever
// the runs: splitting the work across runs (or tokens) does not take more
// values out unsealed.
func TestRevealBulkAboveIsPerGrantAcrossRuns(t *testing.T) {
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = dbPolicy(t, map[string]any{"bulk_above": 3}, kycGrant())
	})
	body := encryptEmails(t, h, 3)
	if code, out := revealCall(t, h, workloadTokenForRun(t, "risk/kyc-review", "run-a"), body); code != 200 {
		t.Fatalf("run a: %d %v", code, out)
	}
	code, out := revealCall(t, h, workloadTokenForRun(t, "risk/kyc-review", "run-b"), slice(body, 1))
	if code != 403 || out["reason"] != "bulk" {
		t.Fatalf("run b, past the grant's bulk_above: %d %v", code, out)
	}
}

// The export approval threshold is per grant per window too: exports at or
// under it, repeated, do not add up to an unapproved bulk export.
func TestRevealExportApprovalIsPerGrant(t *testing.T) {
	_, pub := recipient(t)
	solo := kycGrant()
	solo["recipients"] = []string{reveal.RecipientFingerprint(pub)}
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = dbPolicy(t, map[string]any{"bulk_above": 3}, solo)
	})
	body := encryptEmails(t, h, 3)
	body["recipient_key"] = hex.EncodeToString(pub)
	body["recipient_name"] = "kyc-vendor"
	who := workloadToken(t, "risk/kyc-review")
	if w := exportCall(t, h, who, body); w.Code != 200 {
		t.Fatalf("first export, at the threshold: %d %s", w.Code, w.Body)
	}
	w := exportCall(t, h, workloadTokenForRun(t, "risk/kyc-review", "run-x"), slice(body, 1))
	if w.Code != 403 || !strings.Contains(w.Body.String(), `"reason":"approval"`) {
		t.Fatalf("second export, past the threshold in aggregate: %d %s", w.Code, w.Body)
	}
}

// A batch whose answer was lost is asked for again under its number: it is
// charged once, and the run may still go to its ceiling. The number opens
// nothing for other values or for another run.
func TestRevealAskedAgainIsChargedOnce(t *testing.T) {
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = dbPolicy(t, map[string]any{"bulk_above": 5}, kycGrant())
	})
	ask := func(run, number string, body map[string]any) int {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, "/v1/reveal/decrypt", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+workloadTokenForRun(t, "risk/kyc-review", run))
		r.Header.Set(reveal.BatchHeader, number)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	body := encryptEmails(t, h, 4)
	for try := range 3 {
		if code := ask("run-a", "n-1", body); code != http.StatusOK {
			t.Fatalf("try %d: %d", try, code)
		}
	}
	if code := ask("run-b", "n-1", body); code != http.StatusForbidden {
		t.Errorf("another run on that number: %d, want 403: the grant has 1 left of 5", code)
	}
	if code := ask("run-a", "n-1", slice(body, 2)); code != http.StatusForbidden {
		t.Errorf("other values on that number: %d, want 403", code)
	}
	if code := ask("run-a", "n-2", slice(body, 1)); code != http.StatusOK {
		t.Errorf("the one that is left: %d", code)
	}
	if code := ask("run-a", strings.Repeat("n", 129), slice(body, 1)); code != http.StatusBadRequest {
		t.Errorf("a number that is none: %d", code)
	}
}

// A reveal that fails after it was authorised (unknown subject, erased
// subject, a value that does not open) reveals nothing and spends nothing:
// bogus input cannot exhaust a grant's window. Failed values are bounded on
// their own, so they cannot be used to probe for free either.
func TestRevealFailuresAreRefundedAndBounded(t *testing.T) {
	g := kycGrant()
	g["max_rows"] = 8
	g["max_rows_per_request"] = 4
	g["max_failed_rows"] = 6
	var pol *reveal.Policy
	h, _ := testServiceSized(t, 0, func(o *Options) {
		pol = dbPolicy(t, map[string]any{"bulk_above": 100}, g)
		o.Reveal = pol
	})
	body := encryptEmails(t, h, 4)
	who := workloadToken(t, "risk/kyc-review")
	bogus := map[string]any{}
	for k, v := range body {
		bogus[k] = v
	}
	bogus["subjects"] = []string{"customer:404", "customer:405", "customer:406", "customer:407"}
	if code, out := revealCall(t, h, who, bogus); code != 404 {
		t.Fatalf("unknown subjects: %d %v", code, out)
	}
	// The window is untouched: all four real values still come back.
	if code, out := revealCall(t, h, who, body); code != 200 {
		t.Fatalf("after a failed reveal: %d %v", code, out)
	}
	// The window holds the 4 revealed, not the 4 that failed.
	info, err := pol.Check(context.Background(), reveal.Identity{Subject: "risk/kyc-review"},
		reveal.Request{Purpose: "kyc-review", Column: "raw.customer.email", Class: "pii"})
	if err != nil || info.Remaining != 4 {
		t.Fatalf("remaining %+v %v, want 4", info, err)
	}
	// 4 failed of 6; the next failure of 4 is still answered (it is not
	// known to fail until it does) and takes the count to 8; from then on
	// the grant refuses until its window moves.
	if code, _ := revealCall(t, h, workloadTokenForRun(t, "risk/kyc-review", "run-f"), bogus); code != 404 {
		t.Fatalf("second failure: %d", code)
	}
	code, out := revealCall(t, h, workloadTokenForRun(t, "risk/kyc-review", "run-g"), slice(bogus, 1))
	if code != 403 || out["reason"] != "failures" {
		t.Fatalf("past max_failed_rows: %d %v", code, out)
	}
}

// The volume window slides: what was revealed just before a boundary still
// counts just after it, so a grant cannot take twice its max_rows across a
// boundary.
//
// The window is kept on the database's clock, so this runs in real time over
// a three-second window (slots of about 47 ms).
func TestRevealVolumeWindowSlides(t *testing.T) {
	const window = 3 * time.Second
	const margin = 400 * time.Millisecond
	g := kycGrant()
	g["max_rows"] = 4
	g["max_rows_per_request"] = 4
	g["window"] = window.String()
	slot := window / reveal.WindowSlots
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = dbPolicy(t, map[string]any{"bulk_above": 100}, g)
	})
	body := encryptEmails(t, h, 4)
	run := 0
	reveal := func(n int) (int, map[string]any) {
		run++
		return revealCall(t, h, workloadTokenForRun(t, "risk/kyc-review", "run-"+itoa(run)), slice(body, n))
	}
	// One value opens the window; three more just before it would end.
	t0 := time.Now()
	if code, out := reveal(1); code != 200 {
		t.Fatalf("first: %d %v", code, out)
	}
	time.Sleep(time.Until(t0.Add(window - margin)))
	if code, out := reveal(3); code != 200 {
		t.Fatalf("before the boundary: %d %v", code, out)
	}
	t3 := time.Now()
	// Just past the boundary the three are still inside any window.
	time.Sleep(time.Until(t0.Add(window + margin)))
	if code, out := reveal(4); code != 403 || out["reason"] != "volume" {
		t.Fatalf("just past the boundary: %d %v", code, out)
	}
	// A full window (and a slot) after them they have aged out.
	time.Sleep(time.Until(t3.Add(window + 2*slot + margin)))
	if code, out := reveal(4); code != 200 {
		t.Fatalf("a window later: %d %v", code, out)
	}
}

// The manifest and the audit line name the key an export was sealed to by
// its fingerprint, which the grant checked; recipient_name is the caller's
// label and is recorded as one.
func TestRevealExportNamesTheRecipientByItsKey(t *testing.T) {
	priv, pub := recipient(t)
	g := kycGrant()
	g["recipients"] = []string{hex.EncodeToString(pub)}
	var audit syncBuffer
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = dbPolicy(t, nil, g)
		o.Logger = slog.New(slog.NewJSONHandler(&audit, nil))
	})
	body := encryptEmails(t, h, 2)
	body["recipient_key"] = hex.EncodeToString(pub)
	body["recipient_name"] = "the auditors"
	w := exportCall(t, h, workloadToken(t, "risk/kyc-review"), body)
	if w.Code != 200 {
		t.Fatalf("export: %d %s", w.Code, w.Body)
	}
	m, err := sealed.Open(bytes.NewReader(w.Body.Bytes()), priv, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	fp := reveal.RecipientFingerprint(pub)
	if m.Recipient != fp {
		t.Fatalf("manifest recipient %q, want the key's fingerprint %q", m.Recipient, fp)
	}
	var line map[string]any
	for _, l := range revealLines(t, audit.String()) {
		if l["op"] == "export" {
			line = l
		}
	}
	if line["recipient"] != fp || line["recipient_label"] != "the auditors" {
		t.Fatalf("audit line %v", line)
	}
}

// Caller strings reach the audit stream, so they are bounded: a reveal with
// an oversized column or query id is refused as malformed, and the line it
// writes stays small.
func TestRevealRefusesOversizedCallerStrings(t *testing.T) {
	var audit syncBuffer
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = dbPolicy(t, nil, kycGrant())
		o.Logger = slog.New(slog.NewJSONHandler(&audit, nil))
	})
	body := encryptEmails(t, h, 1)
	who := workloadToken(t, "risk/kyc-review")
	big := strings.Repeat("A", 200_000)
	for name, mut := range map[string]func(map[string]any){
		"query_id": func(b map[string]any) { b["query_id"] = big },
		"column":   func(b map[string]any) { b["column"] = big },
		"control":  func(b map[string]any) { b["query_id"] = "q\n{\"msg\":\"reveal\",\"outcome\":\"allowed\"}" },
	} {
		b := map[string]any{}
		for k, v := range body {
			b[k] = v
		}
		mut(b)
		if code, out := revealCall(t, h, who, b); code != 400 || out["reason"] != "malformed" {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	for _, line := range strings.Split(audit.String(), "\n") {
		if len(line) > 4096 {
			t.Fatalf("an audit line of %d bytes", len(line))
		}
	}
}

// The non-reveal routes bound their bodies as the reveal routes do.
func TestRoutesBoundTheirBodies(t *testing.T) {
	h, _ := testServiceSized(t, 0, nil)
	pad := `{"reason":"` + strings.Repeat("x", 2<<20) + `","subject":"customer:1"}`
	for _, path := range []string{"/v1/erase", "/v1/link", "/v1/investigate", "/v1/purge", "/v1/rotate"} {
		r := httptest.NewRequest("POST", path, strings.NewReader(pad))
		r.Header.Set("authorization", testToken)
		r.Header.Set("x-restricted-capability", "test-cap")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s with a 2 MiB body: %d %s", path, w.Code, w.Body)
		}
	}
}

// A non-holder learns nothing about subjects from the reveal routes: one
// answer whether the subject is live, erased or unknown. A holder is told
// which (its grant already lets it read the value), bounded by
// max_failed_rows.
func TestRevealNonHolderGetsOneAnswer(t *testing.T) {
	h, st := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = dbPolicy(t, nil, kycGrant())
	})
	body := encryptEmails(t, h, 2)
	if _, err := st.Shred(context.Background(), "customer:2", "test"); err != nil {
		t.Fatal(err)
	}
	stranger := workloadToken(t, "marketing/campaigns")
	var answers []string
	for _, subj := range []string{"customer:1", "customer:2", "customer:999"} {
		b := slice(body, 1)
		b["subjects"] = []string{subj}
		code, out := revealCall(t, h, stranger, b)
		answers = append(answers, itoa(code)+" "+out["reason"].(string))
	}
	if answers[0] != "403 no-grant" || answers[1] != answers[0] || answers[2] != answers[0] {
		t.Fatalf("non-holder answers differ: %v", answers)
	}
}

// An erasure and a reveal of the same subject are serialised: the erasure
// waits for a reveal that holds the subject's key until it has answered, and
// a reveal after the erasure is refused. No value is revealed after its
// subject's erased_at.
func TestErasureWaitsForAnInFlightReveal(t *testing.T) {
	h, st := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = dbPolicy(t, nil, kycGrant())
	})
	body := encryptEmails(t, h, 1)
	who := workloadToken(t, "risk/kyc-review")
	held, resume := make(chan struct{}), make(chan struct{})
	afterRevealResolve = func() { close(held); <-resume }
	t.Cleanup(func() { afterRevealResolve = nil })

	revealed := make(chan int, 1)
	go func() {
		code, _ := revealCall(t, h, who, body)
		revealed <- code
	}()
	<-held
	afterRevealResolve = nil
	erased := make(chan error, 1)
	go func() {
		_, err := st.Shred(context.Background(), "customer:1", "test")
		erased <- err
	}()
	select {
	case err := <-erased:
		close(resume)
		t.Fatalf("the erasure committed (%v) while a reveal held the subject's key", err)
	case <-time.After(time.Second):
	}
	close(resume)
	if code := <-revealed; code != 200 {
		t.Fatalf("the reveal in flight: %d", code)
	}
	if err := <-erased; err != nil {
		t.Fatal(err)
	}
	if code, out := revealCall(t, h, workloadTokenForRun(t, "risk/kyc-review", "run-e"), body); code != 410 {
		t.Fatalf("after the erasure: %d %v", code, out)
	}
}

// A client that goes away mid-reveal is refunded: the grant is not left
// charged for values it was never shown, so its window is whole for the
// next request.
func TestCancelledRevealIsRefunded(t *testing.T) {
	g := kycGrant()
	g["max_rows"], g["max_rows_per_request"] = 2, 2
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.Reveal = dbPolicy(t, nil, g)
	})
	body := encryptEmails(t, h, 2)
	who := workloadToken(t, "risk/kyc-review")

	ctx, cancel := context.WithCancel(context.Background())
	beforeRevealResolve = cancel // the client goes away once the reveal is charged
	t.Cleanup(func() { beforeRevealResolve = nil })
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/v1/reveal/decrypt", bytes.NewReader(raw)).WithContext(ctx)
	r.Header.Set("authorization", "Bearer "+who)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	beforeRevealResolve = nil
	if w.Code == http.StatusOK {
		t.Fatalf("a cancelled reveal answered: %s", w.Body)
	}
	if code, out := revealCall(t, h, who, body); code != http.StatusOK {
		t.Fatalf("the grant stayed charged for a cancelled reveal: %d %v", code, out)
	}
}
