package pgstore

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestParseClasses(t *testing.T) {
	got, err := ParseClasses("aml:2555, kyc:1825")
	if err != nil {
		t.Fatal(err)
	}
	if got["aml"] != 2555 || got["kyc"] != 1825 {
		t.Errorf("got %v", got)
	}
	for _, bad := range []string{"aml", "aml:", "aml:0", "aml:-1", "aml:soon"} {
		if _, err := ParseClasses(bad); err == nil {
			t.Errorf("ParseClasses(%q) was accepted", bad)
		}
	}
}

// A class the deployment does not recognise is refused, not defaulted.
// Guessing how long to keep someone's key is not a decision to make silently.
func TestUnknownRetentionClassIsRefused(t *testing.T) {
	s, _ := testStore(t)
	s.classes = Classes{"aml": 2555}

	_, err := s.KeysWithRetention(context.Background(), "d", "sox", []string{"a:1"})
	if !errors.Is(err, ErrUnknownClass) {
		t.Errorf("err = %v, want ErrUnknownClass", err)
	}
}

// The obligation attaches when the load declares it, not when the key was
// minted. An existing customer taking a product with an AML duty acquires the
// duty on that load — and if the copy were only taken at mint time, they would
// have a hold recorded with nothing retained under it.
func TestHoldAttachesToAnExistingCustomer(t *testing.T) {
	s, _ := testStore(t)
	s.classes = Classes{"aml": 2555}
	ctx := context.Background()

	// Day one: an ordinary customer, no obligation.
	if _, err := s.Keys(ctx, "retail", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	holds, err := s.Holds(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(holds) != 0 {
		t.Fatalf("holds before the obligation: %v", holds)
	}

	// Later: the same customer takes a product that carries one.
	if _, err := s.KeysWithRetention(ctx, "aml_txn", "aml", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	holds, err = s.Holds(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(holds) != 1 || holds[0].Subject != "customer:1" || holds[0].Class != "aml" {
		t.Fatalf("holds = %+v, want one aml hold on customer:1", holds)
	}
	if holds[0].Expired {
		t.Error("a fresh 2555-day hold reports as expired")
	}
}

// Merging identities merges obligations, and the longest governs. Releasing a
// copy that another of a person's identifiers is still required to retain
// would be a breach dressed up as tidiness.
func TestLongerObligationGoverns(t *testing.T) {
	s, _ := testStore(t)
	s.classes = Classes{"short": 30, "long": 2555}
	ctx := context.Background()

	if _, err := s.KeysWithRetention(ctx, "d", "long", []string{"a:1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KeysWithRetention(ctx, "d", "short", []string{"a:1"}); err != nil {
		t.Fatal(err)
	}
	holds, err := s.Holds(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(holds) != 1 {
		t.Fatalf("holds = %+v", holds)
	}
	if holds[0].Class != "long" {
		t.Errorf("class = %q, want the longer obligation to govern", holds[0].Class)
	}
	if until := time.Until(holds[0].ExpiresAt); until < 2000*24*time.Hour {
		t.Errorf("expires in %v — the shorter obligation shortened the longer one", until)
	}
}

// Erasure destroys operational access whether or not a copy is retained, and
// the attestation has to say which.
func TestErasureUnderHoldRetainsAReadableCopy(t *testing.T) {
	s, _ := testStore(t)
	s.classes = Classes{"aml": 2555}
	ctx := context.Background()

	keys, err := s.KeysWithRetention(ctx, "aml_txn", "aml", []string{"customer:1"})
	if err != nil {
		t.Fatal(err)
	}
	original := keys[0].DEK

	att, err := s.Shred(ctx, "customer:1", "GDPR Art.17 DSR-1")
	if err != nil {
		t.Fatal(err)
	}
	if att.Retained == nil {
		t.Fatal("the attestation does not mention the retained copy")
	}
	if att.Retained.Class != "aml" {
		t.Errorf("retained class = %q", att.Retained.Class)
	}

	// Operational access is gone.
	if _, err := s.Keys(ctx, "aml_txn", []string{"customer:1"}); !errors.As(err, new(*ErrShredded)) {
		t.Errorf("operational key survived the erasure: %v", err)
	}

	// The retained copy still opens, under a named authority, and to the same
	// key — a copy that decrypted to something else would be useless.
	inv, err := s.Investigate(ctx, "customer:1", "FIU", "SAR-2026-1183")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(inv.DEK, original) {
		t.Error("the retained copy is not the key that encrypted the data")
	}
	if inv.KeyID == "" {
		t.Error("the investigation cannot name the key it read")
	}
}

// Without an obligation, nothing survives.
func TestErasureWithoutHoldRetainsNothing(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:2"}); err != nil {
		t.Fatal(err)
	}
	att, err := s.Shred(ctx, "customer:2", "DSR-2")
	if err != nil {
		t.Fatal(err)
	}
	if att.Retained != nil {
		t.Errorf("a copy was retained with no obligation: %+v", att.Retained)
	}
	if _, err := s.Investigate(ctx, "customer:2", "FIU", "SAR-1"); !errors.Is(err, ErrNoRetainedCopy) {
		t.Errorf("err = %v, want ErrNoRetainedCopy", err)
	}
}

// An investigation is recorded before the key is returned, and the record
// cannot be conditional on the caller doing anything afterwards.
func TestInvestigationIsRecordedAndDemandsAnAuthority(t *testing.T) {
	s, pool := testStore(t)
	s.classes = Classes{"aml": 2555}
	ctx := context.Background()

	if _, err := s.KeysWithRetention(ctx, "d", "aml", []string{"customer:3"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:3", "DSR-3"); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ authority, reference string }{
		{"", "SAR-1"}, {"FIU", ""}, {"  ", "SAR-1"}, {"FIU", "   "},
	} {
		if _, err := s.Investigate(ctx, "customer:3", tc.authority, tc.reference); err == nil {
			t.Errorf("authority=%q reference=%q was accepted", tc.authority, tc.reference)
		}
	}

	if _, err := s.Investigate(ctx, "customer:3", "FIU", "SAR-2026-1183"); err != nil {
		t.Fatal(err)
	}
	var n int
	var authority, reference string
	err := pool.QueryRow(ctx, `
		SELECT count(*), max(authority), max(reference) FROM investigation_event
		 WHERE subject_id = 'customer:3'`).Scan(&n, &authority, &reference)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || authority != "FIU" || reference != "SAR-2026-1183" {
		t.Errorf("investigation_event: n=%d authority=%q reference=%q", n, authority, reference)
	}
}

// A live obligation refuses a purge. This is the case where the two duties
// conflict, and the retention duty wins until it expires.
func TestPurgeRefusesALiveHold(t *testing.T) {
	s, _ := testStore(t)
	s.classes = Classes{"aml": 2555}
	ctx := context.Background()

	if _, err := s.KeysWithRetention(ctx, "d", "aml", []string{"customer:4"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:4", "DSR-4"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Purge(ctx, "customer:4", "sweep", false); !errors.Is(err, ErrHoldLive) {
		t.Errorf("err = %v, want ErrHoldLive", err)
	}
	// And the copy is still there.
	if _, err := s.Investigate(ctx, "customer:4", "FIU", "SAR-1"); err != nil {
		t.Errorf("the refused purge destroyed the copy anyway: %v", err)
	}
}

// An expired obligation sweeps, and the copy is then gone for good.
func TestPurgeDestroysAnExpiredCopy(t *testing.T) {
	s, pool := testStore(t)
	s.classes = Classes{"brief": 1}
	ctx := context.Background()

	if _, err := s.KeysWithRetention(ctx, "d", "brief", []string{"customer:5"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:5", "DSR-5"); err != nil {
		t.Fatal(err)
	}
	// Age the obligation rather than wait a day for it.
	if _, err := pool.Exec(ctx,
		`UPDATE retained_copy SET expires_at = now() - interval '1 day'`); err != nil {
		t.Fatal(err)
	}

	purged, err := s.Purge(ctx, "", "scheduled sweep", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(purged) != 1 || purged[0].Subject != "customer:5" {
		t.Fatalf("purged = %+v", purged)
	}
	if purged[0].Early {
		t.Error("an expired copy was recorded as an early purge")
	}
	if _, err := s.Investigate(ctx, "customer:5", "FIU", "SAR-1"); !errors.Is(err, ErrNoRetainedCopy) {
		t.Errorf("the copy survived the purge: %v", err)
	}

	var n int
	var early bool
	if err := pool.QueryRow(ctx,
		`SELECT count(*), bool_or(early) FROM purge_event`).Scan(&n, &early); err != nil {
		t.Fatal(err)
	}
	if n != 1 || early {
		t.Errorf("purge_event: n=%d early=%v", n, early)
	}
}

// An early purge is possible — a court can vacate a hold — and is recorded as
// early so an audit can tell it from a mistake.
func TestEarlyPurgeIsMarked(t *testing.T) {
	s, pool := testStore(t)
	s.classes = Classes{"aml": 2555}
	ctx := context.Background()

	if _, err := s.KeysWithRetention(ctx, "d", "aml", []string{"customer:6"}); err != nil {
		t.Fatal(err)
	}
	purged, err := s.Purge(ctx, "customer:6", "order vacating the hold, 2026-08-30", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(purged) != 1 || !purged[0].Early {
		t.Fatalf("purged = %+v, want one marked early", purged)
	}
	var early bool
	var reason string
	if err := pool.QueryRow(ctx,
		`SELECT early, reason FROM purge_event WHERE subject_id = 'customer:6'`).
		Scan(&early, &reason); err != nil {
		t.Fatal(err)
	}
	if !early || reason == "" {
		t.Errorf("purge_event: early=%v reason=%q", early, reason)
	}
}

func TestPurgeRequiresAReason(t *testing.T) {
	s, _ := testStore(t)
	if _, err := s.Purge(context.Background(), "", "  ", false); err == nil {
		t.Error("purged without a reason")
	}
}
