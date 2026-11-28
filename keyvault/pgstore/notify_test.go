package pgstore

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/pgschema"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

// twoStores returns two Stores over one database, as two vault processes would
// be. They share KEK material, because in a real deployment both read it from
// the same HSM partition.
func twoStores(t *testing.T) (*Store, *Store) {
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
		"DROP SCHEMA IF EXISTS " + schema + " CASCADE", "CREATE SCHEMA " + schema,
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	admin.Close()
	t.Cleanup(func() {
		a, err := pgxpool.New(context.Background(), dsn)
		if err == nil {
			defer a.Close()
			_, _ = a.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
		}
	})

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	rraw := make([]byte, 32)
	if _, err := rand.Read(rraw); err != nil {
		t.Fatal(err)
	}

	mk := func() *Store {
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		opKEK, err := subjectkey.NewKEK(raw, 1, "operational")
		if err != nil {
			t.Fatal(err)
		}
		rkKEK, err := subjectkey.NewKEK(rraw, 1, "restricted")
		if err != nil {
			t.Fatal(err)
		}
		op, err := subjectkey.NewSet(opKEK)
		if err != nil {
			t.Fatal(err)
		}
		rk, err := subjectkey.NewSet(rkKEK)
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(Options{
			Pool: pool, Operational: op, Restricted: rk,
			SkipRepGate: true, SkipRepReason: "single-node test database",
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	a := mk()
	if _, err := a.pool.Exec(ctx, pgschema.SQL); err != nil {
		t.Fatal(err)
	}
	return a, mk()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// The failure this exists to prevent: one vault erases a person, and another
// goes on handing out their key because its index still says they are live.
//
// The database upsert already backstops the opposite mistake — a wrong "this
// subject is new" resolves to the existing key rather than minting a second
// one. Nothing backstops a wrong "live".
func TestErasureReachesAnotherProcess(t *testing.T) {
	a, b := twoStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if _, err := a.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	// b has the subject in its index and would serve it from memory.
	if err := b.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}

	go func() { _ = b.Listen(ctx, log.New(io.Discard, "", 0)) }()
	waitFor(t, "b's listener to attach", func() bool {
		_, _, _, _ = b.IndexStats()
		return true
	})
	time.Sleep(200 * time.Millisecond) // let LISTEN take effect

	if _, err := a.Shred(ctx, "customer:1", "DSR-1"); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "the erasure to reach b", func() bool {
		_, err := b.Keys(ctx, "d", []string{"customer:1"})
		var gone *ErrShredded
		return errors.As(err, &gone)
	})
}

// A listener that was not listening cannot know what it missed, so every
// reconnection re-syncs rather than resuming.
func TestReconnectionCatchesUpOnMissedErasures(t *testing.T) {
	a, b := twoStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if _, err := a.Keys(ctx, "d", []string{"customer:2"}); err != nil {
		t.Fatal(err)
	}
	if err := b.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Keys(ctx, "d", []string{"customer:2"}); err != nil {
		t.Fatal(err)
	}

	// b is not listening at all — this is the dropped-connection window.
	if _, err := a.Shred(ctx, "customer:2", "DSR-2"); err != nil {
		t.Fatal(err)
	}

	// b's index is now wrong, and would serve a key for an erased person.
	if _, err := b.Keys(ctx, "d", []string{"customer:2"}); err == nil {
		t.Log("b served the erased subject while disconnected, as expected")
	}

	// Attaching the listener must repair it without any notification arriving,
	// because the notification for that erasure is long gone.
	go func() { _ = b.Listen(ctx, log.New(io.Discard, "", 0)) }()
	waitFor(t, "b to catch up on the missed erasure", func() bool {
		_, err := b.Keys(ctx, "d", []string{"customer:2"})
		var gone *ErrShredded
		return errors.As(err, &gone)
	})
}

// A merge in one process must not leave another resolving through a stale
// canonical, or two loads of the same person encrypt under two keys.
func TestMergeReachesAnotherProcess(t *testing.T) {
	a, b := twoStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if _, err := a.Keys(ctx, "d", []string{"mainframe:9"}); err != nil {
		t.Fatal(err)
	}
	if err := b.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Keys(ctx, "d", []string{"mainframe:9"}); err != nil {
		t.Fatal(err)
	}

	go func() { _ = b.Listen(ctx, log.New(io.Discard, "", 0)) }()
	time.Sleep(200 * time.Millisecond)

	if _, err := a.Link(ctx, "mainframe:9", "MC:9", "MDM", "M-1"); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "b to resolve through the new canonical", func() bool {
		viaMember, err := b.Keys(ctx, "d", []string{"mainframe:9"})
		if err != nil {
			return false
		}
		viaMaster, err := b.Keys(ctx, "d", []string{"MC:9"})
		if err != nil {
			return false
		}
		return viaMember[0].KeyID == viaMaster[0].KeyID
	})
}

// A notification must not be sent for an erasure that did not commit.
func TestNoNotificationForARolledBackErasure(t *testing.T) {
	a, b := twoStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if _, err := a.Keys(ctx, "d", []string{"customer:3"}); err != nil {
		t.Fatal(err)
	}
	if err := b.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	go func() { _ = b.Listen(ctx, log.New(io.Discard, "", 0)) }()
	time.Sleep(200 * time.Millisecond)

	// A shred with no reason is refused before anything is written.
	if _, err := a.Shred(ctx, "customer:3", "   "); err == nil {
		t.Fatal("a reasonless erasure was accepted")
	}
	time.Sleep(300 * time.Millisecond)

	if _, err := b.Keys(ctx, "d", []string{"customer:3"}); err != nil {
		t.Errorf("b refused a subject whose erasure never committed: %v", err)
	}
}

// The attestation must state when the erasure is in force everywhere, because
// a document that implies instantaneous effect is making a claim no
// distributed system can keep.
func TestAttestationStatesThePropagationBound(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:5"}); err != nil {
		t.Fatal(err)
	}
	att, err := s.Shred(ctx, "customer:5", "DSR-5")
	if err != nil {
		t.Fatal(err)
	}
	if att.PropagatedBy.IsZero() {
		t.Fatal("the attestation states no propagation bound")
	}
	got := att.PropagatedBy.Sub(att.ErasedAt)
	if got != s.PropagationSLA() {
		t.Errorf("bound is %s after the erasure, want the SLA of %s", got, s.PropagationSLA())
	}
	if got < time.Hour {
		t.Errorf("a bound of %s is too tight to be a promise anyone can keep", got)
	}
}

// The SLA has to hold when no notification is ever delivered, or it is a
// property of the transport rather than of the vault.
func TestSweepAppliesErasuresWithoutAnyNotification(t *testing.T) {
	a, b := twoStores(t)
	ctx := context.Background()

	if _, err := a.Keys(ctx, "d", []string{"customer:6"}); err != nil {
		t.Fatal(err)
	}
	if err := b.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Keys(ctx, "d", []string{"customer:6"}); err != nil {
		t.Fatal(err)
	}

	// a erases. b is not listening, so no notification can possibly reach it.
	if _, err := a.Shred(ctx, "customer:6", "DSR-6"); err != nil {
		t.Fatal(err)
	}

	// The sweep is the mechanism the promise rests on: asking the database
	// directly, with nothing delivered.
	at, n, err := b.resyncErasures(ctx, b.index.SyncedTo())
	if err != nil {
		t.Fatal(err)
	}
	b.index.AdvanceSync(at)
	if n == 0 {
		t.Fatal("the sweep found nothing; the SLA would depend on notifications")
	}

	_, err = b.Keys(ctx, "d", []string{"customer:6"})
	var gone *ErrShredded
	if !errors.As(err, &gone) {
		t.Errorf("err = %v, want ErrShredded after the sweep", err)
	}
}

// The question an assessor asks is not when the keys were destroyed, it is how
// long the estate took from the day the request arrived — because a controller
// cannot act on receipt. It has to verify the requester and check for holds
// first, which is why Article 12(3) allows a month for it.
func TestAttestationPlacesTheErasureAgainstTheWindow(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:7"}); err != nil {
		t.Fatal(err)
	}
	requested := time.Now().UTC().AddDate(0, 0, -3)
	att, err := s.ShredRequest(ctx, "customer:7",
		Request{Reason: "GDPR Art.17 DSR-7", RequestedAt: requested})
	if err != nil {
		t.Fatal(err)
	}
	if att.Compliance == nil {
		t.Fatal("the attestation cannot be placed against the window")
	}
	if !att.Compliance.WithinWindow {
		t.Errorf("three days against a %s window reported as outside", s.ComplianceWindow())
	}
	if got := att.Compliance.DueBy; !got.Equal(requested.Add(s.ComplianceWindow())) {
		t.Errorf("due_by = %s, want the window measured from the request", got)
	}
}

// A late erasure must say so. The keys are destroyed either way; the delay is
// the thing that needs explaining, and it should be in the record rather than
// reconstructed afterwards.
func TestLateErasureIsRecordedAsLate(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:8"}); err != nil {
		t.Fatal(err)
	}
	requested := time.Now().UTC().AddDate(0, 0, -90)
	att, err := s.ShredRequest(ctx, "customer:8",
		Request{Reason: "GDPR Art.17 DSR-8, delayed", RequestedAt: requested})
	if err != nil {
		t.Fatal(err)
	}
	if att.Compliance == nil || att.Compliance.WithinWindow {
		t.Error("ninety days against a thirty-day window was not reported as late")
	}
	// And the erasure still happened: lateness is a reporting fact, not a
	// reason to refuse to erase.
	if len(att.KeysDestroyed) == 0 {
		t.Error("a late request was not actioned")
	}
}

// Without a request date the evidence must say it cannot answer, rather than
// implying the erasure was prompt.
func TestMissingRequestDateIsVisible(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:9"}); err != nil {
		t.Fatal(err)
	}
	att, err := s.Shred(ctx, "customer:9", "DSR-9")
	if err != nil {
		t.Fatal(err)
	}
	if att.Compliance != nil {
		t.Error("compliance was reported without a request date to measure from")
	}
}
