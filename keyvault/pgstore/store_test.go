package pgstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/pgschema"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

// ARTIO_KEYRING_TEST_DSN points at a throwaway Postgres. `make test-db` starts one.
//
// These tests are not run against a mock. Every invariant this product claims
// is a schema constraint or a trigger, and a mock would test the mock.
func testStore(t *testing.T) (*Store, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("ARTIO_KEYRING_TEST_DSN")
	if dsn == "" {
		t.Skip("ARTIO_KEYRING_TEST_DSN is not set; run `make test-db` first")
	}
	ctx := context.Background()

	// One schema per test, dropped after, so tests can run in any order and a
	// failure leaves the evidence behind rather than poisoning the next run.
	schema := fmt.Sprintf("t_%s", strings.ToLower(strings.NewReplacer(
		"/", "_", "-", "_", " ", "_").Replace(t.Name())))

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	admin.Close()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, pgschema.SQL); err != nil {
		t.Fatalf("applying schema: %v", err)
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
	return newStore(t, pool), pool
}

// newStore is a store over a database that has the schema.
func newStore(t *testing.T, pool *pgxpool.Pool) *Store {
	t.Helper()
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
	s, err := New(Options{
		Pool: pool, Operational: mk("operational"), Restricted: mk("restricted"),
		SkipRepGate: true, SkipRepReason: "single-node test database",
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMintAndResolve(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	got, err := s.Keys(ctx, "hard_txn", []string{"mainframe:400"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Minted {
		t.Fatalf("first call: %+v, want one minted key", got)
	}
	again, err := s.Keys(ctx, "hard_txn", []string{"mainframe:400"})
	if err != nil {
		t.Fatal(err)
	}
	if again[0].Minted {
		t.Error("second call minted again")
	}
	if string(again[0].DEK) != string(got[0].DEK) {
		t.Error("resolve returned a different key from mint")
	}
	if again[0].KeyID != got[0].KeyID {
		t.Errorf("key id changed: %s then %s", got[0].KeyID, again[0].KeyID)
	}
}

// The defect this product shipped with: an MDM master holds no key of its own,
// so tombstoning only the identifiers that held keys left it unmarked, and the
// mint path resolves to the canonical before it checks. Every identifier in the
// group stayed mintable after the person had been erased.
func TestShredCoversAnIdentityThatNeverHeldAKey(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "hard_txn", []string{"mainframe:400"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "claim_10m", []string{"patient:1234"}); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"mainframe:400", "patient:1234"} {
		if _, err := s.Link(ctx, sub, "MC:70400", "MDM", "MDM-2026-4471"); err != nil {
			t.Fatalf("link %s: %v", sub, err)
		}
	}

	// MC:70400 has never appeared in a load, so it holds no key of its own.
	att, err := s.Shred(ctx, "MC:70400", "GDPR Art.17 DSR-2026-8812")
	if err != nil {
		t.Fatal(err)
	}
	if len(att.Identities) != 3 {
		t.Errorf("identities = %v, want all three", att.Identities)
	}
	if len(att.Datasets) != 2 {
		t.Errorf("datasets = %v, want both source systems", att.Datasets)
	}
	if len(att.KeysDestroyed) != 2 {
		t.Errorf("keys destroyed = %v, want the two that existed", att.KeysDestroyed)
	}

	for _, sub := range []string{"MC:70400", "mainframe:400", "patient:1234"} {
		_, err := s.Keys(ctx, "hard_txn", []string{sub})
		var shredded *ErrShredded
		if !errors.As(err, &shredded) {
			t.Errorf("re-mint %s: err = %v, want ErrShredded — an erased person was issued a key", sub, err)
		}
	}
}

// Even if the service were wrong, the database must refuse.
func TestDatabaseRefusesResurrection(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:1", "DSR-1"); err != nil {
		t.Fatal(err)
	}

	_, err := pool.Exec(ctx,
		`UPDATE subject SET shredded_at = NULL WHERE subject_id = 'customer:1'`)
	if err == nil {
		t.Fatal("the database allowed an erasure to be undone")
	}
	if !strings.Contains(err.Error(), "not reversible") {
		t.Errorf("unexpected error: %v", err)
	}

	_, err = pool.Exec(ctx,
		`UPDATE subject SET dek_ct = '\x00'::bytea WHERE subject_id = 'customer:1'`)
	if err == nil {
		t.Fatal("the database issued a key to an erased subject")
	}
}

// Asking about a person must not create them.
func TestSubjectProbeNeverMints(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	st, err := s.Subject(ctx, "customer:999")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "unknown" {
		t.Errorf("state = %q, want unknown", st.State)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM subject`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("the probe created %d subject rows", n)
	}

	if _, err := s.Keys(ctx, "d", []string{"customer:999"}); err != nil {
		t.Fatal(err)
	}
	if st, _ = s.Subject(ctx, "customer:999"); st.State != "live" {
		t.Errorf("state after mint = %q, want live", st.State)
	}
	if len(st.Datasets) != 1 || st.Datasets[0] != "d" {
		t.Errorf("datasets = %v, want [d]", st.Datasets)
	}

	if _, err := s.Shred(ctx, "customer:999", "DSR-2"); err != nil {
		t.Fatal(err)
	}
	if st, _ = s.Subject(ctx, "customer:999"); st.State != "erased" {
		t.Errorf("state after shred = %q, want erased", st.State)
	}
}

// A subject namespace keeps two different people with the same number apart.
func TestSubjectTypesDoNotCollide(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	keys, err := s.Keys(ctx, "d", []string{"patient:7", "customer:7"})
	if err != nil {
		t.Fatal(err)
	}
	if string(keys[0].DEK) == string(keys[1].DEK) {
		t.Error("patient:7 and customer:7 share a key")
	}
	if _, err := s.Shred(ctx, "patient:7", "DSR-3"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "d", []string{"customer:7"}); err != nil {
		t.Errorf("erasing patient:7 also erased customer:7: %v", err)
	}
}

func TestLinkRefusesErasedIdentity(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:2", "DSR-4"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Link(ctx, "customer:2", "MC:9", "MDM", "M-2"); !errors.Is(err, ErrLinkRefused) {
		t.Errorf("err = %v, want ErrLinkRefused", err)
	}
}

// A link must not require a reference-free assertion: a merge changes whose
// data an erasure destroys.
func TestLinkRequiresAuthorityAndReference(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:3"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ authority, reference string }{
		{"", "M-1"}, {"MDM", ""}, {"  ", "M-1"}, {"MDM", "  "},
	} {
		if _, err := s.Link(ctx, "customer:3", "MC:1", tc.authority, tc.reference); !errors.Is(err, ErrLinkRefused) {
			t.Errorf("authority=%q reference=%q: err = %v, want ErrLinkRefused",
				tc.authority, tc.reference, err)
		}
	}
}

func TestShredRequiresAReason(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:4"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:4", "   "); err == nil {
		t.Error("shredded without a reason")
	}
}

// A key must not change between batches.
//
// Link creates the master's row holding no key, so a mint for that identity
// hits ON CONFLICT. When that clause was DO NOTHING the minted key was thrown
// away and the next batch minted another, and rows written under the first
// could not be read with the second. Nothing errored: both batches "succeeded".
func TestKeyIsStableAcrossBatchesAfterLinking(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"mainframe:400"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Link(ctx, "mainframe:400", "MC:70400", "MDM", "M-1"); err != nil {
		t.Fatal(err)
	}

	first, err := s.Keys(ctx, "d", []string{"mainframe:400"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Keys(ctx, "d", []string{"mainframe:400"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first[0].DEK, second[0].DEK) {
		t.Error("the key changed between two batches: data written by the first is unreadable by the second")
	}
	if first[0].KeyID != second[0].KeyID {
		t.Errorf("key id changed: %s then %s", first[0].KeyID, second[0].KeyID)
	}
	if second[0].Minted {
		t.Error("the second batch reported minting a key that already existed")
	}

	// And the master itself resolves to the same key.
	viaMaster, err := s.Keys(ctx, "d", []string{"MC:70400"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(viaMaster[0].DEK, first[0].DEK) {
		t.Error("the master and its member resolved to different keys")
	}
}
