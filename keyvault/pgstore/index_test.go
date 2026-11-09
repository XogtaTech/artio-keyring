package pgstore

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// The index must never let an erased person be issued a key.
//
// Custody's lookup structure can be append-only because its mappings are never
// removed. Keyring's exists to remove them, so an erasure has to reach the
// index — and it must land as a tombstone rather than a deletion, because
// absence means "ask the database" and the database is exactly what a stale
// index would be bypassing.
func TestIndexTombstonesSurviveErasure(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:1", "DSR-1"); err != nil {
		t.Fatal(err)
	}

	// Served entirely from the index now, so this is the path that matters.
	_, err := s.Keys(ctx, "d", []string{"customer:1"})
	var gone *ErrShredded
	if !errors.As(err, &gone) {
		t.Fatalf("err = %v, want ErrShredded — the index served an erased subject", err)
	}

	live, erased, _, _ := s.IndexStats()
	if erased == 0 {
		t.Error("the erasure never reached the index")
	}
	if live != 0 {
		t.Errorf("%d live entries remain for an erased group", live)
	}
}

// An erasure of a merged identity must tombstone every identifier in it, not
// just the one named.
func TestIndexTombstonesTheWholeGroup(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	for _, sub := range []string{"mainframe:400", "patient:1234"} {
		if _, err := s.Keys(ctx, "d", []string{sub}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Link(ctx, sub, "MC:70400", "MDM", "M-1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "MC:70400", "DSR-2"); err != nil {
		t.Fatal(err)
	}

	for _, sub := range []string{"MC:70400", "mainframe:400", "patient:1234"} {
		_, err := s.Keys(ctx, "d", []string{sub})
		var gone *ErrShredded
		if !errors.As(err, &gone) {
			t.Errorf("%s: err = %v, want ErrShredded", sub, err)
		}
	}
}

// An index that has not been loaded must claim nothing. An empty index and an
// index that has looked and found nothing are different statements, and only
// one of them licenses skipping the database.
func TestUnloadedIndexClaimsNothing(t *testing.T) {
	ix := NewIndex()
	if ix.Loaded() {
		t.Fatal("a fresh index reports itself loaded")
	}
	if _, _, found, _ := ix.Lookup("customer:1"); found {
		t.Error("an unloaded index answered a lookup")
	}
}

// A key served from the index must be the key the database holds.
func TestIndexServesTheSameKeyAsTheDatabase(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	first, err := s.Keys(ctx, "d", []string{"customer:9"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	viaIndex, err := s.Keys(ctx, "d", []string{"customer:9"})
	if err != nil {
		t.Fatal(err)
	}
	if string(viaIndex[0].DEK) != string(first[0].DEK) {
		t.Error("the index served a different key from the one minted")
	}
	if viaIndex[0].KeyID != first[0].KeyID {
		t.Errorf("key id differs: %s then %s", first[0].KeyID, viaIndex[0].KeyID)
	}
	if viaIndex[0].Minted {
		t.Error("a resolve through the index reported minting")
	}
}

// A merge rewrites canonical ids, so cached entries for the group must not be
// trusted afterwards.
func TestLinkInvalidatesTheIndex(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"mainframe:7"}); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Link(ctx, "mainframe:7", "MC:7", "MDM", "M-1"); err != nil {
		t.Fatal(err)
	}

	// After the merge, new data mints under the master's key. Asking through
	// the member and asking through the master must give the same key — if the
	// index still answered from its pre-merge entry, they would differ, and
	// two loads of the same person would encrypt under two different keys.
	viaMember, err := s.Keys(ctx, "d", []string{"mainframe:7"})
	if err != nil {
		t.Fatal(err)
	}
	viaMaster, err := s.Keys(ctx, "d", []string{"MC:7"})
	if err != nil {
		t.Fatal(err)
	}
	if viaMember[0].KeyID != viaMaster[0].KeyID {
		t.Errorf("after the merge, the member resolved to %q and the master to %q",
			viaMember[0].KeyID, viaMaster[0].KeyID)
	}
	if !bytes.Equal(viaMember[0].DEK, viaMaster[0].DEK) {
		t.Error("member and master resolved to different key material")
	}

	// And the member keeps its pre-merge key on its own row: existing
	// ciphertext stays readable under the key that wrote it.
	st, err := s.Subject(ctx, "mainframe:7")
	if err != nil {
		t.Fatal(err)
	}
	if st.Canonical != "MC:7" {
		t.Errorf("canonical = %q, want MC:7", st.Canonical)
	}
}

// The index trusts itself over the database, which is the point of it. That
// leaves one way to be catastrophically wrong: if the database is replaced
// underneath a running process, the index goes on answering from entries the
// new database has never seen, keys are issued, data is encrypted under them,
// and none of it is persisted. Nothing errors and the ciphertext is unreadable
// for ever.
//
// This is not hypothetical. It happened during benchmarking: a stale process
// served ten million subjects from memory against a freshly recreated
// database, and the run reported success having written nothing.
func TestVaultReplacementIsRefused(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	// Served from memory, and correct while the database is the same one.
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}

	// The database is replaced underneath: same connection, different vault.
	if _, err := pool.Exec(ctx,
		`UPDATE vault_state SET vault_id = gen_random_uuid()`); err != nil {
		t.Fatal(err)
	}

	// A batch wholly answered from memory touches no database and so cannot
	// notice; the first batch that needs one — here, a subject the index has
	// never seen — must. That is the trade the in-memory key map makes.
	_, err := s.Keys(ctx, "d", []string{"customer:1", "customer:2"})
	if !errors.Is(err, ErrVaultReplaced) {
		t.Fatalf("err = %v, want ErrVaultReplaced — the vault served keys from an "+
			"index describing a database that is gone", err)
	}

	// And it stops trusting the index rather than carrying on.
	if s.index.Loaded() {
		t.Error("the index still reports itself loaded after the vault was replaced")
	}
}
