package pgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The built file and the delta together answer for everything, and the split
// between them is the watermark. A subject minted after the build must still
// resolve, or the vault would mint a second key for someone who already has
// one — the failure Artio Custody's shard comment calls out as worse than a slow
// lookup.
func TestTheMappedIndexAndDeltaCoverEverything(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	before := []string{"customer:1", "customer:2", "customer:3"}
	if _, err := s.Keys(ctx, "d", before); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "resolve.idx")
	n, err := s.BuildIndex(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(before) {
		t.Fatalf("built %d subjects, want %d", n, len(before))
	}

	// A subject minted after the build: it is past the watermark, so only the
	// delta can carry it.
	if _, err := s.Keys(ctx, "d", []string{"customer:4"}); err != nil {
		t.Fatal(err)
	}

	// Reload as a fresh process would: mapped file plus whatever came after.
	s.UseMappedIndex(path)
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	mapped, delta := s.IndexCoverage()
	if mapped != 3 {
		t.Errorf("mapped covers %d, want 3", mapped)
	}
	if delta != 1 {
		t.Errorf("delta carries %d, want the one minted after the build", delta)
	}
	for _, sub := range append(append([]string{}, before...), "customer:4") {
		if _, _, found, gone := s.index.Lookup(sub); !found || gone {
			t.Errorf("%s: found=%v gone=%v, want found", sub, found, gone)
		}
	}
	if _, _, found, _ := s.index.Lookup("customer:never"); found {
		t.Error("an unknown subject was answered")
	}
}

// An index built from another database is refused rather than served: it would
// answer confidently about subjects that do not exist here.
func TestAnIndexFromAnotherVaultIsRefused(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	// A different database, same file.
	other, _ := testStore(t)
	other.UseMappedIndex(path)
	if err := other.LoadIndex(ctx); err == nil {
		t.Error("an index built from another vault was loaded")
	}
}

// A vault configured with an index path it has not written must still start.
// Otherwise the first deployment of this feature is a vault that refuses to
// run, and the error it gives says "no such file" rather than "build it".
func TestAnUnbuiltIndexPathStillStarts(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	s.UseMappedIndex(filepath.Join(t.TempDir(), "never-built.idx"))
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatalf("a vault with an unbuilt index path refused to load: %v", err)
	}
	mapped, delta := s.IndexCoverage()
	if mapped != 0 || delta != 1 {
		t.Errorf("mapped=%d delta=%d, want everything in the delta", mapped, delta)
	}
	if _, _, found, _ := s.index.Lookup("customer:1"); !found {
		t.Error("the subject is not answerable with no file built")
	}
}

// Whoever builds an index file says so before there is any of it, so that no run calls an
// erased key gone that is still in there. A standby cannot write that down.
func TestABuiltIndexIsKnown(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	var known int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM clean_place WHERE kind = 'index' AND name = $1`, indexName(path)).Scan(&known); err != nil || known != 1 {
		t.Errorf("it is written down %d times, %v", known, err)
	}
	s.role = RoleReadOnly
	other := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.BuildIndex(ctx, other); !errors.Is(err, ErrReadOnly) {
		t.Errorf("at a standby: %v", err)
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Errorf("there is a file all the same: %v", err)
	}
}
