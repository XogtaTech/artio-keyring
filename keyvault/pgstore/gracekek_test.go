package pgstore

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

// A key minted under one KEK version still opens after a newer version becomes
// current. This is what lets a rotation run while the vault serves: for the
// length of one, some rows are under the old key and some under the new.
func TestAKeyMintedUnderTheOldKEKStillResolves(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	before, err := s.Resolve(ctx, []string{"customer:1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), before[0].DEK...)
	Zero(before)

	// A second version arrives and becomes current. The first is kept, which
	// is the grace period.
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	v2, err := subjectkey.NewKEK(raw, 2, "operational")
	if err != nil {
		t.Fatal(err)
	}
	grown, err := subjectkey.NewSet(s.op.Current(), v2)
	if err != nil {
		t.Fatal(err)
	}
	s.op = grown
	s.index.Invalidate()
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}

	after, err := s.Resolve(ctx, []string{"customer:1"}, nil)
	if err != nil {
		t.Fatalf("a subject minted under v1 stopped resolving once v2 became current: %v", err)
	}
	defer Zero(after)
	if string(after[0].DEK) != string(original) {
		t.Error("the DEK came back different under the grown set")
	}

	// And a subject minted now records the new version.
	if _, err := s.Keys(ctx, "d", []string{"customer:2"}); err != nil {
		t.Fatal(err)
	}
	var version int
	if err := pool.QueryRow(ctx,
		`SELECT dek_version FROM subject WHERE subject_id = 'customer:2'`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 2 {
		t.Errorf("a key minted after the rotation records version %d, want 2", version)
	}
	var old int
	if err := pool.QueryRow(ctx,
		`SELECT dek_version FROM subject WHERE subject_id = 'customer:1'`).Scan(&old); err != nil {
		t.Fatal(err)
	}
	if old != 1 {
		t.Errorf("the untouched row moved to version %d; a rotation moves rows, not a mint", old)
	}
}

// Starting without a key some row records is not the same as that row being
// unreadable, and the vault must say so: an operator fixes the first by
// supplying the key.
func TestAVaultMissingAVersionSaysSo(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}

	// Restart holding only a version nothing was written under.
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	v9, err := subjectkey.NewKEK(raw, 9, "operational")
	if err != nil {
		t.Fatal(err)
	}
	only, err := subjectkey.NewSet(v9)
	if err != nil {
		t.Fatal(err)
	}
	s.op = only

	_, err = s.Resolve(ctx, []string{"customer:1"}, nil)
	if err == nil {
		t.Fatal("a row was opened by a vault that does not hold its key")
	}
	if got := err.Error(); !contains(got, "version") {
		t.Errorf("error was %q; it should name the missing version", got)
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
