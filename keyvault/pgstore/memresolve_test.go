package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/obs/metrics"
)

// secondStore is another process over the same database and the same KEKs.
func secondStore(t *testing.T, s *Store) *Store {
	t.Helper()
	s2, err := New(Options{
		Pool: s.pool, Operational: s.op, Restricted: s.restricted,
		SkipRepGate: true, SkipRepReason: "single-node test database",
		Metrics: metrics.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return s2
}

func sightingRows(t *testing.T, s *Store, dataset string) int {
	t.Helper()
	var n int
	if err := s.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM dataset_sighting WHERE dataset = $1`, dataset).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A warm batch must be answered with the database unreachable. The pool is
// closed after the load, so any statement or transaction would fail.
func TestWarmResolveNeverTouchesTheDatabase(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	subs := []string{"customer:1", "customer:2", "customer:1"}

	first, err := s.Keys(ctx, "d", subs)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if k, sg := s.IndexHeld(); k != 2 || sg != 2 {
		t.Fatalf("held %d keys, %d sightings; want 2 and 2", k, sg)
	}
	_, _, hits0, _ := s.IndexStats()
	pool.Close()

	second, err := s.Keys(ctx, "d", subs)
	if err != nil {
		t.Fatalf("warm batch needed the database: %v", err)
	}
	for i := range subs {
		if !bytes.Equal(first[i].DEK, second[i].DEK) || first[i].KeyID != second[i].KeyID {
			t.Errorf("subject %d changed key", i)
		}
		if second[i].Minted {
			t.Errorf("subject %d reported minted", i)
		}
	}
	if _, _, hits1, _ := s.IndexStats(); hits1 != hits0+1 {
		t.Errorf("hits %d -> %d, want one more", hits0, hits1)
	}
}

// A subject minted after the load is held from the commit onwards.
func TestMintedKeyIsServedFromMemoryAfterCommit(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	a, err := s.Keys(ctx, "d", []string{"customer:9"})
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	b, err := s.Keys(ctx, "d", []string{"customer:9"})
	if err != nil {
		t.Fatalf("second batch needed the database: %v", err)
	}
	if !bytes.Equal(a[0].DEK, b[0].DEK) {
		t.Error("key changed")
	}
}

// Erasure is refused from memory, and a listener note without key material
// leaves no key behind.
func TestErasedSubjectRefusedFromMemory(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1", "customer:2"}); err != nil {
		t.Fatal(err)
	}
	other := secondStore(t, s)
	if err := other.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:1", "DSR-1"); err != nil {
		t.Fatal(err)
	}
	// What the listener does in the other process.
	other.index.NoteErased([]string{"customer:1"}, time.Now())
	// A bare note, as for a change made elsewhere, drops a held key.
	other.index.Note("customer:2", "customer:2")
	if _, _, ok, _ := other.index.ResolveKey("customer:2"); ok {
		t.Error("a note without key material left a key entry behind")
	}
	pool.Close()

	_, err := other.Keys(ctx, "d", []string{"customer:1"})
	var gone *ErrShredded
	if !errors.As(err, &gone) {
		t.Fatalf("err = %v, want ErrShredded", err)
	}
	if k, _ := other.IndexHeld(); k != 0 {
		t.Errorf("%d keys held, want none", k)
	}
}

// Another instance that loads afterwards resolves the same bytes.
func TestSecondInstanceResolvesIdenticalKeys(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	a, err := s.Keys(ctx, "d", []string{"customer:1", "customer:2"})
	if err != nil {
		t.Fatal(err)
	}
	other := secondStore(t, s)
	if err := other.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	pool.Close()
	b, err := other.Keys(ctx, "d", []string{"customer:1", "customer:2"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range a {
		if !bytes.Equal(a[i].DEK, b[i].DEK) || a[i].KeyID != b[i].KeyID {
			t.Errorf("subject %d differs between instances", i)
		}
	}
}

// The sighting set spares the statement, and a new dataset still gets a row.
func TestSightingSetAndNewDataset(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d1", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if got := s.index.Unsighted("d1", []string{"customer:1", "customer:2"}); len(got) != 1 || got[0] != "customer:2" {
		t.Fatalf("unsighted = %v", got)
	}
	// Remove the row behind the set's back: if a second insert were
	// attempted, it would reappear.
	if _, err := s.pool.Exec(ctx, `DELETE FROM dataset_sighting`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "d1", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	if n := sightingRows(t, s, "d1"); n != 0 {
		t.Errorf("a sighting insert was attempted for a subject already in the set (%d rows)", n)
	}
	if _, err := s.Keys(ctx, "d2", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	if n := sightingRows(t, s, "d2"); n != 1 {
		t.Errorf("new dataset has %d sighting rows, want 1", n)
	}
	// And now the new one is held, so d2 is warm.
	if got := s.index.Unsighted("d2", []string{"customer:1"}); len(got) != 0 {
		t.Errorf("sighting not noted after commit: %v", got)
	}
}

// A held key that will not open is dropped, the row is re-read, and the
// fresh ciphertext is used and held again.
func TestUnwrapFailureRereadsTheRow(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	want, err := s.Keys(ctx, "d", []string{"customer:1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	s.index.NoteKey("customer:1", "dek-bogus", 1, []byte("not a wrapped key"))

	got, err := s.Keys(ctx, "d", []string{"customer:1"})
	if err != nil {
		t.Fatalf("fallback failed: %v", err)
	}
	if !bytes.Equal(got[0].DEK, want[0].DEK) || got[0].KeyID != want[0].KeyID {
		t.Error("fallback returned a different key")
	}
	k, _, ok, _ := s.index.ResolveKey("customer:1")
	if !ok || k.keyID != want[0].KeyID {
		t.Errorf("entry not restored from the row: %+v", k)
	}
}

// A key that will not open even from the row is an error, not a loop.
func TestUnwrapFailureOnTheRowIsAnError(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE subject SET dek_ct = '\x00'::bytea`); err != nil {
		t.Fatal(err)
	}
	s.index.NoteKey("customer:1", "x", 1, []byte("junk"))
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err == nil {
		t.Fatal("want an unwrap error")
	}
}

// A batch that needs the database notices a replaced vault at once, whatever
// the recheck clock says; one that does not notices within the interval.
func TestVaultReplacementIsRefusedForAnUnseenSubject(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE vault_state SET vault_id = gen_random_uuid()`); err != nil {
		t.Fatal(err)
	}
	// Inside the interval the held subject is still served, by design.
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatalf("recheck fired early: %v", err)
	}
	if _, err := s.Keys(ctx, "d", []string{"customer:1", "customer:2"}); !errors.Is(err, ErrVaultReplaced) {
		t.Fatalf("err = %v, want ErrVaultReplaced", err)
	}
}

// NoteBatch must leave the index exactly as noting each subject would.
func TestNoteBatchMatchesNote(t *testing.T) {
	a, b := NewIndex(), NewIndex()
	for _, ix := range []*Index{a, b} {
		ix.loaded.Store(true)
		ix.NoteErased([]string{"gone"}, time.Unix(100, 0))
		ix.NoteKey("s1", "k1", 1, []byte("ct"))
	}
	subs := []string{"s1", "s2", "gone", "s3", "s2"}
	cans := []string{"s1", "s2", "gone", "m", "s2"}
	for i := range subs {
		a.Note(subs[i], cans[i])
	}
	b.NoteBatch(subs, cans)
	for _, s := range append(subs, "absent") {
		c1, e1, f1, g1 := a.Lookup(s)
		c2, e2, f2, g2 := b.Lookup(s)
		if c1 != c2 || !e1.Equal(e2) || f1 != f2 || g1 != g2 {
			t.Errorf("%s: Note %v/%v/%v/%v, NoteBatch %v/%v/%v/%v", s, c1, e1, f1, g1, c2, e2, f2, g2)
		}
		_, _, k1, _ := a.ResolveKey(s)
		_, _, k2, _ := b.ResolveKey(s)
		if k1 != k2 {
			t.Errorf("%s: key presence differs", s)
		}
	}
	l1, e1, _, _ := a.Stats()
	l2, e2, _, _ := b.Stats()
	if l1 != l2 || e1 != e2 {
		t.Errorf("stats differ: %d/%d vs %d/%d", l1, e1, l2, e2)
	}
}

// One goroutine mints while several resolve; run under -race.
func TestConcurrentMintAndResolve(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	warm := []string{"warm:1", "warm:2", "warm:3"}
	if _, err := s.Keys(ctx, "d", warm); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 30; i++ {
			subs := make([]string, 50)
			for j := range subs {
				subs[j] = fmt.Sprintf("new:%d:%d", i, j)
			}
			if _, err := s.Keys(ctx, "d", subs); err != nil {
				errs <- err
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				if _, err := s.Keys(ctx, "d", warm); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
	if k, _ := s.IndexHeld(); k != 3+30*50 {
		t.Errorf("held %d keys, want %d", k, 3+30*50)
	}
}

// Every subject Load put in the index must be found again by the lookups,
// whichever shard it landed in: a resolve of the whole population with the
// database closed must succeed and count as hits only.
func TestLoadedPopulationResolvesWithoutDatabase(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	const n = 3000
	subs := make([]string, n)
	for i := range subs {
		subs[i] = fmt.Sprintf("customer:%d", i)
	}
	for i := 0; i < n; i += 500 {
		if _, err := s.Keys(ctx, "d", subs[i:i+500]); err != nil {
			t.Fatal(err)
		}
	}
	other := secondStore(t, s)
	if err := other.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if got := other.index.Unsighted("d", subs); len(got) != 0 {
		t.Fatalf("%d of %d subjects missing from the sighting set after Load", len(got), n)
	}
	used := map[int]bool{}
	for _, sub := range subs {
		used[shardOf(sub)] = true
		if _, _, ok, _ := other.index.ResolveKey(sub); !ok {
			t.Fatalf("%s missing from the key map after Load", sub)
		}
	}
	if len(used) < 200 {
		t.Errorf("only %d shards exercised", len(used))
	}
	_, _, _, misses0 := other.IndexStats()
	pool.Close()
	for i := 0; i < n; i += 500 {
		if _, err := other.Keys(ctx, "d", subs[i:i+500]); err != nil {
			t.Fatalf("batch at %d needed the database: %v", i, err)
		}
	}
	if _, _, hits, misses := other.IndexStats(); misses != misses0 || hits != n/500 {
		t.Errorf("hits %d misses %d, want %d and %d", hits, misses, n/500, misses0)
	}
}
