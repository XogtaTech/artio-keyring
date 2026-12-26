package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/shardidx"
)

// The tests here are about the version 2 file carrying wrapped keys: that a
// vault loaded from one answers from it alone, and that the things which must
// outrun the file (a mint, an erasure, a rotation, a link) do.

func subjectsN(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("customer:%d", i)
	}
	return out
}

// builtStore mints subjects, builds a file from them and returns a second
// store loaded from it, as a restarted process would be.
func builtStore(t *testing.T, s *Store, subs []string, datasets ...string) (*Store, string) {
	t.Helper()
	ctx := context.Background()
	for _, d := range datasets {
		if _, err := s.Keys(ctx, d, subs); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	return reload(t, s, path), path
}

func reload(t *testing.T, s *Store, path string) *Store {
	t.Helper()
	r := secondStore(t, s)
	r.UseMappedIndex(path)
	if err := r.LoadIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

func rowCT(t *testing.T, s *Store, subject string) ([]byte, int) {
	t.Helper()
	var ct []byte
	var v int
	if err := s.pool.QueryRow(context.Background(),
		`SELECT dek_ct, dek_version FROM subject WHERE subject_id = $1`, subject).Scan(&ct, &v); err != nil {
		t.Fatal(err)
	}
	return ct, v
}

// Load with a built file resolves every file-resident subject with the pool
// closed and zero misses, and nothing is held in the heap to do it.
func TestLoadedFileResolvesEverySubjectWithoutTheDatabase(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	subs := subjectsN(200)
	first, err := s.Keys(ctx, "orders", subs)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := builtStore(t, s, subs, "orders")

	if mapped, delta := r.IndexCoverage(); mapped != 200 || delta != 0 {
		t.Fatalf("mapped %d delta %d, want 200 and 0", mapped, delta)
	}
	if k, sg := r.IndexHeld(); k != 0 || sg != 0 {
		t.Fatalf("the heap holds %d keys and %d sightings; the file should hold them", k, sg)
	}
	if r.index.MappedKeys() != 200 {
		t.Fatalf("file holds %d keys", r.index.MappedKeys())
	}
	_, _, _, m0 := r.IndexStats()
	pool.Close()

	got, err := r.Keys(ctx, "orders", subs)
	if err != nil {
		t.Fatalf("a file-resident batch needed the database: %v", err)
	}
	for i := range subs {
		if !bytes.Equal(got[i].DEK, first[i].DEK) || got[i].KeyID != first[i].KeyID || got[i].Minted {
			t.Fatalf("%s: key changed or reported minted", subs[i])
		}
	}
	if _, _, _, m1 := r.IndexStats(); m1 != m0 {
		t.Errorf("misses %d -> %d, want none", m0, m1)
	}
}

// A subject minted after the load goes to the delta, resolves, and leaves the
// file byte for byte as it was.
func TestPostWatermarkMintGoesToTheDeltaNotTheFile(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	r, path := builtStore(t, s, subjectsN(20), "orders")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	minted, err := r.Keys(ctx, "orders", []string{"customer:new"})
	if err != nil {
		t.Fatal(err)
	}
	if !minted[0].Minted {
		t.Fatal("not minted")
	}
	if k, _ := r.IndexHeld(); k != 1 {
		t.Errorf("delta holds %d keys, want the one minted", k)
	}
	if r.index.MappedKeys() != 20 {
		t.Errorf("the file grew to %d keys", r.index.MappedKeys())
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Error("a mint wrote to the mapped file")
	}

	r.pool.Close()
	again, err := r.Keys(ctx, "orders", []string{"customer:new", "customer:3"})
	if err != nil {
		t.Fatalf("delta plus file needed the database: %v", err)
	}
	if !bytes.Equal(again[0].DEK, minted[0].DEK) {
		t.Error("the minted key changed")
	}
}

// A restart finds the post-watermark subject in the delta, loaded from the
// table, and the file-resident ones in the file.
func TestReloadFindsPostWatermarkSubjectsInTheDelta(t *testing.T) {
	s, path := func() (*Store, string) {
		s, _ := testStore(t)
		_, p := builtStore(t, s, subjectsN(10), "orders")
		return s, p
	}()
	ctx := context.Background()
	if _, err := s.Keys(ctx, "orders", []string{"customer:late"}); err != nil {
		t.Fatal(err)
	}
	r := reload(t, s, path)
	mapped, delta := r.IndexCoverage()
	if mapped != 10 || delta != 1 {
		t.Errorf("mapped %d delta %d, want 10 and 1", mapped, delta)
	}
	if k, _ := r.IndexHeld(); k != 1 {
		t.Errorf("delta keys = %d, want only the late subject", k)
	}
	r.pool.Close()
	if _, err := r.Keys(ctx, "orders", append(subjectsN(10), "customer:late")); err != nil {
		t.Fatalf("restart needed the database: %v", err)
	}
}

// A shredded subject is refused, and once the shred executes its record in the
// file is zeroed: the ciphertext does not outlive the erasure on disk.
func TestShreddedSubjectIsRefusedAndItsRecordZeroed(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(10)
	r, path := builtStore(t, s, subs, "orders")
	ct, _ := rowCT(t, s, "customer:4")
	if raw, _ := os.ReadFile(path); !bytes.Contains(raw, ct) {
		t.Fatal("the file does not hold the ciphertext to begin with")
	}

	// The erasure runs in this process, which owns the file.
	if _, err := r.Shred(ctx, "customer:4", "DSR-4"); err != nil {
		t.Fatal(err)
	}
	var gone *ErrShredded
	if _, err := r.Keys(ctx, "orders", []string{"customer:4"}); !errors.As(err, &gone) {
		t.Fatalf("err = %v, want ErrShredded", err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, ct) {
		t.Error("the wrapped key is still in the file after the shred")
	}
	check, err := shardidx.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	if _, st := check.LookupKeyed("customer:4"); st != shardidx.KeyedErased {
		t.Errorf("record state = %v, want erased", st)
	}
	if err := check.VerifyKeyed(); err != nil {
		t.Errorf("zeroing broke the checksum scheme: %v", err)
	}
	if _, st := check.LookupKeyed("customer:5"); st != shardidx.KeyedLive {
		t.Error("a neighbour was damaged")
	}
}

// An erasure made while this process was down is applied on the next load, from
// the table's tombstones: the file built before it is zeroed and refused.
func TestLoadZeroesRecordsShreddedSinceTheBuild(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	_, path := builtStore(t, s, subjectsN(6), "orders")
	ct, _ := rowCT(t, s, "customer:2")
	if _, err := s.Shred(ctx, "customer:2", "DSR-2"); err != nil {
		t.Fatal(err)
	}
	r := reload(t, s, path)
	if raw, _ := os.ReadFile(path); bytes.Contains(raw, ct) {
		t.Error("a load left an erased subject's ciphertext in the file")
	}
	r.pool.Close()
	var gone *ErrShredded
	if _, err := r.Keys(ctx, "orders", []string{"customer:2"}); !errors.As(err, &gone) {
		t.Fatalf("err = %v, want ErrShredded", err)
	}
}

// A rotation rewrites the file's records in place, so the file stays
// authoritative: the right ciphertext comes back, and survives a restart.
func TestRotationUpdatesTheFileRecordsInPlace(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(8)
	r, path := builtStore(t, s, subs, "orders")
	want, err := r.Resolve(ctx, subs, nil)
	if err != nil {
		t.Fatal(err)
	}

	grow(t, r, 2)
	if _, err := r.Rotate(ctx, 1, approved(1, 2), 3, 0, nil); err != nil {
		t.Fatal(err)
	}
	for _, sub := range subs {
		k, _, ok, _ := r.index.ResolveKey(sub)
		ct, v := rowCT(t, r, sub)
		if !ok || k.version != 2 || v != 2 || !bytes.Equal(k.ct, ct) {
			t.Fatalf("%s: file version %d ok=%v, row version %d; want the row's new envelope", sub, k.version, ok, v)
		}
	}
	// Pool closed: nothing but the file can have supplied the new envelope.
	r.pool.Close()
	got, err := r.Keys(ctx, "orders", subs)
	if err != nil {
		t.Fatal(err)
	}
	for i := range subs {
		if !bytes.Equal(got[i].DEK, want[i].DEK) {
			t.Errorf("%s: DEK changed across rotation", subs[i])
		}
	}
	check, _ := shardidx.Open(path)
	defer check.Close()
	if err := check.VerifyKeyed(); err != nil {
		t.Errorf("rewriting records broke the checksums: %v", err)
	}
}

// Where the file cannot be written, a rotated record is marked non-authoritative
// and the next resolve reads the row, so the right ciphertext still comes back.
func TestRotationOnAReadOnlyFileSendsRecordsToTheDatabase(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a mode 0400 file")
	}
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(5)
	_, path := builtStore(t, s, subs, "orders")
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	r := reload(t, s, path)
	want, _ := r.Resolve(ctx, subs, nil)

	grow(t, r, 2)
	if _, err := r.Rotate(ctx, 1, approved(1, 2), 10, 0, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := r.index.ResolveKey("customer:1"); ok {
		t.Fatal("a rotated record in a read-only file is still served from it")
	}
	got, err := r.Keys(ctx, "orders", subs)
	if err != nil {
		t.Fatal(err)
	}
	for i := range subs {
		if !bytes.Equal(got[i].DEK, want[i].DEK) {
			t.Errorf("%s: wrong key after rotation", subs[i])
		}
	}
	k, _, ok, _ := r.index.ResolveKey("customer:1")
	ct, v := rowCT(t, r, "customer:1")
	if !ok || k.version != v || !bytes.Equal(k.ct, ct) {
		t.Errorf("the re-read row was not held: ok=%v version %d", ok, k.version)
	}
}

// A file record that will not open is ignored and the row is read again, as a
// held key always was.
func TestUnwrapFailureOnAFileRecordRereadsTheRow(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(3)
	want, err := s.Keys(ctx, "orders", subs)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := builtStore(t, s, subs)
	if ok, err := r.index.mapped.Load().Rewrap("customer:1", 1, bytes.Repeat([]byte{7}, 60)); !ok || err != nil {
		t.Fatalf("could not damage the record: %v %v", ok, err)
	}
	got, err := r.Keys(ctx, "orders", subs)
	if err != nil {
		t.Fatalf("fallback failed: %v", err)
	}
	for i := range subs {
		if !bytes.Equal(got[i].DEK, want[i].DEK) {
			t.Errorf("%s: wrong key", subs[i])
		}
	}
	// And the same ciphertext is not handed out again.
	k, _, ok, _ := r.index.ResolveKey("customer:1")
	ct, _ := rowCT(t, r, "customer:1")
	if !ok || !bytes.Equal(k.ct, ct) {
		t.Error("the row's ciphertext was not held after the re-read")
	}
}

// A link made while this process was down changes a subject's canonical; the
// file still says it is its own, so Load must distrust it.
func TestLoadDistrustsRecordsLinkedSinceTheBuild(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	_, path := builtStore(t, s, subjectsN(4), "orders")
	if _, err := s.Link(ctx, "customer:1", "customer:2", "mdm", "ref-1"); err != nil {
		t.Fatal(err)
	}
	r := reload(t, s, path)
	if _, _, ok, _ := r.index.ResolveKey("customer:1"); ok {
		t.Error("a linked subject's own key was served as its group's")
	}
	if c, _, found, _ := r.index.Lookup("customer:1"); found && c != "customer:2" {
		t.Errorf("the file's stale canonical %q was answered", c)
	}
	keys, err := r.Keys(ctx, "orders", []string{"customer:1", "customer:2"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys[0].DEK, keys[1].DEK) {
		t.Error("the linked subject did not resolve to its master's key")
	}
}

// The file's bitmap and the delta's sightings together agree with the table,
// for datasets inside the file's table and for one that arrived after it.
func TestSightingBitmapAndDeltaAgreeWithTheDatabase(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(12)
	if _, err := s.Keys(ctx, "orders", subs[:9]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "claims", subs[:4]); err != nil {
		t.Fatal(err)
	}
	r, path := builtStore(t, s, nil)
	check, _ := shardidx.Open(path)
	if len(check.Datasets()) != 2 {
		t.Fatalf("dataset table = %v", check.Datasets())
	}
	check.Close()

	// After the build: a new dataset for file-resident subjects, a known
	// dataset for a new subject, and a known dataset for an old one.
	if _, err := r.Keys(ctx, "audit", subs[:3]); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Keys(ctx, "orders", subs[9:]); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Keys(ctx, "claims", subs[8:9]); err != nil {
		t.Fatal(err)
	}
	fresh := reload(t, s, path)

	for _, ds := range []string{"orders", "claims", "audit", "never"} {
		rows, err := s.pool.Query(ctx, `SELECT subject_id FROM dataset_sighting WHERE dataset = $1`, ds)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for rows.Next() {
			var id string
			rows.Scan(&id)
			seen[id] = true
		}
		rows.Close()
		missing := map[string]bool{}
		for _, id := range fresh.index.Unsighted(ds, subs) {
			missing[id] = true
		}
		for _, id := range subs {
			if seen[id] == missing[id] {
				t.Errorf("dataset %s, %s: table sighted=%v but the index says unsighted=%v",
					ds, id, seen[id], missing[id])
			}
		}
	}
	// A subject the file has never heard of is unsighted, not assumed.
	if got := fresh.index.Unsighted("orders", []string{"customer:nobody"}); len(got) != 1 {
		t.Errorf("unsighted = %v", got)
	}
}

// A version 1 file (identifiers only) still loads; its keys come from the table
// as they did before the file carried any.
func TestVersion1FileLoadsAndKeysComeFromTheTable(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(7)
	if _, err := s.Keys(ctx, "orders", subs); err != nil {
		t.Fatal(err)
	}
	var vaultID string
	var wm time.Time
	if err := s.pool.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&vaultID); err != nil {
		t.Fatal(err)
	}
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&wm); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "v1.idx")
	w, err := shardidx.Create(path, vaultMarker(vaultID), wm.UnixNano())
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range subs {
		if err := w.Add(shardidx.Entry{Subject: sub, Canonical: sub}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Rewrite as version 1: no keyed section, no checksum, version byte 1.
	b, _ := os.ReadFile(path)
	b = b[:uint64(b[48])|uint64(b[49])<<8|uint64(b[50])<<16|uint64(b[51])<<24]
	b[7] = 1
	for i := 48; i < 64; i++ {
		b[i] = 0
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	r := reload(t, s, path)
	if mapped, _ := r.IndexCoverage(); mapped != 7 {
		t.Errorf("mapped = %d", mapped)
	}
	if k, sg := r.IndexHeld(); k != 7 || sg != 7 {
		t.Errorf("held %d keys %d sightings; a version 1 file carries neither, so all come from the table", k, sg)
	}
	r.pool.Close()
	if _, err := r.Keys(ctx, "orders", subs); err != nil {
		t.Fatalf("a version 1 file's vault could not resolve warm: %v", err)
	}
}

// A build runs in one REPEATABLE READ transaction. Aliased and keyless subjects
// keep the identifier treatment, and shredded ones are dropped.
func TestBuildPartitionsSubjectsAndDropsShredded(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "orders", []string{"customer:1", "customer:2", "customer:3"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Link(ctx, "customer:3", "customer:1", "mdm", "r"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:2", "DSR"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "i.idx")
	n, err := s.BuildIndex(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	rd, _ := shardidx.Open(path)
	defer rd.Close()
	// customer:1 keyed; customer:3 aliased to it; customer:2 shredded and gone.
	if n != 2 || rd.KeyedCount() != 1 || rd.Count() != 1 {
		t.Errorf("built %d, keyed %d, identifiers %d; want 2, 1, 1", n, rd.KeyedCount(), rd.Count())
	}
	if e, ok := rd.Lookup("customer:3"); !ok || e.Canonical != "customer:1" {
		t.Errorf("alias lookup: %v %v", e, ok)
	}
	if _, ok := rd.Lookup("customer:2"); ok {
		t.Error("a shredded subject is in the file")
	}
}
