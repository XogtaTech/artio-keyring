package shardidx

import (
	"fmt"
	"path/filepath"
	"runtime"
	"testing"
)

// heapEntry is the map version this package replaced, as it actually was: a
// subject to its canonical id, key id and wrapped DEK, all resident. The
// mapped index keeps only the first two fields, and the comparison is fair
// because that is the change — the key material stopped being cached at all.
type heapEntry struct {
	canonical string
	keyID     string
	wrapped   []byte
}

func heapUsed() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// The claim, measured rather than argued: the mapped index holds a fraction of
// the heap the map holds, because only the sparse keys are resident.
//
// This is the number that decides whether the vault can lock its pages. The map
// version made memory O(estate) and unpageable once mlockall was applied; a
// 10M-subject mint reached 4.57 GiB and was killed at 10 GB across several
// sources.
func TestMappedIndexHoldsFarLessHeapThanTheMap(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates a few hundred MB")
	}
	const n = 400_000

	entry := func(i int) Entry {
		return Entry{
			Subject:   fmt.Sprintf("cust:%09d", i),
			Canonical: fmt.Sprintf("MC:%09d", i/3),
		}
	}

	// The map.
	before := heapUsed()
	m := make(map[string]heapEntry, n)
	for i := 0; i < n; i++ {
		e := entry(i)
		m[e.Subject] = heapEntry{
			canonical: e.Canonical,
			keyID:     fmt.Sprintf("dek-%012d", i),
			wrapped:   make([]byte, 60), // a wrapped 32-byte DEK with nonce and tag
		}
	}
	mapHeap := heapUsed() - before
	if len(m) != n {
		t.Fatal("map did not fill")
	}
	runtime.KeepAlive(m)
	m = nil

	// The mapped index.
	path := filepath.Join(t.TempDir(), "index")
	w, err := Create(path, [16]byte{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := w.Add(entry(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	before = heapUsed()
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	mappedHeap := heapUsed() - before

	// It must still answer, or the comparison is meaningless.
	if got, ok := r.Lookup("cust:000000042"); !ok || got.Canonical != "MC:000000014" {
		t.Fatalf("lookup after mapping: %+v ok=%v", got, ok)
	}

	t.Logf("MEASURED at %d subjects: map heap %.1f MB, mapped-index heap %.1f MB (%.0fx less)",
		n, float64(mapHeap)/(1<<20), float64(mappedHeap)/(1<<20),
		float64(mapHeap)/float64(max64(mappedHeap, 1)))

	if mappedHeap*4 > mapHeap {
		t.Errorf("mapped index heap %d is not decisively smaller than the map's %d",
			mappedHeap, mapHeap)
	}
}

func max64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}
