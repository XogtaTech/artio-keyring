package remains

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// aPage has the free space given, and behind it rows with their two transactions and flags.
func aPage(free []byte, rows ...[3]uint32) []byte {
	page := make([]byte, pageSize)
	lower, upper := 24+4*len(rows), pageSize
	for i, r := range rows {
		upper -= 32
		binary.LittleEndian.PutUint32(page[24+4*i:], uint32(upper)|1<<15|32<<17) // #nosec G115 -- within a page
		binary.LittleEndian.PutUint32(page[upper:], r[0])
		binary.LittleEndian.PutUint32(page[upper+4:], r[1])
		binary.LittleEndian.PutUint16(page[upper+20:], uint16(r[2])) // #nosec G115 -- flags
	}
	binary.LittleEndian.PutUint16(page[12:], uint16(lower)) // #nosec G115 -- within a page
	binary.LittleEndian.PutUint16(page[14:], uint16(upper)) // #nosec G115 -- within a page
	binary.LittleEndian.PutUint16(page[16:], pageSize)
	copy(page[lower:upper], free)
	return page
}

// A row that VACUUM passed by is seen, and one that people see or that came later is none.
func TestARowThatVacuumLeftIsSeen(t *testing.T) {
	const run = 1000
	for name, c := range map[string]struct {
		row  [3]uint32
		left bool
	}{
		"one that is there":                 {[3]uint32{500, 0, xminCommitted | xmaxInvalid}, false},
		"one that is locked":                {[3]uint32{500, 900, xminCommitted | xmaxLockOnly}, false},
		"replaced before the run":           {[3]uint32{500, 900, xminCommitted}, true},
		"replaced after it began":           {[3]uint32{500, 1100, xminCommitted}, false},
		"never committed, before the run":   {[3]uint32{900, 0, xmaxInvalid}, true},
		"not known to be committed, after":  {[3]uint32{1100, 0, xmaxInvalid}, false},
		"replaced beside several who lock":  {[3]uint32{500, 7, xminCommitted | xmaxIsMulti}, true},
		"replaced before the numbers wrap":  {[3]uint32{500, 1<<32 - 5, xminCommitted}, true},
		"frozen, and replaced before a run": {[3]uint32{2, 900, xminCommitted | 0x0200}, true},
	} {
		if got := leftover(aPage(nil, [3]uint32{500, 0, xminCommitted | xmaxInvalid}, c.row), run); got != c.left {
			t.Errorf("%s: left is %v", name, got)
		}
	}
}

// What was in the free space is told from what came meanwhile.
func TestOnlyWhatWasThereCounts(t *testing.T) {
	k, other := randomKey(t), randomKey(t)
	free := make([]byte, 4000)
	copy(free[1001:], k)
	page := aPage(free)
	had := dirty(page, &tables[0])
	if len(had) != 1 || !bytes.Contains(had[0].bytes, k[:59]) {
		t.Fatalf("a key in the free space: %d remnants", len(had))
	}
	if !still(page, had) {
		t.Error("it is there still, and is said to be gone")
	}
	copy(page[24+1001:], other[:37]) // all but the last 23 bytes
	if !still(page, had) {
		t.Error("23 bytes are there still, and are said to be gone")
	}
	copy(page[24+1001:], other[:38])
	if still(page, had) {
		t.Error("something else is there now, and is taken for it")
	}
	if dirty(aPage(bytes.Repeat([]byte{'0'}, 4000)), &tables[0]) != nil {
		t.Error("zeros are taken for something")
	}
}
