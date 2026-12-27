package remains

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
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
		"the same, just before":             {[3]uint32{500, 6999, xminCommitted | xmaxIsMulti}, true},
		"linked after the run began":        {[3]uint32{500, 7000, xminCommitted | xmaxIsMulti}, false},
		"replaced before the numbers wrap":  {[3]uint32{500, 1<<32 - 5, xminCommitted}, true},
		"frozen, and replaced before a run": {[3]uint32{2, 900, xminCommitted | 0x0200}, true},
	} {
		if got := leftover(aPage(nil, [3]uint32{500, 0, xminCommitted | xmaxInvalid}, c.row), run, 7000); got != c.left {
			t.Errorf("%s: left is %v", name, got)
		}
	}
	linked := [3]uint32{500, 7001, xminCommitted | xmaxIsMulti}
	if !leftover(aPage(nil, linked), run, 0) {
		t.Error("where it is not known which are younger, each counts")
	}
	if !leftover(aPage(nil, [3]uint32{500, 900, xminCommitted}, linked), run, 7000) || !leftover(aPage(nil, linked, [3]uint32{500, 900, xminCommitted}), run, 7000) {
		t.Error("one that VACUUM left is not seen beside one that was linked since")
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
	if still(page, had) == nil {
		t.Error("it is there still, and is said to be gone")
	}
	copy(page[24+1001:], other[:37]) // all but the last 23 bytes
	if still(page, had) == nil {
		t.Error("23 bytes are there still, and are said to be gone")
	}
	copy(page[24+1001:], other[:38])
	page[24+1001+37] = ^k[37]
	if still(page, had) != nil {
		t.Error("something else is there now, and is taken for it")
	}
	// The same bytes again, in the same place, after a look at which they were others.
	copy(page[24+1001:], k)
	had = dirty(page, &tables[0])
	zero := bytes.Clone(page)
	clear(zero[24+1001:][:60])
	if had = still(zero, had); still(page, had) != nil {
		t.Error("what came later in the same place is taken for what was there")
	}
	if dirty(aPage(bytes.Repeat([]byte{'0'}, 4000)), &tables[0]) != nil {
		t.Error("zeros are taken for something")
	}
}

// The rows of zeros that this package writes are no remnant, nor is one that is half written
// over. A key beside one is.
func TestRowsOfZerosAreNoRemnant(t *testing.T) {
	subject := tables[0]
	subject.columns = 8
	// As PostgreSQL 17 wrote one: transactions, place, flags, a name, an empty one, 1280 zeros.
	row, err := hex.DecodeString("e8010000" + "00000000" + "cc020000" + "0000d9010a00" + "0800030a18c7" + "130130303030373137" + "03000050140000")
	if err != nil {
		t.Fatal(err)
	}
	row = append(row, bytes.Repeat([]byte{'0'}, 1296)...)
	row = append(row, 0xe4, 0xab, 3, 0, 0x54, 0xd9, 5, 0, 1, 0, 0, 0)
	k := randomKey(t)
	for name, c := range map[string]struct {
		key, cut int
		dirty    bool
	}{
		"whole":                      {0, len(row), false},
		"its beginning":              {0, 300, false},
		"nothing but its beginning":  {0, 48, false},
		"cut within its name":        {0, 30, false},
		"behind it a key":            {len(row), len(row), true},
		"a key over its middle":      {304, len(row), true},
		"a key behind its beginning": {48, 48, true},
	} {
		free := make([]byte, 4000)
		copy(free, row[:c.cut])
		if c.key > 0 {
			copy(free[c.key:], k)
		}
		if got := dirty(aPage(free), &subject); (got != nil) != c.dirty {
			t.Errorf("%s: %x", name, got)
		}
	}
	// A key that ends right where such a row begins.
	free := make([]byte, 4000)
	copy(free[40:], k[:56])
	copy(free[96:], row)
	if dirty(aPage(free), &subject) == nil {
		t.Error("a key before a row of zeros is not seen")
	}
}
