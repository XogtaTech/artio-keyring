package remains

import (
	"bytes"
	"testing"
)

// FuzzPage feeds arbitrary bytes to what reads a page of a table. The evidence of an erasure rests on that: it must not
// panic, and of a page that it takes for good it has to see each row that is there.
func FuzzPage(f *testing.F) {
	f.Add([]byte{}, uint16(0))
	f.Add(tablePage([3]uint32{500, 900, xminCommitted}, [3]uint32{501, 0, xmaxInvalid}), uint16(0))
	f.Add(aPage(bytes.Repeat([]byte{7}, 60), [3]uint32{500, 7, xmaxIsMulti}), uint16(24))
	f.Fuzz(func(t *testing.T, b []byte, at uint16) {
		if len(b) > 2*pageSize {
			return
		}
		// A page, also where the fuzzer has only its beginning.
		page := make([]byte, pageSize)
		copy(page, b)
		for _, p := range [][]byte{b, page} {
			heads, why := understand(p)
			seen := 0
			rows(p, func(int, []byte, int) { seen++ })
			if why == "" && len(heads) != seen {
				t.Fatalf("one look sees %d rows, and the other %d", len(heads), seen)
			}
			_, _ = leftover(p, 1000, 0), lsnOf(p)
			_ = rowAt(p, int(at))
			for i := range tables {
				tab := tables[i]
				tab.columns = 8
				tab.behind = []column{{7, 8}, {6, 1}}
				had := dirty(p, &tab)
				for _, r := range had {
					if !bytes.Equal(p[r.at:r.at+len(r.bytes)], r.bytes) {
						t.Fatal("what is left is not what is there")
					}
				}
				if got := still(p, had); len(got) != len(had) {
					t.Fatalf("of %d pieces %d are there still, and nothing has changed", len(had), len(got))
				}
			}
		}
	})
}
