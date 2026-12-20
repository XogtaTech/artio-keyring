package shardidx

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// openCrafted writes b to a file and opens it, turning a panic into a test
// failure so that every crafted case is reported rather than the first.
func openCrafted(t testing.TB, b []byte) (r *Reader, err error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "crafted.idx")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("Open panicked on a crafted file: %v", p)
		}
	}()
	return Open(path)
}

func validKeyedFile(t testing.TB) []byte { return keyedFileOf(t, 300, 20) }

// keyedFileOf writes a version 2 index with n keyed records and the given
// number of aliases, and returns its bytes.
func keyedFileOf(t testing.TB, n, aliases int) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k.idx")
	writeKeyedFile(t, path, n, aliases)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// version1Of turns a version 2 file into the version 1 layout, which carries
// no header checksum: the entry count there is checked by bounds alone.
func version1Of(b []byte) []byte {
	b = b[:binary.LittleEndian.Uint64(b[48:56])]
	b[7] = 1
	for i := 48; i < 64; i++ {
		b[i] = 0
	}
	return b
}

// An entry count chosen so that HeaderLen+count*EntryLen wraps to a small
// number used to pass the truncation check and then panic building the sparse
// index. It must be refused with an error, in either format version.
func TestACraftedEntryCountIsRefused(t *testing.T) {
	for _, v := range []byte{1, 2} {
		t.Run(fmt.Sprintf("version %d", v), func(t *testing.T) { craftedCounts(t, v) })
	}
}

func craftedCounts(t *testing.T, version byte) {
	for name, count := range map[string]uint64{
		"wraps to the header length": 1 << 61, // 24 * 2^61 = 3 * 2^64
		"wraps one entry past":       1<<61 + 1,
		"negative as an int":         1 << 63,
		"all ones":                   ^uint64(0),
		"one more than fits":         0, // set below from the file size
	} {
		t.Run(name, func(t *testing.T) {
			b := validKeyedFile(t)
			if version == 1 {
				b = version1Of(b)
			}
			if count == 0 {
				count = (uint64(len(b))-HeaderLen)/EntryLen + 1
			}
			binary.LittleEndian.PutUint64(b[8:16], count)
			if r, err := openCrafted(t, b); err == nil {
				r.Close()
				t.Fatalf("an index claiming %d entries was opened", count)
			}
		})
	}
}

// The keyed section's offset, count and record offset come from the file too.
// None of them may wrap a bounds check.
func TestACraftedKeyedSectionIsRefused(t *testing.T) {
	cases := map[string]func(b []byte, off uint64){
		"offset wraps past the end": func(b []byte, _ uint64) {
			binary.LittleEndian.PutUint64(b[48:56], ^uint64(0)-7)
		},
		"offset past the end": func(b []byte, _ uint64) {
			binary.LittleEndian.PutUint64(b[48:56], uint64(len(b))+1)
		},
		"count wraps the records": func(b []byte, off uint64) {
			binary.LittleEndian.PutUint64(b[off:off+8], 1<<62) // 100 * 2^62 = 25 * 2^64
		},
		"count all ones": func(b []byte, off uint64) {
			binary.LittleEndian.PutUint64(b[off:off+8], ^uint64(0))
		},
		"records wrap": func(b []byte, off uint64) {
			binary.LittleEndian.PutUint64(b[off+8:off+16], ^uint64(0)-99)
		},
		"records before the tables": func(b []byte, off uint64) {
			binary.LittleEndian.PutUint64(b[off+8:off+16], off)
		},
		"tables past the end": func(b []byte, off uint64) {
			binary.LittleEndian.PutUint32(b[off+16:off+20], ^uint32(0))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b := validKeyedFile(t)
			mutate(b, binary.LittleEndian.Uint64(b[48:56]))
			if r, err := openCrafted(t, b); err == nil {
				r.Close()
				t.Fatal("a crafted keyed section was opened")
			}
		})
	}
}

// FuzzOpen feeds arbitrary bytes to Open. A file may be refused, never panic,
// and one that opens must answer lookups without panicking.
func FuzzOpen(f *testing.F) {
	// Small seeds keep the mutator effective; the crafted ones are the cases
	// the unit tests above pin.
	f.Add(keyedFileOf(f, 4, 2))
	b := keyedFileOf(f, 4, 2)
	binary.LittleEndian.PutUint64(b[8:16], 1<<61)
	f.Add(b)
	b = keyedFileOf(f, 4, 2)
	binary.LittleEndian.PutUint64(b[48:56], ^uint64(0)-7)
	f.Add(b)
	b = version1Of(keyedFileOf(f, 4, 2))
	binary.LittleEndian.PutUint64(b[8:16], 1<<61)
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := openCrafted(t, b)
		if err != nil {
			return
		}
		defer r.Close()
		r.Lookup(subjectFor(1))
		r.Lookup("alias:1")
		r.LookupKeyed(subjectFor(2))
	})
}
