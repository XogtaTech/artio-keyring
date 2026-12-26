package remains

import (
	"crypto/rand"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func randomKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 60)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	k[0], k[len(k)-1] = k[0]|0x80, k[len(k)-1]|0x80 // neither end looks like a blank
	return k
}

// Every scrap of 23 bytes is found, wherever it is from and wherever it lies.
func TestEveryScrapOfAStretchIsFound(t *testing.T) {
	k, m := randomKey(t), newMarker()
	set := newMarkSet(Marks(k))
	for from := 0; from+23 <= len(k); from++ {
		for _, at := range []int{0, 1, 5, 4001, pageSize - 23} {
			for _, blank := range []byte{0, '0', 0xff} {
				page := slices.Repeat([]byte{blank}, pageSize)
				copy(page[at:], k[from:from+23])
				if set.in(m, page) < 0 {
					t.Fatalf("23 bytes from %d on, at %d between %#x, are not found", from, at, blank)
				}
			}
		}
	}
	page := make([]byte, pageSize)
	if _, err := rand.Read(page); err != nil {
		t.Fatal(err)
	}
	if at := set.in(m, page); at >= 0 {
		t.Errorf("found in random bytes, at %d", at)
	}
}

// Whoever has a scrap of the key and its note does not get the rest: no mark is of bytes that
// another one begins or ends in.
func TestANoteDoesNotGiveTheKeyBack(t *testing.T) {
	k := randomKey(t)
	marks := Marks(k)
	if len(marks) != 5 {
		t.Fatalf("%d marks for a wrapped key, want one for each separate stretch, 5", len(marks))
	}
	// With ten bytes known of a stretch the other two can be guessed, and there it ends: the
	// next byte begins a stretch of which nothing is known.
	set, m := newMarkSet(marks), newMarker()
	for next := stretch; next < len(k); next++ {
		known := slices.Clone(k[next-stretch+1 : next])
		hits := 0
		for guess := range 256 {
			if set.has(m.mark(append(slices.Clone(known), byte(guess)))) {
				hits++
			}
		}
		if hits > 0 != ((next+1)%stretch == 0) {
			t.Errorf("byte %d can be guessed from the eleven before it: %v", next, hits > 0)
		}
	}
}

// A page that changed since the search began is said to be one, to be looked at again; and the
// second look is at those alone.
func TestPagesThatChangeAreLookedAtAgain(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "16384.1")
	k := randomKey(t)
	pages := make([]byte, 300*pageSize)
	at := func(block int, lsn uint32) {
		binary.LittleEndian.PutUint32(pages[block*pageSize+4:], lsn)
	}
	at(1, 90)
	at(200, 101)
	at(299, 500)
	copy(pages[200*pageSize+5000:], k)
	if err := os.WriteFile(file, pages, 0o600); err != nil {
		t.Fatal(err)
	}
	set := newMarkSet(Marks(k))
	found, changed, err := search(t.Context(), dir, []string{file, filepath.Join(dir, "gone")}, set, 3, 100)
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(changed, func(a, b place) int { return int(a.block - b.block) })
	if want := []place{{file, 200}, {file, 299}}; !slices.Equal(changed, want) {
		t.Errorf("changed: %v, want %v", changed, want)
	}
	if want := (Found{File: "16384.1", Block: 200, Row: -1}); len(found) != 1 || found[0] != want {
		t.Errorf("found: %v, want %v", found, want)
	}
	found, changed, err = searchPlaces(t.Context(), dir, []place{{file, 200}}, pageSize, set, 1, 1000)
	if err != nil || len(found) != 1 || len(changed) != 0 {
		t.Errorf("the second look: %v, %v, %v", found, changed, err)
	}
}

// The number of a log file, with files of whatever size the database was made with.
func TestTheNumberOfALogFile(t *testing.T) {
	for _, c := range []struct {
		name string
		size uint64
		want uint64
	}{
		{"000000010000000000000003", 16 << 20, 3},
		{"0000000A00000002000000FF", 16 << 20, 2*256 + 255},
		{"000000010000000200000003", 1 << 30, 2*4 + 3},
		{"000000010000000100000FFF.partial", 1 << 20, 4096 + 4095},
	} {
		if !logName.MatchString(c.name) {
			t.Errorf("%s is not taken for a log file", c.name)
		}
		if got, err := number(c.name, c.size); err != nil || got != c.want {
			t.Errorf("%s: %d, %v, want %d", c.name, got, err, c.want)
		}
	}
	for _, no := range []string{"00000002.history", "archive_status", "000000010000000000000003.backup"} {
		if logName.MatchString(no) {
			t.Errorf("%s is taken for a log file", no)
		}
	}
}
