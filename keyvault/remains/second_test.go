package remains

import (
	"bytes"
	"context"
	"encoding/binary"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tablePage is a page as Postgres writes one: aPage, with its version.
func tablePage(rows ...[3]uint32) []byte {
	p := aPage(nil, rows...)
	binary.LittleEndian.PutUint16(p[18:], pageSize|4)
	return p
}

// A page is good only when it was understood. What cannot be read as a page of a table is none that has no rows.
func TestAPageThatIsNotUnderstoodIsNotGood(t *testing.T) {
	row := [3]uint32{500, 0, xminCommitted | xmaxInvalid}
	pointer := func(p []byte, n int, off, flags, size uint32) []byte {
		binary.LittleEndian.PutUint32(p[24+4*(n-1):], off|flags<<15|size<<17)
		return p
	}
	for name, c := range map[string]struct {
		page []byte
		rows int
		why  string
	}{
		"two rows":                    {tablePage(row, row), 2, ""},
		"none, but it is a page":      {tablePage(), 0, ""},
		"not in use yet":              {make([]byte, pageSize), 0, ""},
		"half a page":                 {tablePage(row)[:4096], 0, notThere},
		"nothing at all":              {nil, 0, notThere},
		"another version":             {aPage(nil, row), 0, "header"},
		"a header that is none":       {bytes.Repeat([]byte{7}, pageSize), 0, "header"},
		"one byte, and zeros":         {append([]byte{1}, make([]byte, pageSize-1)...), 0, "header"},
		"a pointer out of the page":   {pointer(tablePage(row, row), 2, 8184, 1, 64), 0, "line pointer 2 leads to no row"},
		"a pointer into the pointers": {pointer(tablePage(row, row), 1, 24, 1, 32), 0, "line pointer 1 leads to no row"},
		"a row that is too short":     {pointer(tablePage(row, row), 1, pageSize-32, 1, 16), 0, "line pointer 1 leads to no row"},
		"unused, and with a length":   {pointer(tablePage(row, row), 1, pageSize-32, 0, 32), 0, "not one that this knows"},
		"a pointer to another":        {pointer(tablePage(row, row), 1, 2, 2, 0), 1, ""},
		"dead, and its bytes gone":    {pointer(tablePage(row, row), 1, 0, 3, 0), 1, ""},
		"dead, and its bytes there":   {pointer(tablePage(row, row), 1, pageSize-32, 3, 32), 2, ""},
	} {
		heads, why := understand(c.page)
		if len(heads) != c.rows || (why == "") != (c.why == "") || !strings.Contains(why, c.why) {
			t.Errorf("%s: %d rows, %q; want %d, %q", name, len(heads), why, c.rows, c.why)
		}
	}
	heads, _ := understand(tablePage([3]uint32{500, 7, xmaxIsMulti}, [3]uint32{501, 900, xmaxLockOnly}, [3]uint32{502, 900, xmaxInvalid}, [3]uint32{503, 900, 0}))
	want := []replaced{{7, true}, {}, {}, {900, false}}
	for i, h := range heads {
		if by, is := h.replaced(); by != want[i] || is != (want[i].xid != 0) || h.xmin != uint32(500+i) || h.line != uint16(i+1) {
			t.Errorf("row %d: %+v, %+v", i+1, h, by)
		}
	}
}

// What is not in the file, or not whole, is no page of zeros.
func TestAPageThatIsNotThereIsNone(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "16384")
	three := append(append(tablePage(), make([]byte, pageSize)...), tablePage([3]uint32{500, 0, 0})...)
	if err := os.WriteFile(file, append(three, 1, 2, 3), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		file string
		at   int64
		want string // a letter for each: p a page, - none
	}{
		"from the beginning": {file, 0, "ppp--"},
		"behind it":          {file, 3 * pageSize, "-----"},
		"no such file":       {file + ".1", 0, "-----"},
	} {
		pages, err := whole(ctx, c.file, c.at, 5)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for i, p := range pages {
			switch {
			case p == nil:
				got += "-"
			case len(p) == pageSize && bytes.Equal(p, three[i*pageSize:(i+1)*pageSize]):
				got += "p"
			default:
				got += "?"
			}
		}
		if got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestARowIsJudgedByItsPlaceAndItsMaker(t *testing.T) {
	by := replaced{xid: 90}
	group := replaced{xid: 7, group: true}
	for _, c := range []struct {
		name string
		row  rowHead
		seen map[rowKey]uint32
		void map[replaced]bool
		good bool
	}{
		{"seen, with a note that it was never committed", rowHead{line: 3, xmin: 50, info: xminInvalid}, map[rowKey]uint32{{5, 3}: 50}, nil, false},
		{"seen, by a maker who was taken back", rowHead{line: 3, xmin: 66}, map[rowKey]uint32{{5, 3}: 66}, nil, false},
		{"seen, and frozen, which is both notes", rowHead{line: 3, xmin: 66, info: xminInvalid | xminCommitted}, map[rowKey]uint32{{5, 3}: 66}, nil, true},
		{"seen", rowHead{line: 3, xmin: 50}, map[rowKey]uint32{{5, 3}: 50}, nil, true},
		{"seen by nobody", rowHead{line: 3, xmin: 50}, nil, nil, false},
		{"its place has another row by now", rowHead{line: 3, xmin: 50}, map[rowKey]uint32{{5, 3}: 91}, nil, false},
		{"seen, and says that it was replaced", rowHead{line: 3, xmin: 50, xmax: 90}, map[rowKey]uint32{{5, 3}: 50}, map[replaced]bool{by: false}, false},
		{"and nobody knows by whom", rowHead{line: 3, xmin: 50, xmax: 90}, map[rowKey]uint32{{5, 3}: 50}, nil, false},
		{"replaced by one that was taken back", rowHead{line: 3, xmin: 50, xmax: 90}, map[rowKey]uint32{{5, 3}: 50}, map[replaced]bool{by: true}, true},
		{"a group of that number is another one", rowHead{line: 3, xmin: 50, xmax: 7, info: xmaxIsMulti}, map[rowKey]uint32{{5, 3}: 50}, map[replaced]bool{{xid: 7}: true, group: false}, false},
		{"taken back, and seen by nobody", rowHead{line: 3, xmin: 50, xmax: 90}, nil, map[replaced]bool{by: true}, false},
		{"only locked", rowHead{line: 3, xmin: 50, xmax: 90, info: xmaxLockOnly}, map[rowKey]uint32{{5, 3}: 50}, nil, true},
	} {
		seen := map[rowKey]uint32{{6, 1}: 2}
		maps.Copy(seen, c.seen)
		bad := judge(map[rowKey]rowHead{{5, 3}: c.row, {6, 1}: {line: 1, xmin: 2}}, seen, c.void, map[uint32]bool{66: true, 50: false})
		if _, is := bad[5]; is == c.good || len(bad) > 1 {
			t.Errorf("%s: %v", c.name, bad)
		}
	}
}

// A page beside steady work has another such row each time. One that has the same row each time is held.
func TestARowThatStaysIsToldFromSteadyWork(t *testing.T) {
	look := func(rows ...rowKey) map[int64]*fault { // the second number is who made it
		there := map[rowKey]rowHead{}
		for _, r := range rows {
			there[rowKey{5, r.line}] = rowHead{line: r.line, xmin: r.block}
		}
		return judge(there, nil, nil, nil)
	}
	began := time.Now().Add(time.Second)
	steady, held, broken := look(rowKey{100, 1})[5], look(rowKey{100, 1})[5], wholePage(notThere)
	for round := uint32(2); round <= lookRounds; round++ {
		next := look(rowKey{100 + round, 1}, rowKey{100, uint16(round)})[5] // #nosec G115 -- a few
		next.after(steady)
		steady = next
		next = look(rowKey{100 + round, 2}, rowKey{100, 1})[5]
		next.after(held)
		held = next
		again := wholePage(notThere)
		again.after(broken)
		broken = again
	}
	if n := steady.most().rounds; n != 1 {
		t.Errorf("steady work: the same row in %d rounds", n)
	}
	if held.most().rounds != lookRounds || broken.most().rounds != lookRounds || held.most().first.After(began) {
		t.Errorf("held in %d rounds, not to be read in %d, want %d", held.most().rounds, broken.most().rounds, lookRounds)
	}
	gone := look(rowKey{300, 1})[5]
	gone.after(held)
	if gone.most().rounds != 1 {
		t.Error("the row went, and another one counts on from it")
	}
}

func TestWhenTheRoundsEnd(t *testing.T) {
	left, quick, held := LookState{Left: 2}, LookState{Left: 2, Held: 1, HeldFor: 6 * time.Second}, LookState{Left: 2, Held: 1, HeldFor: time.Minute}
	for name, c := range map[string]struct {
		round int
		state [2]LookState
		since time.Duration
		end   bool
	}{
		"all good":                           {1, [2]LookState{}, 0, true},
		"one side is not":                    {30, [2]LookState{{}, left}, 29 * time.Minute, false},
		"steady work, and the time is over":  {30, [2]LookState{{}, left}, 31 * time.Minute, true},
		"the same row in eight quick rounds": {8, [2]LookState{quick, {}}, 6 * time.Second, false},
		"the same row, late in a long run":   {40, [2]LookState{quick, {}}, 20 * time.Minute, false},
		"and for a minute":                   {12, [2]LookState{held, {}}, 61 * time.Second, true},
		"on the standby":                     {12, [2]LookState{{}, held}, 61 * time.Second, true},
		"for long, but in few rounds":        {5, [2]LookState{held, {}}, 20 * time.Minute, false},
	} {
		if end := lookedEnough(c.round, c.state, c.since, lookWait, heldFor); end != c.end {
			t.Errorf("%s: %v", name, end)
		}
	}
}
