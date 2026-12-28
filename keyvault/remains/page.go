package remains

import (
	"bytes"
	"encoding/binary"
	"regexp"
)

const pageSize = 8192

// What a page of a table looks like: a header, line pointers from its front, rows from its
// end, and between lower and upper what no row uses. Rows begin at multiples of 8.

// tableFile is the name of a file with pages, of a table, an index or a map of either. Others
// in the same directories have something else where a page has its place in the log.
var tableFile = regexp.MustCompile(`^[0-9]+(_[a-z]+)?([.][0-9]+)?$`)

// lsnOf is the place in the log of a page's last change, or 0 for what is no page.
func lsnOf(page []byte) uint64 {
	if len(page) < pageSize {
		return 0
	}
	return uint64(binary.LittleEndian.Uint32(page))<<32 | uint64(binary.LittleEndian.Uint32(page[4:]))
}

// header is what the head of a table's page says.
func header(page []byte) (lower, upper int, ok bool) {
	if len(page) < pageSize {
		return 0, 0, false
	}
	lower, upper = int(binary.LittleEndian.Uint16(page[12:])), int(binary.LittleEndian.Uint16(page[14:]))
	return lower, upper, lower >= 24 && lower <= upper && upper <= pageSize && binary.LittleEndian.Uint16(page[16:]) == pageSize
}

// rows calls f with each row that the page has, by its line pointer's number.
func rows(page []byte, f func(n int, row []byte, off int)) (ok bool) {
	lower, _, ok := header(page)
	if !ok {
		return false
	}
	for i, n := 24, 1; i+4 <= lower; i, n = i+4, n+1 {
		p := binary.LittleEndian.Uint32(page[i:])
		if off, size := int(p&0x7fff), int(p>>17); size > 0 && off+size <= pageSize {
			f(n, page[off:off+size], off)
		}
	}
	return true
}

// rowAt is the line pointer of the row that a place in the page is in, 0 for none, and -1 when
// it is no page of a table.
func rowAt(page []byte, at int) (n int) {
	if !rows(page, func(i int, row []byte, off int) {
		if at >= off && at < off+len(row) {
			n = i
		}
	}) {
		return -1
	}
	return n
}

const (
	xminCommitted = 0x0100
	xminInvalid   = 0x0200 // with the other one it is frozen
	xmaxLockOnly  = 0x0080
	xmaxInvalid   = 0x0800
	xmaxIsMulti   = 0x1000
)

// older is whether a transaction began before another. Their numbers go round.
func older(xid, than uint32) bool { return int32(xid-than) < 0 } // #nosec G115 -- as Postgres compares them

// leftover is whether the page still has a row that VACUUM should have taken away: one that
// was replaced, deleted or never committed by a transaction before the one given. VACUUM
// leaves a page alone that somebody has in use, and says nothing of it. A link or an erasure locks a row and
// then changes it, and Postgres keeps the two as a group, by a number of its own kind. The groups before
// groups can be of any age; the others are younger than the run.
func leftover(page []byte, before, groups uint32) (left bool) {
	rows(page, func(_ int, row []byte, _ int) {
		if len(row) < 24 {
			return
		}
		xmin, xmax, info := binary.LittleEndian.Uint32(row), binary.LittleEndian.Uint32(row[4:]), binary.LittleEndian.Uint16(row[20:])
		switch {
		case info&xminCommitted == 0 && older(xmin, before):
			left = true // one that was committed says so once VACUUM has been there
		case xmax == 0 || info&(xmaxInvalid|xmaxLockOnly) != 0:
		case info&xmaxIsMulti != 0:
			left = left || groups == 0 || older(xmax, groups)
		case older(xmax, before):
			left = true
		}
	})
	return left
}

// remnant is something in a page's free space, and where in the page it begins.
type remnant struct {
	at    int
	bytes []byte
}

// dirty is what the free space has of the length that matters, beside zeros and the rows that
// this package filled it with.
func dirty(page []byte, t *table) (out []remnant) {
	lower, upper, ok := header(page)
	if !ok {
		return nil
	}
	blank := func(b byte) bool { return b == 0 || b == '0' }
	for i := lower; i < upper; {
		if blank(page[i]) {
			i++
			continue
		}
		if end := t.filled(page, i&^7, upper); end > i {
			i = end
			continue
		}
		// Anything else goes on until there are eight blanks, or one of those rows begins.
		end, blanks := i, 0
		for end < upper && blanks < 8 {
			if end > i && end%8 == 0 && t.filled(page, end, upper) > end {
				break
			}
			if blank(page[end]) {
				blanks++
			} else {
				blanks = 0
			}
			end++
		}
		if end-blanks-i >= scrap {
			out = append(out, remnant{i, bytes.Clone(page[i : end-blanks])})
		}
		i = end
	}
	return out
}

// still is what of it the free space has yet, in pieces of the length that matters. Nothing
// moves what is there: it is written over, or is in the same place. A byte that was another one
// at any look is gone for good, so each look goes on with what the one before it left: on a page
// that people write to, a new copy of a row can come to lie exactly where an old one was.
func still(page []byte, had []remnant) (out []remnant) {
	lower, upper, ok := header(page)
	if !ok {
		return nil
	}
	for _, r := range had {
		from := 0
		for i := 0; i <= len(r.bytes); i++ {
			if at := r.at + i; i < len(r.bytes) && at >= lower && at < upper && page[at] == r.bytes[i] {
				continue
			}
			if i-from >= scrap {
				out = append(out, remnant{r.at + from, r.bytes[from:i]})
			}
			from = i + 1
		}
	}
	return out
}

// filled is where the row of zeros ends that begins at a place in the page, one of those that
// fill wrote, or 0 when it is none. Of one that another was written over later, or that the
// free space ends within, it is as far as the zeros go.
//
// Such a row has written over all that was there. Another that came to lie over its first
// bytes alone, as rows can that end there, has no part of a key in them: behind the key are
// at least a number and a time.
func (t *table) filled(page []byte, at, upper int) int {
	b := page[at:upper]
	if len(b) < 24 || int(binary.LittleEndian.Uint16(b[18:])&0x07ff) != t.columns || (b[22] != 24 && b[22] != 32) {
		return 0
	}
	nulls := binary.LittleEndian.Uint16(b[20:])&1 != 0
	is := func(column int) bool { return !nulls || b[23+column/8]&(1<<(column%8)) != 0 }
	o := int(b[22])
	// Its name is empty, or eight letters of which the first is one that nobody writes.
	if o+10 > len(b) {
		return 0
	}
	switch {
	case b[o] == 3: // the length of a short value, itself included, twice and one more
		o++
	case b[o] == 2*9+1 && b[o+1] == 1:
		o += 9
	default:
		return 0
	}
	// Up to here it is one, whatever has been written over the rest of it.
	named := at + o
	// The other columns before the zeros are empty or a number that is 0, and then there is
	// how many zeros there are: four bytes, four times the length with them.
	for o%4 != 0 && o < len(b) && (b[o] == 3 || b[o] == 0) {
		o++
	}
	if o%4 != 0 {
		return named
	}
	for ; o+4 <= len(b) && o < int(b[22])+24; o += 4 {
		size := binary.LittleEndian.Uint32(b[o:])
		if size == 0 || size == 3 {
			continue
		}
		if size%4 != 0 || size < 16 || size > pageSize*4 {
			return named
		}
		o += 4
		end := o + int(size/4) - 4
		for i := o; i < min(end, len(b)); i++ {
			if b[i] != '0' {
				return at + i
			}
		}
		for _, c := range t.behind {
			if is(c.column) {
				end = (end+c.size-1)/c.size*c.size + c.size
			}
		}
		return at + min((end+7)&^7, len(b))
	}
	return named
}
