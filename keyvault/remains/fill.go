package remains

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// table is one that holds wrapped keys, and how a row of it is made that has nothing but
// zeros of any length: in the column named by zeros, which is stored plain, as it is.
type table struct {
	name  string
	zeros string
	empty map[string]string // what the other columns are set to; the rest stays
	fresh map[string]string // what a row of its own needs beside that
}

var tables = []table{
	{
		name: "subject", zeros: "key_id",
		empty: map[string]string{"subject_id": "''", "canonical_id": "''", "dek_ct": "NULL", "dek_version": "NULL"},
		fresh: map[string]string{"shredded_at": "NULL", "created_at": "now()", "minted_unreplicated": "false"},
	},
	{
		name: "retained_copy", zeros: "class",
		empty: map[string]string{"subject_id": "''", "dek_ct": "''", "dek_version": "0"},
		fresh: map[string]string{"expires_at": "now()", "created_at": "now()"},
	},
}

// filler overwrites the free space of a table's pages. Every row it writes is taken back in
// the same transaction, so nobody ever sees one; but its bytes are in the page, and the log
// takes them to the standby.
type filler struct {
	table
	db      *pgx.Conn
	file    string   // the table's first file
	columns []string // in the table's order
	blocks  int64
}

func newFiller(ctx context.Context, db *pgx.Conn, dir string, t table) (*filler, error) {
	f := &filler{table: t, db: db}
	var file string
	if err := db.QueryRow(ctx, `SELECT pg_relation_filepath($1::text::regclass), pg_relation_size($1::text::regclass) / 8192,
			(SELECT array_agg(attname::text ORDER BY attnum) FROM pg_attribute WHERE attrelid = $1::text::regclass AND attnum > 0 AND NOT attisdropped)`,
		t.name).Scan(&file, &f.blocks, &f.columns); err != nil {
		return nil, fmt.Errorf("remains: looking at the table %s: %w", t.name, err)
	}
	f.file = filepath.Join(dir, file)
	for _, c := range f.columns {
		if c != t.zeros && t.empty[c] == "" && t.fresh[c] == "" {
			return nil, fmt.Errorf("remains: the table %s has a column %s that this release does not know", t.name, c)
		}
	}
	return f, nil
}

// page reads a page of the table from its file.
func (f *filler) page(block int64) ([]byte, error) {
	name := f.file
	if seg := block / (1 << 30 / pageSize); seg > 0 {
		name += "." + strconv.FormatInt(seg, 10)
	}
	h, err := os.Open(name) // #nosec G304 -- the table's own file
	if err != nil {
		return nil, err
	}
	defer func() { _ = h.Close() }()
	page := make([]byte, pageSize)
	if _, err := h.ReadAt(page, block%(1<<30/pageSize)*pageSize); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return page, nil
}

func (f *filler) room(block int64) (int, error) {
	page, err := f.page(block)
	if err != nil {
		return 0, err
	}
	lower, upper, ok := header(page)
	if !ok {
		return 0, nil // not in use yet, or a page that Postgres would not read either
	}
	return upper - lower, nil
}

// used is what a row takes in a page: rows begin at multiples of 8.
func used(row int) int { return (row + 7) &^ 7 }

// fits is the longest row that goes into so much free space, beside its line pointer.
func fits(room int) int { return (room - 4) &^ 7 }

// fill overwrites the free space of the blocks named, and says of which ones it could not:
// they are for another run. The files have to be as the last checkpoint left them.
func (f *filler) fill(ctx context.Context, blocks []int64) (left []int64, err error) {
	var rowless []int64
	for _, b := range blocks {
		done, row, err := f.byUpdate(ctx, b)
		switch {
		case err != nil:
			return nil, err
		case !row:
			rowless = append(rowless, b)
		case !done:
			left = append(left, b)
		}
	}
	more, err := f.byInsert(ctx, rowless)
	return append(left, more...), err
}

// byUpdate fills a page that has a row: the row becomes one of zeros as long as the free space
// is, for as long as the transaction lasts. Where there is less than a row's room, a row moves
// to another page first, for good, and what it leaves is room as well.
func (f *filler) byUpdate(ctx context.Context, block int64) (done, row bool, err error) {
	for range 4 {
		var room int
		if room, err = f.room(block); err != nil {
			return false, true, err
		}
		if room < scrap {
			return true, true, nil
		}
		var tid string
		var moved bool
		err = pgx.BeginFunc(ctx, f.db, func(tx pgx.Tx) error {
			// Of a row that somebody has locked, it takes the next one.
			if err := tx.QueryRow(ctx, `SELECT ctid::text FROM `+f.name+` WHERE ctid = ANY (ARRAY(
					SELECT ('(' || $1::bigint || ',' || g || ')')::tid FROM generate_series(1, 291) g)) LIMIT 1 FOR UPDATE SKIP LOCKED`,
				block).Scan(&tid); err != nil {
				return err
			}
			size := func(n int) (long int, err error) {
				err = tx.QueryRow(ctx, `SELECT pg_column_size(ROW(`+f.list(n, false)+`)::`+f.name+`) FROM `+f.name+` WHERE ctid = $1::text::tid`, tid).Scan(&long)
				return long, err
			}
			least, err := size(0)
			if err != nil {
				return err
			}
			if used(least) > fits(room) {
				moved = true // too little room for any row
				_, err := tx.Exec(ctx, `UPDATE `+f.name+` SET `+f.zeros+` = `+f.zeros+` WHERE ctid = $1::text::tid`, tid)
				return err
			}
			// The length goes up with the zeros in steps of 8, so this is exact.
			n := fits(room) - used(least)
			var set []string
			for c, v := range f.empty {
				set = append(set, c+` = `+v)
			}
			slices.Sort(set)
			var to string
			if err := tx.QueryRow(ctx, `UPDATE `+f.name+` SET `+f.zeros+` = repeat('0', $1), `+strings.Join(set, ", ")+` WHERE ctid = $2::text::tid RETURNING ctid::text`,
				n, tid).Scan(&to); err != nil {
				return err
			}
			done = strings.HasPrefix(to, "("+strconv.FormatInt(block, 10)+",")
			return errTakeBack
		})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return false, false, nil
		case errors.Is(err, errTakeBack) && done:
			return true, true, nil
		case err != nil && !errors.Is(err, errTakeBack):
			return false, true, fmt.Errorf("remains: overwriting block %d of %s: %w", block, f.name, err)
		}
		if moved {
			// A scan that comes over a page with so little room tidies it, and then the row's
			// place is free. Fetching a row by its place does not.
			if _, err := f.db.Exec(ctx, `SELECT 1 FROM `+f.name+` WHERE ctid >= ('(' || $1::bigint || ',0)')::tid AND ctid < ('(' || $1::bigint + 1 || ',0)')::tid`, block); err != nil {
				return false, true, err
			}
		}
		// Somebody else wrote into the page, or it has changed by what was just done.
		if _, err := f.db.Exec(ctx, `CHECKPOINT`); err != nil {
			return false, true, err
		}
	}
	return false, true, nil
}

var errTakeBack = errors.New("remains: to be taken back")

// list is the columns' values for a row with n zeros; of one that is there, the columns that
// stay are its own.
func (f *filler) list(n int, fresh bool) string {
	var out []string
	for _, c := range f.columns {
		switch {
		case c == f.zeros:
			out = append(out, `repeat('0', `+strconv.Itoa(n)+`)`)
		case f.empty[c] != "":
			out = append(out, f.empty[c])
		case fresh:
			out = append(out, f.fresh[c])
		default:
			out = append(out, c)
		}
	}
	return strings.Join(out, ", ")
}

// byInsert fills pages that have no row, as a rotation leaves many. Postgres's map of free
// space decides where a new row goes, so whatever page one lands on is filled to its end,
// until all that are wanted are. All of it is one transaction, which is taken back.
func (f *filler) byInsert(ctx context.Context, blocks []int64) (left []int64, err error) {
	if len(blocks) == 0 {
		return nil, nil
	}
	want, room := map[int64]bool{}, map[int64]int{}
	smallest := pageSize
	for _, b := range blocks {
		if room[b], err = f.room(b); err != nil {
			return nil, err
		}
		want[b] = true
		smallest = min(smallest, room[b])
	}
	err = pgx.BeginFunc(ctx, f.db, func(tx pgx.Tx) error {
		var least int
		if err := tx.QueryRow(ctx, `SELECT pg_column_size(ROW(`+f.list(0, true)+`)::`+f.name+`)`).Scan(&least); err != nil {
			return err
		}
		least = used(least)
		serial := 0
		insert := func(long int) (int64, error) {
			serial++ // a name of its own for each; as long as the empty one with its zeros beside
			var to string
			row := strings.Replace(f.list(long-least-8, true), f.empty["subject_id"], fmt.Sprintf("'%08d'", serial), 1)
			if err := tx.QueryRow(ctx, `INSERT INTO `+f.name+` (`+strings.Join(f.columns, ", ")+`) VALUES (`+row+`) RETURNING ctid::text`).Scan(&to); err != nil {
				return 0, err
			}
			return strconv.ParseInt(strings.TrimPrefix(to[:strings.IndexByte(to, ',')], "("), 10, 64)
		}
		// The map rounds, so the first row into a page is smaller than its room by more than
		// that. The next one goes where the last one went, and takes the rest.
		first := (max(smallest, 1024) - 400) &^ 7
		for range 4 * (len(blocks) + 100) {
			b, err := insert(first)
			if err != nil {
				return err
			}
			if b >= f.blocks {
				break // the map has no page any more that is empty enough
			}
			r, ok := room[b]
			if !ok {
				if r, err = f.room(b); err != nil {
					return err
				}
			}
			r -= 4 + first
			for fits(r) >= least+8 {
				to, err := insert(fits(r))
				if err != nil {
					return err
				}
				if to != b { // somebody else wrote there meanwhile
					break
				}
				r -= 4 + fits(r)
			}
			if room[b] = r; r < scrap {
				delete(want, b)
			}
			if len(want) == 0 {
				break
			}
		}
		return errTakeBack
	})
	if err != nil && !errors.Is(err, errTakeBack) {
		return nil, fmt.Errorf("remains: overwriting pages of %s without a row: %w", f.name, err)
	}
	for b := range want {
		left = append(left, b)
	}
	slices.Sort(left)
	return left, nil
}

// dirty is the blocks from one on, at most so many, that have anything but zeros in their
// free space, and the block to go on at.
func (f *filler) dirty(ctx context.Context, from int64, most int) (blocks []int64, next int64, err error) {
	for next = from; next < f.blocks && len(blocks) < most; next++ {
		if err := ctx.Err(); err != nil {
			return nil, from, err
		}
		page, err := f.page(next)
		if err != nil {
			return nil, from, err
		}
		lower, upper, ok := header(page)
		if !ok {
			continue
		}
		if upper-lower < scrap {
			continue
		}
		for i := lower; i < upper; i++ {
			if page[i] != 0 && page[i] != '0' {
				blocks = append(blocks, next)
				break
			}
		}
	}
	return blocks, next, nil
}
