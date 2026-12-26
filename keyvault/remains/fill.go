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
	"time"

	"github.com/jackc/pgx/v5"
)

// table is one that holds wrapped keys, and how a row of it is made that has nothing but
// zeros of any length: in the column named by zeros, which is stored plain, as it is.
type table struct {
	name  string
	zeros string
	empty map[string]string // what the other columns are set to; the rest stays
	fresh map[string]string // what a row of its own needs beside that
	sizes map[string]int    // of those behind the zeros

	columns int      // as the database has them
	behind  []column // the zeros
}

type column struct{ column, size int }

var tables = []table{
	{
		name: "subject", zeros: "key_id",
		empty: map[string]string{"subject_id": "''", "canonical_id": "''", "dek_ct": "NULL", "dek_version": "NULL"},
		fresh: map[string]string{"shredded_at": "NULL", "created_at": "now()", "minted_unreplicated": "false"},
		sizes: map[string]int{"shredded_at": 8, "created_at": 8, "minted_unreplicated": 1},
	},
	{
		name: "retained_copy", zeros: "class",
		empty: map[string]string{"subject_id": "''", "dek_ct": "''", "dek_version": "0"},
		fresh: map[string]string{"expires_at": "now()", "created_at": "now()"},
		sizes: map[string]int{"expires_at": 8, "created_at": 8},
	},
}

// filler overwrites the free space of a table's pages. Every row it writes is taken back in
// the same transaction, so nobody ever sees one; but its bytes are in the page, and the log
// takes them to the standby.
type filler struct {
	table
	db      *pgx.Conn
	super   *pgx.Conn // for the checkpoints
	dir     string
	path    string   // the table's first file, below the data directory
	columns []string // in the table's order
	blocks  int64
	origin  string
}

func (s *side) newFiller(ctx context.Context, t table) (*filler, error) {
	f := &filler{table: t, db: s.db, super: s.super, dir: s.DataDir}
	if err := s.super.QueryRow(ctx, `SELECT pg_relation_filepath(c), pg_relation_size(c) / 8192,
			(SELECT array_agg(attname::text ORDER BY attnum) FROM pg_attribute WHERE attrelid = c AND attnum > 0 AND NOT attisdropped) FROM (SELECT $1::text::regclass) x(c)`,
		s.table(t.name)).Scan(&f.path, &f.blocks, &f.columns); err != nil {
		return nil, fmt.Errorf("remains: looking at the table %s: %w", t.name, err)
	}
	f.table.columns = len(f.columns)
	for i, c := range f.columns {
		if c != t.zeros && t.empty[c] == "" && t.fresh[c] == "" {
			return nil, fmt.Errorf("remains: the table %s has a column %s that this release does not know", t.name, c)
		}
		if size := t.sizes[c]; size > 0 {
			f.behind = append(f.behind, column{i, size})
		}
	}
	return f, nil
}

// filePages is how many pages a table's file has before the next one begins.
const filePages = 1 << 30 / pageSize

// at is the file that has a block of the table, and the block's number in it.
func (f *filler) at(block int64) (file string, in int64) {
	file = filepath.Join(f.dir, f.path)
	if seg := block / filePages; seg > 0 {
		file += "." + strconv.FormatInt(seg, 10)
	}
	return file, block % filePages
}

// page reads a page of the table from its file.
func (f *filler) page(block int64) ([]byte, error) {
	name, in := f.at(block)
	h, err := os.Open(name) // #nosec G304 -- the table's own file
	if err != nil {
		return nil, err
	}
	defer func() { _ = h.Close() }()
	page := make([]byte, pageSize)
	if _, err := h.ReadAt(page, in*pageSize); err != nil && !errors.Is(err, io.EOF) {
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
// they are for another run. The files have to be as the last checkpoint left them. A page that
// needs a second look waits for the others, so that one checkpoint is for all of them.
func (f *filler) fill(ctx context.Context, blocks []int64) (left []int64, err error) {
	left = blocks
	for round := range 5 {
		if round > 0 {
			if _, err := f.super.Exec(ctx, `CHECKPOINT`); err != nil {
				return nil, err
			}
		}
		var again, rowless []int64
		for _, b := range left {
			done, row, err := f.byUpdate(ctx, b)
			switch {
			case err != nil:
				return nil, err
			case !row:
				rowless = append(rowless, b)
			case !done:
				again = append(again, b)
			}
		}
		more, err := f.byInsert(ctx, rowless)
		if err != nil {
			return nil, err
		}
		if left = append(again, more...); len(left) == 0 {
			break
		}
	}
	return left, nil
}

// byUpdate fills a page that has a row: the row becomes one of zeros as long as the free space
// is, for as long as the transaction lasts. Where there is less than a row's room, a row moves
// to another page first, for good, and what it leaves is room as well. That is filled at once:
// people who write to the page would soon have a row there again, and leave the same gap.
func (f *filler) byUpdate(ctx context.Context, block int64) (done, row bool, err error) {
	room, err := f.room(block)
	if err != nil {
		return false, true, err
	}
	if room < scrap {
		return true, true, nil
	}
	done, row, freed, err := f.byRow(ctx, block, room, true)
	for i := 0; freed > 0 && !done && err == nil && i < 4; i++ {
		// A scan that comes over a page with so little room tidies it, and then the row's
		// place is free. Fetching a row by its place does not. It does so only once no
		// transaction is left that could see the row, so a moment later for the second time.
		if i > 0 {
			if err := pause(ctx, 3*time.Millisecond); err != nil {
				return false, true, err
			}
		}
		if _, err := f.db.Exec(ctx, `SELECT 1 FROM `+f.name+` WHERE ctid >= ('(' || $1::bigint || ',0)')::tid AND ctid < ('(' || $1::bigint + 1 || ',0)')::tid`, block); err != nil {
			return false, true, err
		}
		done, row, _, err = f.byRow(ctx, block, room+freed, false)
	}
	return done, row, err
}

// byRow does it with one row of the page, for so much room. Where that is too little for any,
// the row may move, and freed is how much room that gives.
func (f *filler) byRow(ctx context.Context, block int64, room int, move bool) (done, row bool, freed int, err error) {
	err = pgx.BeginFunc(ctx, f.db, func(tx pgx.Tx) error {
		// Of a row that somebody has locked, it takes the next one.
		var tid string
		if err := tx.QueryRow(ctx, `SELECT ctid::text FROM `+f.name+` WHERE ctid = ANY (ARRAY(
				SELECT ('(' || $1::bigint || ',' || g || ')')::tid FROM generate_series(1, 291) g)) LIMIT 1 FOR UPDATE SKIP LOCKED`,
			block).Scan(&tid); err != nil {
			return err
		}
		var least, long int
		if err := tx.QueryRow(ctx, `SELECT pg_column_size(ROW(`+f.list(0, false)+`)::`+f.name+`), pg_column_size(`+f.name+`) FROM `+f.name+` WHERE ctid = $1::text::tid`, tid).Scan(&least, &long); err != nil {
			return err
		}
		if used(least) > fits(room) {
			if !move {
				return errTakeBack
			}
			freed = used(long)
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
		// Not when somebody else wrote into the page since the checkpoint.
		done = strings.HasPrefix(to, "("+strconv.FormatInt(block, 10)+",")
		return errTakeBack
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, false, 0, nil
	case err != nil && !errors.Is(err, errTakeBack):
		return false, true, 0, fmt.Errorf("remains: overwriting block %d of %s: %w", block, f.name, err)
	}
	return done, true, freed, nil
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
			// A name of its own for each, of eight letters, and none that a person has: it
			// begins with a character that nobody writes.
			serial++
			var to string
			row := strings.Replace(f.list(long-least-8, true), f.empty["subject_id"], fmt.Sprintf(`E'\x01%07d'`, serial), 1)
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
