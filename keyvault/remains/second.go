package remains

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// The second look at the rows (docs/adr/0006-a-second-look-at-the-rows.md). The first one, in the pass, judges by the
// transactions that a row names. This one asks Postgres: a row that is in the table's file, and that a new reader does
// not see, was left there or is only just being changed. So there are rounds, with a VACUUM before each, and a page has
// to be good once. It comes before the pass: a row that somebody else's change tidied away leaves its bytes in the
// page's free space, and the pass overwrites those.

const (
	lookRounds = 8    // after so many, and heldFor, a row that is still the same one is held by somebody
	lookPages  = 1024 // that are asked about at once, one after the other in the table
	lookPicked = 128  // and of those that are picked out
)

// lookWait is for how long there are rounds after the first one, and how much longer than the primary the standby may take, for
// all of them together.
// It is far below the two hours that Artio's installer waits for a run, which has a pass and the log to do as well. And it is
// enough: only the first round looks at every page, which at 50 million people is some minutes on a slow disk.
const lookWait = 30 * time.Minute

// heldFor is how long a row has to be the same one besides: eight rounds can be over in some seconds, and so long an ordinary
// transaction may take.
const heldFor = time.Minute

// lookArg is what the primary asks a side for in a round.
type lookArg struct {
	Round int `json:"round"`
	// Since is, by table, the place in the log up to which this side's pages were all good before, and Path the file that
	// this is of. A page that has not changed since is good still.
	Since map[string]uint64 `json:"since"`
	Path  map[string]string `json:"path"`
}

// LookState is what a side has after a round.
type LookState struct {
	Pages   int64             `json:"pages"`          // that were asked about
	Left    int               `json:"left"`           // pages that were not good yet
	Held    int               `json:"held,omitempty"` // of these, the ones with a row that was the same in the last lookRounds rounds, or in all that there were
	HeldFor time.Duration     `json:"held_for,omitempty"`
	Named   []string          `json:"named,omitempty"`   // some of them, and why
	Path    map[string]string `json:"path,omitempty"`    // the file that each table is in
	Readers string            `json:"readers,omitempty"` // who can keep rows there: open for longer than the round
}

// looking is one table's pages, from round to round.
type looking struct {
	path  string
	since uint64
	all   bool             // every page is to be looked at yet
	left  map[int64]*fault // the ones that were not good
	pages int64            // that were asked about in this round
}

// fault is why a page is not good, and because of which rows. Beside steady work those are others each time, and once there is a
// moment without any. A row that stays the same one is held, and more rounds do not help.
type fault struct {
	why  string
	rows map[faulty]again
}

// again is in how many rounds a row was there, one after the other, and since when.
type again struct {
	rounds int
	first  time.Time
}

// faulty is a row, or none where it is the whole page that cannot be read.
type faulty struct {
	line uint16
	xmin uint32
}

// most is that of the row that was there most often.
func (f *fault) most() (m again) {
	for _, r := range f.rows {
		if r.rounds > m.rounds {
			m = r
		}
	}
	return m
}

func wholePage(why string) *fault { return &fault{why, map[faulty]again{{}: {1, time.Now()}}} }

// after counts on from the round before.
func (f *fault) after(before *fault) {
	if before != nil {
		for r := range f.rows {
			if was := before.rows[r]; was.rounds > 0 {
				f.rows[r] = again{was.rounds + 1, was.first}
			}
		}
	}
}

// look is this side's part in a round. The caller has made a checkpoint, and a standby has replayed the primary's.
func (s *side) look(ctx context.Context, arg lookArg) (out LookState, err error) {
	if s.looks == nil || arg.Round <= 1 {
		s.looks = map[string]*looking{}
	}
	out.Path = map[string]string{}
	for _, t := range tables {
		path, blocks, err := s.fileOf(ctx, t.name)
		if err != nil {
			return out, err
		}
		l := s.looks[t.name]
		if l == nil || l.path != path { // the first round, or a table that was written anew
			l = &looking{path: path, all: true}
			if arg.Path[t.name] == path && s.looks[t.name] == nil {
				l.since = arg.Since[t.name]
			}
			s.looks[t.name] = l
		}
		l.pages = 0
		if err := s.lookAt(ctx, t.name, l, blocks); err != nil {
			return out, fmt.Errorf("remains: the second look at %s: %w", t.name, err)
		}
		out.Pages += l.pages
		// Of the same file, or it was for nothing.
		now, size, err := s.fileOf(ctx, t.name)
		if err != nil {
			return out, err
		}
		if now != path {
			delete(s.looks, t.name)
			s.looks[t.name] = &looking{path: now, all: true}
			out.Left += int(size) + 1
			out.Named = append(out.Named, t.name+" was written anew meanwhile")
			continue
		}
		maps.DeleteFunc(l.left, func(b int64, f *fault) bool { return f.why == notThere && b >= size })
		out.Path[t.name] = path
		out.Left += len(l.left)
		pages := slices.SortedFunc(maps.Keys(l.left), func(a, b int64) int { // the ones that are held first
			return cmp.Or(cmp.Compare(l.left[b].most().rounds, l.left[a].most().rounds), cmp.Compare(a, b))
		})
		for _, b := range pages {
			if m := l.left[b].most(); m.rounds >= min(lookRounds, arg.Round) {
				out.Held++
				out.HeldFor = max(out.HeldFor, time.Since(m.first))
			}
			if len(out.Named) < 6 {
				out.Named = append(out.Named, fmt.Sprintf("%s, block %d: %s", t.name, b, l.left[b].why))
			}
		}
	}
	if out.Left > 0 {
		out.Readers, err = s.readers(ctx)
	}
	return out, err
}

// fileOf is the file that a table is in, and how many pages the server says that it has.
func (s *side) fileOf(ctx context.Context, table string) (path string, blocks int64, err error) {
	if err := s.super.QueryRow(ctx, `SELECT pg_relation_filepath(c), pg_relation_size(c) / 8192 FROM (SELECT $1::text::regclass) x(c)`, s.table(table)).Scan(&path, &blocks); err != nil {
		return "", 0, fmt.Errorf("remains: the file of %s: %w", table, err)
	}
	return path, blocks, nil
}

// readers is who has a transaction open for a while on this side.
func (s *side) readers(ctx context.Context) (who string, err error) {
	err = s.super.QueryRow(ctx, `SELECT coalesce(string_agg(format('pid %s (%s) since %s', pid, coalesce(nullif(application_name, ''), usename, backend_type), xact_start::timestamptz(0)), '; ' ORDER BY xact_start), '')
		FROM (SELECT * FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND (backend_xmin IS NOT NULL OR backend_xid IS NOT NULL) AND xact_start < now() - interval '20 seconds' ORDER BY xact_start LIMIT 5) a`).Scan(&who)
	return who, err
}

const notThere = "it is not in the file"

// lookAt looks at a table's pages that are still to be looked at, and leaves in l those that are not good.
func (s *side) lookAt(ctx context.Context, table string, l *looking, blocks int64) error {
	f := &filler{dir: s.DataDir, path: l.path}
	left := map[int64]*fault{}
	if l.all {
		for from := int64(0); from < blocks; {
			n := min(lookPages, blocks-from, filePages-from%filePages)
			if err := s.lookOver(ctx, f, table, l, from, n, nil, left); err != nil {
				return err
			}
			from += n
		}
	} else {
		pages := slices.Sorted(maps.Keys(l.left))
		for part := range slices.Chunk(pages, lookPicked) {
			if err := s.lookOver(ctx, f, table, l, 0, 0, part, left); err != nil {
				return err
			}
		}
	}
	for b, f := range left {
		f.after(l.left[b])
	}
	l.all, l.left = false, left
	return nil
}

// lookOver is for a few pages: read, ask, compare. On a standby the question can be cancelled for the sake of the
// replay, and is then put again, from the reading on.
func (s *side) lookOver(ctx context.Context, f *filler, table string, l *looking, from, n int64, picked []int64, left map[int64]*fault) error {
	for try := 1; ; try++ {
		bad, asked, err := s.lookOnce(ctx, f, table, l.since, from, n, picked)
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "40001" && !s.db.IsClosed() && try < 10 { // canceling statement due to conflict with recovery
			if err := pause(ctx, time.Duration(try)*100*time.Millisecond); err != nil {
				return err
			}
			continue
		}
		if err != nil && errors.As(err, &pg) && s.db.IsClosed() { // that can also end the whole connection
			who, _ := s.readers(ctx)
			return pending("Postgres ended the connection while it was asked which rows people see (%s). On a standby that is for the sake of the replay. Open there for a while: %s", pg.Message, cmp.Or(who, "nobody"))
		}
		l.pages += asked
		maps.Copy(left, bad)
		return err
	}
}

// rowKey is a row's place.
type rowKey struct {
	block uint32
	line  uint16
}

func (s *side) lookOnce(ctx context.Context, f *filler, table string, since uint64, from, n int64, picked []int64) (bad map[int64]*fault, asked int64, err error) {
	bad = map[int64]*fault{}
	there := map[rowKey]rowHead{}
	take := func(b int64, page []byte) {
		heads, why := understand(page)
		switch {
		case why != "":
			bad[b] = wholePage(why)
		case picked == nil && since != 0 && lsnOf(page) <= since: // good when it was looked at last, and as it was then
		default:
			asked++
			for _, h := range heads {
				there[rowKey{uint32(b), h.line}] = h // #nosec G115 -- a table has fewer than 2^32 pages
			}
		}
	}
	read := func(b, n int64) error {
		file, block := f.at(b)
		data, err := whole(ctx, file, block*pageSize, int(n))
		if err != nil {
			return err
		}
		for i := range n {
			if page := data[i]; page == nil {
				bad[b+i] = wholePage(notThere)
			} else {
				take(b+i, page)
			}
		}
		return nil
	}
	for b := from; b < from+n; b += 128 {
		if err := read(b, min(128, from+n-b)); err != nil {
			return bad, asked, err
		}
	}
	for _, b := range picked {
		if err := read(b, 1); err != nil {
			return bad, asked, err
		}
	}
	if len(there) == 0 {
		return bad, asked, nil
	}

	// The question is a statement of its own, so its view is from after the reading, and the one of a reader who comes now.
	if s.db.PgConn().TxStatus() != 'I' {
		return bad, asked, errors.New("the vault's login has a transaction open")
	}
	if _, err := s.db.Exec(ctx, `SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ COMMITTED`); err != nil {
		return bad, asked, err
	}
	var rows pgx.Rows
	if picked == nil {
		rows, err = s.db.Query(ctx, `SELECT ctid, xmin FROM ONLY `+table+` WHERE ctid >= $1 AND ctid < $2`,
			pgtype.TID{BlockNumber: uint32(from), Valid: true}, pgtype.TID{BlockNumber: uint32(from + n), Valid: true}) // #nosec G115 -- as above
	} else {
		tids := make([]pgtype.TID, 0, len(there))
		for k := range there {
			tids = append(tids, pgtype.TID{BlockNumber: k.block, OffsetNumber: k.line, Valid: true})
		}
		rows, err = s.db.Query(ctx, `SELECT ctid, xmin FROM ONLY `+table+` WHERE ctid = ANY ($1::tid[])`, tids)
	}
	if err != nil {
		return bad, asked, err
	}
	seen := map[rowKey]uint32{}
	for rows.Next() {
		raw := rows.RawValues() // six bytes and four, as they come: there are many
		if len(raw[0]) != 6 || len(raw[1]) != 4 {
			rows.Close()
			return bad, asked, fmt.Errorf("a place of %d bytes and a transaction of %d", len(raw[0]), len(raw[1]))
		}
		k := rowKey{binary.BigEndian.Uint32(raw[0]), binary.BigEndian.Uint16(raw[0][4:])}
		seen[k] = binary.BigEndian.Uint32(raw[1])
	}
	if err := rows.Err(); err != nil {
		return bad, asked, err
	}

	void, never := map[replaced]bool{}, map[uint32]bool{}
	for _, h := range there {
		if by, is := h.replaced(); is {
			void[by] = false
		}
		if h.info&(xminCommitted|xminInvalid) == 0 {
			never[h.xmin] = false
		}
	}
	if len(void)+len(never) > 0 && !leftOut("taken back") {
		if err := s.takenBack(ctx, void, never); err != nil {
			return bad, asked, err
		}
	}
	maps.Copy(bad, judge(there, seen, void, never))
	return bad, asked, nil
}

// judge is the pages of which not every row is seen, and why. there is what was read, seen the places at which a reader
// who came later saw a row, and who made that one: with another maker it is another row, that got the place meanwhile.
// One that is seen can still say that it was replaced: by a transaction that was taken back, which void knows, or on a
// page that is marked wrongly as visible to everybody. Such a page also shows a row that was never committed: one with a
// note of that, or by a maker that never knows to be taken back.
func judge(there map[rowKey]rowHead, seen map[rowKey]uint32, void map[replaced]bool, never map[uint32]bool) map[int64]*fault {
	bad := map[int64]*fault{}
	now := time.Now()
	for k, h := range there {
		by, is := h.replaced()
		why := ""
		if xmin, ok := seen[k]; !ok || xmin != h.xmin {
			why = "is seen by nobody"
		} else if is && !void[by] {
			why = "says that it was replaced, and is seen"
		} else if note := h.info & (xminCommitted | xminInvalid); note == xminInvalid || note == 0 && never[h.xmin] {
			why = "was never committed, and is seen"
		}
		if why == "" {
			continue
		}
		f := bad[int64(k.block)]
		if f == nil {
			f = &fault{"row " + strconv.Itoa(int(k.line)) + " " + why, map[faulty]again{}}
			bad[int64(k.block)] = f
		}
		f.rows[faulty{k.line, h.xmin}] = again{1, now}
	}
	return bad
}

// takenBack sets for each whether nothing came of it: the transaction was taken back, or the group has none that changed
// the row. The same for the makers of rows. Where Postgres does not say, it stays false: that is against a page where a row
// was replaced, and not against one for its maker, of whom Postgres may know nothing any more.
func (s *side) takenBack(ctx context.Context, asked map[replaced]bool, makers map[uint32]bool) error {
	var next int64
	if err := s.super.QueryRow(ctx, `SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint`).Scan(&next); err != nil {
		return err
	}
	// By the number with its epoch: of the 32 bits that a row has, the last one that there was.
	full := func(xid uint32) (int64, bool) {
		back := uint32(next) - xid // #nosec G115 -- the low bits are meant
		v := next - int64(back)
		return v, v >= 3 && back < 1<<31
	}
	of := map[replaced][]int64{} // who changed the row, of each
	var all []int64
	made := map[uint32]int64{}
	for xid := range makers {
		if v, ok := full(xid); ok {
			made[xid] = v
			all = append(all, v)
		}
	}
	for by := range asked {
		if !by.group {
			if v, ok := full(by.xid); ok {
				of[by] = []int64{v}
				all = append(all, v)
			}
			continue
		}
		rows, err := s.super.Query(ctx, `SELECT xid::text::bigint, mode FROM pg_get_multixact_members($1::text::xid)`, strconv.FormatUint(uint64(by.xid), 10))
		if err != nil {
			return err
		}
		var changed []int64
		known, members := true, 0
		for rows.Next() {
			members++
			var xid int64
			var mode string
			if err := rows.Scan(&xid, &mode); err != nil {
				rows.Close()
				return err
			}
			if mode == "nokeyupd" || mode == "upd" {
				v, ok := full(uint32(xid)) // #nosec G115 -- it is one of 32 bits
				known = known && ok
				changed = append(changed, v)
			}
		}
		var pg *pgconn.PgError
		if err := rows.Err(); errors.As(err, &pg) {
			if pg.Code == "40001" {
				return err
			}
			continue // the group is not known any more
		} else if err != nil {
			return err
		}
		switch {
		case !known, members == 0:
		case len(changed) == 0:
			asked[by] = true
		default:
			of[by] = changed
			all = append(all, changed...)
		}
	}
	if len(all) == 0 {
		return nil
	}
	aborted := map[int64]bool{}
	rows, err := s.super.Query(ctx, `SELECT x, pg_xact_status(x::text::xid8) IS NOT DISTINCT FROM 'aborted' FROM unnest($1::bigint[]) x`, all)
	if err != nil {
		return err
	}
	var x int64
	var is bool
	if _, err := pgx.ForEachRow(rows, []any{&x, &is}, func() error { aborted[x] = is; return nil }); err != nil {
		return err
	}
	for xid, v := range made {
		makers[xid] = aborted[v]
	}
	for by, xids := range of {
		asked[by] = !slices.ContainsFunc(xids, func(x int64) bool { return !aborted[x] })
	}
	return nil
}

// rowHead is what the second look takes from a row.
type rowHead struct {
	line       uint16
	xmin, xmax uint32
	info       uint16
}

// replaced is who a row says that it was replaced by: a transaction, or a group of them.
type replaced struct {
	xid   uint32
	group bool
}

func (h rowHead) replaced() (by replaced, is bool) {
	if h.xmax == 0 || h.info&(xmaxInvalid|xmaxLockOnly) != 0 {
		return by, false
	}
	return replaced{h.xmax, h.info&xmaxIsMulti != 0}, true
}

// understand is the rows of a page, or why it cannot be said what is on it. A page of zeros has none.
func understand(page []byte) (heads []rowHead, why string) {
	if len(page) != pageSize {
		return nil, notThere
	}
	if len(bytes.TrimLeft(page, "\x00")) == 0 {
		return nil, ""
	}
	lower, upper, ok := header(page)
	if version := binary.LittleEndian.Uint16(page[18:]); !ok || version != pageSize|4 || lower%4 != 0 {
		return nil, "its header is not one that this knows"
	}
	for at, line := 24, uint16(1); at < lower; at, line = at+4, line+1 {
		p := binary.LittleEndian.Uint32(page[at:])
		off, flags, size := int(p&0x7fff), p>>15&3, int(p>>17)
		switch {
		case flags == 1, flags == 3 && size > 0: // a row, or one that is dead and has its bytes still
			if off < upper || off%8 != 0 || off+size > pageSize || size < 24 {
				return nil, fmt.Sprintf("line pointer %d leads to no row", line)
			}
			row := page[off:]
			heads = append(heads, rowHead{line, binary.LittleEndian.Uint32(row), binary.LittleEndian.Uint32(row[4:]), binary.LittleEndian.Uint16(row[20:])})
		case size > 0:
			return nil, fmt.Sprintf("line pointer %d is not one that this knows", line)
		}
	}
	return heads, ""
}

// whole reads pages, each of them until it was the same twice, one right after the other. Of one that is not in the file,
// or not all of it, there is nil.
func whole(ctx context.Context, file string, at int64, n int) ([][]byte, error) {
	out := make([][]byte, n)
	f, err := os.Open(file) // #nosec G304 -- a file of the database's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	read := func(p []byte, at int64) (int, error) {
		got, err := f.ReadAt(p, at)
		if errors.Is(err, io.EOF) {
			err = nil
		}
		return got, err
	}
	a, b := make([]byte, n*pageSize), make([]byte, n*pageSize)
	gotA, err := read(a, at)
	if err != nil {
		return nil, err
	}
	gotB, err := read(b, at)
	if err != nil {
		return nil, err
	}
	for i := range n {
		old, now := a[i*pageSize:(i+1)*pageSize], b[i*pageSize:(i+1)*pageSize]
		has := (i+1)*pageSize <= min(gotA, gotB)
		for try := 0; has && !bytes.Equal(old, now); try++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if try == 1000 {
				return nil, fmt.Errorf("%s: block %d changes all the time", file, at/pageSize+int64(i))
			}
			copy(old, now)
			got, err := read(now, at+int64(i*pageSize))
			if err != nil {
				return nil, err
			}
			has = got == pageSize
		}
		if has {
			out[i] = now
		}
	}
	return out, nil
}

// second leads the rounds of the second look. When it returns without an error, every page of both tables was good once
// since the run began, on both sides.
func (r *run) second(ctx context.Context) error {
	sides := []string{r.own, r.other}
	args := [2]lookArg{}
	paths := map[string]string{}
	for _, t := range tables {
		path, _, err := r.fileOf(ctx, t.name)
		if err != nil {
			return err
		}
		paths[t.name] = path
	}
	for i, server := range sides {
		args[i] = lookArg{Since: map[string]uint64{}, Path: paths}
		for _, t := range tables {
			var since int64
			err := r.db.QueryRow(ctx, `SELECT (done_lsn - '0/0')::bigint FROM clean_pass WHERE of_table = $1 AND origin = $2 AND done_lsn <= pg_current_wal_insert_lsn()`,
				lookKey(t.name, server), r.lookOrigin(paths[t.name], server)).Scan(&since)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("remains: the second look at %s before: %w", t.name, err)
			}
			args[i].Since[t.name] = uint64(since) // #nosec G115 -- a place in the log is not negative
		}
	}
	var state [2]LookState
	limit := lookWait
	if leftOut("long wait") {
		limit = 5 * time.Second
	}
	left := limit
	var began, last time.Time // of all the rounds, and of this one
	round := 0
	for {
		round++
		last = time.Now()
		for _, t := range tables {
			how := ``
			if round == lookRounds/2 { // once to every page, also to those of which it is said that everybody sees them
				how = `(DISABLE_PAGE_SKIPPING) `
			}
			if _, err := r.db.Exec(ctx, `VACUUM `+how+t.name); err != nil {
				return fmt.Errorf("remains: VACUUM of %s: %w", t.name, err)
			}
		}
		if err := r.level(ctx); err != nil {
			return err
		}
		args[0].Round, args[1].Round = round, round
		var own time.Time // when this side had looked
		there, err := r.bothWithin(ctx, max(left, time.Millisecond), "look", args[1], func() (err error) {
			state[0], err = r.look(ctx, args[0])
			own = time.Now()
			return err
		})
		left -= time.Since(own)
		if errors.Is(err, errNoAnswer) {
			return pending("the standby has not looked at its tables within %s after the primary had, in %d rounds together. Its replay may wait for somebody who reads there (pg_stat_activity on that host, max_standby_streaming_delay)", limit, round)
		} else if err != nil {
			return err
		}
		state[1] = there.Look
		r.log.Info("second look", "run", r.id, "round", round, "pages", state[0].Pages, "left", state[0].Left, "pages_on_standby", state[1].Pages, "left_on_standby", state[1].Left)
		// How many pages are being changed just when they are looked at is for the work beside it to say, and each round has a
		// chance of its own. So the time decides. There is a VACUUM in each round: with the pause no more than half of the time
		// goes to this, as long as a round takes no more than a minute.
		if round == 1 {
			began = time.Now()
		}
		if lookedEnough(round, state, time.Since(began), limit, min(heldFor, r.Pages)) {
			break
		}
		if err := pause(ctx, min(max(time.Duration(round)*200*time.Millisecond, time.Since(last)), time.Minute)); err != nil {
			return err
		}
	}
	// Each side has a record of its own, and gets it for itself.
	var why []string
	for i, st := range state {
		where := []string{"on the primary", "on the standby"}[i]
		if st.Left > 0 {
			w := fmt.Sprintf("%d pages %s have rows that nobody sees any more, or could not be read: %s", st.Left, where, strings.Join(st.Named, "; "))
			if st.Held > 0 && round > 1 {
				w += fmt.Sprintf(". %d of them had the same one in %d looks, for %s, so somebody keeps it, or VACUUM does not get at the page", st.Held, min(lookRounds, round), st.HeldFor.Round(time.Second))
			} else {
				w += fmt.Sprintf(". They were being changed at each of %d looks, in %s: if this comes each night, run it at a quieter hour", round, time.Since(began).Round(time.Second))
			}
			if st.Readers != "" {
				w += ". Open there for a while, and so perhaps what keeps them: " + st.Readers
			}
			why = append(why, w)
			if !leftOut("place") {
				continue
			}
		}
		for _, t := range tables {
			if st.Path[t.name] != paths[t.name] {
				why = append(why, fmt.Sprintf("%s was written anew during the run, %s", t.name, where))
				continue
			}
			if _, err := r.db.Exec(ctx, `INSERT INTO clean_pass (of_table, origin, done_run, done_lsn) VALUES ($1, $2, $3, $4::text::pg_lsn)
				ON CONFLICT (of_table) DO UPDATE SET origin = EXCLUDED.origin, done_run = EXCLUDED.done_run, done_lsn = EXCLUDED.done_lsn`,
				lookKey(t.name, sides[i]), r.lookOrigin(paths[t.name], sides[i]), r.id, r.place); err != nil {
				return err
			}
		}
	}
	if len(why) > 0 {
		return pending("%s", strings.Join(why, "; and "))
	}
	r.looked = paths
	r.log.Info("each row of the vault's tables is one that people see, on every side", "run", r.id)
	return nil
}

// lookedEnough is whether there are no more rounds: every page was good, or the time is over, or somebody holds a row.
func lookedEnough(round int, state [2]LookState, since, limit, held time.Duration) bool {
	return state[0].Left+state[1].Left == 0 || since > limit || round >= lookRounds && state[0].Held+state[1].Held > 0 && max(state[0].HeldFor, state[1].HeldFor) >= held
}

func lookKey(table, server string) string { return "look at " + table + " on " + server }

func (r *run) lookOrigin(path, server string) string {
	return strings.Join([]string{r.system, r.timeline, path, server}, " ")
}
