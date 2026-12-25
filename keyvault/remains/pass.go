package remains

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// A note says what the wrapped key was when it was dropped. Other forms of the same key can be
// in the free space, and nobody noted them: what a transaction wrote that was rolled back, what
// was there before a rotation, what an earlier release dropped. So the free space of both
// tables is overwritten wherever anything is in it, on every page that changed since the last
// time, and there is evidence only for erasures from before such a pass.

// passBlocks is how many pages are looked at between two checkpoints.
const passBlocks = 20_000

type passArg struct {
	Table string `json:"table"`
	// Pages from one to another that changed since a place in the log, and the transaction
	// before which every row that was replaced should be gone. Or some pages, whatever they are.
	From   int64   `json:"from,omitempty"`
	To     int64   `json:"to,omitempty"`
	Since  uint64  `json:"since,omitempty"`
	Before uint32  `json:"before,omitempty"`
	Pages  []int64 `json:"pages,omitempty"`
}

// pass goes on with the pass over a table, or begins one, until the pass is through that covers
// this run. again is what another VACUUM may help with.
func (r *run) pass(ctx context.Context, f *filler, began string, deadline time.Time) (again string, err error) {
	for {
		var doneRun, fromRun, next int64
		var since, before int64
		// One that is under way began with a VACUUM of its own, and goes on from where it was.
		if err := r.db.QueryRow(ctx, `
			INSERT INTO clean_pass AS p (of_table, from_run, from_lsn, from_xid) VALUES ($1, $2, pg_current_wal_insert_lsn(), $3::text::xid8)
			ON CONFLICT (of_table) DO UPDATE SET
				from_run = coalesce(p.from_run, CASE WHEN p.done_run < $2 THEN $2 END),
				from_lsn = CASE WHEN p.from_run IS NULL THEN EXCLUDED.from_lsn ELSE p.from_lsn END,
				from_xid = CASE WHEN p.from_run IS NULL THEN EXCLUDED.from_xid ELSE p.from_xid END,
				next_block = CASE WHEN p.from_run IS NULL THEN 0 ELSE p.next_block END
			RETURNING done_run, coalesce(from_run, 0), (done_lsn - '0/0')::bigint, (coalesce(from_xid::text::numeric, 0) % 4294967296)::bigint, next_block`,
			f.name, r.id, began).Scan(&doneRun, &fromRun, &since, &before, &next); err != nil {
			return "", fmt.Errorf("remains: the pass over %s: %w", f.name, err)
		}
		if doneRun >= r.id {
			return "", nil
		}
		pages := 0
		for next < f.blocks {
			if time.Now().After(deadline) {
				r.log.Info("the pass over a table goes on in the next run", "run", r.id, "table", f.name, "next", next, "of", f.blocks)
				return "", pending("the pass over %s is at page %d of %d; the next run goes on", f.name, next, f.blocks)
			}
			arg := passArg{Table: f.name, From: next, To: min(next+passBlocks, f.blocks), Since: uint64(since), Before: uint32(before)} // #nosec G115 -- a place in the log is not negative
			n, again, err := r.range_(ctx, f, arg)
			if err != nil || again != "" {
				return again, err
			}
			pages, next = pages+n, arg.To
			if _, err := r.db.Exec(ctx, `UPDATE clean_pass SET next_block = $2 WHERE of_table = $1`, f.name, next); err != nil {
				return "", err
			}
		}
		if _, err := r.db.Exec(ctx, `UPDATE clean_pass SET done_run = from_run, done_lsn = from_lsn, from_run = NULL, from_lsn = NULL, from_xid = NULL, next_block = 0 WHERE of_table = $1`, f.name); err != nil {
			return "", err
		}
		r.log.Info("a pass over a table is through", "run", r.id, "table", f.name, "pages", f.blocks, "overwritten", pages, "covers_run", fromRun)
	}
}

// range_ overwrites what is in some pages' free space, on whatever side, and then looks at
// those pages again. What comes into the others meanwhile is from after the pass began.
func (r *run) range_(ctx context.Context, f *filler, arg passArg) (pages int, again string, err error) {
	for try := 1; ; try++ {
		if err := r.level(ctx); err != nil {
			return pages, "", err
		}
		var here, left []int64
		there, err := r.everywhere(ctx, "pages", arg, func() (err error) { here, left, err = r.dirtyPages(ctx, f, arg); return err })
		if err != nil {
			return pages, "", err
		}
		if len(left) > 0 {
			return pages, fmt.Sprintf("%d pages of %s have rows that VACUUM left, as somebody was reading there: %s", len(left), f.name, some(left)), nil
		}
		for _, a := range there {
			here = append(here, a.Dirty...)
		}
		slices.Sort(here)
		if here = slices.Compact(here); len(here) == 0 {
			return pages, "", nil
		}
		if try == 8 {
			return pages, fmt.Sprintf("%d pages of %s did not come clean: %s", len(here), f.name, some(here)), nil
		}
		if try == 1 {
			pages = len(here)
		}
		if _, err := f.fill(ctx, here); err != nil {
			return pages, "", err
		}
		arg = passArg{Table: arg.Table, Pages: here}
	}
}

// dirtyPages looks at a table's pages in this side's files: which have something in their free
// space, and on which VACUUM left a row that it should have taken away. Asked again about
// pages by their numbers, it says which still have what they had then. The files are as of a
// checkpoint after the pass began. A page that has changed since is as it was then or later, and
// what it had then is there, or was written over.
func (s *side) dirtyPages(ctx context.Context, f *filler, arg passArg) (dirt, left []int64, err error) {
	rd := &reader{}
	look := func(from, n int64) error {
		file, block := f.at(from)
		pages, err := rd.steady(ctx, file, block*pageSize, int(n)*pageSize)
		if err != nil {
			return fmt.Errorf("remains: reading %s: %w", f.name, err)
		}
		for i := 0; i+pageSize <= len(pages); i += pageSize {
			page, b := pages[i:i+pageSize], from+int64(i/pageSize)
			if lsnOf(page) <= arg.Since {
				continue
			}
			if arg.Before != 0 && leftover(page, arg.Before) {
				left = append(left, b)
			}
			if arg.Pages != nil {
				if still(page, s.had[b]) {
					dirt = append(dirt, b)
				}
			} else if had := dirty(page, &f.table); had != nil {
				s.had[b] = had
				dirt = append(dirt, b)
			}
		}
		return nil
	}
	if arg.Pages == nil {
		s.had = map[int64][]remnant{}
	}
	for _, b := range arg.Pages {
		if err := look(b, 1); err != nil {
			return nil, nil, err
		}
	}
	for from := arg.From; from < arg.To; {
		n := min(int64(piece/pageSize), arg.To-from, filePages-from%filePages)
		if err := look(from, n); err != nil {
			return nil, nil, err
		}
		from += n
	}
	return dirt, left, nil
}

// withDB is for what is done over the local socket and is no run.
func withDB(ctx context.Context, local string, do func(*side) error) error {
	db, err := pgx.Connect(ctx, local)
	if err != nil {
		return fmt.Errorf("remains: this host's database: %w", err)
	}
	defer func() { _ = db.Close(context.WithoutCancel(ctx)) }()
	var standby bool
	if err := db.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&standby); err != nil {
		return err
	}
	if standby {
		return errors.New("remains: this host's database is a standby; do it on the primary's host")
	}
	return do(&side{db: db})
}
