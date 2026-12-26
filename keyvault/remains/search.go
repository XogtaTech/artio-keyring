package remains

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Found is a page that has something of an erased key.
type Found struct {
	File  string `json:"file"` // below the data directory
	Block int64  `json:"block"`
	Row   int    `json:"row"` // the line pointer whose row it is in, or 0 for free space
}

func (f Found) String() string {
	where := "free space"
	switch {
	case f.Row > 0:
		where = "row " + strconv.Itoa(f.Row)
	case f.Row < 0:
		where = "not a table's page"
	}
	return fmt.Sprintf("%s, block %d, %s", f.File, f.Block, where)
}

// serverFiles are all files with pages of every database that the server has, in every
// tablespace, and the shared ones. Of one that it does not have there may be none.
func (s *side) serverFiles(ctx context.Context) (files []string, err error) {
	var known []string
	if err := s.super.QueryRow(ctx, `SELECT array_agg(oid::text) FROM pg_database`).Scan(&known); err != nil {
		return nil, err
	}
	roots, err := filepath.Glob(filepath.Join(s.DataDir, "base", "[0-9]*"))
	if err != nil {
		return nil, err
	}
	more, err := filepath.Glob(filepath.Join(s.DataDir, "pg_tblspc", "*", "PG_*", "[0-9]*"))
	if err != nil {
		return nil, err
	}
	for _, root := range append(append(roots, more...), filepath.Join(s.DataDir, "global")) {
		if of := filepath.Base(root); of != "global" && !slices.Contains(known, of) {
			return nil, pending("there are files of a database that the server does not have any more: %s", root)
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, fmt.Errorf("remains: listing the databases' files: %w", err)
		}
		for _, e := range entries {
			if e.Type().IsRegular() {
				files = append(files, filepath.Join(root, e.Name()))
			}
		}
	}
	return files, nil
}

// place is a page of a file.
type place struct {
	file  string
	block int64
}

// search looks for the marks in every byte of the files. The caller has made a checkpoint
// since the place in the log that is given, so whatever is in memory only came after that; and
// it keeps VACUUM and rewrites away, so a row does not move to another page. The pages that
// changed since are in changed, for another look after another checkpoint.
//
// Nothing hides from it by being moved within a page while that is read. VACUUM has run, with
// nobody left who could see what was erased: so none of it is in a row any more, and what
// Postgres moves within a page is rows. The rest lies still until it is written over.
func search(ctx context.Context, dir string, files []string, set *markSet, workers int, since uint64) (found []Found, changed []place, err error) {
	var jobs []place
	for _, file := range files {
		st, err := os.Stat(file)
		if errors.Is(err, fs.ErrNotExist) {
			continue // a file that went meanwhile was a dropped table's or an index's
		} else if err != nil {
			return nil, nil, fmt.Errorf("remains: searching the database's files: %w", err)
		}
		for at := int64(0); at < st.Size(); at += piece {
			jobs = append(jobs, place{file, at / pageSize})
		}
	}
	return searchPlaces(ctx, dir, jobs, piece, set, workers, since)
}

const piece = 128 * pageSize

// searchPlaces is search for some places, and so many bytes from each.
func searchPlaces(ctx context.Context, dir string, places []place, size int, set *markSet, workers int, since uint64) (found []Found, changed []place, err error) {
	jobs := make(chan place)
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range max(workers, 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, r := newMarker(), &reader{}
			for j := range jobs {
				pages, err := r.steady(ctx, j.file, j.block*pageSize, size)
				if err != nil {
					stop(err)
					continue
				}
				for i := 0; i < len(pages); i += pageSize {
					page := pages[i:min(len(pages), i+pageSize)]
					block := j.block + int64(i/pageSize)
					if tableFile.MatchString(filepath.Base(j.file)) && lsnOf(page) > since {
						mu.Lock()
						changed = append(changed, place{j.file, block})
						mu.Unlock()
					}
					if at := set.in(m, page); at >= 0 {
						rel, err := filepath.Rel(dir, j.file)
						if err != nil {
							rel = j.file
						}
						mu.Lock()
						found = append(found, Found{File: rel, Block: block, Row: rowAt(page, at)})
						mu.Unlock()
					}
				}
			}
		}()
	}
feed:
	for _, j := range places {
		select {
		case jobs <- j:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return nil, nil, fmt.Errorf("remains: searching the database's files: %w", err)
	}
	return found, changed, nil
}

// in is where in the page the first mark is that the set has, or -1.
func (s *markSet) in(m *marker, page []byte) int {
	for i := 0; i+stretch <= len(page); i++ {
		// Nothing but zeros, or the ones that fill leaves, is most of an empty page. No
		// stretch of a wrapped key begins with eight of them.
		if v := binary.LittleEndian.Uint64(page[i:]); v == 0 || v == zeros {
			j := i + 8
			for j < len(page) && page[j] == page[i] {
				j++
			}
			i = j - 8 // the next one looked at has seven of them
			continue
		}
		if s.has(m.mark(page[i:])) {
			return i
		}
	}
	return -1
}

const zeros = 0x3030303030303030 // eight times '0'

// reader reads pages that Postgres may be writing.
type reader struct{ a, b []byte }

// steady reads a piece of a file until each of its pages has been read twice, one right after
// the other, and was the same: not half from before a write and half from after it.
func (r *reader) steady(ctx context.Context, file string, at int64, size int) ([]byte, error) {
	f, err := os.Open(file) // #nosec G304 -- a file of the database's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if len(r.a) < size {
		r.a, r.b = make([]byte, size), make([]byte, size)
	}
	n, err := f.ReadAt(r.a[:size], at)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	pages := r.a[:n]
	left := make([]int, 0, n/pageSize+1)
	for i := 0; i < n; i += pageSize {
		left = append(left, i)
	}
	for try := 0; len(left) > 0; try++ {
		if try == 1000 {
			return nil, fmt.Errorf("%s: block %d changes all the time", file, (at+int64(left[0]))/pageSize)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		again := left[:0]
		for _, i := range left {
			old := pages[i:min(n, i+pageSize)]
			now := r.b[:len(old)]
			got, err := f.ReadAt(now, at+int64(i))
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			if got < len(old) { // cut off meanwhile, with nothing in it
				clear(now[got:])
			}
			if !bytes.Equal(old, now) {
				copy(old, now)
				again = append(again, i)
			}
		}
		left = again
	}
	return pages, nil
}

// block splits a found page's file into the table's first file and the block in the table.
func (f Found) block() (first string, block int64, err error) {
	first, block = f.File, f.Block
	if i := strings.LastIndexByte(filepath.Base(f.File), '.'); i > 0 {
		cut := len(f.File) - len(filepath.Base(f.File)) + i
		seg, err := strconv.ParseInt(f.File[cut+1:], 10, 64)
		if err != nil {
			return "", 0, fmt.Errorf("remains: %s is no file of a table: %w", f.File, err)
		}
		first, block = f.File[:cut], block+seg*filePages
	}
	return first, block, nil
}

// search looks in all of this side's files for what the notes say, and again at the pages that
// changed meanwhile, each time after a checkpoint, until none did or it has been four times.
// Nothing hides in those that are left: what is in a page's free space is not moved, so a look
// that reads the page whole finds it unless it was written over; and it is in no row, as the
// pass before this found none that VACUUM had left.
func (s *side) search(ctx context.Context) (out Findings, err error) {
	var marks []int64
	if err := s.db.QueryRow(ctx, `SELECT coalesce(array_agg(m), '{}') FROM erased_note, unnest(marks) m WHERE run IS NOT NULL`).Scan(&marks); err != nil {
		return out, fmt.Errorf("remains: reading the notes: %w", err)
	}
	out.Marks = len(marks)
	set := newMarkSet(marks)
	all := map[Found]bool{}
	var again []place
	for round := 0; round < 4 && (round == 0 || len(again) > 0); round++ {
		// The place first and then the checkpoint, so that all up to it is in the files. A
		// standby makes one only when it has replayed one of the primary's since its last:
		// the primary made one just before it asked.
		var since int64
		if err := s.super.QueryRow(ctx, `SELECT ((CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_insert_lsn() END) - '0/0')::bigint`).Scan(&since); err != nil {
			return out, err
		}
		if _, err := s.super.Exec(ctx, `CHECKPOINT`); err != nil {
			return out, err
		}
		var found []Found
		if round == 0 {
			var files []string
			if files, err = s.serverFiles(ctx); err != nil {
				return out, err
			}
			found, again, err = search(ctx, s.DataDir, files, set, s.Workers, uint64(since)) // #nosec G115 -- a place in the log is not negative
		} else {
			found, again, err = searchPlaces(ctx, s.DataDir, again, pageSize, set, s.Workers, uint64(since)) // #nosec G115 -- as above
		}
		if err != nil {
			return out, err
		}
		s.log.Info("searched", "round", round+1, "found", len(found), "changed_meanwhile", len(again))
		for _, f := range found {
			all[f] = true
		}
	}
	for f := range all {
		out.Found = append(out.Found, f)
	}
	return out, nil
}

// FileHas is whether a file has anything of the wrapped keys that the marks are of.
func FileHas(ctx context.Context, file string, marks []int64) (bool, error) {
	found, _, err := search(ctx, "/", []string{file}, newMarkSet(marks), 1, 0)
	return len(found) > 0, err
}
