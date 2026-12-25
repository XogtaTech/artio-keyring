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
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const pageSize = 8192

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

// databaseFiles are all files of one database, in every tablespace, and the shared ones.
func databaseFiles(dir string, database uint32) ([]string, error) {
	name := strconv.FormatUint(uint64(database), 10)
	roots := []string{filepath.Join(dir, "base", name), filepath.Join(dir, "global")}
	more, err := filepath.Glob(filepath.Join(dir, "pg_tblspc", "*", "PG_*", name))
	if err != nil {
		return nil, err
	}
	var files []string
	for _, root := range append(roots, more...) {
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, fmt.Errorf("remains: listing the database's files: %w", err)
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

// header is what the head of a table's page says: the free space is from lower to upper.
func header(page []byte) (lower, upper int, ok bool) {
	if len(page) < 24 {
		return 0, 0, false
	}
	lower, upper = int(binary.LittleEndian.Uint16(page[12:])), int(binary.LittleEndian.Uint16(page[14:]))
	return lower, upper, lower >= 24 && lower <= upper && upper <= pageSize && binary.LittleEndian.Uint16(page[16:]) == pageSize
}

func rowAt(page []byte, at int) int {
	lower, _, ok := header(page)
	if !ok || len(page) < pageSize {
		return -1
	}
	for i, n := 24, 1; i+4 <= lower; i, n = i+4, n+1 {
		p := binary.LittleEndian.Uint32(page[i:])
		if off, size := int(p&0x7fff), int(p>>17); size > 0 && at >= off && at < off+size {
			return n
		}
	}
	return 0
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
		first, block = f.File[:cut], block+seg*(1<<30/pageSize)
	}
	return first, block, nil
}
