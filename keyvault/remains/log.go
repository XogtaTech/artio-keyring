package remains

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Postgres keeps the log in files of one size, 16 MB if nobody chose another. It uses old ones
// again under new names, with their old contents in them until it gets there: so a file ahead
// of the log, and the part of the last one that is not written yet, can have what an erasure
// wrote long ago.

// logName is a file of the log, or the last one of a timeline that ended in it.
var logName = regexp.MustCompile(`^[0-9A-F]{24}(\.partial)?$`)

// number is that of a log file, counted from the first of all.
func number(name string, size uint64) (uint64, error) {
	hi, err := strconv.ParseUint(name[8:16], 16, 64)
	if err != nil {
		return 0, err
	}
	lo, err := strconv.ParseUint(name[16:24], 16, 64)
	return hi*(1<<32/size) + lo, err
}

// LogState is what a side has of the log.
type LogState struct {
	Oldest uint64 `json:"oldest"`
	Newest uint64 `json:"newest"`
	// Old is the first file that has anything but zeros where the log has not been yet.
	Old string `json:"old"`
	// Loaded is when the server read its configuration last, while the settings held.
	Loaded string `json:"loaded"`
}

// logState reads it. With ahead it looks into the files that the log is in and has before it.
func (s *side) logState(ctx context.Context, ahead bool) (st LogState, err error) {
	if st.Loaded, err = s.conf.held(ctx); err != nil {
		return st, err
	}
	dir := filepath.Join(s.DataDir, "pg_wal")
	at, err := s.logEnd(ctx)
	if err != nil {
		return st, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return st, fmt.Errorf("remains: listing the log: %w", err)
	}
	first := true
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "xlogtemp.") && ahead {
			// One that is being made has nothing but zeros. A copy of an old one, for a new
			// timeline, has what that has.
			if n, err := endOf(filepath.Join(dir, e.Name())); err == nil && n > 0 {
				st.Old = e.Name()
			}
		}
		if !logName.MatchString(e.Name()) {
			continue
		}
		n, err := number(e.Name(), s.logSize)
		if err != nil {
			return st, err
		}
		if first || n < st.Oldest {
			st.Oldest = n
		}
		first = false
		st.Newest = max(st.Newest, n)
		if ahead && n >= at/s.logSize && st.Old == "" {
			clean, err := s.blank(ctx, filepath.Join(dir, e.Name()), n)
			if err != nil {
				return st, err
			}
			if !clean {
				st.Old = e.Name()
			}
		}
	}
	return st, nil
}

// blank is that the log file with that number has nothing but zeros where the log has not
// been. It is read first and then asked how far the log is, so what was written meanwhile
// counts as written; a standby writes a little before it says so, and is asked again.
func (s *side) blank(ctx context.Context, file string, n uint64) (bool, error) {
	for range 20 {
		end, err := endOf(file)
		if errors.Is(err, fs.ErrNotExist) {
			return true, nil
		} else if err != nil {
			return false, fmt.Errorf("remains: reading the log: %w", err)
		}
		at, err := s.logEnd(ctx)
		if err != nil {
			return false, err
		}
		if uint64(end)+n*s.logSize <= at || end == 0 { // #nosec G115 -- a length
			return true, nil
		}
		if err := pause(ctx, pollEvery); err != nil {
			return false, err
		}
	}
	return false, nil
}

// logEnd is how far this side's log is written, or received.
func (s *side) logEnd(ctx context.Context) (uint64, error) {
	var at int64
	err := s.super.QueryRow(ctx, `SELECT ((CASE WHEN pg_is_in_recovery() THEN pg_last_wal_receive_lsn() ELSE pg_current_wal_insert_lsn() END) - '0/0')::bigint`).Scan(&at)
	return uint64(at), err // #nosec G115 -- a place in the log is not negative
}

// endOf is where in a file the last byte is that is not zero.
func endOf(file string) (int, error) {
	data, err := os.ReadFile(file) // #nosec G304 -- a file of the database's own log
	return len(bytes.TrimRight(data, "\x00")), err
}

// settings has a server let its log go at the next checkpoint, and not use old files again. The
// file that says so is one that the server's configuration includes if it is there. It belongs
// under /run, which a restart of the host empties: left behind, the server would keep no log
// for a standby that is away without a slot.
type settings struct {
	file string
	db   *pgx.Conn
}

func (s settings) set(ctx context.Context) error {
	if err := s.write(); err != nil {
		return err
	}
	return s.reload(ctx, true)
}

func (s settings) write() error {
	// A new file that takes the name, whatever has it now: a link there leads nowhere.
	f, err := os.CreateTemp(filepath.Dir(s.file), ".new-*")
	if err != nil {
		return fmt.Errorf("remains: the settings for the log: %w", err)
	}
	_, err = f.WriteString("# artio-keyringd clean, while it runs\nwal_keep_size = 0\nwal_recycle = off\n")
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), s.file)
	}
	if err != nil {
		return fmt.Errorf("remains: the settings for the log: %w", errors.Join(err, os.Remove(f.Name())))
	}
	return nil
}

func (s settings) unset(ctx context.Context) error {
	if err := os.Remove(s.file); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remains: taking back the settings for the log: %w", err)
	}
	return s.reload(ctx, false)
}

// reload has the server read its configuration, and waits until this session has read it too. That
// the settings hold is not enough: they may do so from a run that was cut, and the reading that is
// still to come would look like somebody else's (held).
func (s settings) reload(ctx context.Context, letGo bool) error {
	var before string
	if err := s.db.QueryRow(ctx, `SELECT pg_conf_load_time()::text`).Scan(&before); err != nil {
		return err
	}
	if _, err := s.db.Exec(ctx, `SELECT pg_reload_conf()`); err != nil {
		return err
	}
	return until(ctx, func() (bool, error) {
		var keeps, recycles, read bool
		err := s.db.QueryRow(ctx, `SELECT current_setting('wal_keep_size') <> '0', current_setting('wal_recycle')::boolean, pg_conf_load_time()::text <> $1`, before).Scan(&keeps, &recycles, &read)
		return read && (letGo && !keeps && !recycles || !letGo && recycles), err
	}, fmt.Sprintf("the server does not take wal_keep_size and wal_recycle from %s, or not back: its configuration has to have include_if_exists = '%s' "+
		"behind every other line that sets them, neither may be set by ALTER SYSTEM, and wal_recycle is on without it", s.file, s.file))
}

// held is that the settings are there and in force, and when the server read them. When that
// is the same at the end as it was at the beginning, they were in force all the while.
func (s settings) held(ctx context.Context) (string, error) {
	var keeps, recycles bool
	var loaded string
	if err := s.db.QueryRow(ctx, `SELECT current_setting('wal_keep_size') <> '0', current_setting('wal_recycle')::boolean, pg_conf_load_time()::text`).Scan(&keeps, &recycles, &loaded); err != nil {
		return "", err
	}
	if keeps || recycles || !s.left() {
		return "", pending("the settings for the log were taken away while it was let go, by another program or by hand")
	}
	return loaded, nil
}

// left is whether the file is there, as a run that was killed leaves it.
func (s settings) left() bool {
	_, err := os.Stat(s.file)
	return !os.IsNotExist(err)
}
