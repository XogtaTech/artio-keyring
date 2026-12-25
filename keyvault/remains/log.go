package remains

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// Postgres keeps the log in files of 16 MB. It uses old ones again under new names, with
// their old contents in them until it gets there: so a file ahead of the log, and the part of
// the last one that is not written yet, can have what an erasure wrote long ago.

const logFile = 16 << 20

var logName = regexp.MustCompile(`^[0-9A-F]{24}$`)

// number is that of a log file, counted from the first of all.
func number(name string) (uint64, error) {
	hi, err := strconv.ParseUint(name[8:16], 16, 64)
	if err != nil {
		return 0, err
	}
	lo, err := strconv.ParseUint(name[16:], 16, 64)
	return hi<<32/logFile + lo, err
}

// LogState is what a side has of the log.
type LogState struct {
	Oldest uint64 `json:"oldest"`
	Newest uint64 `json:"newest"`
	Files  int    `json:"files"`
}

func logState(dir string) (s LogState, err error) {
	entries, err := os.ReadDir(filepath.Join(dir, "pg_wal"))
	if err != nil {
		return s, fmt.Errorf("remains: listing the log: %w", err)
	}
	for _, e := range entries {
		if !logName.MatchString(e.Name()) {
			continue
		}
		n, err := number(e.Name())
		if err != nil {
			return s, err
		}
		if s.Files == 0 || n < s.Oldest {
			s.Oldest = n
		}
		s.Newest = max(s.Newest, n)
		s.Files++
	}
	return s, nil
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
	if err := os.WriteFile(s.file, []byte("# artio-keyringd clean, while it runs\nwal_keep_size = 0\nwal_recycle = off\n"), 0o600); err != nil {
		return fmt.Errorf("remains: the settings for the log: %w", err)
	}
	return s.reload(ctx, true)
}

func (s settings) unset(ctx context.Context) error {
	if err := os.Remove(s.file); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remains: taking back the settings for the log: %w", err)
	}
	return s.reload(ctx, false)
}

// reload has the server read its configuration, and waits until this session has it.
func (s settings) reload(ctx context.Context, letGo bool) error {
	if _, err := s.db.Exec(ctx, `SELECT pg_reload_conf()`); err != nil {
		return err
	}
	return until(ctx, func() (bool, error) {
		var keeps, recycles bool
		err := s.db.QueryRow(ctx, `SELECT current_setting('wal_keep_size') <> '0', current_setting('wal_recycle')::boolean`).Scan(&keeps, &recycles)
		return !keeps && !recycles || !letGo && recycles, err
	}, fmt.Sprintf("the server does not take wal_keep_size and wal_recycle from %s, or not back: its configuration has to have include_if_exists = '%s' "+
		"behind every other line that sets them, neither may be set by ALTER SYSTEM, and wal_recycle is on without it", s.file, s.file))
}

// left is whether the file is there, as a run that was cut leaves it.
func (s settings) left() bool {
	_, err := os.Stat(s.file)
	return !os.IsNotExist(err)
}

// endOf is where in that log file the last byte is that is not zero.
func endOf(dir, name string) (int64, error) {
	data, err := fs.ReadFile(os.DirFS(filepath.Join(dir, "pg_wal")), name)
	if err != nil {
		return 0, fmt.Errorf("remains: reading the last file of the log: %w", err)
	}
	return int64(len(bytes.TrimRight(data, "\x00"))), nil
}
