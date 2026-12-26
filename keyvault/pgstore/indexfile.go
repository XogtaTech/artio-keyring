package pgstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/xogtatech/artio-keyring/core/shardidx"
	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// The mapped index has the wrapped key of everybody who was there when it was built. An
// erasure zeroes the record, in the file that this process has mapped: and that need not be the
// one that has the name now, as a build puts a new file in its place. So a run of artio-keyringd
// clean asks, and gives no evidence before each daemon that has such a file has looked at the
// one on disk.
//
// A daemon that serves a standby can write nothing in its database. So it is not told by a row:
// the daemon keeps a session with the file's name in its own, which says that there is one,
// and takes a lock with the run's number, which says that it is clean.

// KeepIndexClean does that until ctx ends, for the index file that this store was told to use.
func (s *Store) KeepIndexClean(ctx context.Context, log *slog.Logger) {
	path := s.index.path
	if path == "" {
		return
	}
	for ctx.Err() == nil {
		if err := s.keepIndexClean(ctx, log, path); err != nil && ctx.Err() == nil {
			log.Warn("no run of artio-keyringd clean can be told about the index file; trying again", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

func (s *Store) keepIndexClean(ctx context.Context, log *slog.Logger, path string) error {
	name := indexName(path)
	c, err := s.namedConn(ctx, remains.IndexKeeper+name)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	// Known from now on, and not from the first run that this daemon happens to be up for. One
	// that serves a standby cannot write, and is known from such a run.
	if s.Role() != RoleReadOnly {
		if err := s.enterIndex(ctx, name, path); err != nil {
			return err
		}
	}
	var done int64
	for {
		// The run at work, once it asks for this and nobody is building a file: one that is
		// built from now on begins after the erasures that the run is about.
		var run int64
		err := c.QueryRow(ctx, `
			SELECT r.id FROM clean_run r JOIN clean_ask a ON a.run = r.id AND a.what = 'index'
			 WHERE r.ended_at IS NULL AND r.id = (SELECT max(id) FROM clean_run) AND r.id <> $1
			   AND NOT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND classid::bigint = $2 AND objsubid = 2)`,
			done, int64(remains.IndexBuildLock)).Scan(&run)
		switch {
		case err == nil:
			if err := s.cleanIndexFile(ctx, c, path); err != nil {
				log.Error("the index file is not clean of erased keys, so a run gives no evidence", "file", path, "run", run, "error", err)
			} else {
				if _, err := c.Exec(ctx, `SELECT pg_advisory_unlock_all()`); err != nil {
					return err
				}
				if _, err := c.Exec(ctx, `SELECT pg_advisory_lock_shared($1, $2)`, int32(remains.IndexCleanLock), int32(run)); err != nil { // #nosec G115 -- a run a day
					return err
				}
				log.Info("the index file on disk has nothing of an erased key", "file", path, "run", run)
				done = run
			}
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}
}

// cleanIndexFile zeroes in the file on disk the records of everybody whose erasure waits for
// evidence, and looks whether anything of their keys is left there, or in what a build that
// was killed has left.
func (s *Store) cleanIndexFile(ctx context.Context, c *pgx.Conn, path string) error {
	if err := removeUnfinished(path); err != nil {
		return err
	}
	var erased []string
	var marks []int64
	if err := c.QueryRow(ctx, `SELECT coalesce((SELECT array_agg(DISTINCT i) FROM erasure_event, unnest(identities) i WHERE live_store_gone_at IS NULL AND live_store_run IS NOT NULL), '{}'),
		coalesce((SELECT array_agg(m) FROM erased_note, unnest(marks) m WHERE run IS NOT NULL), '{}')`).Scan(&erased, &marks); err != nil {
		return fmt.Errorf("pgstore: reading what was erased: %w", err)
	}
	if err := zeroRecords(path, erased); err != nil {
		return err
	}
	left, err := remains.FileHas(ctx, path, marks)
	if err != nil {
		return err
	}
	if left {
		return errors.New("something of an erased key is in it beside its record; build it anew: artio-keyringd -build-index")
	}
	return nil
}

// zeroRecords does so in the file that has the name now, which need not be the one that is
// mapped, and has it on disk before it returns.
func zeroRecords(path string, subjects []string) error {
	r, err := shardidx.OpenRW(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("pgstore: the index file cannot be written: %w", err)
	}
	defer r.Close()
	for _, id := range subjects {
		if _, err := r.Erase(id); err != nil {
			return fmt.Errorf("pgstore: zeroing the record of an erased subject: %w", err)
		}
	}
	f, err := os.Open(path) // #nosec G304 -- the operator's own path
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Sync()
}

// removeUnfinished removes what a build that was killed has left beside the index file. The
// caller has seen that none is at work.
func removeUnfinished(path string) error {
	left, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".shardidx-*"))
	if err != nil {
		return err
	}
	for _, f := range append(left, path+".building") {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("pgstore: what a build that was killed has left: %w", err)
		}
	}
	return nil
}

// indexName is an index file's own name, which is kept beside it: hosts and containers change
// theirs. Where nothing can be written, it is made of the host's name and the path.
func indexName(path string) string {
	if name, err := remains.OwnName(path + ".name"); err == nil {
		return name
	}
	host, abs := whereIs(path)
	sum := sha256.Sum256([]byte(host + "\x00" + abs))
	return hex.EncodeToString(sum[:8])
}

func whereIs(path string) (host, abs string) {
	host, err := os.Hostname()
	if err != nil {
		host = "a host without a name"
	}
	if abs, err = filepath.Abs(path); err != nil {
		abs = path
	}
	return host, abs
}

// enterIndex writes down that there is an index file. It waits for no standby: the evidence
// comes later in the log, and whoever has that has this.
func (s *Store) enterIndex(ctx context.Context, name, path string) error {
	host, abs := whereIs(path)
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = local`); err != nil {
			return err
		}
		return remains.Seen(ctx, tx, "index", name, abs+" on "+host)
	})
}

// namedConn is a connection beside the pool's, to the database that the pool is on now.
func (s *Store) namedConn(ctx context.Context, name string) (*pgx.Conn, error) {
	cfg := s.pool.Config()
	cc := cfg.ConnConfig.Copy()
	if cfg.BeforeConnect != nil {
		if err := cfg.BeforeConnect(ctx, cc); err != nil {
			return nil, err
		}
	}
	cc.RuntimeParams["application_name"] = name[:min(len(name), 63)]
	return pgx.ConnectConfig(ctx, cc)
}
