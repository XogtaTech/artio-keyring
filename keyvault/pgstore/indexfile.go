package pgstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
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
	// What this daemon took the place of may have been open until now.
	if release, free, err := tryIndexDir(path); err == nil && free {
		err := sweepIndex(ctx, path, nil, nil)
		release()
		if err != nil {
			log.Error("a file with wrapped keys is left beside the index file, and could not be overwritten", "error", err)
		}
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
	// that serves a standby cannot write, and is known from such a run. One without a standby
	// waits for it with that.
	known, said := s.Role() == RoleReadOnly, false
	_, abs := whereIs(path)
	var done int64
	for {
		if !known {
			if known, err = s.enterIndex(ctx, name, path); err != nil {
				return err
			}
			if !known && !said {
				log.Warn("no standby is in sync, so nothing is written that nobody asked for: that there is this index file is written down once one is", "file", path)
				said = true
			}
		}
		if known && s.index.notes.Has(abs) {
			if needed, err := s.noteNeeded(ctx, name, path); err != nil {
				return err
			} else if !needed {
				if err := s.index.notes.Drop(abs); err != nil {
					log.Warn("the note of the index file could not be taken away; it counts for nothing any more", "error", err)
				}
			}
		}
		// The run at work, once it asks for this and nobody is building a file: one that is
		// built from now on begins after the erasures that the run is about.
		var run int64
		err := c.QueryRow(ctx, `
			SELECT r.id FROM clean_run r JOIN clean_ask a ON a.run = r.id AND a.what = 'index'
			 WHERE r.ended_at IS NULL AND r.id = (SELECT max(id) FROM clean_run) AND r.id <> $1
			   AND NOT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND classid::bigint = $2 AND objsubid = 2
			                   AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`,
			done, int64(remains.IndexBuildLock)).Scan(&run)
		switch {
		case err == nil:
			if err := s.cleanIndexFile(ctx, c, path); errors.Is(err, errIndexBusy) {
				// Asked again in a moment.
			} else if err != nil {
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
// evidence, and looks whether anything of their keys is left there, or in any file beside it.
func (s *Store) cleanIndexFile(ctx context.Context, c *pgx.Conn, path string) error {
	release, free, err := tryIndexDir(path)
	if err != nil {
		return err
	} else if !free {
		return errIndexBusy
	}
	defer release()
	var erased []string
	var marks []int64
	if err := c.QueryRow(ctx, `SELECT coalesce((SELECT array_agg(DISTINCT i) FROM erasure_event, unnest(identities) i WHERE live_store_gone_at IS NULL AND live_store_run IS NOT NULL), '{}'),
		coalesce((SELECT array_agg(m) FROM erased_note, unnest(marks) m WHERE run IS NOT NULL), '{}')`).Scan(&erased, &marks); err != nil {
		return fmt.Errorf("pgstore: reading what was erased: %w", err)
	}
	if err := sweepIndex(ctx, path, erased, marks); err != nil {
		return err
	}
	return cleanRecords(ctx, path, erased, marks)
}

// errIndexBusy is that a file is being built on this host. It may be from before an erasure.
var errIndexBusy = errors.New("pgstore: an index file is being built")

// cleanRecords is that a file has nothing of those who were erased, which it sees to.
func cleanRecords(ctx context.Context, path string, erased []string, marks []int64) error {
	if err := zeroRecords(path, erased); err != nil {
		return err
	}
	if len(marks) == 0 {
		return nil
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
	f, _, err := shardidx.OpenPlain(path, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Sync()
}

// Beside an index file can be others with everybody's wrapped key: the ones that it took the place
// of, and what a build that was killed has left. None is removed before it is overwritten, and
// none that a daemon still has open is overwritten.
const oldIndex = ".old-"

// isOld is whether a file's name is the one that installIndex gives, with the time in it, and not only like it.
func isOld(name, base string) bool {
	when, ok := strings.CutPrefix(name, base+oldIndex)
	return ok && len(when) == 19 && strings.Trim(when, "0123456789") == ""
}

// isPart is whether a file's name is one that core/shardidx gives what it writes on the way to an index, a number at its end,
// and not only like it. No release has given them another.
func isPart(name string) bool {
	for _, of := range []string{".shardidx-blob-", ".shardidx-keyed-"} {
		if number, ok := strings.CutPrefix(name, of); ok && number != "" && strings.Trim(number, "0123456789") == "" {
			return true
		}
	}
	return false
}

// installIndex gives a file that was built the name, and the one that had it another.
func installIndex(built, path string) error {
	old := fmt.Sprintf("%s%s%019d", path, oldIndex, time.Now().UnixNano())
	if err := plainIndex(path); err != nil {
		return err
	}
	_, err := os.Lstat(path)
	if err == nil {
		// Both names, so that there is a whole file under the one in use at every moment.
		if err = os.Link(path, old); err != nil {
			err = os.Rename(path, old) // a file system without links
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err == nil {
		err = os.Rename(built, path)
	}
	if err == nil {
		err = shardidx.SyncDir(path)
	}
	if err != nil {
		return fmt.Errorf("pgstore: installing index: %w", err)
	}
	return nil
}

// plainIndex is that the name of the index file is free, or that of an index file, which may be replaced or removed. A link is
// not followed, wherever it leads: who made it may be another account than the one that builds. Any other file is
// refused, and stays as it is.
func plainIndex(path string) error {
	at, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("pgstore: the index file: %w", err)
	}
	if !at.Mode().IsRegular() {
		return fmt.Errorf("pgstore: %s is no file, but %s: -index has to name the file itself", path, at.Mode().Type())
	}
	return replaceable(path, path)
}

// replaceable is that a file, the index file itself or one beside it, may be overwritten and removed.
func replaceable(file, index string) error {
	if err := shardidx.Replaceable(file); errors.Is(err, shardidx.ErrNoIndex) {
		return fmt.Errorf("pgstore: %s is no index file and stays as it is: is the path that -index gives the right one? If this was an index file that is damaged, "+
			"it can still have wrapped keys in it: overwrite and remove it, on Linux with `shred -u %s`", file, file)
	} else if err != nil {
		return whose(file, index, fmt.Errorf("pgstore: the index file: %w", err))
	}
	return nil
}

// made is that a file beside the index file is one that a build has made, by its beginning too. That can be zeros, with something
// after them: earlier releases began there when they overwrote a file, and can have been cut off.
func made(file, index string) error {
	err := replaceable(file, index)
	if err == nil {
		return nil
	}
	f, at, e := shardidx.OpenPlain(file, os.O_RDONLY)
	if e != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	first := make([]byte, 4096)
	if _, e := f.ReadAt(first, 0); e != nil || at.Size() <= int64(len(first)) || strings.Trim(string(first), "\x00") != "" {
		return err
	}
	return nil
}

// indexOwner is the account that serves the index file, when root builds it: whoever has the file
// that is there, or else the directory. It has to be able to clean it.
func indexOwner(path string) (uid, gid int, ok bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	at, err := os.Lstat(path)
	if err != nil {
		if at, err = os.Stat(filepath.Dir(path)); err != nil {
			return 0, 0, false
		}
	}
	st, ok := at.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// whose says who can see to a file that this account may not open.
func whose(file, index string, err error) error {
	at, e := os.Lstat(file)
	if !errors.Is(err, fs.ErrPermission) || e != nil {
		return err
	}
	st, ok := at.Sys().(*syscall.Stat_t)
	if !ok {
		return err
	}
	name := func(id string) string {
		if u, err := user.LookupId(id); err == nil {
			return u.Username
		}
		return "the account " + id
	}
	owner := name(fmt.Sprint(st.Uid))
	return fmt.Errorf("%w. It belongs to %s, and this runs as %s: as %s run artio-keyringd -index %s -build-index, or -delete-index",
		err, owner, name(fmt.Sprint(os.Geteuid())), owner, index)
}

// takeIndexDir waits until nobody else on this host builds this index file or clears up beside it.
// The lock in the database does not say so of a file on a standby's host.
func takeIndexDir(ctx context.Context, path string) (release func(), err error) {
	for {
		release, free, err := tryIndexDir(path)
		if err != nil || free {
			return release, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func tryIndexDir(path string) (release func(), free bool, err error) {
	f, _, err := shardidx.OpenPlain(path+".name", os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return func() {}, true, nil // no build of this release has been here
	} else if err != nil {
		return nil, false, fmt.Errorf("pgstore: the index file's name: %w", err)
	}
	if free, err = shardidx.TryLock(f); err != nil || !free {
		_ = f.Close()
		return nil, false, err
	}
	return func() { _ = f.Close() }, true, nil
}

// besideIndex is those files: olds are whole ones from before, and others are parts.
func besideIndex(path string) (olds, others []string, err error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	all, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("pgstore: what is beside the index file: %w", err)
	}
	for _, e := range all {
		switch name := e.Name(); {
		case isOld(name, base):
			olds = append(olds, filepath.Join(dir, name))
		case isPart(name), name == base+".building":
			others = append(others, filepath.Join(dir, name))
		}
	}
	return olds, others, nil
}

// sweepIndex overwrites and removes them. In one that a daemon has open it zeroes the records of
// those who were erased, and an error says that something of their keys can be left in any. The
// caller has the directory (takeIndexDir).
func sweepIndex(ctx context.Context, path string, erased []string, marks []int64) error {
	olds, others, err := besideIndex(path)
	if err != nil {
		return err
	}
	for _, f := range others {
		// The parts have a name of their own, which says what they are, and have no beginning like an index's.
		if !isPart(filepath.Base(f)) {
			if err := made(f, path); err != nil {
				return err
			}
		}
		if err := shardidx.Remove(f); err != nil {
			return fmt.Errorf("pgstore: what a build that was killed has left: %w: %s", whose(f, path, err), f)
		}
	}
	for _, f := range olds {
		if err := made(f, path); err != nil {
			return err
		}
		if same, err := sameFile(f, path); err != nil {
			return err
		} else if same { // a build was killed between the two names
			if err := os.Remove(f); err != nil {
				return fmt.Errorf("pgstore: a second name of the index file: %w", err)
			}
			continue
		}
		err := shardidx.Remove(f)
		if errors.Is(err, shardidx.ErrInUse) {
			err = cleanRecords(ctx, f, erased, marks)
		}
		if err != nil {
			return fmt.Errorf("pgstore: an index file from before, %s: %w", f, whose(f, path, err))
		}
	}
	return nil
}

func sameFile(a, b string) (bool, error) {
	x, err := os.Lstat(a)
	if err != nil {
		return false, fmt.Errorf("pgstore: beside the index file: %w", err)
	}
	y, err := os.Lstat(b)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("pgstore: the index file: %w", err)
	}
	return os.SameFile(x, y), nil
}

// OldIndexFiles is how many index files from before are still there, as a daemon has them open.
func OldIndexFiles(path string) int {
	olds, _, _ := besideIndex(path)
	return len(olds)
}

// DeleteIndex overwrites and removes an index file and everything beside it, and returns the name
// under which an operator then says that it is no more. A note of it goes with it.
func DeleteIndex(ctx context.Context, path string, notes remains.HostNotes) (name string, err error) {
	if err := plainIndex(path); err != nil {
		return "", err
	}
	_, abs := whereIs(path)
	drop := notes.Drop
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		if at, err := remains.NameThere(path + ".name"); err != nil {
			return "", err
		} else if at == "" && notes.Has(abs) {
			return "", fmt.Errorf("pgstore: there is no index file %s, and nothing beside it says that it was there: is its disk mounted? A note of it stays, for which artio-keyringd clean waits. Only if the file is gone for good, remove that by hand: %s", path, notes.Where(abs))
		}
		drop = notes.DropIfGone
	}
	name = indexName(path)
	release, err := takeIndexDir(ctx, path)
	if err != nil {
		return "", err
	}
	defer release()
	if err := sweepIndex(ctx, path, nil, nil); err != nil {
		return "", err
	}
	if OldIndexFiles(path) > 0 {
		return "", shardidx.ErrInUse
	}
	if err := shardidx.Remove(path); err != nil {
		return name, whose(path, path, err)
	}
	if err := drop(abs); err != nil {
		return name, fmt.Errorf("pgstore: the index file %s is gone, and the note of it in %s is not, for which artio-keyringd clean waits. Run this again as the daemon's account: %w", path, notes, err)
	}
	return name, nil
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

// enterIndex writes down that there is an index file, if that is not there already. The commit
// waits for no standby: the evidence comes later in the log, and whoever has that has this. But
// without one that counts nothing is written, and known is false (writesByItself).
func (s *Store) enterIndex(ctx context.Context, name, path string) (known bool, err error) {
	host, abs := whereIs(path)
	if known, err = remains.Known(ctx, s.pool, "index", name, abs+" on "+host); err != nil || known {
		return known, err
	}
	if may, err := s.writesByItself(ctx); err != nil || !may {
		return false, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = local`); err != nil {
			return err
		}
		return remains.Seen(ctx, tx, "index", name, abs+" on "+host)
	})
	return err == nil, err
}

// knownTries is how often a daemon that serves a standby looks for the row of its index file, a second apart.
const knownTries = 15

// KnowIndex sees to it, before the index file is used, that a run of clean hears of it: the vault knows of the file already,
// or is told now. Where it cannot be told, as no standby is in sync or this is a standby, a note on this host does it, if
// clean reads that here (remains.HostNotes). Where nobody would hear of it the file is not used but removed: it has nothing
// that is not in the database, and it can have a key that is erased later.
func (s *Store) KnowIndex(ctx context.Context, path string, notes remains.HostNotes, log *slog.Logger) error {
	s.index.notes = notes
	if path == "" {
		return nil
	}
	if err := plainIndex(path); err != nil {
		return err
	}
	host, abs := whereIs(path)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) { // whoever builds one tells the vault first
		if err := notes.DropIfGone(abs); err != nil || notes.Has(abs) {
			log.Warn("there is no index file, and a note of it stays, for which artio-keyringd clean waits. Is its disk mounted? Only if the file is gone for good, remove the note by hand", "file", abs, "note", notes.Where(abs), "error", err)
		}
		return nil
	}
	name, err := s.nameOf(ctx, path, log)
	if err != nil {
		return err
	}
	for try := 1; ; try++ { // a row that was just written comes to a standby in a moment
		if known, err := remains.Known(ctx, s.pool, "index", name, abs+" on "+host); err != nil {
			return err
		} else if known {
			return s.noteUnlessKept(ctx, name, path) // it goes once it is not needed (keepIndexClean)
		} else if try == knownTries || s.Role() != RoleReadOnly {
			break
		}
		if err := pause(ctx); err != nil {
			return err
		}
	}
	// The note comes first. Told alone the vault can forget it again: the row waits for no standby, and in a failover just then
	// the new primary does not have it.
	noted, why, vault, err := s.note(ctx, name, path)
	if err != nil {
		return err
	}
	if s.Role() != RoleReadOnly {
		known, err := s.enterIndex(ctx, name, path)
		for try := 1; err == nil && known && try <= knownTries; try++ {
			var has bool
			if has, err = s.standbyHas(ctx); err == nil && has {
				return nil // and keepIndexClean sees to the note
			} else if err == nil {
				err = pause(ctx)
			}
		}
		if err != nil {
			return err
		}
	}
	if noted {
		log.Warn("the vault does not know of this index file and cannot be told now. That it is here is noted on this host, and no run of artio-keyringd clean gives evidence before that is settled", "file", abs)
		return nil
	}
	if err := s.ofThisVault(path, vault); err != nil {
		return err
	}
	short, done := context.WithTimeout(ctx, 30*time.Second)
	defer done()
	if _, err := DeleteIndex(short, path, notes); err != nil {
		return fmt.Errorf("pgstore: the vault does not know of the index file %s and cannot be told now, no note of it would be read (%s), and it could not be removed: %w", path, why, err)
	}
	log.Warn("the vault did not know of the index file and could not be told, and no note of it would be read. So it was removed, and everything is read from the database: "+
		"-build-index makes a new one once a standby is in sync", "file", abs, "why", why)
	return nil
}

// UseIndexNotes is where a build notes a file (KnowIndex has it too).
func (s *Store) UseIndexNotes(notes remains.HostNotes) { s.index.notes = notes }

// note writes one of the index file, if clean reads that here, or says why not.
func (s *Store) note(ctx context.Context, name, path string) (noted bool, why, vault string, err error) {
	var system string
	var addr *netip.Addr
	if err := s.pool.QueryRow(ctx, `SELECT (SELECT system_identifier::text FROM pg_control_system()), (SELECT vault_id::text FROM vault_state), inet_server_addr()`).Scan(&system, &vault, &addr); err != nil {
		return false, "", "", fmt.Errorf("pgstore: which database this is: %w", err)
	}
	host, abs := whereIs(path)
	if !here(addr) {
		return false, "the database is on another host, and so is artio-keyringd clean", vault, nil
	} else if !s.index.notes.Signed(system) {
		return false, "artio-keyringd clean has not read the place for the notes on this host, " + string(s.index.notes), vault, nil
	}
	if err := s.index.notes.Write(remains.Note{Name: name, File: abs, Host: host, Vault: vault, Since: time.Now().UTC()}); err != nil {
		return false, "the note could not be written: " + err.Error(), vault, nil
	}
	return true, "", vault, nil
}

// noteUnlessKept notes a file that the vault knows of, when no standby shows now that it has that row too: without it the vault
// could forget the file in a failover. Where no note can be written it is as it was before there were any.
func (s *Store) noteUnlessKept(ctx context.Context, name, path string) error {
	if s.Role() == RoleReadOnly {
		return nil // the row came from the primary
	}
	if has, err := s.standbyHas(ctx); err != nil || has {
		return err
	}
	_, _, _, err := s.note(ctx, name, path)
	return err
}

// noteNeeded is whether a note of the index file still has to stay: the vault knows of the file, and would after a failover too.
func (s *Store) noteNeeded(ctx context.Context, name, path string) (bool, error) {
	host, abs := whereIs(path)
	if known, err := remains.Known(ctx, s.pool, "index", name, abs+" on "+host); err != nil || !known {
		return true, err
	}
	if s.Role() == RoleReadOnly { // the row is from the primary, and here it is
		return false, nil
	}
	has, err := s.standbyHas(ctx)
	return !has, err
}

// standbyHas is whether a standby in sync has the log on its disk as far as it goes now. A vault that never had one has no
// other server that could take over without it.
func (s *Store) standbyHas(ctx context.Context) (bool, error) {
	if may, err := s.writesByItself(ctx); err != nil || !may {
		return false, err
	}
	if enforced, _, err := s.gateState(ctx); err != nil || !enforced {
		return err == nil, err
	}
	if s.skipReplicationGate {
		return true, nil
	}
	var at string
	if err := s.pool.QueryRow(ctx, `SELECT pg_current_wal_flush_lsn()::text`).Scan(&at); err != nil {
		return false, fmt.Errorf("pgstore: where the log is: %w", err)
	}
	for try := 0; try < 20; try++ {
		var has bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_replication WHERE sync_state IN ('sync', 'quorum') AND flush_lsn >= $1::text::pg_lsn)`, at).Scan(&has); err != nil || has {
			return has, err
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return false, nil
}

// nameOf is the index file's name (indexName). If the vault knows that name of another place, this is a copy that has the
// name too, as an image of a disk has, or the host was given another name. Which of the two nobody can say from here. So this
// one gets a name of its own, and the vault goes on asking for the other.
func (s *Store) nameOf(ctx context.Context, path string, log *slog.Logger) (string, error) {
	name := indexName(path)
	about, err := remains.Where(ctx, s.pool, "index", name)
	if err != nil {
		return "", err
	}
	host, abs := whereIs(path)
	if about == "" || about == abs+" on "+host {
		return name, nil
	}
	if err := os.Remove(path + ".name"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("pgstore: the index file has the name of another one, %s, and gets none of its own: %w", about, err)
	}
	log.Warn("the vault knows of an index file with this one's name at another place. If there is none any more, say so on the primary's host: artio-keyringd clean -forget index:"+name+" -by <who>", "there", about, "here", abs+" on "+host)
	return indexName(path), nil
}

// hostAddrs is for the tests, whose server can be in a container.
var hostAddrs func() bool

// here is whether a server's address is one of this host's. None is a socket's.
func here(addr *netip.Addr) bool {
	if hostAddrs != nil {
		return hostAddrs()
	}
	if addr == nil || addr.IsLoopback() {
		return true
	}
	all, err := net.InterfaceAddrs()
	return err == nil && slices.ContainsFunc(all, func(a net.Addr) bool {
		p, err := netip.ParsePrefix(a.String())
		return err == nil && p.Addr().Unmap() == addr.Unmap()
	})
}

// ofThisVault is that a file is this vault's to remove, or no whole index file at all.
func (s *Store) ofThisVault(path, vault string) error {
	r, err := shardidx.Open(path)
	if err != nil {
		return nil // LoadIndex could not use it either
	}
	defer r.Close()
	if r.VaultID() != vaultMarker(vault) {
		return fmt.Errorf("pgstore: %s is the index file of another vault. It is neither used nor removed: name another one with -index", path)
	}
	return nil
}

// writesByItself is whether the daemon may write what nobody has asked it for.
//
// A primary that lost its place to its standby and comes back does not know that, and has no
// standby. One commit on it is enough that it is ahead of the new primary, and cannot follow it
// again without being made anew. So it is the gate that minting has. A vault that never had a
// standby has none to lose its place to.
func (s *Store) writesByItself(ctx context.Context) (bool, error) {
	enforced, _, err := s.gateState(ctx)
	if err != nil || !enforced {
		return err == nil, err
	}
	s.awaitStandbys(ctx)
	_, _, err = s.checkReplication(ctx, s.pool)
	if errors.Is(err, ErrReplicationNotEnforced) || errors.Is(err, ErrSkipExpired) {
		return false, nil
	}
	return err == nil, err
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
