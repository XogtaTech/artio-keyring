package remains

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// A daemon can meet an index file that the vault does not know of, copied to where it is or from an image of the host, while no
// standby is in sync. It cannot write that into the database then (pgstore, writesByItself), and stopped before it can,
// nobody would know: a run would say of an erased key that it is gone, and it is in that file. So there is a place on the
// host for a note, which is on the disk before the daemon uses the file, and which clean reads.
//
//	<place>/clean/sign           clean's account writes it, at each run: which cluster it was of
//	<place>/daemon/<name>.json   the daemon's account writes it: a Note
//
// The note counts for something only where clean reads it. That is what the sign shows. Neither account trusts what the
// other one writes: nothing there is followed, run or opened for writing by the other, only small plain files are read, and
// what is not as it should be is no note to clean but a reason to give no evidence, and no sign to the daemon.

// HostNotes is that place.
type HostNotes string

// NotesDir is where it is unless somebody says otherwise. Whoever installs the host makes it, with the two directories in it.
const NotesDir HostNotes = "/var/lib/artio-keyring-notes"

// Note is that a daemon uses an index file that the vault does not know of.
type Note struct {
	Name  string    `json:"name"`  // of the index file (OwnName)
	File  string    `json:"file"`  // its whole path
	Host  string    `json:"host"`  // as the daemon calls it
	Vault string    `json:"vault"` // vault_state.vault_id
	Since time.Time `json:"since"`
}

type sign struct {
	System string    `json:"system"`
	At     time.Time `json:"at"`
}

func (h HostNotes) daemons() string { return filepath.Join(string(h), "daemon") }
func (h HostNotes) cleans() string  { return filepath.Join(string(h), "clean") }

// own is whether a directory is this account's own, and nobody else can write in it.
func own(dir string) error {
	at, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := at.Sys().(*syscall.Stat_t)
	if !ok || !at.IsDir() || int(st.Uid) != os.Geteuid() || at.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has to be a directory of the account that this runs as, in which nobody else can write", dir)
	}
	return nil
}

// put writes a small file into a directory of this account's own, whole or not at all, and has it on the disk.
func put(dir, name string, what any) error {
	if err := own(dir); err != nil {
		return err
	}
	b, err := json.Marshal(what)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(append(b, '\n'))
	if err = errors.Join(err, f.Chmod(0o644), f.Sync(), f.Close()); err != nil { // #nosec G302 -- the other account reads it, and it has no secret
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- a directory that own has looked at
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// get reads such a file of the other account's: a plain one, with one name, and no link on the way below the place.
func (h HostNotes) get(dir, name string, into any) error {
	for _, d := range []string{string(h), dir} {
		if at, err := os.Lstat(d); err != nil {
			return err
		} else if !at.IsDir() {
			return fmt.Errorf("%s is no directory", d)
		}
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- see above
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	at, err := f.Stat()
	if err != nil {
		return err
	}
	if !at.Mode().IsRegular() || at.Size() > 16<<10 {
		return fmt.Errorf("%s is not a small file", f.Name())
	}
	b, err := io.ReadAll(io.LimitReader(f, 16<<10))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, into); err != nil {
		return fmt.Errorf("%s: %w", f.Name(), err)
	}
	return nil
}

// Sign is clean's: it was here, and reads this place. there is false where nobody made the place; then no daemon relies on it.
func (h HostNotes) Sign(system string) (there bool, err error) {
	if _, err := os.Lstat(string(h)); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err := put(h.cleans(), "sign", sign{system, time.Now().UTC()}); err != nil {
		return true, fmt.Errorf("remains: the place for the daemons' notes: %w", err)
	}
	return true, nil
}

// Signed is whether clean of that cluster reads this place.
func (h HostNotes) Signed(system string) bool {
	var s sign
	return h.get(h.cleans(), "sign", &s) == nil && s.System != "" && s.System == system
}

// Write is the daemon's, before it uses the file. Drop takes the note away, once the vault knows of the file.
func (h HostNotes) Write(n Note) error { return put(h.daemons(), n.Name+".json", n) }

func (h HostNotes) Drop(name string) error {
	if err := os.Remove(filepath.Join(h.daemons(), name+".json")); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return syncDir(h.daemons())
}

// plain leaves of what another account wrote only what can be shown.
func plain(r rune) rune {
	if !unicode.IsPrint(r) || r == '"' || r == '\\' {
		return '?'
	}
	return r
}

// unknown is the index files on this host that a note is of and that the vault does not know of. An error is that it cannot
// be said that there are none.
func (s *side) unknown(ctx context.Context) (files []string, err error) {
	if _, err := os.Lstat(string(s.Notes)); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	all, err := os.ReadDir(s.Notes.daemons())
	if err != nil {
		return nil, err
	}
	var vault string
	if err := s.db.QueryRow(ctx, `SELECT vault_id::text FROM vault_state`).Scan(&vault); err != nil {
		return nil, err
	}
	for _, e := range all {
		if strings.HasPrefix(e.Name(), ".new-") { // one that was not finished, so that file is not used either
			continue
		}
		var n Note
		if err := s.Notes.get(s.Notes.daemons(), e.Name(), &n); err != nil {
			return nil, err
		}
		if raw, err := hex.DecodeString(n.Name); err != nil || len(raw) != 8 || n.Name+".json" != e.Name() || !filepath.IsAbs(n.File) {
			return nil, fmt.Errorf("%s is no note of a daemon's", filepath.Join(s.Notes.daemons(), e.Name()))
		}
		if n.Vault != vault {
			continue
		}
		if _, err := os.Lstat(n.File); errors.Is(err, fs.ErrNotExist) { // that it cannot be looked at says nothing
			continue
		}
		if known, err := Known(ctx, s.db, "index", n.Name, n.File+" on "+n.Host); err != nil {
			return nil, err
		} else if !known {
			files = append(files, fmt.Sprintf("%s on this host, since %s", strings.Map(plain, n.File), n.Since.UTC().Format(time.DateTime)))
		}
	}
	return files, nil
}

// notes is unknown, as something to say.
func (s *side) notes(ctx context.Context) error {
	files, err := s.unknown(ctx)
	err = errors.Join(s.unsigned, err)
	switch {
	case err != nil:
		return pending("the place where a daemon notes an index file that the vault does not know of cannot be read as it should be, %s: %v", s.Notes, err)
	case len(files) > 0:
		return pending("a daemon has used an index file that the vault does not know of, and that can still have an erased key: %s. It is made known when that daemon runs with a standby in sync: start it. "+
			"If it is not to run any more: artio-keyringd -index <file> -delete-index", some(files))
	}
	return nil
}
