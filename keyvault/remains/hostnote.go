package remains

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
	if !ok || !at.IsDir() || int(st.Uid) != os.Geteuid() && os.Geteuid() != 0 || at.Mode().Perm()&0o022 != 0 {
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
	if at, e := os.Lstat(dir); e == nil && os.Geteuid() == 0 { // the note is that account's, who takes it away
		if st, ok := at.Sys().(*syscall.Stat_t); ok {
			err = f.Chown(int(st.Uid), int(st.Gid))
		}
	}
	if err == nil {
		_, err = f.Write(append(b, '\n'))
	}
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

// Write is the daemon's, before it uses the file, or root's, who builds one for it. Drop takes away whatever note there is of a
// file: once the vault knows of it, or once it is removed. clean cannot always see for itself that it is gone, as the file's
// directory can be closed to it. DropIfGone is for one that is not there: only its own name beside where it was, the one in
// the note, says that this is the place, and not what is there while a disk is not mounted.
func (h HostNotes) Write(n Note) error {
	if !isName(n.Name) {
		return fmt.Errorf("remains: %q is no name of an index file", n.Name)
	}
	return put(h.daemons(), n.Name+".json", n)
}

func (h HostNotes) Drop(file string) error { return h.drop(file, "") }

func (h HostNotes) DropIfGone(file string) error {
	name, err := NameThere(file + ".name")
	if err != nil || name == "" {
		return err
	}
	return h.drop(file, name)
}

func (h HostNotes) drop(file, name string) error {
	of, err := h.of(file)
	if name != "" {
		of = slices.DeleteFunc(of, func(n string) bool { return n != name+".json" })
	}
	if err != nil || len(of) == 0 {
		return err
	}
	for _, name := range of {
		if err := os.Remove(filepath.Join(h.daemons(), name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return syncDir(h.daemons())
}

// Where is the notes of a file, by their paths, for whoever has to take them away by hand.
func (h HostNotes) Where(file string) string {
	of, _ := h.of(file)
	for i, name := range of {
		of[i] = filepath.Join(h.daemons(), name)
	}
	return strings.Join(of, " ")
}

// Has is whether there is a note of a file, or that cannot be seen.
func (h HostNotes) Has(file string) bool {
	of, err := h.of(file)
	return err != nil || len(of) > 0
}

// of is the notes of a file, by their own names. The empty place has none.
func (h HostNotes) of(file string) (names []string, err error) {
	if h == "" {
		return nil, nil
	}
	all, err := os.ReadDir(h.daemons())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	for _, e := range all {
		// A name of another form is none that Write gives. The daemon's account can make it of anything, and it would be shown to whoever
		// is told which notes to take away.
		if name, ok := strings.CutSuffix(e.Name(), ".json"); !ok || !isName(name) {
			continue
		}
		var n Note
		if h.get(h.daemons(), e.Name(), &n) == nil && n.File == file {
			names = append(names, e.Name())
		}
	}
	return names, err
}

// plain leaves of what another account wrote only what can be shown.
func plain(r rune) rune {
	if !unicode.IsPrint(r) || r == '"' || r == '\\' {
		return '?'
	}
	return r
}

// unknown is the notes on this host of index files that the vault does not know of. An error is that it cannot be said that
// there are none.
func (s *side) unknown(ctx context.Context) (files []Note, err error) {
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
		if !isName(n.Name) || n.Name+".json" != e.Name() || !filepath.IsAbs(n.File) {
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
			files = append(files, n)
		}
	}
	return files, nil
}

// about is the place in a note, as pgstore writes it down for a file that it can tell the vault of.
func (n Note) about() string { return strings.Map(plain, n.File+" on "+n.Host) }

// notes is what this host's notes say. A file whose daemon has just said in this run that it is clean is no reason to wait. The
// vault does not know of it all the same, as a daemon that serves a standby can never tell it: so it is answered, for the
// primary to write down.
func (s *side) notes(ctx context.Context, clean []string) (answered []Note, err error) {
	all, err := s.unknown(ctx)
	var files []string
	for _, n := range all {
		if slices.Contains(clean, n.Name) {
			answered = append(answered, n)
		} else {
			files = append(files, fmt.Sprintf("%s on this host, since %s", strings.Map(plain, n.File), n.Since.UTC().Format(time.DateTime)))
		}
	}
	err = errors.Join(s.unsigned, err)
	switch {
	case err != nil:
		return nil, pending("the place where a daemon notes an index file that the vault does not know of cannot be read as it should be, %s: %s", s.Notes, strings.Map(plain, strings.ReplaceAll(err.Error(), "\n", "; ")))
	case len(files) > 0:
		return nil, pending("a daemon has used an index file that the vault does not know of, and that can still have an erased key: %s. Start that daemon: the next run asks it, and the vault knows of the file from then on. "+
			"If it is not to run any more: artio-keyringd -index <file> -delete-index", some(files))
	}
	return answered, nil
}
