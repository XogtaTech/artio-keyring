// Package set keeps a vault's wrapped keys together with what opens them, and moves
// them from one KMS to another with the approval of the one they leave (ADR 0003).
//
// A Set is one directory: set.json, a file for each key named <kind>.<version>, and
// identity/, the vault's identity for that KMS. A base directory holds the vault's
// sets behind one link:
//
//	active -> <name>/current/     the set in use
//	                previous/     the one the vault came from, while it is kept
//
// Every change builds another <name>, proves it and moves the link, once. What the
// link names is never written to, so whatever stops a change, the vault has a whole
// set, and the one before.
//
// Like package wrapped it does not know which KMS it deals with.
package set

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/open"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// Meta is set.json: which vault, which KMS, and its key for each kind of the vault's.
type Meta struct {
	Vault string            `json:"vault"`
	KMS   string            `json:"kms"`
	Keys  map[string]string `json:"keys"`
	// Derived says that this is a reading site's copy, which has no previous set.
	Derived bool `json:"derived,omitempty"`
}

// Key names one of the vault's keys.
type Key struct {
	Kind    string
	Version int
}

func (k Key) String() string { return k.Kind + "." + strconv.Itoa(k.Version) }

// Keys are keys in the clear. Whoever has them clears them.
type Keys map[Key][]byte

// Clear forgets them.
func (k Keys) Clear() {
	for _, b := range k {
		clear(b)
	}
}

func (k Keys) names() []string {
	var out []string
	for n := range k {
		out = append(out, n.String())
	}
	slices.Sort(out)
	return out
}

// Set is one on disk.
type Set struct {
	Dir string
	Meta
}

// files beside the keys.
const (
	metaFile       = "set.json"
	identityDir    = "identity"
	approvalFile   = "approval"   // what a switch to this set was approved with
	retirementFile = "retirement" // what gave up the previous KMS
	link           = "active"
	requestFile    = "request"
)

// Load reads a set's description.
func Load(dir string) (*Set, error) {
	raw, err := os.ReadFile(filepath.Join(dir, metaFile)) // #nosec G304 -- the vault's own key directory
	if err != nil {
		return nil, fmt.Errorf("the key set: %w", err)
	}
	s := &Set{Dir: dir}
	if err := json.Unmarshal(raw, &s.Meta); err != nil || s.Vault == "" || s.KMS == "" || len(s.Keys) == 0 {
		return nil, fmt.Errorf("%s is not a key set's description", filepath.Join(dir, metaFile))
	}
	return s, nil
}

var keyFile = regexp.MustCompile(`^([a-z][a-z_]*)\.([1-9][0-9]*)$`)

// Names lists the keys there are, of the kinds given or of all.
func (s *Set) Names(kinds ...string) ([]Key, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, fmt.Errorf("the key set: %w", err)
	}
	var out []Key
	for _, e := range entries {
		m := keyFile.FindStringSubmatch(e.Name())
		if m == nil || s.Meta.Keys[m[1]] == "" || (len(kinds) > 0 && !slices.Contains(kinds, m[1])) {
			continue
		}
		v, err := strconv.Atoi(m[2])
		if err != nil {
			return nil, err
		}
		out = append(out, Key{m[1], v})
	}
	slices.SortFunc(out, func(a, b Key) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return a.Version - b.Version
	})
	return out, nil
}

// identityFor is where in a directory the identity for a kind is: <dir>/<kind> where the
// kinds are held by services with one each, or else <dir>.
func identityFor(dir, kind string) string {
	if _, err := os.Stat(filepath.Join(dir, kind, settingsFile)); err == nil {
		return filepath.Join(dir, kind)
	}
	return dir
}

// connect is a variable for the tests, which have KMSs in memory.
var connect = func(name string, s kms.Settings) (kms.Provider, error) { return open.New(name, s) }

func (m Meta) keeper(identity string, log *slog.Logger) (*wrapped.Keeper, error) {
	settings, err := readSettings(identity)
	if err != nil {
		return nil, err
	}
	p, err := connect(m.KMS, settings)
	if err != nil {
		return nil, err
	}
	return &wrapped.Keeper{Provider: p, Name: m.KMS, Keys: m.Keys, Log: log}, nil
}

// Open opens the keys of the kinds given, or of all, with the vault's identity. All
// have to name the same approvers.
func (s *Set) Open(ctx context.Context, log *slog.Logger, kinds ...string) (Keys, wrapped.Pins, error) {
	names, err := s.Names(kinds...)
	if err != nil {
		return nil, wrapped.Pins{}, err
	}
	if len(names) == 0 {
		return nil, wrapped.Pins{}, fmt.Errorf("the key set %s holds no key", s.Dir)
	}
	keys, pins := Keys{}, wrapped.Pins{}
	fail := func(err error) (Keys, wrapped.Pins, error) {
		keys.Clear()
		return nil, wrapped.Pins{}, err
	}
	keepers := map[string]*wrapped.Keeper{}
	defer func() {
		for _, k := range keepers {
			k.Close(ctx)
		}
	}()
	for _, n := range names {
		id := identityFor(filepath.Join(s.Dir, identityDir), n.Kind)
		k := keepers[id]
		if k == nil {
			if k, err = s.keeper(id, log); err != nil {
				return fail(err)
			}
			keepers[id] = k
		}
		form, err := os.ReadFile(filepath.Join(s.Dir, n.String())) // #nosec G304 -- a key's own file in the vault's key directory
		if err != nil {
			return fail(err)
		}
		key, err := k.Open(ctx, wrapped.Binding{VaultID: s.Vault, Kind: n.Kind, Version: n.Version}, strings.TrimSpace(string(form)))
		if err != nil {
			return fail(fmt.Errorf("opening %s: %w", n, err))
		}
		keys[n] = key
		if pins != (wrapped.Pins{}) && pins != k.Pins() {
			return fail(wrapped.ErrPins)
		}
		pins = k.Pins()
	}
	return keys, pins, nil
}

// digest is of all that makes a set what it is: its description and its keys as they
// are stored. Not of the identity, which is renewed.
func (s *Set) digest() (string, error) {
	names, err := s.Names()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, f := range append([]string{metaFile}, stringsOf(names)...) {
		b, err := os.ReadFile(filepath.Join(s.Dir, f)) // #nosec G304 -- as above
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(b)
		fmt.Fprintf(h, "%s %x\n", f, sum)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func stringsOf(names []Key) []string {
	var out []string
	for _, n := range names {
		out = append(out, n.String())
	}
	return out
}

// Active is what a vault has: the set in use, and the one before while it is kept.
type Active struct {
	Base     string
	Current  *Set
	Previous *Set // nil when there is none on disk
}

// LoadActive reads them. A previous set that cannot be read is an error here; a
// start, which needs the current one alone, uses Load.
func LoadActive(base string) (*Active, error) {
	a := &Active{Base: base}
	var err error
	if a.Current, err = Load(filepath.Join(base, link, "current")); err != nil {
		return nil, err
	}
	dir := filepath.Join(base, link, "previous")
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return a, nil
	}
	a.Previous, err = Load(dir)
	return a, err
}

// draft is a set still in memory: its description and its keys, wrapped.
type draft struct {
	Meta
	forms map[Key]string
	// from is a directory with the identity, and files are the rest beside the keys.
	from  string
	files map[string]string
}

// build writes another <name> under base and returns its directory. previous, when
// there is one, is copied as it is.
func build(base string, current *draft, currentAsIs, previous *Set) (dir string, err error) {
	name := make([]byte, 8)
	if _, err := rand.Read(name); err != nil {
		return "", err
	}
	dir = filepath.Join(base, "set-"+hex.EncodeToString(name))
	defer func() {
		if err != nil {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	to := filepath.Join(dir, "current")
	if currentAsIs != nil {
		err = copyTree(currentAsIs.Dir, to)
	} else {
		err = current.write(to)
	}
	if err == nil && previous != nil {
		err = copyTree(previous.Dir, filepath.Join(dir, "previous"))
	}
	if err == nil {
		err = own(base, dir)
	}
	if err == nil {
		err = syncTree(dir)
	}
	return dir, err
}

// syncDir puts a directory's entries on the disk. A variable for the test.
var syncDir = func(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the vault's own key directory
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// syncTree makes a new directory survive a power cut before the link names it: its
// files were synced as they were written, and here every directory's entries are.
func syncTree(dir string) error {
	return filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || !e.IsDir() {
			return err
		}
		return syncDir(p)
	})
}

func (d *draft) write(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	meta, err := json.MarshalIndent(d.Meta, "", "  ")
	if err != nil {
		return err
	}
	files := map[string]string{metaFile: string(meta) + "\n"}
	for k, form := range d.forms {
		files[k.String()] = form + "\n"
	}
	for name, text := range d.files {
		files[name] = text
	}
	for name, text := range files {
		if err := writeFile(filepath.Join(dir, name), []byte(text)); err != nil {
			return err
		}
	}
	return copyTree(d.from, filepath.Join(dir, identityDir))
}

func writeFile(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400) // #nosec G304 -- a new directory of ours
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Sync(), f.Close())
}

func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		if e.IsDir() {
			return os.Mkdir(filepath.Join(to, rel), 0o700)
		}
		if !e.Type().IsRegular() {
			return fmt.Errorf("%s is not a file", p)
		}
		b, err := os.ReadFile(p) // #nosec G304 G122 -- the vault's own key directory, which its user alone may write
		if err != nil {
			return err
		}
		return writeFile(filepath.Join(to, rel), b)
	})
}

// own gives a new directory to whoever has base: the service's user, when root works.
func own(base, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(base)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, int(st.Uid), int(st.Gid))
	})
}

// flip makes dir what the vault uses. This is the change; all before it is
// preparation, and what is left over after it is for tidy.
func flip(base, dir string) error {
	next := filepath.Join(base, "."+link)
	_ = os.Remove(next)
	if err := os.Symlink(filepath.Base(dir), next); err != nil {
		return err
	}
	if err := syncDir(base); err != nil { // the new directory's own entry, too
		return err
	}
	if err := os.Rename(next, filepath.Join(base, link)); err != nil {
		return err
	}
	return syncDir(base)
}

// tidy removes the directories the link does not name: what a change that broke off
// left, and what one that finished replaced.
func tidy(base string) error {
	inUse, err := os.Readlink(filepath.Join(base, link))
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "set-") && e.Name() != inUse {
			if err := os.RemoveAll(filepath.Join(base, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
