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
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/open"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// Meta is set.json: which vault, which KMS, and its key for each kind of the vault's.
type Meta struct {
	Vault string            `json:"vault"`
	KMS   string            `json:"kms"`
	Keys  map[string]string `json:"keys"`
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
	abandonedFile  = "abandoned"  // the moves from here that the vault came back from
	removedFile    = "removed"    // the versions that were taken out
)

// records are the files of a set that belong to its history, and to its digest.
var records = []string{approvalFile, retirementFile, abandonedFile, removedFile}

// names in a base directory, and in each <name>.
const (
	link          = "active"
	requestFile   = "request"
	forgottenFile = "forgotten" // the keys' other copy, outside any KMS, was destroyed
	lockFile      = ".lock"
	fromFile      = "from" // the state of the vault that <name> was built from
	usedFile      = "used" // <name> has been in use, so rows may need its keys
	staging       = ".previous-"
)

// lock takes the base for one command. What a command read is then still so when it
// writes; between two commands it is Activate that asks again.
func lock(base string) (unlock func(), err error) {
	if err := forRoot(base); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(base, lockFile), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the vault's own key directory
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("another command is changing the key sets in %s: %w", base, err), f.Close())
	}
	return func() { _ = f.Close() }, nil
}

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
	if err := settings.check(); err != nil {
		return nil, fmt.Errorf("the KMS identity in %s: %w", identity, err)
	}
	p, err := connect(m.KMS, settings)
	if err != nil {
		return nil, err
	}
	k := &wrapped.Keeper{Provider: p, Name: m.KMS, Keys: m.Keys, Places: map[string]string{}, Log: log}
	for kind, name := range m.Keys {
		if kind == ApproverKind {
			k.Places[kind] = "any" // on the approver's own machine it is theirs to say
			continue
		}
		at, _, err := m.where(p, name)
		if err != nil {
			return nil, err
		}
		k.Places[kind] = m.place(at)
	}
	return k, nil
}

// where says where a KMS key is, for a person, and until when the CA there lasts.
func (m Meta) where(p kms.Provider, name string) (at KMSKey, caUntil time.Time, err error) {
	w, err := p.Where(name)
	if err != nil {
		return at, caUntil, err
	}
	at = KMSKey{Name: name, Address: w.Address, CA: "the system's roots"}
	if w.CAFile != "" {
		at.CA, caUntil, err = readCA(w.CAFile)
	}
	return at, caUntil, err
}

// place is wrapped.Pins.Place for a key.
func (m Meta) place(at KMSKey) string {
	b, _ := json.Marshal([]string{m.KMS, at.Name, at.Address, at.CA})
	sum := sha256.Sum256(b)
	return b64.EncodeToString(sum[:])
}

// readCA is the fingerprint of the certificates in a CA file, in no order, and when the
// last of them ends.
func readCA(file string) (fingerprint string, until time.Time, err error) {
	raw, err := os.ReadFile(file) // #nosec G304 -- the CA file of a KMS identity
	if err != nil {
		return "", until, fmt.Errorf("the CA: %w", err)
	}
	var sums []string
	for {
		var b *pem.Block
		if b, raw = pem.Decode(raw); b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return "", until, fmt.Errorf("the CA in %s: %w", file, err)
		}
		sum := sha256.Sum256(c.Raw)
		sums = append(sums, hex.EncodeToString(sum[:]))
		if c.NotAfter.After(until) {
			until = c.NotAfter
		}
	}
	if len(sums) == 0 {
		return "", until, fmt.Errorf("%s has no certificate", file)
	}
	slices.Sort(sums)
	return strings.Join(slices.Compact(sums), "+"), until, nil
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
		// By kind, as each can have a login, and so a keeper, of its own.
		if pins, err = wrapped.Join(pins, k.Pins()); err != nil {
			return fail(err)
		}
	}
	return keys, pins, nil
}

// digest is of all that makes a set what it is: its description, its keys as they are
// stored and its history. Not of the identity, which is renewed.
func (s *Set) digest() (string, error) {
	names, err := s.Names()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, f := range append(append([]string{metaFile}, stringsOf(names)...), records...) {
		b, err := os.ReadFile(filepath.Join(s.Dir, f)) // #nosec G304 -- as above
		if errors.Is(err, fs.ErrNotExist) && slices.Contains(records, f) {
			continue
		}
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(b)
		fmt.Fprintf(h, "%s %x\n", f, sum)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// digest is of both sets.
func (a *Active) digest() (string, error) {
	d, err := a.Current.digest()
	if err != nil || a.Previous == nil {
		return d + "-none", err
	}
	p, err := a.Previous.digest()
	return d + "-" + p, err
}

// lines are those of one of a set's records.
func (s *Set) lines(record string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, record)) // #nosec G304 -- as above
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return strings.Fields(string(b)), err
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

// build writes another <name> under base and returns its directory. from is the digest
// of what it was made from. previous, when there is one, is copied as it is.
func build(base, from string, current *draft, previous *Set) (dir string, err error) {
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
	if err := writeFile(filepath.Join(dir, fromFile), []byte(from+"\n")); err != nil {
		return dir, err
	}
	err = current.write(filepath.Join(dir, "current"))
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

// synced is told of each directory whose entries were put on the disk. For the test.
var synced = func(dir string) {}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the vault's own key directory
	if err != nil {
		return err
	}
	synced(dir)
	return errors.Join(d.Sync(), d.Close())
}

// walk calls each for everything in dir, by its path there. It is opened through root,
// so that nothing in it is a way out of it, a link put there meanwhile included.
func walk(dir string, each func(root *os.Root, rel string, e fs.DirEntry) error) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	err = fs.WalkDir(root.FS(), ".", func(rel string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return each(root, rel, e)
	})
	return errors.Join(err, root.Close())
}

// syncTree makes a new directory survive a power cut before the link names it: its
// files were synced as they were written, and here every directory's entries are.
func syncTree(dir string) error {
	return walk(dir, func(root *os.Root, rel string, e fs.DirEntry) error {
		if !e.IsDir() {
			return nil
		}
		d, err := root.Open(rel)
		if err != nil {
			return err
		}
		synced(filepath.Join(dir, rel))
		return errors.Join(d.Sync(), d.Close())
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
	return walk(from, func(root *os.Root, rel string, e fs.DirEntry) error {
		if e.IsDir() {
			return os.Mkdir(filepath.Join(to, rel), 0o700)
		}
		if !e.Type().IsRegular() {
			return fmt.Errorf("%s is not a file", filepath.Join(from, rel))
		}
		b, err := root.ReadFile(rel)
		if err != nil {
			return err
		}
		if err := writeFile(filepath.Join(to, rel), b); err != nil || os.Geteuid() != 0 {
			return err
		}
		// A login that was the service's own stays so: an older daemon takes no other.
		was, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		if who := ownerOf(was); who.uid > 0 && filepath.Base(rel) != settingsFile {
			return os.Lchown(filepath.Join(to, rel), who.uid, who.gid)
		}
		return nil
	})
}

// own gives a new directory to whoever has base, when root works: that is root itself (forRoot), and
// the group that the service reads by, if base has its rights so.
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
	return walk(dir, func(root *os.Root, rel string, e fs.DirEntry) error {
		at, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		if who := ownerOf(at); isLogin(rel) && who.uid > 0 && who.gid == int(st.Gid) {
			return nil // the service's own, and as it was (copyTree)
		}
		if err := root.Lchown(rel, int(st.Uid), int(st.Gid)); err != nil || fi.Mode().Perm()&0o050 != 0o050 {
			return err
		}
		if e.IsDir() {
			return root.Chmod(rel, 0o750)
		}
		return root.Chmod(rel, 0o440)
	})
}

// isLogin is whether a file of a set is a credential of an identity, by its path there.
func isLogin(rel string) bool {
	return slices.Contains(strings.Split(filepath.Dir(rel), string(filepath.Separator)), identityDir) && filepath.Base(rel) != settingsFile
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
// left, and what one that finished replaced. One that was in use and has a version that
// the vault has no more stays: rows can be under it.
func tidy(ctx context.Context, log *slog.Logger, base string, needed Needed) error {
	inUse, err := os.Readlink(filepath.Join(base, link))
	if err != nil {
		return err
	}
	cur, err := Load(Current(base))
	if err != nil {
		return err
	}
	names, err := cur.Names()
	if err != nil {
		return err
	}
	removed, err := cur.lines(removedFile)
	if err != nil {
		return err
	}
	known := stringsOf(names)
	entries, err := os.ReadDir(base)
	if err != nil {
		return err
	}
	for _, e := range entries {
		dir := filepath.Join(base, e.Name())
		if !e.IsDir() || e.Name() == inUse || !(strings.HasPrefix(e.Name(), "set-") || strings.HasPrefix(e.Name(), staging)) {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, usedFile)); err == nil {
			only := onlyIn(dir, known)
			for only != "" && slices.Contains(removed, only) {
				if err := unneeded(ctx, log, dir, only, needed); err != nil {
					log.Warn("an earlier key set has the last copy of a version that was removed, and stays", "directory", dir, "version", only, "reason", err)
					break
				}
				known = append(known, only)
				only = onlyIn(dir, known)
			}
			if only != "" {
				log.Warn("this earlier key set has a version that the vault's set does not, and stays", "directory", dir, "version", only)
				continue
			}
		}
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	return nil
}

// unneeded is nil when the database says that no row needs that key of an earlier set.
func unneeded(ctx context.Context, log *slog.Logger, dir, name string, needed Needed) error {
	if needed == nil {
		return errors.New("nobody can ask the vault's database")
	}
	for _, side := range []string{"current", "previous"} {
		s, err := Load(filepath.Join(dir, side))
		if err != nil {
			continue
		}
		keys, _, err := s.Open(ctx, log)
		if err != nil {
			continue
		}
		defer keys.Clear()
		for n, key := range keys {
			if n.String() != name {
				continue
			}
			in, err := needed(ctx, n, key)
			if err == nil && in {
				err = errors.New("rows of the vault are under it. Restart the vault if it was not since the version was removed; the rows need that version back")
			}
			return err
		}
	}
	return errors.New("its KMS does not open it, so the vault's database cannot be asked")
}

// onlyIn names a key of an earlier set that is not among known.
func onlyIn(dir string, known []string) string {
	for _, side := range []string{"current", "previous"} {
		entries, _ := os.ReadDir(filepath.Join(dir, side))
		for _, e := range entries {
			if keyFile.MatchString(e.Name()) && !slices.Contains(known, e.Name()) {
				return e.Name()
			}
		}
	}
	return ""
}
