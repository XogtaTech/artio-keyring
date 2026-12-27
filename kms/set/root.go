package set

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
)

// A command that root gives works in directories that nobody but root can change. In one that the
// vault's own account can write, that account could exchange any part of a path at any moment,
// and no check of ours would hold for long. So it is refused there, and says what to do.

// owner is who has a file.
type owner struct{ uid, gid int }

// ownerOf is a variable for the tests, in which nobody is root.
var ownerOf = func(fi fs.FileInfo) owner {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return owner{int(st.Uid), int(st.Gid)}
	}
	return owner{-1, -1}
}

// rootsCommand is that this process is a command that root gave for a vault's directory, and not a daemon,
// which can be root in a container of its own and has whatever is mounted there.
var rootsCommand atomic.Bool

// MayNameAFile implements kms.Wary. Root reads a file that a credential names for it only when nobody but
// root says which: a credential can be the service's own (isLogin).
func (s settings) MayNameAFile(credential fs.FileInfo) error {
	if uid := ownerOf(credential).uid; rootsCommand.Load() && uid != 0 && uid != sudoer() {
		return fmt.Errorf("it belongs to the account %d, and root takes no such file from another account: give it to root, of mode 0440 and with the service's group", uid)
	}
	return nil
}

var asRoot = func() bool { return os.Geteuid() == 0 }

// fixed is that nobody but root, or one of others, can change what a path leads to: neither the
// directory itself nor one above it, on the way as it is written, as it is resolved, and by each link that is
// on it, as one can lead to the next.
func fixed(path string, others ...int) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return err
	}
	return errors.Join(fixedWay(abs, 0, others), fixedWay(real, 0, others))
}

func fixedWay(way string, links int, others []int) error {
	if links > 255 {
		return fmt.Errorf("too many links on the way to %s", way)
	}
	for dir := way; ; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if err := ofRoots(dir, fi, others...); err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			to, err := os.Readlink(dir)
			if err != nil {
				return err
			}
			if !filepath.IsAbs(to) {
				to = filepath.Join(filepath.Dir(dir), to)
			}
			if err := fixedWay(to, links+1, others); err != nil {
				return err
			}
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

func ofRoots(path string, fi fs.FileInfo, others ...int) error {
	if uid := ownerOf(fi).uid; uid != 0 && !slices.Contains(others, uid) {
		return fmt.Errorf("%s belongs to the account %d", path, uid)
	}
	if fi.Mode()&fs.ModeSymlink != 0 { // which has no rights of its own
		return nil
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 && !(fi.IsDir() && fi.Mode()&fs.ModeSticky != 0) {
		return fmt.Errorf("%s can be written by others (mode %04o)", path, perm)
	}
	return nil
}

var setName = regexp.MustCompile(`^set-[0-9a-f]{16}$`)

// forRoot is whether root may work in a vault's key directory. A credential of an identity may be the
// service's own (isLogin): what it is called, and where it lies, is still root's to say.
func forRoot(base string) error {
	if !asRoot() {
		return nil
	}
	rootsCommand.Store(true)
	fi, err := os.Lstat(base)
	if err == nil && !fi.IsDir() {
		err = fmt.Errorf("%s is not a directory", base)
	}
	if err == nil {
		err = fixed(base)
	}
	if err != nil {
		return notForRoot(base, err)
	}
	if err := onlyRoots(base); err != nil {
		return notForRoot(base, err)
	}
	return nil
}

// onlyRoots is that nobody else can change anything in a directory, but for what isLogin allows.
func onlyRoots(base string) error {
	return filepath.WalkDir(base, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, path)
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			to, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if (rel != link && rel != "."+link) || !setName.MatchString(to) {
				return fmt.Errorf("%s is a link", path)
			}
			return nil
		case !fi.IsDir() && !fi.Mode().IsRegular():
			return fmt.Errorf("%s is not a file", path)
		case !fi.IsDir() && isLogin(path):
			return nil
		}
		return ofRoots(path, fi)
	})
}

func notForRoot(base string, why error) error {
	return fmt.Errorf("root does not work in a key directory that another account can change: %w. Give %s and all in it to root and to the service's group "+
		"(directories 0750, files 0440), and see that no directory above it is the service's. Where Artio's installer set it up, estate.sh install does that", why, base)
}

// identityForRoot is whether root may use an identity: one that nobody else can change, and whose settings
// name no file that the service could not read itself. group is the service's.
func identityForRoot(dir string, group int) error {
	if !asRoot() || dir == "" {
		return nil
	}
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil // whoever opens it says so
	}
	var others []int
	if uid := sudoer(); uid > 0 {
		others = append(others, uid)
	}
	err := fixed(dir, others...)
	if err == nil { // and what is walked is the directory itself, and not a link to it
		dir, err = filepath.Abs(dir)
	}
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	if err != nil {
		return fmt.Errorf("root does not use an identity that another account can change: %w", err)
	}
	return filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !e.IsDir() && !e.Type().IsRegular() {
			return fmt.Errorf("root does not use an identity with a link in it: %s", path)
		}
		if e.IsDir() || e.Name() != settingsFile {
			return nil
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		if err := ofRoots(path, fi, others...); err != nil {
			return fmt.Errorf("root does not use an identity that another account can change: %w", err)
		}
		s, err := readSettings(filepath.Dir(path))
		if err != nil {
			return err
		}
		for _, name := range slices.Sorted(maps.Keys(s)) {
			v := s[name]
			if namesAFile(name) && v != "" && !filepath.IsAbs(v) {
				return fmt.Errorf("%s in %s is %q, which is a file wherever this command is given. Put the file beside it, and name it with @", name, path, v)
			}
			if filepath.IsAbs(v) && !strings.HasPrefix(filepath.Clean(v), filepath.Dir(path)+string(filepath.Separator)) {
				if err := readableBy(v, group); err != nil {
					return fmt.Errorf("%s in %s: %w. Put the file beside it, and name it with @", name, path, err)
				}
			}
		}
		return nil
	})
}

// sudoer is the account that gave the command by sudo, or 0. It can do what root can.
func sudoer() int {
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil {
		return 0
	}
	return uid
}

// readableBy is whether a file outside an identity is one that the service may read.
func readableBy(file string, group int) error {
	fi, err := os.Stat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // whoever reads it says so
	} else if err != nil {
		return err
	}
	perm := fi.Mode().Perm()
	if fi.Mode().IsRegular() && (perm&0o004 != 0 || perm&0o040 != 0 && ownerOf(fi).gid == group) {
		return nil
	}
	return fmt.Errorf("%s is not a file that the service may read", file)
}

// LookAsRoot is the same for a command of root's that opens a set and is not given its key directory: by the
// name of the one in use, base's active/current, or by any other. Root opens none that another
// account can change, by whatever name.
func LookAsRoot(dir string) error {
	if !asRoot() {
		return nil
	}
	rootsCommand.Store(true)
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	of := func(dir string) (base string, ok bool) { // the key directory that it is in
		side := filepath.Dir(dir)
		return filepath.Dir(side), filepath.Base(side) == link || setName.MatchString(filepath.Base(side))
	}
	its := filepath.Join(dir, identityDir) // which vet does not know of when it is called neither current nor previous
	if base, ok := of(dir); ok {
		return vet(base, its)
	}
	if err := fixed(dir); err != nil {
		return notForRoot(dir, err)
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return err
	}
	if base, ok := of(dir); ok {
		return vet(base, its)
	}
	if err := onlyRoots(dir); err != nil { // one that lies by itself
		return notForRoot(dir, err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	return identityForRoot(its, ownerOf(fi).gid)
}

// vet is all of that for one command.
func vet(base string, identities ...string) error {
	if !asRoot() {
		return nil
	}
	if err := forRoot(base); err != nil {
		return err
	}
	fi, err := os.Stat(base)
	if err != nil {
		return err
	}
	// Of every set that is there, as tidy opens the ones from before as well.
	for _, of := range []string{"current", "previous"} {
		dirs, err := filepath.Glob(filepath.Join(base, "set-*", of, identityDir))
		if err != nil {
			return err
		}
		identities = append(identities, dirs...)
	}
	for _, dir := range identities {
		if err := identityForRoot(dir, ownerOf(fi).gid); err != nil {
			return err
		}
	}
	return nil
}

// isLogin is whether a file in a set may be the service's own, as its credentials have been: one beside
// the settings of an identity, which are root's, that they do not name as anything else. A CA says whom to
// trust, and is root's. The settings themselves are too. A credential of Google's can name another
// file, which root reads for nobody else (MayNameAFile). A file that they do not name is read by
// nobody.
func isLogin(path string) bool {
	path, err := filepath.Abs(path) // as what is beside the settings is named in them
	if err != nil {
		return false
	}
	dir, file := filepath.Split(path)
	if file == settingsFile {
		return false
	}
	of := filepath.Join(dir, settingsFile)
	env, err := os.Lstat(of)
	if err != nil || !env.Mode().IsRegular() || ofRoots(of, env) != nil {
		return false
	}
	s, err := readSettings(filepath.Clean(dir))
	if err != nil {
		return false
	}
	is, err := os.Lstat(path)
	if err != nil {
		return false
	}
	for name, v := range s {
		if strings.HasSuffix(name, "_FILE") || name == "RANGER_KMS_KEYTAB" || name == "GOOGLE_APPLICATION_CREDENTIALS" {
			continue
		}
		if !filepath.IsAbs(v) {
			if namesAFile(name) {
				return false // which file is not known here
			}
			continue
		}
		if named, err := os.Stat(v); err == nil && os.SameFile(is, named) {
			return false
		}
	}
	return true
}

// namesAFile is whether a setting is a file's name. Any other that is a whole path is taken for one too.
func namesAFile(name string) bool {
	return strings.HasSuffix(name, "_FILE") || strings.HasSuffix(name, "_CACERT") ||
		slices.Contains([]string{"AWS_CA_BUNDLE", "KRB5_CONFIG", "RANGER_KMS_KEYTAB", "GOOGLE_APPLICATION_CREDENTIALS"}, name)
}
