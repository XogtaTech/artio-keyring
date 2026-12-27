package secretenv

import (
	"io/fs"
	"os"
	"path/filepath"
)

// private is whether a file with a credential is nobody else's to read: its owner's alone, or a file of
// root's that the group of this process may read and nobody may write, in a directory that is root's
// to change. That is how a service has its credential without being able to change it. path is
// the file's, and fi what is there.
func private(path string, fi fs.FileInfo) bool {
	perm := fi.Mode().Perm()
	if !fi.Mode().IsRegular() {
		return false
	}
	if perm&0o077 == 0 {
		return true
	}
	// Root's own commands read it too, whoever it is for: root's group is not the service's.
	if perm != 0o440 || !ofRoot(fi) || os.Geteuid() != 0 && !ofGroup(fi, os.Getegid()) {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	dir, err := os.Stat(filepath.Dir(real))
	return err == nil && ofRoot(dir) && dir.Mode().Perm()&0o022 == 0
}
