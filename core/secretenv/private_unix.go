//go:build unix

package secretenv

import (
	"io/fs"
	"syscall"
)

// ofRootAndGroup is whether a file is root's and of that group.
func ofRootAndGroup(fi fs.FileInfo, gid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && int(st.Gid) == gid
}

func ofRoot(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
