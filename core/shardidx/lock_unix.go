//go:build linux || darwin

package shardidx

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// plain is not to follow a link at the end of a path, and not to wait for the other end of a pipe.
const plain = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// links is how many names a file has.
func links(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}

// share says of an open file that it is in use, for as long as it is open. It is false when somebody
// is overwriting it. Where the file system has no such locks, nothing can be said.
func share(f *os.File) bool {
	return !errors.Is(syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB), syscall.EWOULDBLOCK)
}

// alone is that nobody else has the file open, and keeps others from share until it is closed.
func alone(f *os.File) error {
	ok, err := TryLock(f)
	if err != nil {
		return err
	}
	if !ok || openElsewhere(f) {
		return ErrInUse
	}
	return nil
}

// TryLock takes a file for this open one alone, until that is closed.
func TryLock(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("shardidx: locking %s: %w", f.Name(), err)
	}
	return true, nil
}
