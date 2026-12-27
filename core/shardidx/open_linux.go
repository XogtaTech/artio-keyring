package shardidx

import (
	"errors"
	"os"
	"syscall"
)

// openElsewhere is that any process has the file open or mapped, also one that knows nothing of our
// locks, as a daemon up to v1.7.1. Linux gives a write lease only on a file that nobody else has.
// It is given back at once. Where it cannot be asked, the locks alone have to do.
func openElsewhere(f *os.File) bool {
	_, _, err := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_SETLEASE, syscall.F_WRLCK)
	if err == 0 {
		_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_SETLEASE, syscall.F_UNLCK)
		return false
	}
	return errors.Is(err, syscall.EAGAIN)
}
