//go:build linux || darwin

package shardidx

import (
	"fmt"
	"os"
	"syscall"
)

// mapFile maps f read-only and returns the whole file.
//
// Sorted immutable regions mean the kernel page cache decides residency, Go's
// GC never walks the structure, and restart is instant rather than a load
// proportional to the estate. Copied from Artio Custody's core/shard, which says the
// same thing about the same three syscalls; the two products keep their own
// copies rather than sharing a module, since their lifecycles are opposite.
func mapFile(f *os.File) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("shardidx: stat: %w", err)
	}
	size := fi.Size()
	if size == 0 {
		return nil, fmt.Errorf("shardidx: %s is empty", f.Name())
	}
	if size != int64(int(size)) {
		return nil, fmt.Errorf("shardidx: %s is too large to map on this platform", f.Name())
	}

	b, err := syscall.Mmap(int(f.Fd()), 0, int(size),
		syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("shardidx: mmap %s: %w", f.Name(), err)
	}
	return b, nil
}

func unmapFile(b []byte) error {
	if b == nil {
		return nil
	}
	if err := syscall.Munmap(b); err != nil {
		return fmt.Errorf("shardidx: munmap: %w", err)
	}
	return nil
}

// mapCopies says the mapping is a private heap copy; on unix it is the page
// cache itself and a positional write shows through.
const mapCopies = false
