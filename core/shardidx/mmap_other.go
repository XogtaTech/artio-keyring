//go:build !linux && !darwin

package shardidx

import (
	"fmt"
	"io"
	"os"
)

// mapFile reads the whole file into the heap on platforms without mmap.
//
// Correct but not what the design asks for: the collector will walk the result,
// and startup pays the read. Both target platforms take the unix path.
func mapFile(f *os.File) ([]byte, error) {
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("shardidx: read %s: %w", f.Name(), err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("shardidx: %s is empty", f.Name())
	}
	return b, nil
}

func unmapFile(b []byte) error { return nil }

// mapCopies says the mapping is a private heap copy, so in-place writes must
// also update it.
const mapCopies = true
