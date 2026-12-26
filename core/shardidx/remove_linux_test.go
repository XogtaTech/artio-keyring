package shardidx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A daemon up to v1.7.1 takes no lock, and keeps the file open. The kernel knows.
func TestAnOlderDaemonIsSeen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.idx")
	builtAt(t, path, 10)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := mapFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := Remove(path); !errors.Is(err, ErrInUse) {
		t.Errorf("removing one that an older daemon has mapped: %v", err)
	}
	if err := unmapFile(b); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := Remove(path); err != nil {
		t.Error(err)
	}
}
