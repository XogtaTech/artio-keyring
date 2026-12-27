//go:build linux || darwin

package shardidx

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Whoever has the directory can put anything under the names that a build uses. Nothing outside is
// written to, and nothing makes it wait.
func TestOnlyFilesOfItsOwnAreOverwritten(t *testing.T) {
	dir, else_ := t.TempDir(), filepath.Join(t.TempDir(), "somebody's")
	at := func(name string) string { return filepath.Join(dir, name) }
	fresh := func() {
		t.Helper()
		if err := os.WriteFile(else_, []byte("their own"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	whole := func(what string) {
		t.Helper()
		if raw, err := os.ReadFile(else_); err != nil || string(raw) != "their own" {
			t.Errorf("%s: the other file has %q now (%v)", what, raw, err)
		}
	}
	quick := func(what string, f func() error, words string) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			if words == "" && err != nil || words != "" && (err == nil || !strings.Contains(err.Error(), words)) {
				t.Errorf("%s: %v, want %q", what, err, words)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: it waits", what)
		}
	}
	build := func() error {
		w, err := Create(at("x.idx.building"), [16]byte{1}, 1)
		if err != nil {
			return err
		}
		defer w.Discard()
		return w.Close()
	}

	fresh()
	for what, f := range map[string]struct {
		make    func(name string) error
		remove  string
		build   string
		removed bool
	}{
		"a symbolic link":           {func(n string) error { return os.Symlink(else_, n) }, "", "file exists", true},
		"a link to nothing":         {func(n string) error { return os.Symlink(else_+".new", n) }, "", "file exists", true},
		"another name of that file": {func(n string) error { return os.Link(else_, n) }, "has 2 names", "file exists", false},
		"a pipe":                    {func(n string) error { return syscall.Mkfifo(n, 0o600) }, "is no file", "file exists", false},
		"a directory":               {func(n string) error { return os.Mkdir(n, 0o700) }, "directory", "file exists", false},
	} {
		if err := f.make(at("x.idx.building")); err != nil {
			t.Fatal(err)
		}
		quick("building over "+what, build, f.build)
		whole("building over " + what)
		if f.remove != "directory" && f.build != "" {
			quick("writing to "+what, func() error { _, err := OpenRW(at("x.idx.building")); return err }, "shardidx")
			quick("reading "+what, func() error { _, err := Open(at("x.idx.building")); return err }, "shardidx")
		}
		quick("removing "+what, func() error { return Remove(at("x.idx.building")) }, f.remove)
		whole("removing " + what)
		_, err := os.Lstat(at("x.idx.building"))
		if gone := os.IsNotExist(err); gone != f.removed {
			t.Errorf("%s: it is gone: %v", what, gone)
		}
		_ = os.Remove(at("x.idx.building"))
	}
	if _, err := os.Lstat(else_ + ".new"); !os.IsNotExist(err) {
		t.Error("a file was made where a link led")
	}
	if err := build(); err != nil {
		t.Error(err)
	}
}
