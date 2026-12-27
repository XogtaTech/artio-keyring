package shardidx

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func builtAt(t *testing.T, path string, n int) {
	t.Helper()
	w, err := Create(path, [16]byte{1}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if err := w.AddKeyed(KeyedRecord{Subject: fmt.Sprintf("k:%d", i), KeyID: keyIDFor(i), Version: 1, CT: bytes.Repeat([]byte{0xAB}, 60)}); err != nil {
			t.Fatal(err)
		}
		if err := w.Add(Entry{Subject: fmt.Sprintf("i:%d", i), Canonical: "k:0"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func beside(t *testing.T, dir string) (names []string) {
	t.Helper()
	all, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		names = append(names, e.Name())
	}
	return names
}

// zeroed is what each file had, by its path, just before it lost its name: true for nothing but zeros.
func zeroed(t *testing.T) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	Overwritten = func(path string, f *os.File) {
		raw, err := io.ReadAll(io.NewSectionReader(f, 0, 1<<40))
		seen[path] = err == nil && len(raw) > 0 && len(bytes.Trim(raw, "\x00")) == 0
	}
	t.Cleanup(func() { Overwritten = nil })
	return seen
}

// Whoever looks at the blocks of a file that was removed finds zeros.
func TestAFileIsOverwrittenBeforeItGoes(t *testing.T) {
	dir := t.TempDir()
	path, zeros := filepath.Join(dir, "x.idx"), zeroed(t)
	builtAt(t, path, 9000) // more than one piece
	if got := beside(t, dir); len(got) != 1 {
		t.Errorf("a build leaves %v", got)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := Remove(path); !errors.Is(err, ErrInUse) {
		t.Errorf("removing one that is open: %v", err)
	}
	if e, ok := r.LookupKeyed("k:7"); ok != KeyedLive || e.Version != 1 {
		t.Error("the file that is in use was touched")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if !zeros[path] {
		t.Error("it was removed as it was")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("it is still there: %v", err)
	}
	if err := Remove(path); err != nil {
		t.Errorf("one that is not there: %v", err)
	}
}

// What a build makes on the way goes the same way, whether it ends or not.
func TestABuildThatStopsLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(filepath.Join(dir, "x.idx"), [16]byte{1}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		if err := w.AddKeyed(KeyedRecord{Subject: fmt.Sprintf("k:%d", i), KeyID: keyIDFor(i), Version: 1, CT: bytes.Repeat([]byte{0xAB}, 60)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range w.spool {
		if w.spool[i].f != nil {
			if err := w.spool[i].w.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	made, zeros := beside(t, dir), zeroed(t)
	w.Discard()
	if got := beside(t, dir); len(got) != 0 {
		t.Errorf("it leaves %v", got)
	}
	for _, name := range made {
		if fi := filepath.Join(dir, name); !zeros[fi] && !strings.Contains(name, "-blob-") { // which is empty here
			t.Errorf("%s was removed as it was", name)
		}
	}
}

// A daemon whose kernel cannot say that it has the file open finds nobody in it, and asks the
// database. It must not find somebody else, or fall over.
func TestAFileThatIsOverwrittenBeneathAReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.idx")
	builtAt(t, path, 600)
	r, err := OpenRW(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	fi, _ := os.Stat(path)
	if err := os.WriteFile(path+".zeros", make([]byte, fi.Size()), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(make([]byte, fi.Size()), 0); err != nil {
		t.Fatal(err)
	}
	for i := range 600 {
		if _, st := r.LookupKeyed(fmt.Sprintf("k:%d", i)); st == KeyedLive {
			t.Fatalf("k:%d is still answered", i)
		}
		if e, ok := r.Lookup(fmt.Sprintf("i:%d", i)); ok {
			t.Fatalf("i:%d is answered with %+v", i, e)
		}
		if _, err := r.Erase(fmt.Sprintf("k:%d", i)); err != nil {
			t.Fatal(err)
		}
	}
}
