package shardidx

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// Whoever looks at the blocks of a file that was removed finds zeros. A second name shows them.
func TestAFileIsOverwrittenBeforeItGoes(t *testing.T) {
	dir := t.TempDir()
	path, blocks := filepath.Join(dir, "x.idx"), filepath.Join(dir, "blocks")
	builtAt(t, path, 9000) // more than one piece
	if got := beside(t, dir); len(got) != 1 {
		t.Errorf("a build leaves %v", got)
	}
	if err := os.Link(path, blocks); err != nil {
		t.Fatal(err)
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
	before, _ := os.ReadFile(blocks)
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(blocks)
	if err != nil || len(after) != len(before) || !bytes.Contains(before, bytes.Repeat([]byte{0xAB}, 60)) || len(bytes.Trim(after, "\x00")) != 0 {
		t.Errorf("%d bytes were there, and of %d are left that are not zero: %d (%v)", len(before), len(after), len(bytes.Trim(after, "\x00")), err)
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
	var kept []string
	for i, name := range beside(t, dir) {
		kept = append(kept, filepath.Join(t.TempDir(), fmt.Sprint(i)))
		if err := os.Link(filepath.Join(dir, name), kept[i]); err != nil {
			t.Fatal(err)
		}
	}
	w.Discard()
	if got := beside(t, dir); len(got) != 0 {
		t.Errorf("it leaves %v", got)
	}
	for _, f := range kept {
		if raw, err := os.ReadFile(f); err != nil || len(bytes.Trim(raw, "\x00")) != 0 {
			t.Errorf("a temporary file was removed as it was (%v)", err)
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
