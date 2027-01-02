package pgstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/shardidx"
	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// zeroed is what each file had just before it lost its name: true for nothing but zeros.
func zeroed(t *testing.T) func(path string) bool {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]bool{}
	shardidx.Overwritten = func(path string, f *os.File) {
		raw, err := io.ReadAll(io.NewSectionReader(f, 0, 1<<40))
		mu.Lock()
		defer mu.Unlock()
		seen[path] = err == nil && len(raw) > 0 && len(bytes.Trim(raw, "\x00")) == 0
	}
	t.Cleanup(func() { shardidx.Overwritten = nil })
	return func(path string) bool {
		mu.Lock()
		defer mu.Unlock()
		return seen[path]
	}
}

func sweep(t *testing.T, path string, erased []string, marks []int64) error {
	t.Helper()
	release, err := takeIndexDir(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	return sweepIndex(context.Background(), path, erased, marks)
}

func has(t *testing.T, file string, ct []byte) bool {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Contains(raw, ct)
}

// A build leaves nothing of the file before it, once no daemon serves from that. Until then it is
// there under another name, whole, and only the records of the erased go.
func TestTheIndexFileBeforeIsOverwritten(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(300)
	daemon, path := builtStore(t, s, subs, "orders")
	zeros := zeroed(t)
	gone, _ := rowCT(t, s, subs[5])
	stays, _ := rowCT(t, s, subs[6])

	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	if n := OldIndexFiles(path); n != 1 {
		t.Fatalf("%d files from before, want the one that the daemon has open", n)
	}
	olds, _, _ := besideIndex(path)
	first := olds[0]
	for _, id := range subs {
		if _, _, ok, _ := daemon.index.ResolveKey(id); !ok {
			t.Fatalf("the daemon lost %s", id)
		}
	}
	// Erased by another daemon: this one has not heard of it, and nobody waits until it ends.
	if _, err := s.Shred(ctx, subs[5], "DSR"); err != nil {
		t.Fatal(err)
	}
	if !has(t, first, gone) {
		t.Fatal("the key was not in the file from before: this shows nothing")
	}
	if err := sweep(t, path, subs[5:6], remains.Marks(gone)); err != nil {
		t.Fatal(err)
	}
	if has(t, first, gone) || !has(t, first, stays) || OldIndexFiles(path) != 1 {
		t.Error("in the file from before the erased key has to be gone, and the others stay")
	}

	// It ends, and the next one that starts sees to the file.
	if err := daemon.index.mapped.Load().Close(); err != nil {
		t.Fatal(err)
	}
	next := reload(t, s, path)
	keep, stop := context.WithCancel(ctx)
	defer stop()
	go next.KeepIndexClean(keep, slog.New(slog.DiscardHandler))
	for until := time.Now().Add(10 * time.Second); OldIndexFiles(path) > 0 && time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
	}
	stop()
	if OldIndexFiles(path) != 0 || !zeros(first) {
		t.Error("the file from before was not overwritten")
	}
	for _, id := range subs[6:] {
		if _, _, ok, _ := next.index.ResolveKey(id); !ok {
			t.Fatalf("the new file lacks %s", id)
		}
	}
}

// A build can be killed anywhere. What is left is seen to, and the file in use stays as it is.
func TestABuildThatWasKilled(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(50)
	daemon, path := builtStore(t, s, subs, "orders")
	if err := daemon.index.mapped.Load().Close(); err != nil {
		t.Fatal(err)
	}
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Between the two names.
	if err := os.Link(path, path+".old-1766900000000000001"); err != nil {
		t.Fatal(err)
	}
	zeros := zeroed(t)
	var made []string
	for _, name := range []string{path + ".building", path + ".old-1766900000000000002", filepath.Join(filepath.Dir(path), ".shardidx-keyed-7"), filepath.Join(filepath.Dir(path), ".shardidx-blob-7")} {
		if err := os.WriteFile(name, whole, 0o600); err != nil {
			t.Fatal(err)
		}
		made = append(made, name)
	}
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	for _, name := range made {
		if !zeros(name) {
			t.Errorf("%s was removed as it was", name)
		}
	}
	left, _ := os.ReadDir(filepath.Dir(path))
	if len(left) != 2 { // the file and its name
		t.Errorf("there are %d files, want 2: %v", len(left), left)
	}
	next := reload(t, s, path)
	for _, id := range subs {
		if _, _, ok, _ := next.index.ResolveKey(id); !ok {
			t.Fatalf("the file in use lacks %s", id)
		}
	}
	// Killed there, and nobody builds again: the same name twice is not a file from before.
	if err := os.Link(path, path+".old-1766900000000000003"); err != nil {
		t.Fatal(err)
	}
	if err := sweep(t, path, nil, nil); err != nil || OldIndexFiles(path) != 0 || zeros(path) {
		t.Errorf("a second name of the file in use: %v, %d left", err, OldIndexFiles(path))
	}
}

// What cannot be cleaned is not clean.
func TestAnIndexFileThatCannotBeCleaned(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("nothing is closed to root")
	}
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(20)
	daemon, path := builtStore(t, s, subs, "orders")
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	olds, _, _ := besideIndex(path)
	c, err := s.namedConn(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()
	if err := s.cleanIndexFile(ctx, c, path); err != nil {
		t.Fatalf("with a daemon on the file from before: %v", err)
	}
	for _, f := range []string{olds[0], path, filepath.Join(filepath.Dir(path), ".shardidx-keyed-7")} {
		if _, err := os.Stat(f); err != nil {
			if err := os.WriteFile(f, []byte("a part"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(f, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := s.cleanIndexFile(ctx, c, path); err == nil {
			t.Errorf("%s cannot be written, and counts as clean", f)
		} else if f != path && !strings.Contains(err.Error(), "It belongs to ") {
			t.Errorf("%s: it does not say who can see to it: %v", f, err)
		}
		if err := os.Chmod(f, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Nor while somebody on this host builds one, which the database of a standby does not know.
	release, err := takeIndexDir(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.cleanIndexFile(ctx, c, path); !errors.Is(err, errIndexBusy) {
		t.Errorf("while a file is being built: %v", err)
	}
	short, done := context.WithTimeout(ctx, 300*time.Millisecond)
	defer done()
	if _, err := s.BuildIndex(short, path); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("two builds at once: %v", err)
	}
	release()
	if err := s.cleanIndexFile(ctx, c, path); err != nil {
		t.Error(err)
	}

	// And to be rid of all of it.
	if _, err := DeleteIndex(ctx, path, ""); !errors.Is(err, shardidx.ErrInUse) {
		t.Errorf("deleting the file of a daemon that is up: %v", err)
	}
	if err := daemon.index.mapped.Load().Close(); err != nil {
		t.Fatal(err)
	}
	zeros := zeroed(t)
	name, err := DeleteIndex(ctx, path, "")
	left, _ := os.ReadDir(filepath.Dir(path))
	if err != nil || name != indexName(path) || len(left) != 1 || !strings.HasSuffix(left[0].Name(), ".name") || !zeros(path) {
		t.Errorf("deleted: %q, %v; left are %v", name, err, left)
	}
}

// The directory belongs to the account that serves the file, and root may build. Nothing that is put
// there leads anywhere else.
func TestABuildFollowsNoLink(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "orders", subjectsN(20)); err != nil {
		t.Fatal(err)
	}
	theirs := filepath.Join(t.TempDir(), "theirs")
	for _, name := range []string{"resolve.idx.building", ".shardidx-blob-1", ".shardidx-keyed-1", "resolve.idx.old-1766900000000000001", "resolve.idx", "resolve.idx.name"} {
		for i, link := range []func(a, b string) error{os.Symlink, os.Link} {
			soft := i == 0
			if err := os.WriteFile(theirs, []byte("their own"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "resolve.idx")
			if err := link(theirs, filepath.Join(filepath.Dir(path), name)); err != nil {
				t.Fatal(err)
			}
			_, err := s.BuildIndex(ctx, path)
			raw, e := os.ReadFile(theirs)
			at, e2 := os.Lstat(theirs)
			if e != nil || e2 != nil || string(raw) != "their own" || at.Mode().Perm() != 0o600 {
				t.Errorf("%s: the file elsewhere has %q (%v), and the build ended with %v", name, raw, e, err)
			}
			if err == nil {
				if in, e := os.Lstat(path); e != nil || !in.Mode().IsRegular() {
					t.Errorf("%s: what is in use is %v (%v)", name, in, e)
				}
			}
			if name == "resolve.idx" && (err == nil || soft && !strings.Contains(err.Error(), "-index has to name the file itself")) {
				t.Errorf("%s: the name in use leads elsewhere, and the build says %v", name, err)
			}
		}
	}
}
