package pgstore

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/shardidx"
)

// -index can name a wrong file. The commands that replace or remove an index leave it as it is, byte for byte.
func TestAFileThatIsNoIndexStays(t *testing.T) {
	ctx := context.Background()
	s, pool := testStore(t)
	if _, err := s.Keys(ctx, "d", subjectsN(3)); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.BuildIndex(ctx, good); err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	earlier := bytes.Clone(index)
	earlier[7] = 1
	do(t, pool, `DELETE FROM clean_place WHERE kind = 'index'`)

	commands := map[string]func(path string) error{
		"-build-index":               func(p string) error { _, err := s.BuildIndex(ctx, p); return err },
		"-build-index -when-it-pays": func(p string) error { _, _, _, err := s.BuildIndexWhenItPays(ctx, p); return err },
		"-delete-index":              func(p string) error { _, err := DeleteIndex(ctx, p, ""); return err },
	}
	for name, run := range commands {
		for what, has := range map[string][]byte{
			"a text file":                          []byte("not an index\n"),
			"a key file":                           []byte(strings.Repeat("0f", 32) + "\n"),
			"an index cut off in its first bytes":  index[:5],
			"a file with an index after something": append([]byte("x"), index...),
		} {
			dir := t.TempDir()
			path := filepath.Join(dir, "wrong.file")
			if err := os.WriteFile(path, has, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := run(path); err == nil || !strings.Contains(err.Error(), path) {
				t.Errorf("%s with %s: %v", name, what, err)
			}
			if is, err := os.ReadFile(path); err != nil || !bytes.Equal(is, has) {
				t.Errorf("%s with %s: the file is not as it was, %v", name, what, err)
			}
			if all, _ := os.ReadDir(dir); len(all) != 1 {
				t.Errorf("%s with %s left %v beside it", name, what, all)
			}
		}
		var places int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM clean_place WHERE kind = 'index'`).Scan(&places); err != nil || places != 0 {
			t.Errorf("%s: the vault knows of %d index files, %v", name, places, err)
		}
		for what, has := range map[string][]byte{"an empty file": nil, "an earlier form": earlier, "an index cut off later": index[:40]} {
			path := filepath.Join(t.TempDir(), "resolve.idx")
			if err := os.WriteFile(path, has, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := run(path); err != nil {
				t.Errorf("%s with %s: %v", name, what, err)
			}
			if name == "-delete-index" {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Errorf("%s with %s: it is still there, %v", name, what, err)
				}
			} else if r, err := shardidx.Open(path); err != nil {
				t.Errorf("%s with %s: %v", name, what, err)
			} else {
				_ = r.Close()
			}
		}
		do(t, pool, `DELETE FROM clean_place WHERE kind = 'index'`)
	}
}

// What is beside the index file goes only when a build made it.
func TestAFileBesideTheIndexStays(t *testing.T) {
	ctx := context.Background()
	s, _ := testStore(t)
	if _, err := s.Keys(ctx, "d", subjectsN(3)); err != nil {
		t.Fatal(err)
	}
	const ours = ".old-1766900000000000001"
	commands := map[string]func(path string) error{
		"-build-index":  func(p string) error { _, err := s.BuildIndex(ctx, p); return err },
		"-delete-index": func(p string) error { _, err := DeleteIndex(ctx, p, ""); return err },
		"the start of a daemon": func(p string) error { // it goes on to serve, and says in its log what it could not do
			short, done := context.WithTimeout(ctx, 500*time.Millisecond)
			defer done()
			var said bytes.Buffer
			s.UseMappedIndex(p)
			s.KeepIndexClean(short, slog.New(slog.NewTextHandler(&said, nil)))
			if strings.Contains(said.String(), "stays as it is") {
				return errors.New(said.String())
			}
			return nil
		},
	}
	for name, run := range commands {
		for beside, refused := range map[string]bool{".old-20251201": false, ".old-backup": false, ".old-17669000000000000011": false, ".building": true, ours: true} {
			path := filepath.Join(t.TempDir(), "kek")
			has := []byte(strings.Repeat("0f", 32) + "\n")
			if err := os.WriteFile(path+beside, has, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := run(path); (err != nil) != refused || refused && !strings.Contains(err.Error(), path+beside) {
				t.Errorf("%s with %s beside it: %v", name, beside, err)
			}
			if is, err := os.ReadFile(path + beside); err != nil || !bytes.Equal(is, has) {
				t.Errorf("%s: %s is not as it was, %v", name, beside, err)
			}
		}
		// Nor is a file a part of a build because its name begins like one.
		for _, part := range []string{".shardidx-", ".shardidx-kek", ".shardidx-7", ".shardidx-keyed-", ".shardidx-blob-7.bak", ".shardidx-keyed-kek", ".shardidx-notes-7"} {
			path := filepath.Join(t.TempDir(), "resolve.idx")
			other := filepath.Join(filepath.Dir(path), part)
			has := []byte(strings.Repeat("0f", 32) + "\n")
			if err := os.WriteFile(other, has, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := run(path); err != nil {
				t.Errorf("%s with %s beside it: %v", name, part, err)
			}
			if is, err := os.ReadFile(other); err != nil || !bytes.Equal(is, has) {
				t.Errorf("%s: %s is not as it was, %v", name, part, err)
			}
		}
	}
}

// An earlier release that was cut off while it overwrote such a file has left zeros at its beginning, and keys after them.
func TestARemovalThatWasCutOffIsFinished(t *testing.T) {
	ctx := context.Background()
	half := append(make([]byte, 4096), strings.Repeat("key", 5000)...)
	for _, beside := range []string{".old-1766900000000000001", ".building"} {
		path := filepath.Join(t.TempDir(), "resolve.idx")
		if err := os.WriteFile(path+beside, half, 0o600); err != nil {
			t.Fatal(err)
		}
		zeros := zeroed(t)
		if _, err := DeleteIndex(ctx, path, ""); err != nil {
			t.Errorf("%s: %v", beside, err)
		}
		if _, err := os.Lstat(path + beside); !os.IsNotExist(err) || !zeros(path+beside) {
			t.Errorf("%s is still there, or was not overwritten: %v", beside, err)
		}
	}
	// By the name of the index file itself it can be anybody's.
	path := filepath.Join(t.TempDir(), "resolve.idx")
	if err := os.WriteFile(path, half, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DeleteIndex(ctx, path, ""); err == nil || !strings.Contains(err.Error(), "shred") {
		t.Errorf("a file that begins with zeros: %v", err)
	}
}
