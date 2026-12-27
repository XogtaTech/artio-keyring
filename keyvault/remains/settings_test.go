package remains

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The file with the settings is a new one each time, and nothing is written where a link leads.
func TestTheSettingsAreANewFile(t *testing.T) {
	dir := t.TempDir()
	file, elsewhere := filepath.Join(dir, "postgresql.conf"), filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(elsewhere, []byte("as it was"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, put := range map[string]func() error{
		"nothing":           func() error { return nil },
		"a file":            func() error { return os.WriteFile(file, []byte("wal_keep_size = 7"), 0o644) },
		"a link":            func() error { return os.Symlink(elsewhere, file) },
		"a link to nothing": func() error { return os.Symlink(elsewhere+".new", file) },
		"a second name":     func() error { return os.Link(elsewhere, file) },
	} {
		if err := put(); err != nil {
			t.Fatal(err)
		}
		if err := (settings{file: file}).write(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		fi, err := os.Lstat(file)
		raw, _ := os.ReadFile(file)
		if err != nil || fi.Mode() != 0o600 || !strings.Contains(string(raw), "wal_keep_size = 0\nwal_recycle = off\n") {
			t.Errorf("%s: the settings are %q, %v (%v)", name, raw, fi, err)
		}
		if raw, err := os.ReadFile(elsewhere); err != nil || string(raw) != "as it was" {
			t.Errorf("%s: elsewhere is %q (%v)", name, raw, err)
		}
		if left, _ := os.ReadDir(dir); len(left) != 1 {
			t.Errorf("%s: %d files are left", name, len(left))
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(elsewhere + ".new"); !os.IsNotExist(err) {
		t.Error("a file was made where a link leads")
	}
}
