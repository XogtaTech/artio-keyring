package kms

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The same rule as core/secretenv's, which has the test with an account of the service's.
func TestALoginOfRoots(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only for root")
	}
	const service = 1000
	dir := t.TempDir()
	file := filepath.Join(dir, "login")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		mode, dir   os.FileMode
		uid, dirUID int
		ok          bool
	}{
		"root's, for the service":        {0o440, 0o750, 0, 0, true},
		"the service's own":              {0o400, 0o750, service, service, true},
		"which everybody can read":       {0o444, 0o750, 0, 0, false},
		"which the service can write":    {0o460, 0o750, 0, 0, false},
		"somebody else's, for the group": {0o440, 0o750, service, 0, false},
		"in the service's directory":     {0o440, 0o750, 0, service, false},
	} {
		if err := errors.Join(os.Chown(file, c.uid, service), os.Chmod(file, c.mode), os.Chown(dir, c.dirUID, service), os.Chmod(dir, c.dir)); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if Private(file, fi) != c.ok {
			t.Errorf("%s: want %v", name, c.ok)
		}
	}
}
