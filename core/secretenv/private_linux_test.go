package secretenv

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A file of root's that this process may read by its group is a secret, where nobody else can change
// what is there. This runs as root, whose own group stands for the service's.
func TestASecretOfRoots(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only for root")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "s")
	if err := os.WriteFile(file, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	gid := os.Getegid()
	for name, c := range map[string]struct {
		mode, dir os.FileMode
		uid, gid  int
		dirUID    int
		ok        bool
	}{
		"root's, for the group":                 {0o440, 0o750, 0, gid, 0, true},
		"its owner's alone":                     {0o400, 0o750, 1000, 1000, 1000, true},
		"which the group can write":             {0o460, 0o750, 0, gid, 0, false},
		"which everybody can read":              {0o444, 0o750, 0, gid, 0, false},
		"for another group":                     {0o440, 0o750, 0, gid + 7, 0, false},
		"somebody else's, for the group":        {0o440, 0o750, 1000, gid, 0, false},
		"in a directory of the service's":       {0o440, 0o750, 0, gid, 1000, false},
		"in a directory that the group changes": {0o440, 0o770, 0, gid, 0, false},
	} {
		if err := errors.Join(os.Chown(file, c.uid, c.gid), os.Chmod(file, c.mode), os.Chown(dir, c.dirUID, 0), os.Chmod(dir, c.dir)); err != nil {
			t.Fatal(err)
		}
		b, err := ReadFile(file)
		if c.ok != (err == nil) || c.ok && string(b) != "secret" || !c.ok && !errors.Is(err, ErrPermissions) {
			t.Errorf("%s: %q, %v", name, b, err)
		}
	}
}
