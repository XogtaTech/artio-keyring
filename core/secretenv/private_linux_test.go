package secretenv

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

const service = 1000

// TestReadAsTheService is the service, in a process of its own.
func TestReadAsTheService(t *testing.T) {
	file := os.Getenv("SECRET_OF_THE_TEST")
	if file == "" {
		t.Skip("called by the other")
	}
	b, err := ReadFile(file)
	if err != nil || string(b) != "secret" {
		t.Fatalf("%q, %v", b, err)
	}
}

func readAsService(file string) error {
	c := exec.Command("/proc/self/exe", "-test.run", "^TestReadAsTheService$")
	c.Env = append(os.Environ(), "SECRET_OF_THE_TEST="+file)
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: service, Gid: service, Groups: []uint32{service + 7}}}
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// A file of root's that the service may read by its group is a secret, for the service and for root's own
// commands, where nobody else can change what is there.
func TestASecretOfRoots(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only for root")
	}
	dir := t.TempDir()
	for d := dir; d != "/tmp" && d != "/"; d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "s")
	if err := os.WriteFile(file, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		mode, dir    os.FileMode
		uid, gid     int
		dirUID       int
		root, theirs bool // whether each may take it
	}{
		"root's, for the group":                 {0o440, 0o750, 0, service, 0, true, true},
		"its owner's alone":                     {0o400, 0o750, service, service, service, true, true},
		"which the group can write":             {0o460, 0o750, 0, service, 0, false, false},
		"which everybody can read":              {0o444, 0o750, 0, service, 0, false, false},
		"for another of its groups":             {0o440, 0o755, 0, service + 7, 0, true, false},
		"somebody else's, for the group":        {0o440, 0o750, service + 7, service, 0, false, false},
		"in a directory of the service's":       {0o440, 0o750, 0, service, service, false, false},
		"in a directory that the group changes": {0o440, 0o770, 0, service, 0, false, false},
	} {
		if err := errors.Join(os.Chown(file, c.uid, c.gid), os.Chmod(file, c.mode), os.Chown(dir, c.dirUID, service), os.Chmod(dir, c.dir)); err != nil {
			t.Fatal(err)
		}
		b, err := ReadFile(file)
		if c.root != (err == nil) || c.root && string(b) != "secret" || !c.root && !errors.Is(err, ErrPermissions) {
			t.Errorf("%s: root reads %q, %v", name, b, err)
		}
		if err := readAsService(file); c.theirs != (err == nil) {
			t.Errorf("%s: the service: %v", name, err)
		}
	}
}
