package secretenv

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type mapEnv map[string]string

func (m mapEnv) Lookup(n string) (string, bool) { v, ok := m[n]; return v, ok }
func (m mapEnv) Unset(n string)                 { delete(m, n) }

func writeSecret(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadFromFileTrimsAndLeavesEnvAlone(t *testing.T) {
	p := writeSecret(t, "  c0ffee\n", 0o400)
	env := mapEnv{"K_FILE": p}
	b, src, err := Load(env, "K")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "c0ffee" || src != File {
		t.Fatalf("got %q from %q, want c0ffee from file", b, src)
	}
	if _, ok := env["K_FILE"]; !ok {
		t.Error("the _FILE variable names a path, not a secret; it should stay")
	}
}

func TestLoadFromEnvUnsetsTheVariable(t *testing.T) {
	env := mapEnv{"K": " beef \n"}
	b, src, err := Load(env, "K")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "beef" || src != Var {
		t.Fatalf("got %q from %q, want beef from env", b, src)
	}
	if _, ok := env["K"]; ok {
		t.Error("the secret is still in the environment after it was read")
	}
}

func TestLoadUnset(t *testing.T) {
	b, src, err := Load(mapEnv{"K": ""}, "K")
	if err != nil || b != nil || src != Unset {
		t.Fatalf("got %q, %q, %v; want nil, unset, nil", b, src, err)
	}
}

func TestLoadRefusesBoth(t *testing.T) {
	p := writeSecret(t, "a", 0o600)
	_, _, err := Load(mapEnv{"K": "b", "K_FILE": p}, "K")
	if !errors.Is(err, ErrBoth) {
		t.Fatalf("err = %v, want ErrBoth", err)
	}
}

func TestReadFileRefusesGroupOrWorldAccess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no mode bits")
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o444, 0o620, 0o602} {
		p := writeSecret(t, "a", mode)
		if _, err := ReadFile(p); !errors.Is(err, ErrPermissions) {
			t.Errorf("mode %04o: err = %v, want ErrPermissions", mode, err)
		}
		// And through Load, which is how the daemon reaches it.
		if _, _, err := Load(mapEnv{"K_FILE": p}, "K"); !errors.Is(err, ErrPermissions) {
			t.Errorf("Load, mode %04o: err = %v, want ErrPermissions", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o400, 0o600} {
		if _, err := ReadFile(writeSecret(t, "a", mode)); err != nil {
			t.Errorf("mode %04o refused: %v", mode, err)
		}
	}
}

// Kubernetes mounts a secret as a symlink into a ..data directory. The link
// itself is 0777; the mode that matters is the file's.
func TestReadFileFollowsSymlinkAndChecksTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	target := writeSecret(t, "k", 0o400)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadFile(link); err != nil || string(b) != "k" {
		t.Fatalf("got %q, %v", b, err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(link); !errors.Is(err, ErrPermissions) {
		t.Fatalf("err = %v, want ErrPermissions on the target's mode", err)
	}
}

func TestReadFileRefusesDirectoryAndOversize(t *testing.T) {
	if _, err := ReadFile(t.TempDir()); err == nil {
		t.Error("a directory was read as a secret")
	}
	big := make([]byte, MaxFileBytes+1)
	if _, err := ReadFile(writeSecret(t, string(big), 0o600)); err == nil {
		t.Error("an oversized file was read as a secret")
	}
	if _, err := ReadFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing file read without error")
	}
}

func TestReadFileLargerThanFirstBuffer(t *testing.T) {
	// Exercises readAll's growth path: Stat says one size, the read finds it.
	body := make([]byte, 4000)
	for i := range body {
		body[i] = 'a' + byte(i%26)
	}
	b, err := ReadFile(writeSecret(t, string(body), 0o600))
	if err != nil || string(b) != string(body) {
		t.Fatalf("len %d err %v", len(b), err)
	}
}

func TestClear(t *testing.T) {
	b := []byte("secret")
	Clear(b)
	for _, c := range b {
		if c != 0 {
			t.Fatalf("not cleared: %q", b)
		}
	}
}
