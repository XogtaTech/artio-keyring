package secretenv

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestLoadStrictRefusesTheVariableAndNamesIt(t *testing.T) {
	env := mapEnv{"K": "beef"}
	b, _, err := LoadStrict(env, "K", true)
	if !errors.Is(err, ErrEnvRefused) || b != nil {
		t.Fatalf("got %q, %v; want ErrEnvRefused", b, err)
	}
	if !strings.Contains(err.Error(), "K is set") || !strings.Contains(err.Error(), "K_FILE") {
		t.Errorf("error should name K and ask for K_FILE: %v", err)
	}
	if strings.Contains(err.Error(), "beef") {
		t.Error("the refusal echoed the secret")
	}
	if _, ok := env["K"]; ok {
		t.Error("a refused secret was left in the environment")
	}
}

func TestLoadStrictRefusesBoth(t *testing.T) {
	p := writeSecret(t, "a", 0o600)
	_, _, err := LoadStrict(mapEnv{"K": "b", "K_FILE": p}, "K", true)
	if !errors.Is(err, ErrBoth) {
		t.Fatalf("err = %v, want ErrBoth", err)
	}
}

func TestLoadStrictReadsTheFile(t *testing.T) {
	p := writeSecret(t, "c0ffee\n", 0o400)
	b, src, err := LoadStrict(mapEnv{"K_FILE": p}, "K", true)
	if err != nil || string(b) != "c0ffee" || src != File {
		t.Fatalf("got %q from %q, %v", b, src, err)
	}
	if b, src, err := LoadStrict(mapEnv{}, "K", true); err != nil || b != nil || src != Unset {
		t.Fatalf("unset under strict: %q, %q, %v", b, src, err)
	}
}

func TestLoadLenientStillAcceptsTheVariable(t *testing.T) {
	env := mapEnv{"K": "beef"}
	b, src, err := LoadStrict(env, "K", false)
	if err != nil || string(b) != "beef" || src != Var {
		t.Fatalf("got %q from %q, %v", b, src, err)
	}
	if _, ok := env["K"]; ok {
		t.Error("the secret is still in the environment after it was read")
	}
}

func TestRequireFiles(t *testing.T) {
	for _, c := range []struct {
		env  mapEnv
		flag bool
		want bool
		err  bool
	}{
		{mapEnv{}, false, false, false},
		{mapEnv{}, true, true, false},
		{mapEnv{RequireFilesEnv: "1"}, false, true, false},
		{mapEnv{RequireFilesEnv: "true"}, false, true, false},
		{mapEnv{RequireFilesEnv: "yes"}, false, true, false},
		{mapEnv{RequireFilesEnv: "0"}, false, false, false},
		{mapEnv{RequireFilesEnv: "0"}, true, true, false},
		{mapEnv{RequireFilesEnv: ""}, false, false, false},
		{mapEnv{RequireFilesEnv: "maybe"}, false, false, true},
	} {
		got, err := RequireFiles(c.env, c.flag)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("RequireFiles(%v, %v) = %v, %v", c.env, c.flag, got, err)
		}
	}
}

func TestWarningsOncePerName(t *testing.T) {
	var w Warnings
	if !w.First("A") || w.First("A") || !w.First("B") || w.First("B") {
		t.Fatal("each name should be first exactly once")
	}
	msg := EnvWarning("A")
	if !strings.Contains(msg, "A_FILE") || !strings.Contains(msg, AllowEnvEnv) ||
		!strings.Contains(msg, "-"+AllowEnvFlag) {
		t.Errorf("warning should recommend A_FILE and name the opt-in: %s", msg)
	}
}

func TestStrictIsTheDefault(t *testing.T) {
	for _, c := range []struct {
		name           string
		env            mapEnv
		require, allow bool
		want, err      bool
	}{
		{"nothing set", mapEnv{}, false, false, true, false},
		{"allow flag", mapEnv{}, false, true, false, false},
		{"allow env", mapEnv{AllowEnvEnv: "1"}, false, false, false, false},
		{"allow env yes", mapEnv{AllowEnvEnv: "yes"}, false, false, false, false},
		{"allow env 0", mapEnv{AllowEnvEnv: "0"}, false, false, true, false},
		{"require flag alone", mapEnv{}, true, false, true, false},
		{"require env 0 is not an opt-out", mapEnv{RequireFilesEnv: "0"}, false, false, true, false},
		{"require flag beats allow flag", mapEnv{}, true, true, true, false},
		{"require env beats allow env", mapEnv{RequireFilesEnv: "1", AllowEnvEnv: "1"}, false, false, true, false},
		{"require env beats allow flag", mapEnv{RequireFilesEnv: "on"}, false, true, true, false},
		{"bad allow value", mapEnv{AllowEnvEnv: "maybe"}, false, false, false, true},
		{"bad require value", mapEnv{RequireFilesEnv: "maybe"}, false, true, false, true},
	} {
		got, err := Strict(c.env, c.require, c.allow)
		if (err != nil) != c.err || (err == nil && got != c.want) {
			t.Errorf("%s: Strict = %v, %v; want %v (error %v)", c.name, got, err, c.want, c.err)
		}
		if c.err && err != nil && !strings.Contains(err.Error(), "ARTIO_") {
			t.Errorf("%s: the error should name the variable: %v", c.name, err)
		}
	}
}

func TestDefaultRefusalNamesFileAndOptIn(t *testing.T) {
	strict, err := Strict(mapEnv{}, false, false)
	if err != nil || !strict {
		t.Fatalf("Strict = %v, %v; want strict by default", strict, err)
	}
	env := mapEnv{"K": "beef"}
	_, _, err = LoadStrict(env, "K", strict)
	if !errors.Is(err, ErrEnvRefused) {
		t.Fatalf("err = %v, want ErrEnvRefused", err)
	}
	for _, want := range []string{"K is set", "K_FILE", "-" + AllowEnvFlag, AllowEnvEnv + "=1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal should say %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "beef") {
		t.Errorf("the refusal echoed the secret: %v", err)
	}
	if _, ok := env["K"]; ok {
		t.Error("a refused secret was left in the environment")
	}
}

func TestDefaultReadsTheFile(t *testing.T) {
	env := mapEnv{"K_FILE": writeSecret(t, "beef\n", 0o400)}
	b, src, err := LoadStrict(env, "K", true)
	if err != nil || string(b) != "beef" || src != File {
		t.Fatalf("got %q from %q, %v", b, src, err)
	}
}

func TestOptInAcceptsTheVariable(t *testing.T) {
	strict, err := Strict(mapEnv{AllowEnvEnv: "1"}, false, false)
	if err != nil || strict {
		t.Fatalf("Strict = %v, %v; want the opt-in honoured", strict, err)
	}
	env := mapEnv{"K": "beef"}
	b, src, err := LoadStrict(env, "K", strict)
	if err != nil || string(b) != "beef" || src != Var {
		t.Fatalf("got %q from %q, %v", b, src, err)
	}
}
