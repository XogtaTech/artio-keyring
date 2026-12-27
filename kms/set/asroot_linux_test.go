package set

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

// These need root, and run where the tests are root's: docker run ... go test ./set -run AsRoot.

const service = 1000

// TestReadAsTheService is the service, in a process of its own (readAsService).
func TestReadAsTheService(t *testing.T) {
	base := os.Getenv("SET_BASE")
	if base == "" {
		t.Skip("called by the others")
	}
	a, err := LoadActive(base)
	if err != nil {
		t.Fatal(err)
	}
	names, err := a.Current.Names()
	if err != nil || len(names) != 3 {
		t.Fatalf("%v keys, %v", names, err)
	}
	if _, err := a.Current.digest(); err != nil {
		t.Fatal(err)
	}
	id := filepath.Join(a.Current.Dir, identityDir)
	s, err := readSettings(id)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.Secret("X"); err != nil || v != "the login" {
		t.Fatalf("the login: %q, %v", v, err)
	}
	for _, f := range []string{filepath.Join(base, "x"), filepath.Join(a.Current.Dir, "x"), filepath.Join(id, "x")} {
		if err := os.WriteFile(f, nil, 0o600); err == nil {
			t.Errorf("the service can write %s", f)
		}
	}
}

func readAsService(t *testing.T, base string) error {
	t.Helper()
	c := exec.Command("/proc/self/exe", "-test.run", "^TestReadAsTheService$")
	c.Env = append(os.Environ(), "SET_BASE="+base)
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: service, Gid: service}}
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

func rootWorld(t *testing.T) *world {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("only for root")
	}
	w := newWorld(t)
	for d := w.dir; d != "/tmp" && d != "/"; d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// Root's commands in a directory of root's, which the service reads by its group: it can use every set
// that they leave, whoever its login belongs to, and change nothing.
func TestAsRootForAService(t *testing.T) {
	const operator = 501
	for name, c := range map[string]struct{ from, gid, uid int }{
		"a login of root's": {0, 0, 0}, "a login of the service's own": {service, service, service},
		"one of the operator's, who is in the service's group": {operator, service, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SUDO_UID", fmt.Sprint(operator))
			uid := c.uid
			w := rootWorld(t)
			if err := errors.Join(os.Chown(w.base, 0, service), os.Chmod(w.base, 0o750)); err != nil {
				t.Fatal(err)
			}
			a, b := w.approver("a"), w.approver("b")
			for _, at := range []*approver{a, b} {
				withLogin(t, at.target.Identity)
				if err := os.Chown(filepath.Join(at.target.Identity, "login"), c.from, c.gid); err != nil {
					t.Fatal(err)
				}
			}
			use := func(what string, dir string, err error) {
				t.Helper()
				if err == nil {
					err = Activate(w.base, dir)
				}
				if err == nil {
					err = readAsService(t, w.base)
				}
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				fi, err := os.Stat(filepath.Join(Current(w.base), identityDir, "login"))
				if err != nil {
					t.Fatal(err)
				}
				if who := ownerOf(fi); who.uid != uid || who.gid != service && uid == 0 || uid != 0 && fi.Mode().Perm() != 0o400 {
					t.Errorf("%s: the login is %+v, %v", what, who, fi.Mode())
				}
			}
			dir, err := Init(ctx, log, w.base, vaultID, plain(), a.target)
			use("init", dir, err)
			dir, err = PrepareRewrap(ctx, log, w.base, a.target.Custodian, "")
			use("rewrap", dir, err)
			dir, err = PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target)))
			use("switch", dir, err)
			dir, err = PrepareIdentity(ctx, log, w.base, b.target.Identity, false)
			use("identity", dir, err)
			if err := Tidy(ctx, log, w.base, nil); err != nil {
				t.Error(err)
			}
			if err := vet(w.base); err != nil {
				t.Errorf("root would not go on from what it left: %v", err)
			}
		})
	}
}

func withLogin(t *testing.T, id string) {
	t.Helper()
	setting(t, id, "X_FILE=@login")
	if err := os.WriteFile(filepath.Join(id, "login"), []byte("the login"), 0o400); err != nil {
		t.Fatal(err)
	}
}

// give is chown -R uid:service, and chmod -R u=rX,g=rX,o= when the group is to read it.
func give(dir string, uid int, group bool) error {
	return filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err = errors.Join(err, os.Lchown(p, uid, service)); err != nil || !group || e.Type()&fs.ModeSymlink != 0 {
			return err
		}
		if e.IsDir() {
			return os.Chmod(p, 0o550)
		}
		return os.Chmod(p, 0o440)
	})
}

// A directory that was the service's, and that is given to root as the README says, login and all.
func TestAsRootInOneThatWasTheServices(t *testing.T) {
	w := rootWorld(t)
	a := w.approver("a")
	withLogin(t, a.target.Identity)
	w.must(Init(ctx, log, w.base, vaultID, plain(), a.target))
	if err := errors.Join(give(w.base, service, false), give(w.base, 0, true)); err != nil {
		t.Fatal(err)
	}
	if err := vet(w.base); err != nil {
		t.Fatal(err)
	}
	if err := readAsService(t, w.base); err != nil {
		t.Fatal(err)
	}
	w.must(PrepareRewrap(ctx, log, w.base, a.target.Custodian, ""))
	if err := readAsService(t, w.base); err != nil {
		t.Error(err)
	}
}

// In a directory of the service's root does nothing, however fast that account exchanges what is there.
func TestAsRootInADirectoryOfTheServices(t *testing.T) {
	w := rootWorld(t)
	a := w.approver("a")
	w.must(Init(ctx, log, w.base, vaultID, plain(), a.target))
	secret := filepath.Join(w.dir, "secret")
	if err := errors.Join(os.Mkdir(secret, 0o700), os.WriteFile(filepath.Join(secret, "root's"), []byte("a secret of root's"), 0o600)); err != nil {
		t.Fatal(err)
	}
	own := filepath.WalkDir(w.base, func(p string, _ fs.DirEntry, err error) error {
		return errors.Join(err, os.Lchown(p, service, service))
	})
	if own != nil {
		t.Fatal(own)
	}
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		id := filepath.Join(Current(w.base), identityDir)
		for !stop.Load() {
			_ = os.Rename(id, id+".was")
			_ = os.Symlink(secret, id)
			_ = os.Remove(id)
			_ = os.Rename(id+".was", id)
		}
	}()
	for i := range 200 {
		if d, err := PrepareRewrap(ctx, log, w.base, a.target.Custodian, ""); err == nil || !strings.Contains(err.Error(), "root does not work in a key directory") {
			t.Fatalf("round %d: %s, %v", i, d, err)
		}
	}
	stop.Store(true)
	<-done
	for _, p := range []string{secret, filepath.Join(secret, "root's")} {
		if fi, err := os.Stat(p); err != nil || ownerOf(fi).uid != 0 {
			t.Errorf("%s was given away (%v)", p, err)
		}
	}
	_ = filepath.WalkDir(w.base, func(p string, e fs.DirEntry, _ error) error {
		if raw, _ := os.ReadFile(p); strings.Contains(string(raw), "a secret of root's") {
			t.Errorf("a secret of root's is in %s", p)
		}
		return nil
	})
}
