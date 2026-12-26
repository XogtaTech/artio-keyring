package set

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// asIfRoot has everything here belong to root, but for what belongs says. The files are the test's own.
func asIfRoot(t *testing.T, belongs map[string]int) {
	t.Helper()
	was, isRoot := ownerOf, asRoot
	t.Cleanup(func() { ownerOf, asRoot = was, isRoot })
	asRoot = func() bool { return true }
	ownerOf = func(fi fs.FileInfo) owner { return owner{belongs[fi.Name()], 7} }
}

// Root gives its commands only where nobody else can change anything.
func TestRootWorksOnlyWhereNobodyElseCanChangeAnything(t *testing.T) {
	theirs := filepath.Join(t.TempDir(), "theirs")
	if err := os.MkdirAll(filepath.Join(theirs, "set-0123456789abcdef"), 0o700); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	swap := func(path string) func(*world) {
		return func(w *world) {
			at := filepath.Join(w.base, link, path)
			must(os.Rename(at, at+".was"))
			must(os.Symlink(theirs, at))
		}
	}
	for name, c := range map[string]struct {
		change  func(*world)
		belongs map[string]int
		says    string
	}{
		"nothing":                      {func(*world) {}, nil, ""},
		"a login of the service's own": {func(w *world) {}, map[string]int{"login": 1000}, ""},
		"the service's directory":      {func(*world) {}, map[string]int{"vault": 1000}, "belongs to the account 1000"},
		"a directory above it":         {func(*world) {}, map[string]int{"001": 1000}, "belongs to the account 1000"},
		"one that others can write":    {func(w *world) { must(os.Chmod(w.base, 0o770)) }, nil, "can be written by others"},
		"a set of the service's":       {func(*world) {}, map[string]int{"current": 1000}, "belongs to the account 1000"},
		"an identity of the service's": {func(*world) {}, map[string]int{"identity": 1000}, "belongs to the account 1000"},
		"settings of the service's":    {func(*world) {}, map[string]int{settingsFile: 1000}, "belongs to the account 1000"},
		"a record of the service's":    {func(*world) {}, map[string]int{metaFile: 1000}, "belongs to the account 1000"},
		"a link for the current set":   {swap("current"), nil, "is a link"},
		"a link for an identity":       {swap("current/identity"), nil, "is a link"},
		"a link for a file":            {swap("current/set.json"), nil, "is a link"},
		"a link in use that leads elsewhere": {func(w *world) {
			must(os.Remove(filepath.Join(w.base, link)))
			must(os.Symlink(theirs+"/set-0123456789abcdef", filepath.Join(w.base, link)))
		}, nil, "is a link"},
		"another link beside it": {func(w *world) { must(os.Symlink("set-0123456789abcdef", filepath.Join(w.base, "other"))) }, nil, "is a link"},
	} {
		t.Run(name, func(t *testing.T) {
			w, a, _ := installed(t)
			must(os.WriteFile(filepath.Join(Current(w.base), identityDir, "login"), []byte("x"), 0o400))
			c.change(w)
			asIfRoot(t, c.belongs)
			before := snapshotOf(t, theirs)
			_, err := PrepareRewrap(ctx, log, w.base, a.target.Custodian, "")
			if c.says == "" && err != nil || c.says != "" && (err == nil || !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), "to root and to the service's group")) {
				t.Errorf("rewrap: %v, want %q", err, c.says)
			}
			if err := vet(w.base); (c.says == "") != (err == nil) {
				t.Errorf("before a command: %v", err)
			}
			if after := snapshotOf(t, theirs); after != before {
				t.Errorf("elsewhere is %s now", after)
			}
		})
	}
}

func snapshotOf(t *testing.T, dir string) (s string) {
	t.Helper()
	_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, _ error) error { s += p + "\n"; return nil })
	return s
}

// What an identity names outside its own directory has to be something that the service may read itself:
// root would read it for the service, and send it to the address that the identity names.
func TestAnIdentityNamesNoFileThatTheServiceMayNotRead(t *testing.T) {
	dir := t.TempDir()
	id := filepath.Join(dir, "id")
	if err := os.Mkdir(id, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "somebody's")
	try := func(setting string, mode os.FileMode, gid int, belongs map[string]int) error {
		t.Helper()
		_ = os.Remove(file)
		if err := os.WriteFile(file, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(id, settingsFile), []byte(setting+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		asIfRoot(t, belongs)
		return identityForRoot(id, gid)
	}
	if err := try("X_FILE="+file, 0o600, 7, nil); err == nil || !strings.Contains(err.Error(), "not a file that the service may read") {
		t.Errorf("a file of root's alone: %v", err)
	}
	if err := try("CA="+file, 0o640, 8, nil); err == nil {
		t.Error("a file of another group")
	}
	for name, err := range map[string]error{
		"its group's": try("X_FILE="+file, 0o640, 7, nil), "everybody's": try("CA="+file, 0o644, 8, nil),
		"one beside it": try("X_FILE=@login", 0o600, 8, nil), "none that is there": try("X_FILE=/nowhere/at/all", 0o600, 8, nil),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := try("AT=a", 0o600, 7, map[string]int{"id": 1000}); err == nil || !strings.Contains(err.Error(), "another account can change") {
		t.Errorf("an identity in the service's hands: %v", err)
	}
	t.Setenv("SUDO_UID", "501")
	if err := try("AT=a", 0o600, 7, map[string]int{"id": 501}); err != nil {
		t.Errorf("one of the operator who used sudo: %v", err)
	}
	if err := forRoot(id); err != nil && strings.Contains(err.Error(), "501") == false {
		t.Errorf("%v", err)
	}
}
