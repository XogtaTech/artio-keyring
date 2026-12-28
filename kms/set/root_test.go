package set

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/kms/open"
)

// tempDir is t.TempDir, and for root one below directories that nobody else can change, as it works in no other. TMPDIR can be
// where a group writes, as on a build host.
func tempDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		return t.TempDir()
	}
	usable := func(dir string) bool { // the service, in a test, has to get there as well
		for d := dir; ; d = filepath.Dir(d) {
			if fi, err := os.Stat(d); err != nil || fi.Mode().Perm()&0o001 == 0 {
				return false
			}
			if d == filepath.Dir(d) {
				return fixed(dir) == nil
			}
		}
	}
	for _, in := range []string{os.TempDir(), "/var/tmp", "/tmp"} {
		if !filepath.IsAbs(in) || !usable(in) {
			continue
		}
		dir, err := os.MkdirTemp(in, "set-test-")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		if err := errors.Join(os.Chmod(dir, 0o755), os.Mkdir(filepath.Join(dir, "001"), 0o755)); err != nil { // #nosec G302 -- see usable
			t.Fatal(err)
		}
		return filepath.Join(dir, "001")
	}
	t.Fatal("root works only below directories that nobody else can change, and neither TMPDIR nor /var/tmp nor /tmp is one")
	return ""
}

// asIfRoot has everything here belong to root, but for what belongs says. The files are the test's own.
func asIfRoot(t *testing.T, belongs map[string]int) {
	t.Helper()
	was, isRoot := ownerOf, asRoot
	t.Cleanup(func() { ownerOf, asRoot = was, isRoot; rootsCommand.Store(false) })
	asRoot = func() bool { return true }
	ownerOf = func(fi fs.FileInfo) owner { return owner{belongs[fi.Name()], 7} }
}

// Root gives its commands only where nobody else can change anything.
func TestRootWorksOnlyWhereNobodyElseCanChangeAnything(t *testing.T) {
	theirs := filepath.Join(tempDir(t), "theirs")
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
		"a CA of the service's": {func(w *world) {
			id := filepath.Join(Current(w.base), identityDir)
			must(os.WriteFile(filepath.Join(id, "ca.pem"), []byte("x"), 0o400))
			setting(t, id, "VAULT_CACERT=@ca.pem")
		}, map[string]int{"ca.pem": 1000}, "belongs to the account 1000"},
		"a credential of Google's that is the service's": {func(w *world) {
			setting(t, filepath.Join(Current(w.base), identityDir), "GOOGLE_APPLICATION_CREDENTIALS=@login")
		}, map[string]int{"login": 1000}, ""},
		"a CA that is called a secret too": {func(w *world) {
			setting(t, filepath.Join(Current(w.base), identityDir), "X_FILE=@login\nVAULT_CACERT=@login")
		}, map[string]int{"login": 1000}, "belongs to the account 1000"},
		"a keytab of the service's": {func(w *world) {
			setting(t, filepath.Join(Current(w.base), identityDir), "RANGER_KMS_KEYTAB=@login")
		}, map[string]int{"login": 1000}, ""},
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
			names := []string{Current(w.base)}
			if own, err := filepath.Glob(filepath.Join(w.base, "set-*", "current")); err == nil {
				names = append(names, own...)
			}
			for _, name := range names { // the set in use by each name that it has
				if err := LookAsRoot(name); (c.says == "") != (err == nil) {
					t.Errorf("to open %s: %v", name, err)
				}
			}
			t.Chdir(w.dir)
			if err := vet(filepath.Base(w.base)); (c.says == "") != (err == nil) {
				t.Errorf("by a path from here: %v", err)
			}
			if after := snapshotOf(t, theirs); after != before {
				t.Errorf("elsewhere is %s now", after)
			}
		})
	}
}

// setting adds a line to an identity.
func setting(t *testing.T, id, line string) {
	t.Helper()
	env := filepath.Join(id, settingsFile)
	text, err := os.ReadFile(env)
	if err == nil {
		err = os.Chmod(env, 0o600)
	}
	if err == nil {
		err = os.WriteFile(env, append(text, line+"\n"...), 0o600)
	}
	if err != nil {
		t.Fatal(err)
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
	dir := tempDir(t)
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
	// One that is given by a link is looked into all the same.
	to := filepath.Join(dir, "a link")
	if err := os.Symlink(id, to); err != nil {
		t.Fatal(err)
	}
	_ = try("X_FILE="+file, 0o600, 7, nil)
	if err := identityForRoot(to, 7); err == nil || !strings.Contains(err.Error(), "not a file that the service may read") {
		t.Errorf("an identity by a link: %v", err)
	}
	for _, line := range []string{"X_FILE=somebody's", "VAULT_CACERT=../ca.pem", "KRB5_CONFIG=krb5.conf", "RANGER_KMS_KEYTAB=a", "GOOGLE_APPLICATION_CREDENTIALS=a", "AWS_CA_BUNDLE=a"} {
		if err := try(line, 0o644, 7, nil); err == nil || !strings.Contains(err.Error(), "name it with @") {
			t.Errorf("%s, wherever the command is given: %v", line, err)
		}
	}
	if err := try("GOOGLE_KMS_KEY_RING=projects/p/locations/l/keyRings/r", 0o644, 7, nil); err != nil {
		t.Errorf("a setting that is no file: %v", err)
	}
	for _, name := range []string{settingsFile, "login"} { // a link in it leads to somebody's
		at := filepath.Join(id, name)
		_ = try("AT=a", 0o644, 7, nil)
		_ = os.Remove(at)
		if err := os.Symlink(file, at); err != nil {
			t.Fatal(err)
		}
		if err := identityForRoot(id, 7); err == nil || !strings.Contains(err.Error(), "a link in it") {
			t.Errorf("%s is a link: %v", name, err)
		}
		_ = os.Remove(at)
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

// A credential of Google's can name a file to be read. For root's command that is root's to say, and for a
// daemon, whoever it runs as, it is as whoever mounted it wants it.
func TestWhoMayNameAFileInACredential(t *testing.T) {
	file := filepath.Join(tempDir(t), "google.json")
	if err := os.WriteFile(file, []byte(`{"type":"external_account","audience":"a","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/root/x"}}`), 0o400); err != nil {
		t.Fatal(err)
	}
	s := settings{"GOOGLE_KMS_KEY_RING": "projects/my-project/locations/europe-west3/keyRings/artio", "GOOGLE_APPLICATION_CREDENTIALS": file}
	asIfRoot(t, map[string]int{"google.json": 1000})
	if _, err := open.New("gcp-kms", s); err != nil {
		t.Errorf("a daemon: %v", err)
	}
	rootsCommand.Store(true)
	if _, err := open.New("gcp-kms", s); err == nil || !strings.Contains(err.Error(), "it belongs to the account 1000") {
		t.Errorf("root's command, and a credential of the service's: %v", err)
	}
	t.Setenv("SUDO_UID", "1000")
	if _, err := open.New("gcp-kms", s); err != nil {
		t.Errorf("one of whoever used sudo: %v", err)
	}
	t.Setenv("SUDO_UID", "")
	asIfRoot(t, nil)
	rootsCommand.Store(true)
	if _, err := open.New("gcp-kms", s); err != nil {
		t.Errorf("root's own: %v", err)
	}
	// And a command of root's is one from its first look at the directory.
	rootsCommand.Store(false)
	_ = forRoot(tempDir(t))
	if !rootsCommand.Load() {
		t.Error("root's command is taken for a daemon")
	}
}

// A set that lies by itself, a copy somewhere, is opened by root on the same terms.
func TestRootLooksAtASetThatLiesByItself(t *testing.T) {
	w, _, _ := installed(t)
	alone := filepath.Join(w.dir, "a copy")
	if err := copyTree(Current(w.base), alone); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(w.dir, "root's")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	look := func(belongs map[string]int) error {
		asIfRoot(t, belongs)
		return LookAsRoot(alone)
	}
	if err := look(nil); err != nil || !rootsCommand.Load() {
		t.Errorf("root's own: %v", err)
	}
	for name, belongs := range map[string]map[string]int{"it": {"a copy": 1000}, "what is above it": {"001": 1000}, "its settings": {settingsFile: 1000}, "its record": {metaFile: 1000}} {
		if err := look(belongs); err == nil || !strings.Contains(err.Error(), "belongs to the account 1000") {
			t.Errorf("%s is the service's: %v", name, err)
		}
	}
	// By a link of root's that leads to one in a directory of the service's, which can lead elsewhere any time.
	theirs, by := filepath.Join(w.dir, "theirs"), filepath.Join(w.dir, "by a link")
	if err := errors.Join(os.Mkdir(theirs, 0o700), os.Symlink(alone, filepath.Join(theirs, "on")), os.Symlink("theirs/on", by)); err != nil {
		t.Fatal(err)
	}
	asIfRoot(t, map[string]int{"theirs": 1000})
	if err := LookAsRoot(by); err == nil || !strings.Contains(err.Error(), "belongs to the account 1000") {
		t.Errorf("by a link in the service's directory: %v", err)
	}
	asIfRoot(t, nil)
	if err := LookAsRoot(by); err != nil {
		t.Errorf("by links that are all root's: %v", err)
	}
	// And one that is kept beside the one in use.
	kept := filepath.Join(filepath.Dir(Current(w.base)), "kept")
	if err := copyTree(alone, kept); err != nil {
		t.Fatal(err)
	}
	if err := LookAsRoot(kept); err != nil {
		t.Errorf("one that is kept: %v", err)
	}
	setting(t, filepath.Join(kept, identityDir), "X_FILE="+secret)
	if err := LookAsRoot(kept); err == nil || !strings.Contains(err.Error(), "not a file that the service may read") {
		t.Errorf("one that is kept, and names a file of root's alone: %v", err)
	}

	setting(t, filepath.Join(alone, identityDir), "X_FILE="+secret)
	if err := look(nil); err == nil || !strings.Contains(err.Error(), "not a file that the service may read") {
		t.Errorf("a file of root's alone: %v", err)
	}
}

// Tidy opens the sets from before as well, so root looks at the identity of each.
func TestRootLooksAtEverySetThatIsThere(t *testing.T) {
	w, a, _ := installed(t)
	secret := filepath.Join(w.dir, "root's")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := PrepareRewrap(ctx, log, w.base, a.target.Custodian, "")
	if err == nil {
		err = Activate(w.base, dir)
	}
	if err != nil {
		t.Fatal(err)
	}
	asIfRoot(t, nil)
	if err := vet(w.base); err != nil {
		t.Fatal(err)
	}
	sets, _ := filepath.Glob(filepath.Join(w.base, "set-*", "current", identityDir))
	if len(sets) != 2 {
		t.Fatalf("there are %v", sets)
	}
	for _, id := range sets {
		env := filepath.Join(id, settingsFile)
		text, err := os.ReadFile(env)
		if err != nil {
			t.Fatal(err)
		}
		setting(t, id, "X_FILE="+secret)
		if err := vet(w.base); err == nil || !strings.Contains(err.Error(), "not a file that the service may read") {
			t.Errorf("%s: %v", id, err)
		}
		if err := os.WriteFile(env, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
