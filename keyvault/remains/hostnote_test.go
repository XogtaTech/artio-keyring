package remains

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
)

func notesPlace(t *testing.T) HostNotes {
	t.Helper()
	h := HostNotes(filepath.Join(t.TempDir(), "notes"))
	for _, d := range []string{string(h), h.cleans(), h.daemons()} {
		if err := os.Mkdir(d, 0o755); err != nil { // #nosec G301 -- as an installer makes them
			t.Fatal(err)
		}
	}
	return h
}

func TestTheSignIsOfOneCluster(t *testing.T) {
	h := notesPlace(t)
	if h.Signed("7") {
		t.Error("signed, and clean was never here")
	}
	if there, err := h.Sign("7"); err != nil || !there {
		t.Fatal(there, err)
	}
	if !h.Signed("7") || h.Signed("8") || h.Signed("") {
		t.Error("the sign is of another cluster, or of none")
	}
	if there, err := HostNotes(filepath.Join(t.TempDir(), "none")).Sign("7"); err != nil || there {
		t.Errorf("without the place: %v, %v", there, err)
	}
}

// What the other account can put there is not followed, and nothing is written where others write.
func TestNothingThereIsTrusted(t *testing.T) {
	good := `{"system":"7","at":"2026-01-02T03:04:05Z"}`
	for name, spoil := range map[string]func(h HostNotes, real string) error{
		"a link for the sign": func(h HostNotes, real string) error { return os.Symlink(real, filepath.Join(h.cleans(), "sign")) },
		"a link for its directory": func(h HostNotes, real string) error {
			_ = os.Remove(h.cleans())
			return os.Symlink(filepath.Dir(real), h.cleans())
		},
		"a directory for the sign": func(h HostNotes, _ string) error { return os.Mkdir(filepath.Join(h.cleans(), "sign"), 0o755) },
		"something else in it": func(h HostNotes, _ string) error {
			return os.WriteFile(filepath.Join(h.cleans(), "sign"), []byte("7"), 0o644)
		},
		"a large one": func(h HostNotes, _ string) error {
			return os.WriteFile(filepath.Join(h.cleans(), "sign"), append([]byte(good), make([]byte, 64<<10)...), 0o644)
		},
	} {
		h := notesPlace(t)
		real := filepath.Join(t.TempDir(), "sign")
		if err := os.WriteFile(real, []byte(good), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := spoil(h, real); err != nil {
			t.Fatal(err)
		}
		if h.Signed("7") {
			t.Errorf("%s was taken for a sign", name)
		}
	}
	h := notesPlace(t)
	if err := os.Chmod(h.daemons(), 0o777); err != nil { // #nosec G302 -- that is the point
		t.Fatal(err)
	}
	if err := h.Write(Note{Name: "00112233445566aa", Since: time.Now()}); err == nil {
		t.Error("a note was written where anybody can change it")
	}
}

// The name is from a file in the daemon's directory, and a build can run as root.
func TestANameLeadsNowhereElse(t *testing.T) {
	h := notesPlace(t)
	for _, name := range []string{"../../elsewhere1", "../clean/sign000", "0011223344556 6a", "00112233445566AA", "00112233445566a", ""} {
		file := filepath.Join(t.TempDir(), "resolve.idx.name")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		at, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(name+" "+inode(at)+"\n"), 0o600); err != nil { // the same file, as its number says
			t.Fatal(err)
		}
		if got, err := NameThere(file); err != nil || got != "" {
			t.Errorf("%q was taken for a name: %q, %v", name, got, err)
		}
		if got, err := OwnName(file); err != nil || !isName(got) {
			t.Errorf("in the place of %q: %q, %v", name, got, err)
		}
		if err := h.Write(Note{Name: name, Since: time.Now()}); err == nil {
			t.Errorf("a note by the name %q", name)
		}
	}
	for _, d := range []string{h.daemons(), h.cleans(), filepath.Dir(string(h))} {
		if all, err := os.ReadDir(d); err != nil || len(all) > 1 || len(all) == 1 && all[0].Name() != filepath.Base(string(h)) {
			t.Errorf("in %s: %v, %v", d, all, err)
		}
	}
}

// A file's name in the daemon's directory can be made of anything by whoever has that account, and an operator is told of it.
func TestAnOddNameIsNotShown(t *testing.T) {
	h := notesPlace(t)
	const file = "/srv/a.idx"
	if err := h.Write(Note{Name: "00112233445566aa", File: file, Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(filepath.Join(h.daemons(), "00112233445566aa.json"))
	if err != nil {
		t.Fatal(err)
	}
	odd := "\x1b[2J\u202e.json"
	for _, name := range []string{odd, "00112233445566ab", "00112233445566AA.json", ".json"} {
		if err := os.WriteFile(filepath.Join(h.daemons(), name), good, 0o644); err != nil { // #nosec G306 -- as the daemon writes them
			t.Fatal(err)
		}
	}
	if got := h.Where(file); got != filepath.Join(h.daemons(), "00112233445566aa.json") {
		t.Errorf("an operator is told of %q", got)
	}
	s := &side{Options: Options{Notes: HostNotes(filepath.Join(t.TempDir(), "none"))}, unsigned: errors.Join(&os.PathError{Op: "open", Path: odd, Err: os.ErrPermission}, errors.New("and more"))}
	_, err = s.notes(t.Context(), nil)
	var said *Pending
	if !errors.As(err, &said) || strings.ContainsFunc(said.Why, func(r rune) bool { return !unicode.IsPrint(r) }) || !strings.Contains(said.Why, "permission denied; and more") {
		t.Errorf("a run says %q", err)
	}
}
