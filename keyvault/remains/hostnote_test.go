package remains

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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
