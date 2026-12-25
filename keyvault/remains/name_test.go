package remains

import (
	"os"
	"path/filepath"
	"testing"
)

// A name is made once, and a copy does not carry it along.
func TestANameIsOfOnePlace(t *testing.T) {
	at := filepath.Join(t.TempDir(), "resolve.idx.name")
	first, err := OwnName(at)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := OwnName(at); err != nil || again != first {
		t.Errorf("asked again it is %s, %v, and was %s", again, err, first)
	}
	raw, err := os.ReadFile(at) // #nosec G304 -- the test's own
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(t.TempDir(), "resolve.idx.name")
	if err := os.WriteFile(copied, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	other, err := OwnName(copied)
	if err != nil || other == first {
		t.Errorf("a copy has the name %s of the first, %v", other, err)
	}
	if again, err := OwnName(copied); err != nil || again != other {
		t.Errorf("asked again the copy is %s, %v, and was %s", again, err, other)
	}
	if err := os.WriteFile(copied, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if again, err := OwnName(copied); err != nil || len(again) != 16 || again == other {
		t.Errorf("for a damaged one: %q, %v", again, err)
	}
}
