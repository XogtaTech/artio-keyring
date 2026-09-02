package envelope

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func dek(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRoundTrip(t *testing.T) {
	k := dek(t)
	for _, d := range []Determinism{None, Subject} {
		t.Run(string(d), func(t *testing.T) {
			got, err := Encrypt(k, "dek-abc", "SMITH", d)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(got, "enc:dek-abc:") {
				t.Errorf("encoding = %q, want the key id to be readable", got)
			}
			back, err := Decrypt(k, got)
			if err != nil {
				t.Fatal(err)
			}
			if back != "SMITH" {
				t.Errorf("round trip = %q, want SMITH", back)
			}
		})
	}
}

// The two determinism modes are different contracts, and the difference has to
// be observable or a contract author cannot rely on either.
func TestDeterminismIsHonoured(t *testing.T) {
	k := dek(t)

	a, _ := Encrypt(k, "dek-abc", "SMITH", Subject)
	b, _ := Encrypt(k, "dek-abc", "SMITH", Subject)
	if a != b {
		t.Error("subject determinism: equal values produced different ciphertext")
	}

	c, _ := Encrypt(k, "dek-abc", "SMITH", None)
	d, _ := Encrypt(k, "dek-abc", "SMITH", None)
	if c == d {
		t.Error("none: equal values produced identical ciphertext")
	}
}

// Determinism must not leak equality across people. Two subjects encrypting the
// same value hold different keys, so their ciphertext must differ — otherwise
// the mode would disclose that two records name the same person.
func TestDeterminismDoesNotLeakAcrossSubjects(t *testing.T) {
	a, b := dek(t), dek(t)
	x, _ := Encrypt(a, "dek-a", "SMITH", Subject)
	y, _ := Encrypt(b, "dek-b", "SMITH", Subject)
	if x == y {
		t.Error("the same value under two subjects' keys produced identical ciphertext")
	}
	// And with the key id held constant, so the difference is the key itself
	// rather than the label bound into it.
	x2, _ := Encrypt(a, "dek-same", "SMITH", Subject)
	y2, _ := Encrypt(b, "dek-same", "SMITH", Subject)
	if x2 == y2 {
		t.Error("equality leaked across subjects under a shared key id")
	}
}

// A ciphertext relabelled with another key's id must fail rather than be tried
// against the wrong key.
func TestKeyIDIsAuthenticated(t *testing.T) {
	k := dek(t)
	good, err := Encrypt(k, "dek-abc", "SMITH", None)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(good, "dek-abc", "dek-xyz", 1)
	if _, err := Decrypt(k, tampered); err == nil {
		t.Error("a relabelled ciphertext opened")
	}
}

func TestWrongKeyDoesNotOpen(t *testing.T) {
	a, b := dek(t), dek(t)
	got, _ := Encrypt(a, "dek-abc", "SMITH", None)
	if _, err := Decrypt(b, got); err == nil {
		t.Error("another subject's key opened this value")
	}
}

// The encoding is colon separated, so a key id containing a colon could forge
// a field boundary.
func TestKeyIDRejectsColon(t *testing.T) {
	k := dek(t)
	if _, err := Encrypt(k, "dek:abc", "SMITH", None); err == nil {
		t.Error("accepted a key id containing a colon")
	}
	if _, err := Encrypt(k, "  ", "SMITH", None); err == nil {
		t.Error("accepted a blank key id")
	}
}

func TestSplitAndKeyID(t *testing.T) {
	k := dek(t)
	got, _ := Encrypt(k, "dek-abc", "SMITH", None)

	id, err := KeyID(got)
	if err != nil {
		t.Fatal(err)
	}
	if id != "dek-abc" {
		t.Errorf("KeyID = %q, want dek-abc", id)
	}
	if !IsEnciphered(got) {
		t.Error("IsEnciphered said no")
	}

	for _, bad := range []string{"", "SMITH", "enc:", "enc:dek-abc", "enc::x", "enc:dek-abc:"} {
		if _, _, err := Split(bad); !errors.Is(err, ErrNotEnciphered) {
			t.Errorf("Split(%q): err = %v, want ErrNotEnciphered", bad, err)
		}
		if IsEnciphered(bad) {
			t.Errorf("IsEnciphered(%q) = true", bad)
		}
	}
}

func TestUnknownDeterminismIsRefused(t *testing.T) {
	k := dek(t)
	if _, err := Encrypt(k, "dek-abc", "SMITH", Determinism("sometimes")); err == nil {
		t.Error("accepted an unknown determinism")
	}
}

func TestEmptyPlaintextRoundTrips(t *testing.T) {
	k := dek(t)
	got, err := Encrypt(k, "dek-abc", "", None)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decrypt(k, got)
	if err != nil {
		t.Fatal(err)
	}
	if back != "" {
		t.Errorf("round trip = %q, want empty", back)
	}
}
