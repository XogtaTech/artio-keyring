package subjectkey

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func kek(t *testing.T, label string) *KEK {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	k, err := NewKEK(raw, 1, label)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestMintUnwrapRoundTrip(t *testing.T) {
	k := kek(t, "operational")
	dek, wrapped, err := k.Mint("mainframe:400")
	if err != nil {
		t.Fatal(err)
	}
	if len(dek) != DEKBytes {
		t.Fatalf("DEK is %d bytes, want %d", len(dek), DEKBytes)
	}
	got, err := k.Unwrap("mainframe:400", wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, dek) {
		t.Error("unwrapped key differs from the minted one")
	}
}

// A wrapped key moved to another subject's row must fail to open, so a restore
// that shuffles rows is an error rather than a disclosure under someone else's
// name.
func TestWrapIsBoundToItsSubject(t *testing.T) {
	k := kek(t, "operational")
	_, wrapped, err := k.Mint("mainframe:400")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Unwrap("mainframe:401", wrapped); !errors.Is(err, ErrWrongKEK) {
		t.Errorf("unwrap under a different subject: err = %v, want ErrWrongKEK", err)
	}
}

// The two KEKs must not be interchangeable. Operational compromise must not
// reach retained copies, and restricted custodians must not read the estate.
func TestKEKsAreNotInterchangeable(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	// Same bytes, different labels — the label alone must separate them.
	op, err := NewKEK(raw, 1, "operational")
	if err != nil {
		t.Fatal(err)
	}
	restricted, err := NewKEK(raw, 1, "restricted")
	if err != nil {
		t.Fatal(err)
	}

	_, wrapped, err := op.Mint("mainframe:400")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restricted.Unwrap("mainframe:400", wrapped); !errors.Is(err, ErrWrongKEK) {
		t.Errorf("restricted KEK opened an operational wrap: err = %v", err)
	}
}

func TestKeyIDIsStableAndOpaque(t *testing.T) {
	k := kek(t, "operational")
	_, wrapped, err := k.Mint("mainframe:400")
	if err != nil {
		t.Fatal(err)
	}
	if KeyID(wrapped) != KeyID(wrapped) {
		t.Error("KeyID is not stable")
	}
	// Derived from the wrapped form, so two mints for the same subject differ.
	_, wrapped2, err := k.Mint("mainframe:400")
	if err != nil {
		t.Fatal(err)
	}
	if KeyID(wrapped) == KeyID(wrapped2) {
		t.Error("two distinct keys share a key id")
	}
}

func TestNewKEKRejectsBadInput(t *testing.T) {
	good := make([]byte, 32)
	for _, tc := range []struct {
		name    string
		key     []byte
		version int
		label   string
	}{
		{"short key", make([]byte, 8), 1, "operational"},
		{"empty label", good, 1, ""},
		{"blank label", good, 1, "   "},
		{"zero version", good, 0, "operational"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewKEK(tc.key, tc.version, tc.label); err == nil {
				t.Error("accepted invalid input")
			}
		})
	}
}

func TestUnwrapRejectsGarbage(t *testing.T) {
	k := kek(t, "operational")
	for _, tc := range []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"too short", []byte("abc")},
		{"random", bytes.Repeat([]byte{0xAB}, 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := k.Unwrap("mainframe:400", tc.in); !errors.Is(err, ErrWrongKEK) {
				t.Errorf("err = %v, want ErrWrongKEK", err)
			}
		})
	}
}
