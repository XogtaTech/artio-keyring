package subjectkey

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func versionedKEK(t *testing.T, version int, label string) *KEK {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	k, err := NewKEK(raw, version, label)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The whole point of a set: a DEK wrapped under an old version still opens
// after a newer one becomes current. Without this a rotation can only be done
// by stopping the vault.
func TestAnOldVersionStillOpensWhatItWrapped(t *testing.T) {
	v1 := versionedKEK(t, 1, "operational")
	old, err := NewSet(v1)
	if err != nil {
		t.Fatal(err)
	}
	dek := make([]byte, DEKBytes)
	if _, err := rand.Read(dek); err != nil {
		t.Fatal(err)
	}
	wrapped, version, err := old.Wrap("cust:1", dek)
	if err != nil {
		t.Fatal(err)
	}
	if version != 1 {
		t.Fatalf("wrapped under version %d, want 1", version)
	}

	// A newer key arrives and becomes current.
	both, err := NewSet(v1, versionedKEK(t, 2, "operational"))
	if err != nil {
		t.Fatal(err)
	}
	if both.Current().Version() != 2 {
		t.Fatalf("current is version %d, want the highest", both.Current().Version())
	}
	got, err := both.Unwrap("cust:1", version, wrapped)
	if err != nil {
		t.Fatalf("a row wrapped under v1 no longer opens: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Error("the DEK came back different")
	}
	// And new work goes under the new key.
	_, newVersion, err := both.Wrap("cust:2", dek)
	if err != nil {
		t.Fatal(err)
	}
	if newVersion != 2 {
		t.Errorf("new work wrapped under version %d, want 2", newVersion)
	}
}

// A missing version is a different failure from a key that does not fit, and
// the difference matters: the first an operator fixes by supplying the key, and
// until they do the row must not be reported as unreadable.
func TestAMissingVersionIsNotAWrongKey(t *testing.T) {
	set, err := NewSet(versionedKEK(t, 2, "operational"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = set.Unwrap("cust:1", 1, make([]byte, 64))
	if !errors.Is(err, ErrKEKVersionMissing) {
		t.Fatalf("err = %v, want ErrKEKVersionMissing", err)
	}
	if errors.Is(err, ErrWrongKEK) {
		t.Error("a version this vault was not given must not be reported as a wrong key")
	}
}

// Unwrapping uses the recorded version alone. Trying every key would answer
// correctly here and hide a row whose recorded version is wrong — which reads
// fine until the old key is retired, when nothing can be recovered.
func TestUnwrapDoesNotTryOtherVersions(t *testing.T) {
	v1, v2 := versionedKEK(t, 1, "operational"), versionedKEK(t, 2, "operational")
	set, err := NewSet(v1, v2)
	if err != nil {
		t.Fatal(err)
	}
	dek := make([]byte, DEKBytes)
	_, _ = rand.Read(dek)
	wrapped, err := v1.Wrap("cust:1", dek)
	if err != nil {
		t.Fatal(err)
	}
	// Claim the wrong version for a ciphertext that is really v1.
	if _, err := set.Unwrap("cust:1", 2, wrapped); !errors.Is(err, ErrWrongKEK) {
		t.Fatalf("a mis-recorded version was tolerated: %v", err)
	}
}

// The two labels exist to be separately held and separately authorised. A set
// that mixed them would let an investigation key open routine data.
func TestASetHoldsOneLabel(t *testing.T) {
	_, err := NewSet(versionedKEK(t, 1, "operational"), versionedKEK(t, 2, "restricted"))
	if err == nil {
		t.Fatal("a set mixing labels was accepted")
	}
}

func TestTwoKeysCannotClaimOneVersion(t *testing.T) {
	if _, err := NewSet(versionedKEK(t, 1, "operational"), versionedKEK(t, 1, "operational")); err == nil {
		t.Fatal("two keys claiming version 1 were accepted")
	}
}

// Retiring is the grace period, not the removal: a retiring key still opens
// what it wrapped, and only the current key is barred from retiring.
func TestRetiringKeepsUnwrapping(t *testing.T) {
	v1, v2 := versionedKEK(t, 1, "operational"), versionedKEK(t, 2, "operational")
	set, _ := NewSet(v1, v2)
	dek := make([]byte, DEKBytes)
	_, _ = rand.Read(dek)
	wrapped, _ := v1.Wrap("cust:1", dek)

	if err := set.MarkRetiring(1); err != nil {
		t.Fatal(err)
	}
	if !set.Retiring(1) {
		t.Error("version 1 does not report as retiring")
	}
	if _, err := set.Unwrap("cust:1", 1, wrapped); err != nil {
		t.Errorf("a retiring key stopped unwrapping: %v", err)
	}
	if err := set.MarkRetiring(2); err == nil {
		t.Error("the current version was allowed to retire with nothing to replace it")
	}
}
