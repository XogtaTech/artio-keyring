package envelope

import (
	"crypto/rand"
	"strings"
	"testing"
)

// A batch's values open under Decrypt, agree with Encrypt where the nonce is
// deterministic, differ from one another where it is random, and refuse a key
// id that arrives with two different keys.
func TestBatchMatchesTheSingleCalls(t *testing.T) {
	dek := make([]byte, 32)
	rand.Read(dek)
	other := make([]byte, 32)
	rand.Read(other)
	b := NewBatch(3)
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		v := "value " + strings.Repeat("x", i%40)
		random, err := b.Encrypt(dek, "dek-a", v, None)
		if err != nil {
			t.Fatal(err)
		}
		if seen[random] {
			t.Fatalf("nonce reused at %d", i)
		}
		seen[random] = true
		if got, err := Decrypt(dek, random); err != nil || got != v {
			t.Fatalf("round trip %d: %q %v", i, got, err)
		}
		if got, err := b.Decrypt(dek, random); err != nil || got != v {
			t.Fatalf("batch round trip %d: %q %v", i, got, err)
		}
		det, err := b.Encrypt(dek, "dek-a", v, Subject)
		if err != nil {
			t.Fatal(err)
		}
		single, err := Encrypt(dek, "dek-a", v, Subject)
		if err != nil {
			t.Fatal(err)
		}
		if det != single {
			t.Fatalf("deterministic value differs between batch and single call at %d", i)
		}
	}
	if _, err := b.Encrypt(other, "dek-a", "v", None); err == nil {
		t.Fatal("a key id with a second key must be refused")
	}
	if _, err := b.Encrypt(other, "dek-b", "v", None); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Encrypt(dek, "bad:id", "v", None); err == nil {
		t.Fatal("a key id with a colon must be refused")
	}
}
