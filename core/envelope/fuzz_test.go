package envelope

import (
	"bytes"
	"testing"
)

// FuzzDecrypt feeds arbitrary text to what reads an enciphered value. It is refused, and never panics; what opens
// is what was sealed under that key, and nothing else.
func FuzzDecrypt(f *testing.F) {
	dek := bytes.Repeat([]byte{7}, 32)
	const plain = "someone@example.com"
	sealed, err := Encrypt(dek, "k1", plain, Subject)
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{sealed, sealed[:len(sealed)-1], "", "enc:", "enc::", "enc:k1:", "enc::AAAA", "enc:k1:AAAA", "enc:k2:" + sealed[len("enc:k1:"):]} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		id, body, err := Split(s)
		if (err == nil) != IsEnciphered(s) {
			t.Fatalf("Split and IsEnciphered differ on %q", s)
		}
		if err == nil && Prefix+id+":"+body != s {
			t.Fatalf("%q is split into %q and %q", s, id, body)
		}
		got, err := Decrypt(dek, s)
		if err == nil && (got != plain || id != "k1") {
			t.Fatalf("%q opened, as %q under %q", s, got, id)
		}
		if again, e := NewBatch(1).Decrypt(dek, s); (e == nil) != (err == nil) || again != got {
			t.Fatalf("a batch says %q, %v of %q; one value, %q, %v", again, e, s, got, err)
		}
	})
}

// FuzzRoundTrip is that whatever is sealed opens again as it was, in a form that Split can read.
func FuzzRoundTrip(f *testing.F) {
	f.Add("k1", "a value", true)
	f.Add("a:b", "", false)
	f.Add(" ", "\x00\xff", true)
	f.Fuzz(func(t *testing.T, id, plain string, subject bool) {
		dek, d := bytes.Repeat([]byte{7}, 32), None
		if subject {
			d = Subject
		}
		sealed, err := Encrypt(dek, id, plain, d)
		if err != nil {
			if checkKeyID(id) == nil {
				t.Fatal(err)
			}
			return
		}
		if got, err := Decrypt(dek, sealed); err != nil || got != plain {
			t.Fatalf("%q under %q came back as %q, %v", plain, id, got, err)
		}
		if of, err := KeyID(sealed); err != nil || of != id {
			t.Fatalf("the key is %q, want %q (%v)", of, id, err)
		}
	})
}
