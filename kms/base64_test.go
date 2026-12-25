package kms_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/xogtatech/artio-keyring/kms"
)

// Of every last character there is, one is right, whatever the length.
func TestOneSpelling(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for n := 1; n <= 41; n++ {
		b := bytes.Repeat([]byte{0xa5}, n)
		s := base64.RawURLEncoding.EncodeToString(b)
		if got, err := kms.Decode64(base64.RawURLEncoding, s); err != nil || !bytes.Equal(got, b) {
			t.Fatalf("%d bytes: %v", n, err)
		}
		for _, c := range alphabet {
			other := s[:len(s)-1] + string(c)
			if got, err := kms.Decode64(base64.RawURLEncoding, other); other != s && err == nil && bytes.Equal(got, b) {
				t.Errorf("%d bytes: %q is taken for %q", n, other, s)
			}
		}
		for _, other := range []string{s + "\n", "\n" + s, s[:1] + "\r\n" + s[1:], s + "=", s + " "} {
			if _, err := kms.Decode64(base64.RawURLEncoding, other); err == nil {
				t.Errorf("%q was read", other)
			}
		}
	}
}
