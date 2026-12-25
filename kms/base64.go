package kms

import (
	"encoding/base64"
	"errors"
)

// Decode64 reads what b encoded with enc, and nothing else that would decode to the
// same bytes. Base64 leaves some bits of the last character unused, and Go's decoder
// passes over them, and over line breaks even when it is Strict. What is stored,
// signed or compared by a digest has one spelling only.
func Decode64(enc *base64.Encoding, s string) ([]byte, error) {
	b, err := enc.DecodeString(s)
	if err != nil {
		return nil, errors.New("it is not base64")
	}
	if enc.EncodeToString(b) != s {
		clear(b)
		return nil, errors.New("it is not spelled as base64 is written")
	}
	return b, nil
}
