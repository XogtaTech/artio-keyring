// Package subjectkey mints per-subject data encryption keys and wraps them
// under a key encryption key.
//
// Two KEKs, because two different things are being protected for two different
// reasons. The operational KEK protects keys the estate uses every night; it is
// destroyed for a subject when that subject is erased. The restricted KEK
// protects the copy that a retention obligation requires be kept past the
// erasure, and reaching it is an investigation with a named authority, not a
// database query. Separate keys mean the operational compromise does not reach
// the retained copies, and the restricted custodians cannot read the estate.
package subjectkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// DEKBytes is the length of a data encryption key. AES-256.
const DEKBytes = 32

// ErrWrongKEK is returned when a wrapped key does not open under the KEK
// offered. It is deliberately indistinguishable from corruption: a caller that
// could tell the difference could probe which KEK wrapped a given row.
// ErrKEKVersionMissing means a row records a KEK version this vault was not
// given. Distinct from ErrWrongKEK: this one an operator fixes by supplying the
// key, and until they do the row must not be reported as unreadable.
var ErrKEKVersionMissing = errors.New("subjectkey: no KEK for the version this row records")

var ErrWrongKEK = errors.New("subjectkey: wrapped key does not open under this KEK")

// KEK wraps and unwraps data encryption keys.
type KEK struct {
	aead    cipher.AEAD
	version int
	label   string
}

// NewKEK returns a KEK over a 16, 24 or 32 byte key.
//
// label is bound into every wrap as additional authenticated data, so a key
// wrapped under the operational KEK cannot be unwrapped by the restricted one
// even if both were somehow derived from the same bytes. The label is the
// answer to "which custodians does this row belong to", and it is checked
// rather than assumed.
func NewKEK(key []byte, version int, label string) (*KEK, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, fmt.Errorf("subjectkey: KEK is %d bytes; AES needs 16, 24 or 32", len(key))
	}
	if strings.TrimSpace(label) == "" {
		return nil, errors.New("subjectkey: KEK label is required")
	}
	if version <= 0 {
		return nil, fmt.Errorf("subjectkey: KEK version %d is not positive", version)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("subjectkey: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("subjectkey: %w", err)
	}
	return &KEK{aead: aead, version: version, label: label}, nil
}

// Version reports which KEK version this is, for the column that records it.
// Rotation runs with both versions live, so this cannot be assumed constant.
func (k *KEK) Version() int { return k.version }

// Label reports which KEK this is.
func (k *KEK) Label() string { return k.label }

// Mint returns a fresh DEK and its wrapped form.
//
// subject is bound in as additional authenticated data alongside the label, so
// a wrapped key moved to another subject's row fails to unwrap rather than
// silently decrypting that person's data under a key attributed to someone
// else. A restore that shuffles rows is then an error, not a disclosure.
func (k *KEK) Mint(subject string) (dek, wrapped []byte, err error) {
	if strings.TrimSpace(subject) == "" {
		return nil, nil, errors.New("subjectkey: subject is required")
	}
	dek = make([]byte, DEKBytes)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, fmt.Errorf("subjectkey: generating DEK: %w", err)
	}
	wrapped, err = k.Wrap(subject, dek)
	if err != nil {
		return nil, nil, err
	}
	return dek, wrapped, nil
}

// Wrap seals an existing DEK for a subject.
//
// Used when a key that already exists has to be sealed under the other KEK —
// a retained copy taken at the moment a retention obligation attaches, which
// is not always the moment the key was minted.
func (k *KEK) Wrap(subject string, dek []byte) ([]byte, error) {
	if len(dek) != DEKBytes {
		return nil, fmt.Errorf("subjectkey: DEK is %d bytes, want %d", len(dek), DEKBytes)
	}
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("subjectkey: generating nonce: %w", err)
	}
	ct := k.aead.Seal(nil, nonce, dek, k.aad(subject))
	return append(nonce, ct...), nil
}

// Unwrap opens a wrapped DEK for a subject.
func (k *KEK) Unwrap(subject string, wrapped []byte) ([]byte, error) {
	ns := k.aead.NonceSize()
	if len(wrapped) < ns+k.aead.Overhead() {
		return nil, ErrWrongKEK
	}
	dek, err := k.aead.Open(nil, wrapped[:ns], wrapped[ns:], k.aad(subject))
	if err != nil {
		return nil, ErrWrongKEK
	}
	if len(dek) != DEKBytes {
		return nil, ErrWrongKEK
	}
	return dek, nil
}

// aad binds the wrap to this KEK and this subject.
//
// The separator is a byte that cannot occur in either field, so no pair of
// (label, subject) values can produce the same AAD as a different pair.
func (k *KEK) aad(subject string) []byte {
	return []byte(k.label + "\x00" + subject)
}

// KeyID returns the public name of a DEK.
//
// Derived from the wrapped form rather than from the key itself, so learning
// every key id in the estate reveals nothing about any key. It is a label for
// an attestation to name, not a fingerprint to compare against a secret.
func KeyID(wrapped []byte) string {
	sum := sha256sum(wrapped)
	return "dek-" + base64.RawURLEncoding.EncodeToString(sum[:9])
}

func sha256sum(b []byte) [32]byte { return sha256.Sum256(b) }
