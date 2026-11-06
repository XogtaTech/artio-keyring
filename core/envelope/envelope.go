// Package envelope encrypts a field value under a subject's data encryption
// key, and encodes the result so that a reader can tell which key opens it.
//
// The encoding is deliberately self-describing:
//
//	enc:<key id>:<base64url(nonce ‖ ciphertext ‖ tag)>
//
// A value that has landed in a warehouse outlives the pipeline that wrote it,
// and the question asked of it years later is "can this still be read, and by
// whose key?". Answering that from the value itself, rather than from a
// side table nobody kept, is the difference between an erasure that can be
// evidenced and one that has to be argued.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Prefix marks an enciphered value.
const Prefix = "enc:"

// Determinism decides whether equal inputs produce equal ciphertext.
type Determinism string

const (
	// None gives a fresh nonce every time, so the same value encrypts
	// differently on every row. Equality does not survive, which is the safe
	// default for a column nobody joins on.
	None Determinism = "none"

	// Subject derives the nonce from the value under the subject's own key, so
	// equal values are equal within one person and unrelated across people.
	//
	// This is not a weaker None. It is a different contract, and its limit is
	// the reason ADR 0001 §1c exists: the moment identity resolution gives one
	// person a second key, their own values stop matching each other, and any
	// GROUP BY over the column splits them in two. A column that is a grouping
	// key across people must be pseudonymised instead, not encrypted with this.
	Subject Determinism = "subject"
)

// ErrNotEnciphered means the value is not in envelope form.
var ErrNotEnciphered = errors.New("envelope: value is not enciphered")

var enc = base64.RawURLEncoding

// Encrypt seals plaintext under dek and encodes it with keyID.
//
// keyID is bound in as additional authenticated data, so a ciphertext relabelled
// with another key's id fails to open rather than being attempted against the
// wrong key. It may not contain a colon, because the encoding is colon
// separated and a key id that could contain one could forge a field boundary.
func Encrypt(dek []byte, keyID, plaintext string, d Determinism) (string, error) {
	aead, err := aeadFor(dek)
	if err != nil {
		return "", err
	}
	if err := checkKeyID(keyID); err != nil {
		return "", err
	}

	var nonce []byte
	switch d {
	case Subject:
		nonce = subjectNonce(dek, plaintext, aead.NonceSize())
	case None, "":
		nonce = make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return "", fmt.Errorf("envelope: generating nonce: %w", err)
		}
	default:
		return "", fmt.Errorf("envelope: unknown determinism %q", d)
	}
	return seal(aead, nonce, keyID, plaintext), nil
}

func checkKeyID(keyID string) error {
	if strings.Contains(keyID, ":") {
		return fmt.Errorf("envelope: key id %q contains a colon", keyID)
	}
	if strings.TrimSpace(keyID) == "" {
		return errors.New("envelope: key id is required")
	}
	return nil
}

// subjectNonce is the deterministic nonce: a MAC of the plaintext under the
// subject's own key. Deriving it from the key as well as the value is what
// keeps the determinism inside one person: two people holding different keys
// produce different nonces for the same value, so equality does not leak
// across the subject boundary.
func subjectNonce(dek []byte, plaintext string, size int) []byte {
	mac := hmac.New(sha256.New, dek)
	mac.Write([]byte("keyring/envelope/nonce\x00"))
	mac.Write([]byte(plaintext))
	sum := mac.Sum(nil)
	return sum[:size]
}

// seal is the ciphertext's wire form: one allocation holds nonce and
// ciphertext, encoded after the key id.
func seal(aead cipher.AEAD, nonce []byte, keyID, plaintext string) string {
	buf := make([]byte, len(nonce), len(nonce)+len(plaintext)+aead.Overhead())
	copy(buf, nonce)
	buf = aead.Seal(buf, nonce, []byte(plaintext), []byte(keyID))
	return Prefix + keyID + ":" + enc.EncodeToString(buf)
}

// Decrypt opens a value produced by Encrypt.
func Decrypt(dek []byte, encoded string) (string, error) {
	keyID, body, err := Split(encoded)
	if err != nil {
		return "", err
	}
	aead, err := aeadFor(dek)
	if err != nil {
		return "", err
	}
	return open(aead, keyID, body)
}

func open(aead cipher.AEAD, keyID, body string) (string, error) {
	raw, err := enc.DecodeString(body)
	if err != nil {
		return "", fmt.Errorf("envelope: %w", ErrNotEnciphered)
	}
	ns := aead.NonceSize()
	if len(raw) < ns+aead.Overhead() {
		return "", ErrNotEnciphered
	}
	pt, err := aead.Open(nil, raw[:ns], raw[ns:], []byte(keyID))
	if err != nil {
		return "", errors.New("envelope: value does not open under this key")
	}
	return string(pt), nil
}

// Split returns the key id and the encoded body of an enciphered value.
//
// Exported because the key id is useful without the key: a sweep can tell
// which values a destroyed key covered without being able to read any of them.
func Split(encoded string) (keyID, body string, err error) {
	if !strings.HasPrefix(encoded, Prefix) {
		return "", "", ErrNotEnciphered
	}
	rest := encoded[len(Prefix):]
	i := strings.IndexByte(rest, ':')
	if i <= 0 || i == len(rest)-1 {
		return "", "", ErrNotEnciphered
	}
	return rest[:i], rest[i+1:], nil
}

// KeyID returns the key id an enciphered value names.
func KeyID(encoded string) (string, error) {
	id, _, err := Split(encoded)
	return id, err
}

// IsEnciphered reports whether a value is in envelope form.
func IsEnciphered(s string) bool {
	_, _, err := Split(s)
	return err == nil
}

func aeadFor(dek []byte) (cipher.AEAD, error) {
	switch len(dek) {
	case 16, 24, 32:
	default:
		return nil, fmt.Errorf("envelope: DEK is %d bytes; AES needs 16, 24 or 32", len(dek))
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	return cipher.NewGCM(block)
}
