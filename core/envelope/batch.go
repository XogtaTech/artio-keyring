package envelope

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
)

// Batch is Encrypt and Decrypt for the values of one request, sharing what the
// value-at-a-time calls rebuild for every value.
//
// Two things cost more than the cipher itself when a request carries
// thousands of values. The AEAD of a key is an AES key expansion and a GCM
// instance, built per value although a request's values mostly fall under a
// few hundred keys; and a random nonce is a kernel entropy read per value,
// which under concurrent requests is a contended system call (measured at
// eight workers in process: a fifth of the vault's CPU was crypto/rand.Read).
// A Batch keeps the AEAD of each key it has seen and draws nonces from one
// buffer filled in bulk from the same source. The ciphertext format and its
// properties are unchanged: nonces are still 96 random bits per value, taken
// from crypto/rand, never reused within or across batches.
//
// A Batch is for one goroutine. Dropping it drops the key material it holds
// with it, as the per-call AEADs always were.
type Batch struct {
	aeads map[string]batchKey
	rnd   []byte
}

type batchKey struct {
	dek  []byte // a copy, compared on every hit so a key id cannot alias
	aead cipher.AEAD
}

// NewBatch returns a Batch expecting about n values.
func NewBatch(n int) *Batch {
	b := &Batch{aeads: make(map[string]batchKey, 16)}
	if n > 0 {
		b.fill(n)
	}
	return b
}

const (
	nonceLen     = 12
	nonceRefill  = 1024 // values' worth of nonces drawn per refill once the first buffer is spent
	nonceMaxFill = 1 << 20
)

func (b *Batch) fill(values int) {
	n := values * nonceLen
	if n > nonceMaxFill {
		n = nonceMaxFill
	}
	if n < nonceLen {
		n = nonceLen
	}
	b.rnd = make([]byte, n)
	if _, err := rand.Read(b.rnd); err != nil {
		// crypto/rand.Read does not fail on supported platforms; if it ever
		// did, the next nonce draw must not proceed on zeroed bytes.
		b.rnd = nil
	}
}

func (b *Batch) nonce() ([]byte, error) {
	if len(b.rnd) < nonceLen {
		b.fill(nonceRefill)
		if b.rnd == nil {
			return nil, errors.New("envelope: generating nonce: no entropy")
		}
	}
	n := b.rnd[:nonceLen:nonceLen]
	b.rnd = b.rnd[nonceLen:]
	return n, nil
}

func (b *Batch) aeadFor(keyID string, dek []byte) (cipher.AEAD, error) {
	if k, ok := b.aeads[keyID]; ok {
		if subtle.ConstantTimeCompare(k.dek, dek) == 1 {
			return k.aead, nil
		}
		return nil, fmt.Errorf("envelope: key id %q given with two different keys in one batch", keyID)
	}
	a, err := aeadFor(dek)
	if err != nil {
		return nil, err
	}
	b.aeads[keyID] = batchKey{dek: append([]byte(nil), dek...), aead: a}
	return a, nil
}

// Encrypt is Encrypt, with the batch's AEAD cache and nonce buffer.
func (b *Batch) Encrypt(dek []byte, keyID, plaintext string, d Determinism) (string, error) {
	if err := checkKeyID(keyID); err != nil {
		return "", err
	}
	aead, err := b.aeadFor(keyID, dek)
	if err != nil {
		return "", err
	}
	var nonce []byte
	switch d {
	case Subject:
		nonce = subjectNonce(dek, plaintext, aead.NonceSize())
	case None, "":
		if nonce, err = b.nonce(); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("envelope: unknown determinism %q", d)
	}
	return seal(aead, nonce, keyID, plaintext), nil
}

// Decrypt is Decrypt, with the batch's AEAD cache.
func (b *Batch) Decrypt(dek []byte, encoded string) (string, error) {
	keyID, body, err := Split(encoded)
	if err != nil {
		return "", err
	}
	aead, err := b.aeadFor(keyID, dek)
	if err != nil {
		return "", err
	}
	return open(aead, keyID, body)
}
