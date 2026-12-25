// Package kmstest is for tests: a KMS in memory, for the using side, and the
// conformance suite every provider passes.
package kmstest

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/xogtatech/artio-keyring/kms"
)

// Memory is a kms.Provider with no server.
type Memory struct {
	// IgnoresAAD makes it a KMS that takes no additional data.
	IgnoresAAD bool
	// Err is returned by the next Failures requests, or by all when Failures is
	// negative.
	Err      error
	Failures int
	// Name tells one from another.
	Name string
	// Requests and Closed count calls.
	Requests, Closed int

	keys map[string]cipher.AEAD
}

func (m *Memory) request(ctx context.Context, key string) (cipher.AEAD, error) {
	m.Requests++
	if err := ctx.Err(); err != nil {
		return nil, kms.Unavailable(err)
	}
	if m.Err != nil && m.Failures != 0 {
		m.Failures--
		return nil, m.Err
	}
	if key == "" {
		return nil, errors.New("no key named")
	}
	if m.keys[key] == nil {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		block, err := aes.NewCipher(raw)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		if m.keys == nil {
			m.keys = map[string]cipher.AEAD{}
		}
		m.keys[key] = aead
	}
	return m.keys[key], nil
}

func (m *Memory) aad(aad string) []byte {
	if m.IgnoresAAD {
		return nil
	}
	return []byte(aad)
}

// Create implements kms.Provider.
func (m *Memory) Create(ctx context.Context, key, aad string) (kms.DataKey, error) {
	aead, err := m.request(ctx, key)
	if err != nil {
		return kms.DataKey{}, err
	}
	dk, nonce := make([]byte, kms.DataKeyBytes), make([]byte, aead.NonceSize())
	_, _ = rand.Read(dk)
	_, _ = rand.Read(nonce)
	// With a dot, which the stored form has to carry.
	return kms.DataKey{Key: dk, Ref: "memory-1",
		Sealed: "memory." + base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, dk, m.aad(aad)))}, nil
}

// Open implements kms.Provider.
func (m *Memory) Open(ctx context.Context, key, sealed, aad string) ([]byte, string, error) {
	aead, err := m.request(ctx, key)
	if err != nil {
		return nil, "", err
	}
	ct, err := kms.Decode64(base64.StdEncoding, strings.TrimPrefix(sealed, "memory."))
	if err != nil || len(ct) < aead.NonceSize() {
		return nil, "", errors.New("not a data key of this KMS")
	}
	dk, err := aead.Open(nil, ct[:aead.NonceSize()], ct[aead.NonceSize():], m.aad(aad))
	if err != nil {
		return nil, "", errors.New("the data key does not open")
	}
	return dk, "memory-2", nil
}

// Where implements kms.Provider.
func (m *Memory) Where(string) (kms.Where, error) {
	return kms.Where{Address: "memory:" + m.Name}, nil
}

// Close implements kms.Provider.
func (m *Memory) Close(context.Context) error { m.Closed++; return nil }
