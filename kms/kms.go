// Package kms is the line between fetching a data key from a key management
// service and using it.
//
// A Provider is the fetching side, one small package for each service. It
// authenticates, and it creates or opens one 32-byte data key under a named
// key of the service. It knows nothing of what the data key is for: no KEK, no
// vault, no kind, no version of ours, no file.
//
// Everything else is on the using side (package wrapped and the services that
// call it), which is written once and never asks which provider it has. Package
// open is the one place that turns a name into a provider. boundary_test.go
// fails when either side reaches across.
//
// So a new service is a new provider that passes the conformance suite in
// package kmstest, and nothing else changes (ADR 0003).
package kms

import (
	"context"
	"errors"
	"io/fs"
)

// DataKeyBytes is the length of a data key.
const DataKeyBytes = 32

// DataKey is a data key the KMS has just made.
type DataKey struct {
	// Key is the key in the clear. The caller clears it.
	Key []byte
	// Sealed is what Open takes to give Key back. It is text without spaces,
	// commas or line breaks, and holds no secret.
	Sealed string
	// Ref finds the request in the KMS's own log, when it names one.
	Ref string
}

// Provider fetches data keys from one KMS.
//
// aad is opaque. A provider whose KMS authenticates additional data passes it
// on, so that Open refuses a data key offered with another aad; one whose KMS
// does not ignores it. Nothing may rest on it: the using side binds what it
// stores itself.
//
// Each call is one try. An error for which errors.Is(err, ErrUnavailable) means
// the KMS did not answer and may if asked again; any other error is a refusal,
// final. No error holds a data key or a credential, whatever the KMS answered.
type Provider interface {
	Create(ctx context.Context, key, aad string) (DataKey, error)
	Open(ctx context.Context, key, sealed, aad string) (dataKey []byte, ref string, err error)

	// Where is what a person approves when they approve this KMS for that key. An error
	// is a name that is not a key's.
	Where(key string) (Where, error)

	// Close gives back what the provider obtained for itself, such as the token
	// of a login. A credential the operator supplied is left alone. A provider
	// may be used again after it.
	Close(ctx context.Context) error
}

// Where is a KMS as its settings name it.
type Where struct {
	Address string // where it is asked, with what sets that apart from any other place
	CAFile  string // the CA it is verified with; empty for the system's roots
}

// Settings are one KMS's settings, by the names its own clients use. Two at once
// can be of two KMSs, so a provider takes these and never the environment itself.
type Settings interface {
	Get(name string) string
	// Secret reads a credential by the caller's rule: from NAME_FILE. An unset one
	// is "" and no error.
	Secret(name string) (string, error)
}

// Wary are Settings that have a say when a credential file names another file to be read, by who has the
// first one: it is given what the open file is, and not what has its name by then.
type Wary interface {
	MayNameAFile(credential fs.FileInfo) error
}

// Inspector is a provider that can say what is wrong with a KMS key: that it
// may be exported, for one. It is silent about what its identity may not read.
type Inspector interface {
	Warnings(ctx context.Context, key string) []string
}

// ErrUnavailable marks an error that is the KMS not answering: a broken
// connection, a timeout, a throttle, a 5xx.
var ErrUnavailable = errors.New("the KMS did not answer")

// Unavailable marks err with ErrUnavailable.
func Unavailable(err error) error { return unavailable{err} }

type unavailable struct{ error }

func (u unavailable) Unwrap() []error { return []error{u.error, ErrUnavailable} }
