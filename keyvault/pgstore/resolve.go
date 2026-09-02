package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrUnknownSubject means a subject has no key in this vault.
//
// Distinct from ErrShredded, and the difference is the whole product: an
// unknown subject was never protected here, where a shredded one was and was
// deliberately destroyed. Reporting the second as the first would turn an
// erasure into a lookup miss.
var ErrUnknownSubject = errors.New("pgstore: no key for this subject")

// Resolve returns the keys for subjects that already exist, minting nothing.
//
// Decryption resolves; it never mints. A read-back of a subject this vault has
// never seen is a caller error rather than a reason to create a key, and
// minting on a read path would quietly manufacture the very thing an erasure
// destroyed.
//
// Served from the in-memory index, so a resolve costs no round trip. The
// unwrap binds to the canonical id rather than the subject, matching how the
// key was wrapped: linked identities share one key, and it is the group that
// names it.
//
// The returned DEKs are live key material. The caller must Zero them.
func (s *Store) Resolve(ctx context.Context, subjects []string) ([]Key, error) {
	// An index miss is not proof of absence. The index is loaded at startup and
	// kept current by notification, so a subject minted since — by this vault or
	// by another writing to the same database — may not be in it yet. Treating a
	// miss as "no such subject" would refuse to open data this vault really did
	// protect, so a miss falls through to the table and only then decides.
	missing := make([]string, 0)
	for _, subject := range subjects {
		if _, _, found, gone := s.index.Lookup(subject); !found && !gone {
			missing = append(missing, subject)
		}
	}
	fallback := map[string]indexEntry{}
	shreddedAt := map[string]time.Time{}
	if len(missing) > 0 {
		var err error
		if fallback, shreddedAt, err = s.lookupSubjects(ctx, missing); err != nil {
			return nil, err
		}
	}

	out := make([]Key, len(subjects))
	unwrapped := map[string][]byte{}
	for i, subject := range subjects {
		e, erasedAt, found, gone := s.index.Lookup(subject)
		if !found && !gone {
			if at, was := shreddedAt[subject]; was {
				gone, erasedAt = true, at
			} else if fe, ok := fallback[subject]; ok {
				e, found = fe, true
			}
		}
		if gone {
			return nil, &ErrShredded{Subject: subject, ShreddedAt: erasedAt}
		}
		if !found {
			return nil, fmt.Errorf("%w: %q", ErrUnknownSubject, subject)
		}
		dek, done := unwrapped[e.canonical]
		if !done {
			var err error
			if dek, err = s.op.Unwrap(e.canonical, e.wrapped); err != nil {
				return nil, fmt.Errorf("pgstore: unwrapping key for %s: %w", e.canonical, err)
			}
			unwrapped[e.canonical] = dek
		}
		out[i] = Key{Subject: subject, KeyID: e.keyID, DEK: dek}
	}
	return out, nil
}

// Zero overwrites the key material in a slice of keys.
//
// Best effort, and worth stating why it is still worth doing: Go's collector
// may already have copied a slice, so this cannot promise no residue. What it
// does promise is that the vault does not leave a live DEK sitting in a
// long-lived buffer after it has finished with it, which is the difference
// between a core dump exposing one request and one exposing an hour of them.
func Zero(keys []Key) {
	seen := map[string]bool{}
	for _, k := range keys {
		if k.DEK == nil || seen[k.Subject] {
			continue
		}
		seen[k.Subject] = true
		for i := range k.DEK {
			k.DEK[i] = 0
		}
	}
}

// lookupSubjects reads subjects the index did not have, returning what each one
// is: a live entry, or the moment it was erased.
func (s *Store) lookupSubjects(ctx context.Context, subjects []string) (
	map[string]indexEntry, map[string]time.Time, error,
) {
	live := map[string]indexEntry{}
	erased := map[string]time.Time{}
	rows, err := s.pool.Query(ctx, `
		SELECT subject_id, canonical_id, key_id, dek_ct, shredded_at
		  FROM subject WHERE subject_id = ANY($1)`, subjects)
	if err != nil {
		return nil, nil, fmt.Errorf("pgstore: resolving subjects: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var canonical, keyID *string
		var ct []byte
		var at *time.Time
		if err := rows.Scan(&id, &canonical, &keyID, &ct, &at); err != nil {
			return nil, nil, fmt.Errorf("pgstore: scanning subject: %w", err)
		}
		if at != nil {
			erased[id] = *at
			continue
		}
		if ct == nil {
			continue // no key: an erased row whose tombstone is the null dek
		}
		e := indexEntry{canonical: id, wrapped: ct}
		if canonical != nil {
			e.canonical = *canonical
		}
		if keyID != nil {
			e.keyID = *keyID
		}
		live[id] = e
	}
	return live, erased, rows.Err()
}
