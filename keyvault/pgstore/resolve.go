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

// subjectRow is what the table holds for one subject.
type subjectRow struct {
	canonical string
	keyID     string
	wrapped   []byte
	version   int
}

// Resolve returns the keys for subjects that already exist, minting nothing.
//
// Decryption resolves; it never mints. A read-back of a subject this vault has
// never seen is a caller error rather than a reason to create a key, and
// minting on a read path would quietly manufacture the very thing an erasure
// destroyed.
//
// The index is consulted first, but only for what it holds: whether a subject
// was erased. That refusal has to be immediate and authoritative — an erased
// subject must not be answered while a query is in flight — and it is the one
// question the index can settle alone. The key material for this path comes
// from the row. The index does hold wrapped DEKs — the delta in memory and,
// with -index, the mapped file's 100-byte records (see index.go and
// core/shardidx), which is what lets KeysWithRetention serve a known subject
// without a query — but Resolve does not use them: a read-back is the
// privileged, lower-volume direction, and it answers from the database row,
// which is authoritative, rather than from a copy that may be stale. Wrapped
// is still key material under the KEK, so the mapped file is written 0600 and
// is to be handled like a backup.
//
// The returned DEKs are live key material. The caller must Zero them.
func (s *Store) Resolve(ctx context.Context, subjects []string) ([]Key, error) {
	return s.resolve(ctx, s.pool, false, subjects)
}

// ResolveHeld is Resolve for a reveal: it holds the subjects' rows (FOR
// SHARE, in a transaction) until release is called, which the caller does
// once the values have been answered. An erasure locks the same rows FOR
// UPDATE, so it waits for every reveal in flight on them, on any vault
// process; and a reveal that arrives during an erasure waits for it and then
// reads the subject as erased. No value is revealed after its subject's
// erased_at. release must be called, also on an error (it is then a no-op).
//
// A read-only vault cannot lock rows on its standby: it resolves as Resolve
// does, and an erasure reaches it as the standby replays it.
func (s *Store) ResolveHeld(ctx context.Context, subjects []string) (keys []Key, release func(), err error) {
	release = func() {}
	if s.role == RoleReadOnly {
		keys, err = s.resolve(ctx, s.pool, false, subjects)
		return keys, release, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, release, fmt.Errorf("pgstore: begin: %w", err)
	}
	release = func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }
	keys, err = s.resolve(ctx, tx, true, subjects)
	if err != nil {
		release()
		return nil, func() {}, err
	}
	return keys, release, nil
}

func (s *Store) resolve(ctx context.Context, q querier, hold bool, subjects []string) ([]Key, error) {
	distinct := make([]string, 0, len(subjects))
	seen := make(map[string]struct{}, len(subjects))
	for _, subject := range subjects {
		if _, at, _, gone := s.index.Lookup(subject); gone {
			return nil, &ErrShredded{Subject: subject, ShreddedAt: at}
		}
		if _, dup := seen[subject]; dup {
			continue
		}
		seen[subject] = struct{}{}
		distinct = append(distinct, subject)
	}

	live, erased, err := s.lookupSubjects(ctx, q, hold, distinct)
	if err != nil {
		return nil, err
	}

	unwrapped := map[string][]byte{}
	out := make([]Key, len(subjects))
	for i, subject := range subjects {
		if at, was := erased[subject]; was {
			return nil, &ErrShredded{Subject: subject, ShreddedAt: at}
		}
		row, ok := live[subject]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownSubject, subject)
		}
		dek, done := unwrapped[row.canonical]
		if !done {
			// Opened under the version the row recorded. During a rotation the
			// estate holds rows under both keys, and guessing between them is
			// how a mis-recorded version stays hidden until the old key goes.
			if dek, err = s.op.Unwrap(row.canonical, row.version, row.wrapped); err != nil {
				return nil, fmt.Errorf("pgstore: unwrapping key for %s: %w", row.canonical, err)
			}
			unwrapped[row.canonical] = dek
		}
		out[i] = Key{Subject: subject, KeyID: row.keyID, DEK: dek}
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

// lookupSubjects reads what the table holds for these subjects: the live ones
// with their key material, and the moment each erased one was destroyed.
// With hold, the rows are locked FOR SHARE until q's transaction ends.
func (s *Store) lookupSubjects(ctx context.Context, q querier, hold bool, subjects []string) (
	map[string]subjectRow, map[string]time.Time, error,
) {
	live := map[string]subjectRow{}
	erased := map[string]time.Time{}
	if len(subjects) == 0 {
		return live, erased, nil
	}
	query := `
		SELECT subject_id, canonical_id, key_id, dek_ct, dek_version, shredded_at
		  FROM subject WHERE subject_id = ANY($1)`
	if hold {
		query += ` ORDER BY subject_id FOR SHARE`
	}
	rows, err := q.Query(ctx, query, subjects)
	if err != nil {
		return nil, nil, fmt.Errorf("pgstore: resolving subjects: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, canonical string
		var keyID *string
		var ct []byte
		var version *int
		var at *time.Time
		if err := rows.Scan(&id, &canonical, &keyID, &ct, &version, &at); err != nil {
			return nil, nil, fmt.Errorf("pgstore: scanning subject: %w", err)
		}
		if at != nil {
			erased[id] = *at
			continue
		}
		if ct == nil {
			continue // live, but holds no key of its own: an alias or a master
		}
		r := subjectRow{canonical: canonical, wrapped: ct}
		if keyID != nil {
			r.keyID = *keyID
		}
		if version != nil {
			r.version = *version
		}
		live[id] = r
	}
	return live, erased, rows.Err()
}
