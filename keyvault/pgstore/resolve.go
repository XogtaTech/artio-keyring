package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrUnknownSubject means a subject has no key in this vault.
//
// Distinct from ErrShredded, and the difference is the whole product: an
// unknown subject was never protected here, where a shredded one was and was
// deliberately destroyed. Reporting the second as the first would turn an
// erasure into a lookup miss.
var ErrUnknownSubject = errors.New("pgstore: no key for this subject")

// subjectRow is what the table holds for one live subject. wrapped is nil for
// one that holds no key of its own: an identifier linked before it was ever
// seen in a load, or a master nobody has loaded under.
type subjectRow struct {
	subject   string
	canonical string
	keyID     string
	wrapped   []byte
	version   int
}

// Resolve returns the keys that open values already written, minting nothing.
//
// keyIDs[i] is the key id the value of subjects[i] carries. It is needed
// because a person can hold several keys: a link leaves what was written
// before it under each identifier's own key and puts what comes after under
// the master's. Any identifier of the person names all of them, so the value
// says which key and the subject says whose. A key id that is none of the
// person's comes back with no DEK, and the value does not open. A nil keyIDs
// asks for the key a new value would be sealed under.
//
// An erased person is refused by every one of their names (ErrShredded), and a
// subject with no row, or whose person has never held a key, is
// ErrUnknownSubject.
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
func (s *Store) Resolve(ctx context.Context, subjects, keyIDs []string) ([]Key, error) {
	return s.resolve(ctx, s.pool, false, subjects, keyIDs)
}

// ResolveHeld is Resolve for a reveal: it holds the subjects' rows (FOR
// SHARE, in a transaction) until release is called, which the caller does
// once the values have been answered. An erasure locks the same rows FOR
// UPDATE, so it waits for every reveal in flight on them, on any vault
// process; and a reveal that arrives during an erasure waits for it and then
// reads the subject as erased. No value is revealed after its subject's
// erased_at. Holding the subject's own row is enough to keep the whole person
// as they are: an erasure and a link lock every row of a person before they
// change any. release must be called, also on an error (it is then a no-op).
//
// A read-only vault cannot lock rows on its standby: it resolves as Resolve
// does, and an erasure reaches it as the standby replays it.
func (s *Store) ResolveHeld(ctx context.Context, subjects, keyIDs []string) (keys []Key, release func(), err error) {
	release = func() {}
	if s.role == RoleReadOnly {
		keys, err = s.resolve(ctx, s.pool, false, subjects, keyIDs)
		return keys, release, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, release, fmt.Errorf("pgstore: begin: %w", err)
	}
	release = func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }
	keys, err = s.resolve(ctx, tx, true, subjects, keyIDs)
	if err != nil {
		release()
		return nil, func() {}, err
	}
	return keys, release, nil
}

func (s *Store) resolve(ctx context.Context, q querier, hold bool, subjects, keyIDs []string) ([]Key, error) {
	if keyIDs != nil && len(keyIDs) != len(subjects) {
		return nil, fmt.Errorf("pgstore: %d key ids for %d subjects; they are positional", len(keyIDs), len(subjects))
	}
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

	// Most values are under the key of a subject nobody has linked, and that
	// row is already here. Only the rest cost a look at the whole person.
	rows := make([]subjectRow, len(subjects))
	var linked []string
	asked := map[string]struct{}{}
	for i, subject := range subjects {
		if at, was := erased[subject]; was {
			return nil, &ErrShredded{Subject: subject, ShreddedAt: at}
		}
		row, ok := live[subject]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownSubject, subject)
		}
		if row.wrapped != nil && row.canonical == subject && (keyIDs == nil || keyIDs[i] == row.keyID) {
			rows[i] = row
			continue
		}
		if _, dup := asked[subject]; !dup {
			asked[subject] = struct{}{}
			linked = append(linked, subject)
		}
	}
	if len(linked) > 0 {
		people, err := s.lookupPeople(ctx, q, linked)
		if err != nil {
			return nil, err
		}
		for i, subject := range subjects {
			if _, ok := asked[subject]; !ok || rows[i].wrapped != nil {
				continue
			}
			p := people[subject]
			switch {
			case p == nil || p.erased == nil && len(p.keys) == 0:
				return nil, fmt.Errorf("%w: %q", ErrUnknownSubject, subject)
			case p.erased != nil:
				return nil, &ErrShredded{Subject: subject, ShreddedAt: *p.erased}
			case keyIDs != nil:
				rows[i] = p.keys[keyIDs[i]]
			default:
				rows[i] = p.current(subject)
			}
		}
	}

	unwrapped := map[string][]byte{}
	out := make([]Key, len(subjects))
	for i, subject := range subjects {
		row := rows[i]
		if row.wrapped == nil {
			out[i] = Key{Subject: subject}
			continue
		}
		dek, done := unwrapped[row.subject]
		if !done {
			// Opened as the row's own subject, which is who a key is sealed
			// for whatever the row has been linked to since, and under the
			// version the row recorded. During a rotation the estate holds rows
			// under both KEKs, and guessing between them is how a mis-recorded
			// version stays hidden until the old one goes.
			if dek, err = s.op.Unwrap(row.subject, row.version, row.wrapped); err != nil {
				return nil, fmt.Errorf("pgstore: unwrapping key for %s: %w", row.subject, err)
			}
			unwrapped[row.subject] = dek
		}
		out[i] = Key{Subject: subject, KeyID: row.keyID, DEK: dek}
	}
	return out, nil
}

// person is everything one identity holds, whichever of its names was asked.
type person struct {
	canonical string
	erased    *time.Time
	keys      map[string]subjectRow // by key id
}

// current is the key a new value for subject would be sealed under: the
// canonical's or, before anything has been written since the link, the
// subject's own.
func (p *person) current(subject string) subjectRow {
	var own subjectRow
	for _, row := range p.keys {
		switch row.subject {
		case p.canonical:
			return row
		case subject:
			own = row
		}
	}
	return own
}

// lookupPeople reads the whole person behind each subject, keyed by subject. A
// subject with no row is absent.
//
// It takes several statements, which must see one state of the database: a
// link or an erasure landing between them would show half a person. A reveal
// holds the subjects' rows, which stops both. Otherwise they run in one
// snapshot.
func (s *Store) lookupPeople(ctx context.Context, q querier, subjects []string) (map[string]*person, error) {
	if pool, ok := q.(*pgxpool.Pool); ok {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return nil, fmt.Errorf("pgstore: begin: %w", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		q = tx
	}
	ids, err := reachable(ctx, q, subjects)
	if err != nil {
		return nil, err
	}
	byRoot := map[string]*person{}
	everyone := make([]string, 0, len(ids.canonical))
	root := make(map[string]string, len(ids.canonical))
	for id := range ids.canonical {
		r := ids.root(id)
		root[id] = r
		everyone = append(everyone, id)
		p := byRoot[r]
		if p == nil {
			p = &person{canonical: r, keys: map[string]subjectRow{}}
			byRoot[r] = p
		}
		if at, gone := ids.erased[id]; gone {
			p.erased = &at
		}
	}
	live, _, err := s.lookupSubjects(ctx, q, false, everyone)
	if err != nil {
		return nil, err
	}
	for id, row := range live {
		if row.wrapped != nil {
			byRoot[root[id]].keys[row.keyID] = row
		}
	}
	out := make(map[string]*person, len(subjects))
	for _, subject := range subjects {
		if r, ok := root[subject]; ok {
			out[subject] = byRoot[r]
		}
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
	// Every one, though most are shared: a subject can come with more than one
	// key, so having zeroed one for it says nothing about the next.
	for _, k := range keys {
		clear(k.DEK)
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
		r := subjectRow{subject: id, canonical: canonical, wrapped: ct}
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
