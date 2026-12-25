package pgstore

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrNoRetainedCopy means there is nothing to investigate: the subject was
// either never under an obligation, or its copy has been purged.
var ErrNoRetainedCopy = errors.New("pgstore: no retained copy")

// ErrHoldLive means a retained copy cannot be purged because its obligation
// has not expired.
var ErrHoldLive = errors.New("pgstore: retention obligation has not expired")

// Classes maps a retention class to how many days it obliges.
//
// Parameter driven, because the obligations are the estate's and not ours. An
// attestation is only as truthful as the schedule it was given.
type Classes map[string]int

// ParseClasses reads "aml:2555,kyc:1825".
func ParseClasses(spec string) (Classes, error) {
	out := Classes{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, days, ok := strings.Cut(part, ":")
		if !ok {
			return nil, fmt.Errorf("pgstore: retention class %q is not name:days", part)
		}
		n, err := strconv.Atoi(strings.TrimSpace(days))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("pgstore: retention class %q: days must be a positive integer", part)
		}
		out[strings.TrimSpace(name)] = n
	}
	return out, nil
}

// Hold is a retention obligation over one identity.
type Hold struct {
	Subject   string
	Class     string
	ExpiresAt time.Time
	Expired   bool
}

// applyHold retains a copy of the subject's key under the restricted KEK.
//
// Called when a load declares a retention class, which is the moment the
// obligation attaches — not the moment the key was minted. An existing
// customer taking a product that carries an AML obligation acquires the
// obligation then, and if the copy were only taken at mint time they would have
// the hold recorded with nothing retained under it.
//
// Where an obligation already exists, the longer one governs. Merging two
// identities merges their obligations, and releasing a copy that another of a
// person's identifiers is still required to retain would be a breach dressed
// up as tidiness.
func (s *Store) applyHold(ctx context.Context, tx pgx.Tx, subject, canonical, class string, days int) error {
	if err := s.needRestricted("retaining a key under a retention class"); err != nil {
		return err
	}
	expires := time.Now().UTC().AddDate(0, 0, days)

	// Every identifier in the group gets a copy, because any of them may be the
	// one an investigation names: of its own key where it holds one, since that
	// is the only key that opens what was written before it was linked, and of
	// the canonical's otherwise.
	rows, err := tx.Query(ctx, `
		SELECT subject_id, dek_ct, COALESCE(dek_version, 0) FROM subject
		 WHERE canonical_id = $1 ORDER BY subject_id`, canonical)
	if err != nil {
		return fmt.Errorf("pgstore: reading keys for hold: %w", err)
	}
	var group []string
	held := map[string]subjectRow{}
	for rows.Next() {
		var r subjectRow
		if err := rows.Scan(&r.subject, &r.wrapped, &r.version); err != nil {
			rows.Close()
			return fmt.Errorf("pgstore: reading keys for hold: %w", err)
		}
		group = append(group, r.subject)
		if r.wrapped != nil {
			held[r.subject] = r
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("pgstore: reading keys for hold: %w", err)
	}

	for _, sub := range group {
		key, ok := held[sub]
		if !ok {
			if key, ok = held[canonical]; !ok {
				continue // nothing live to retain
			}
		}
		dek, err := s.op.Unwrap(key.subject, key.version, key.wrapped)
		if err != nil {
			return fmt.Errorf("pgstore: unwrapping for hold: %w", err)
		}
		// A copy that is there already and has this very key stays as it is, and only its
		// expiry moves. A link can have changed which key that is, so it is opened to see. One
		// made anew at each load would leave the one before it in the table's file, each time.
		old := note{kek: KindRestricted}
		err = tx.QueryRow(ctx, `SELECT dek_ct, dek_version FROM retained_copy WHERE subject_id = $1 FOR UPDATE`, sub).Scan(&old.wrapped, &old.version)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			clear(dek)
			return fmt.Errorf("pgstore: reading the copy retained for %s: %w", sub, err)
		}
		if err == nil && s.holds(key.subject, old, dek) {
			clear(dek)
			if _, err := tx.Exec(ctx, `
				UPDATE retained_copy
				   SET class = CASE WHEN $3 > expires_at THEN $2 ELSE class END, expires_at = GREATEST(expires_at, $3)
				 WHERE subject_id = $1`, sub, class, expires); err != nil {
				return fmt.Errorf("pgstore: extending the copy retained for %s: %w", sub, err)
			}
			continue
		}
		if err == nil {
			if err := writeNotes(ctx, tx, nil, []note{old}); err != nil {
				clear(dek)
				return err
			}
		}
		// Sealed for the subject whose key it is, which is how an investigation
		// tells whose copy it opened. It takes the restricted set's current
		// version, which need not be the operational one: the two rotate on
		// their own schedules, and a copy that recorded the wrong set's version
		// could not be opened by the investigation it exists for.
		restricted, restrictedVersion, err := s.restricted.Wrap(key.subject, dek)
		clear(dek)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO retained_copy (subject_id, dek_ct, dek_version, class, expires_at)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (subject_id) DO UPDATE
			   SET dek_ct      = EXCLUDED.dek_ct,
			       dek_version = EXCLUDED.dek_version,
			       class       = CASE WHEN EXCLUDED.expires_at > retained_copy.expires_at
			                          THEN EXCLUDED.class ELSE retained_copy.class END,
			       expires_at  = GREATEST(retained_copy.expires_at, EXCLUDED.expires_at)`,
			sub, restricted, restrictedVersion, class, expires); err != nil {
			return fmt.Errorf("pgstore: retaining copy for %s: %w", sub, err)
		}
	}
	return nil
}

// holds is whether a retained copy is of this key, sealed for its owner under the restricted
// KEK that is current.
func (s *Store) holds(owner string, copied note, dek []byte) bool {
	if copied.version != s.restricted.Version() {
		return false
	}
	has, err := s.restricted.Unwrap(owner, copied.version, copied.wrapped)
	if err != nil {
		return false
	}
	defer clear(has)
	return subtle.ConstantTimeCompare(has, dek) == 1
}

// Holds lists retention obligations, soonest to expire first.
func (s *Store) Holds(ctx context.Context, within time.Duration) ([]Hold, error) {
	q := `SELECT subject_id, class, expires_at FROM retained_copy`
	args := []any{}
	if within > 0 {
		q += ` WHERE expires_at <= $1`
		args = append(args, time.Now().UTC().Add(within))
	}
	q += ` ORDER BY expires_at`

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading holds: %w", err)
	}
	defer rows.Close()

	now := time.Now().UTC()
	var out []Hold
	for rows.Next() {
		var h Hold
		if err := rows.Scan(&h.Subject, &h.Class, &h.ExpiresAt); err != nil {
			return nil, err
		}
		h.Expired = !h.ExpiresAt.After(now)
		out = append(out, h)
	}
	return out, rows.Err()
}

// Investigation is a read of a retained copy.
type Investigation struct {
	Subject   string
	Canonical string
	KeyID     string
	Class     string
	DEK       []byte
	ExpiresAt time.Time
	ReadAt    time.Time

	// ConfirmedOnStandby is whether the record of this read waited for a
	// synchronous standby; false only under an authorised skip of the gate.
	ConfirmedOnStandby bool
}

// Investigate returns the retained key for a subject under a named authority.
//
// The record is written in the same transaction that returns the key, and
// before the caller can do anything with it. An investigation whose audit
// entry depends on the caller remembering to write one is not audited. Nor is
// one whose entry a failover can lose, so without a synchronous standby the
// read is refused with ErrReplicationNotEnforced and the key is never opened.
func (s *Store) Investigate(ctx context.Context, subject, authority, reference string) (*Investigation, error) {
	// Before anything is read: a read-only vault holds no restricted KEK, and
	// could not record the read if it did.
	if err := s.needRestricted("reading a retained copy"); err != nil {
		return nil, err
	}
	for _, f := range []struct{ name, v string }{
		{"authority", authority}, {"reference", reference},
	} {
		if strings.TrimSpace(f.v) == "" {
			return nil, fmt.Errorf("pgstore: %s is required to read a retained copy", f.name)
		}
	}

	s.awaitStandbys(ctx)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("pgstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ids, err := reachable(ctx, tx, []string{subject})
	if err != nil {
		return nil, err
	}
	if !ids.known(subject) {
		return nil, ErrNoRetainedCopy
	}
	canonical := ids.root(subject)

	inv := &Investigation{Subject: subject, Canonical: canonical}
	var wrapped []byte
	var retainedVersion int
	err = tx.QueryRow(ctx, `
		SELECT dek_ct, dek_version, class, expires_at FROM retained_copy WHERE subject_id = $1`, subject).
		Scan(&wrapped, &retainedVersion, &inv.Class, &inv.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoRetainedCopy
	}
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading retained copy: %w", err)
	}

	if inv.ConfirmedOnStandby, err = s.durabilityGate(ctx, tx); err != nil {
		return nil, err
	}

	dek, owner, err := s.openRetained(ids, subject, retainedVersion, wrapped)
	if err != nil {
		return nil, fmt.Errorf("pgstore: opening retained copy for %s: %w", subject, err)
	}
	// The name values carry for this key, which is its owner's: the copy kept
	// for one identifier can be of the key they share with another.
	var keyID *string
	if err := tx.QueryRow(ctx, `SELECT key_id FROM subject WHERE subject_id = $1`, owner).Scan(&keyID); err != nil {
		return nil, fmt.Errorf("pgstore: naming the retained key for %s: %w", subject, err)
	}
	if keyID != nil {
		inv.KeyID = *keyID
	}
	inv.DEK = dek
	inv.ReadAt = time.Now().UTC()

	if _, err := tx.Exec(ctx, `
		INSERT INTO investigation_event
			(subject_id, canonical_id, key_id, authority, reference, class, read_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		subject, canonical, inv.KeyID, authority, reference, inv.Class, inv.ReadAt,
	); err != nil {
		return nil, fmt.Errorf("pgstore: recording investigation: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("pgstore: commit: %w", err)
	}
	return inv, nil
}

// openRetained opens a retained copy and says whose key it is.
//
// The copy is sealed for the subject whose key it was, and the row does not say
// which: its own or, for one that shared a key, its canonical's at the time,
// which a later link may have changed. Only the right name opens it, so the
// person's names are tried, the likely ones first.
func (s *Store) openRetained(ids identities, subject string, version int, wrapped []byte) (dek []byte, owner string, err error) {
	names := []string{subject, ids.root(subject)}
	for _, id := range slices.Sorted(maps.Keys(ids.canonical)) {
		if !slices.Contains(names[:2], id) {
			names = append(names, id)
		}
	}
	for _, name := range names {
		if dek, err = s.restricted.Unwrap(name, version, wrapped); err == nil {
			return dek, name, nil
		}
	}
	return nil, "", err
}

// Purged is one retained copy destroyed.
type Purged struct {
	Subject   string
	Class     string
	ExpiresAt time.Time
	Early     bool
}

// Purge destroys retained copies whose obligation has expired.
//
// With a subject, that one identity; without, every expired copy. `early`
// overrides the expiry check and is recorded as such — there are legitimate
// reasons (a court order vacating a hold) and the audit trail has to be able
// to tell them from a mistake.
//
// When there is something to destroy, it is refused with
// ErrReplicationNotEnforced unless the commit will wait for a synchronous
// standby, for the reason an erasure is.
func (s *Store) Purge(ctx context.Context, subject, reason string, early bool) ([]Purged, error) {
	if err := s.refuseWrite("purging a retained copy"); err != nil {
		return nil, err
	}
	if strings.TrimSpace(reason) == "" {
		return nil, errors.New("pgstore: a reason is required to purge a retained copy")
	}

	s.awaitStandbys(ctx)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("pgstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()
	q := `SELECT subject_id, class, expires_at, dek_ct, dek_version FROM retained_copy`
	var args []any
	switch {
	case subject != "" && early:
		q += ` WHERE subject_id = $1`
		args = append(args, subject)
	case subject != "":
		q += ` WHERE subject_id = $1 AND expires_at <= $2`
		args = append(args, subject, now)
	default:
		q += ` WHERE expires_at <= $1`
		args = append(args, now)
	}
	q += ` FOR UPDATE`

	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("pgstore: selecting copies to purge: %w", err)
	}
	var out []Purged
	var notes []note
	for rows.Next() {
		var p Purged
		n := note{kek: KindRestricted}
		if err := rows.Scan(&p.Subject, &p.Class, &p.ExpiresAt, &n.wrapped, &n.version); err != nil {
			rows.Close()
			return nil, err
		}
		p.Early = p.ExpiresAt.After(now)
		out, notes = append(out, p), append(notes, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if len(out) == 0 {
		// Distinguish "nothing was due" from "this one is not due yet": the
		// second is a refusal an operator needs to see, not a quiet no-op.
		if subject != "" {
			var expires time.Time
			err := tx.QueryRow(ctx,
				`SELECT expires_at FROM retained_copy WHERE subject_id = $1`, subject).Scan(&expires)
			if err == nil {
				return nil, fmt.Errorf("%w: %s is retained until %s",
					ErrHoldLive, subject, expires.Format(time.RFC3339))
			}
			return nil, ErrNoRetainedCopy
		}
		return nil, nil
	}

	if _, err := s.durabilityGate(ctx, tx); err != nil {
		return nil, err
	}
	if err := writeNotes(ctx, tx, nil, notes); err != nil {
		return nil, err
	}
	for _, p := range out {
		if _, err := tx.Exec(ctx,
			`DELETE FROM retained_copy WHERE subject_id = $1`, p.Subject); err != nil {
			return nil, fmt.Errorf("pgstore: purging %s: %w", p.Subject, err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO purge_event (subject_id, class, expired_at, early, reason)
			VALUES ($1, $2, $3, $4, $5)`,
			p.Subject, p.Class, p.ExpiresAt, p.Early, reason); err != nil {
			return nil, fmt.Errorf("pgstore: recording purge: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("pgstore: commit: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out, nil
}
