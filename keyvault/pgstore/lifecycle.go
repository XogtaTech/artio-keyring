package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// ErrLinkRefused means an identity cannot absorb or be absorbed.
var ErrLinkRefused = errors.New("pgstore: link refused")

// Link records that MDM resolved a subject to a master identity.
//
// Existing ciphertext is not rewritten. New data mints under the master's key,
// and an erasure destroys every key in the group — which is what makes a late
// association survivable without re-encrypting anything that already landed.
//
// Refused with ErrReplicationNotEnforced unless the commit will wait for a
// synchronous standby: an erasure after a failover that lost the link would
// destroy part of a person's keys and attest to all of them.
func (s *Store) Link(ctx context.Context, subject, master, authority, reference string) ([]string, error) {
	if err := s.refuseWrite("linking identities"); err != nil {
		return nil, err
	}
	for _, f := range []struct{ name, v string }{
		{"subject", subject}, {"master", master},
		{"authority", authority}, {"reference", reference},
	} {
		if strings.TrimSpace(f.v) == "" {
			return nil, fmt.Errorf("%w: %s is required — a link is permanent", ErrLinkRefused, f.name)
		}
	}

	if err := s.createSubjects(ctx, subject, master); err != nil {
		return nil, err
	}

	s.awaitStandbys(ctx)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("pgstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ids, err := lockIdentities(ctx, tx, subject, master)
	if err != nil {
		return nil, err
	}

	// A link involving an erased identity would either resurrect a key into a
	// live group or silently extend an erasure to data nobody erased. Asked
	// under the locks, so an erasure of either is wholly before this or after.
	for _, id := range []string{subject, master} {
		if at := ids.erasedAt(id); at != nil {
			return nil, fmt.Errorf("%w: %s was erased at %s",
				ErrLinkRefused, id, at.Format(time.RFC3339))
		}
	}

	// Point the subject, the master, and everything already pointing at either,
	// at what the master resolves to, which is not always the master itself: it
	// may have been linked to another identity already. Transitivity is handled
	// here rather than at read time so that resolution is a column lookup and
	// never a recursive walk. Where the two are one identity already, the named
	// master becomes the one it resolves to.
	canonical := ids.root(master)
	if ids.root(subject) == canonical {
		canonical = master
	}
	if err := ids.pointAt(ctx, tx, canonical); err != nil {
		return nil, fmt.Errorf("pgstore: linking %s: %w", subject, err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO identity_link (subject_id, master_id, authority, reference)
		VALUES ($1, $2, $3, $4)`, subject, master, authority, reference); err != nil {
		return nil, fmt.Errorf("pgstore: recording link: %w", err)
	}
	// After the row locks, which are where a link waits for other requests. A
	// refusal rolls everything back.
	if _, err := s.durabilityGate(ctx, tx); err != nil {
		return nil, err
	}

	group, err := groupOf(ctx, tx, canonical)
	if err != nil {
		return nil, err
	}
	if err := notify(ctx, tx, LinkChannel, canonical); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("pgstore: commit: %w", err)
	}

	// A link rewrites the canonical id of a whole group. Rather than reason
	// about which cached entries moved, drop them and let the next lookup
	// re-read: a merge is rare and a wrong canonical is not.
	s.index.Forget(group)
	return group, nil
}

// createSubjects makes sure each subject has a row, holding no key, for Link to
// lock. An MDM master often comes into being here.
//
// In a transaction of its own: a row inserted by the link's would be locked
// before the ones already there, out of subject order, and could deadlock with
// a mint. The commit does not wait for the standby, because the row alone says
// nothing and the link's commit, which does wait, comes after it.
// The gate and the erasure check still come first, so a link that will be
// refused leaves no row behind.
func (s *Store) createSubjects(ctx context.Context, subjects ...string) error {
	s.awaitStandbys(ctx)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("pgstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	found := map[string]bool{}
	erased := false
	rows, err := tx.Query(ctx,
		`SELECT subject_id, shredded_at IS NOT NULL FROM subject WHERE subject_id = ANY($1)`, subjects)
	if err != nil {
		return fmt.Errorf("pgstore: looking for %v: %w", subjects, err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var gone bool
		if err := rows.Scan(&id, &gone); err != nil {
			return fmt.Errorf("pgstore: looking for %v: %w", subjects, err)
		}
		found[id] = true
		erased = erased || gone
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("pgstore: looking for %v: %w", subjects, err)
	}
	if erased || !slices.ContainsFunc(subjects, func(id string) bool { return !found[id] }) {
		return nil
	}
	if _, err := s.durabilityGate(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = local`); err != nil {
		return fmt.Errorf("pgstore: creating %v: %w", subjects, err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO subject (subject_id, canonical_id)
		SELECT DISTINCT u.sid, u.sid FROM unnest($1::text[]) AS u(sid) ORDER BY u.sid
		ON CONFLICT (subject_id) DO NOTHING`, subjects); err != nil {
		return fmt.Errorf("pgstore: creating %v: %w", subjects, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("pgstore: creating %v: %w", subjects, err)
	}
	return nil
}

func groupOf(ctx context.Context, tx pgx.Tx, canonical string) ([]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT subject_id FROM subject WHERE canonical_id = $1 ORDER BY subject_id`, canonical)
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading group: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Attestation is the record of an erasure.
type Attestation struct {
	Subject       string
	Canonical     string
	Reason        string
	Identities    []string
	Datasets      []string
	KeysDestroyed []string
	ErasedAt      time.Time

	// Compliance places this erasure against the window the estate had to
	// action it. Nil when the request date was not supplied, which is itself
	// worth seeing in the evidence.
	Compliance *Compliance

	// PropagatedBy is when this erasure is guaranteed to be in force on every
	// vault process.
	//
	// Stated because an attestation that implies instantaneous effect is
	// making a claim no distributed system can keep. What can be kept is a
	// bound: the key is destroyed in the database at ErasedAt, and no process
	// anywhere will issue it after PropagatedBy. In practice the gap is
	// milliseconds; the document promises a day, and the difference is margin
	// rather than uncertainty.
	PropagatedBy time.Time

	// ConfirmedOnStandby is whether the erasure's commit waited for a
	// synchronous standby. False only while an authorised skip of the
	// replication gate is in force: the key is destroyed on the primary, and a
	// failover to a standby that missed the commit would bring it back.
	ConfirmedOnStandby bool

	// Retained describes a copy kept past this erasure under a retention
	// obligation, if there is one. An attestation that did not mention it
	// would be a false statement: operational access is gone, but the data is
	// not beyond reach, and the person asking has a right to be told which.
	Retained *RetainedCopy

	// OperatorsWord is which places an operator said are no more, as JSON: the proof that this
	// key is gone will rely on it.
	OperatorsWord json.RawMessage

	// LiveStoreGoneAt and DumpsGoneAt are when this person's key was proved to be gone from the
	// live store, and from the dumps that Artio keeps. Nil while there is no such proof, as for
	// every key that this erasure destroyed itself: the dates come after it, and whoever erases
	// the person once more is told. DumpsRecorded is that this vault has a record of dumps at all.
	LiveStoreGoneAt, DumpsGoneAt *time.Time
	DumpsRecorded                bool

	// DumpsWord is which places that kept dumps an operator said have none any more, as JSON: what
	// DumpsGoneAt relied on, and without a date what one will rely on. DumpsWordUnknown is that
	// the date is from before that was recorded, so that it may have relied on one.
	DumpsWord        json.RawMessage
	DumpsWordUnknown bool
	// DumpsWaitFor is the places, by id, that may keep dumps: each has to answer that it has none
	// from before the erasure. 'unknown' is one that a restored vault does not know of.
	DumpsWaitFor []string

	// What could not be read after the erasure was done, so that the answer has to say so: anything of
	// the live store, of the dumps, or of the places that DumpsWaitFor is. Unread is why, for the log.
	LiveStoreUnread, DumpsUnread, WaitForUnread bool
	Unread                                      error
}

// tellSince fills in the dates of an erasure that destroyed nothing any more, from those that did.
// Each of them has to have a date, and the latest counts. A dump is without a key from the first
// one on that names its erasure: so the key is gone when none is kept that is older than that
// one, or than any after it.
//
// No date is before the erasure. That one is by the daemon's clock and the others by the
// database's. A clean-up that is proved came after it, so the later of the two is said; a dump
// counts when its date is not before it. An erasure that does not say whether it destroyed a key,
// as a release up to v1.7.1 wrote it, is taken for one that did.
//
// It is read after the commit, and only fills the answer: whatever goes wrong here is said in it, and
// the erasure stands. The last of the reads needs a right that a hardened server may not give.
func (s *Store) tellSince(ctx context.Context, att *Attestation, destroyed bool) {
	ctx, done := context.WithTimeout(ctx, tellWithin)
	defer done()
	read := func(what string, unread *bool, q string, args []any, into ...any) {
		if err := s.pool.QueryRow(ctx, q, args...).Scan(into...); err != nil {
			*unread = true
			att.Unread = errors.Join(att.Unread, fmt.Errorf("pgstore: reading %s: %w", what, err))
		}
	}
	read("what an operator said of servers and files", &att.LiveStoreUnread, `SELECT coalesce(`+remains.Words+`, '[]')`, nil, &att.OperatorsWord)
	if !destroyed {
		read("since when a key is gone from the live store", &att.LiveStoreUnread, `
			SELECT CASE WHEN bool_and(live_store_gone_at IS NOT NULL) THEN max(greatest(live_store_gone_at, erased_at)) END
			  FROM erasure_event WHERE canonical_id = ANY ($1) AND key_destroyed IS NOT FALSE`, []any{att.Identities}, &att.LiveStoreGoneAt)
	}
	read("whether there is a record of dumps", &att.DumpsUnread, `SELECT EXISTS (SELECT 1 FROM vault_dump)`, nil, &att.DumpsRecorded)
	if !destroyed {
		read("since when a key is gone from the dumps", &att.DumpsUnread, `
			SELECT CASE WHEN bool_and(dumps IS NOT NULL) THEN max(dumps) END FROM (
			       SELECT (`+datedBy("older_gone_at")+`) AS dumps FROM erasure_event e WHERE canonical_id = ANY ($1) AND key_destroyed IS NOT FALSE) x`,
			[]any{att.Identities}, &att.DumpsGoneAt)
	}
	// With a date everything that the rows with the dates relied on, which is written once, and without
	// one everything there is. No times are compared, for the reason that remains.Words has.
	read("what an operator said of dumps", &att.DumpsUnread, `
		WITH d AS (SELECT d.relied_on FROM erasure_event e CROSS JOIN LATERAL (`+datedBy("*")+`) d
		            WHERE $2::timestamptz IS NOT NULL AND e.canonical_id = ANY ($1) AND e.key_destroyed IS NOT FALSE)
		SELECT coalesce(jsonb_agg(jsonb_build_object('id', w.id, 'target', w.target, 'about', w.about, 'by', w.said_by, 'at', w.said_at) ORDER BY w.id), '[]'),
		       EXISTS (SELECT 1 FROM d WHERE relied_on IS NULL)
		  FROM dump_word w
		 WHERE $2::timestamptz IS NULL OR w.id IN (SELECT unnest(relied_on) FROM d)`, []any{att.Identities, att.DumpsGoneAt}, &att.DumpsWord, &att.DumpsWordUnknown)
	if att.DumpsGoneAt == nil {
		read("which places may keep a dump", &att.WaitForUnread, `SELECT ARRAY(SELECT dump_targets())`, nil, &att.DumpsWaitFor)
	}
}

// tellWithin is how long an erasure that is done waits for the rest of its answer.
var tellWithin = 5 * time.Second

// datedBy is SQL for the row of vault_dump whose date an erasure e has.
func datedBy(column string) string {
	return `SELECT ` + column + ` FROM vault_dump WHERE number >= (SELECT min(number) FROM vault_dump WHERE e.id = ANY (erasures))
		AND older_gone_at >= e.erased_at ORDER BY older_gone_at, number LIMIT 1`
}

// RetainedCopy is what survives an erasure under a legal obligation.
type RetainedCopy struct {
	Class     string
	ExpiresAt time.Time
}

// Request describes the instruction an erasure is acting on.
//
// RequestedAt is the day the estate received it, not the day someone got round
// to it. Without that, an attestation can say when the keys were destroyed and
// cannot say whether that was inside the window — which is the only question an
// assessor is actually going to ask.
type Request struct {
	Reason      string
	RequestedAt time.Time
}

// Compliance is how the erasure stands against the window it had.
type Compliance struct {
	RequestedAt  time.Time
	ActionedAt   time.Time
	DueBy        time.Time
	Elapsed      time.Duration
	Window       time.Duration
	WithinWindow bool
}

// Shred destroys operational access to every key held by a person.
//
// Erasure is of a person, not of an identifier. Where MDM resolved several
// source-local subjects to one master after the data landed, that person's
// ciphertext sits under several keys, and destroying one would leave the rest
// readable while the record claimed otherwise.
//
// Every identifier in the group is tombstoned, including ones that hold no key
// — the canonical usually does not — because the mint path resolves before it
// checks. Tombstoning only the identifiers that held keys is the defect this
// product shipped with once, and the schema now refuses to let it recur.
//
// Like a mint, an erasure is refused with ErrReplicationNotEnforced unless its
// commit will wait for a synchronous standby. A refusal changes nothing and
// can be retried.
func (s *Store) Shred(ctx context.Context, subject, reason string) (*Attestation, error) {
	return s.ShredRequest(ctx, subject, Request{Reason: reason})
}

// ShredRequest is Shred, told when the request arrived.
func (s *Store) ShredRequest(ctx context.Context, subject string, req Request) (*Attestation, error) {
	if err := s.refuseWrite("erasure"); err != nil {
		return nil, err
	}
	reason := req.Reason
	if strings.TrimSpace(reason) == "" {
		return nil, errors.New("pgstore: a reason is required; the attestation records it")
	}

	s.awaitStandbys(ctx)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("pgstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Lock the whole group for the duration, so a concurrent mint cannot
	// slip a key in between the tombstone and the commit, a concurrent link
	// cannot move part of the group, and the erasure waits for every reveal
	// holding one of its rows (ResolveHeld).
	ids, err := lockIdentities(ctx, tx, subject)
	if err != nil {
		return nil, err
	}
	if !ids.known(subject) {
		return nil, fmt.Errorf("pgstore: unknown subject %s", subject)
	}

	confirmed, err := s.durabilityGate(ctx, tx)
	if err != nil {
		return nil, err
	}

	// A vault that ran a release up to v1.6.4 may hold a group left in pieces
	// (deploy/identity/check.sql). Put this one together first, so that the
	// erasure is of the person whatever happened to their rows before.
	canonical := ids.root(subject)
	if err := ids.pointAt(ctx, tx, canonical); err != nil {
		return nil, fmt.Errorf("pgstore: gathering the group of %s: %w", subject, err)
	}

	// Whether anything is retained decides what this erasure means, so it is
	// read before the keys are destroyed and inside the same transaction.
	var retained *RetainedCopy
	var rClass string
	var rExpires time.Time
	err = tx.QueryRow(ctx, `
		SELECT r.class, r.expires_at
		  FROM retained_copy r JOIN subject s ON s.subject_id = r.subject_id
		 WHERE s.canonical_id = $1
		 ORDER BY r.expires_at DESC LIMIT 1`, canonical).Scan(&rClass, &rExpires)
	if err == nil {
		retained = &RetainedCopy{Class: rClass, ExpiresAt: rExpires}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("pgstore: reading retained copies: %w", err)
	}

	wasHeld := map[string]string{}
	var dropped [][]byte
	idRows, err := tx.Query(ctx, `
		SELECT subject_id, key_id, dek_ct FROM subject
		 WHERE canonical_id = $1 AND dek_ct IS NOT NULL`, canonical)
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading keys to destroy: %w", err)
	}
	for idRows.Next() {
		var id string
		var keyID *string
		var ct []byte
		if err := idRows.Scan(&id, &keyID, &ct); err != nil {
			idRows.Close()
			return nil, err
		}
		dropped = append(dropped, ct)
		if keyID != nil {
			wasHeld[id] = *keyID
		}
	}
	idRows.Close()
	if err := idRows.Err(); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	rows, err := tx.Query(ctx, `
		UPDATE subject
		   SET dek_ct = NULL, dek_version = NULL, shredded_at = COALESCE(shredded_at, $2),
		       -- The key id survives only where a retained copy does, because
		       -- an investigation has to be able to name the key it is
		       -- authorised to reach. Where nothing is retained it goes with
		       -- the rest: a name for a key nobody holds is a loose end.
		       key_id = CASE WHEN EXISTS (
		                       SELECT 1 FROM retained_copy r WHERE r.subject_id = subject.subject_id)
		                     THEN key_id ELSE NULL END
		 WHERE canonical_id = $1
		RETURNING subject_id, key_id`, canonical, now)
	if err != nil {
		return nil, fmt.Errorf("pgstore: shredding group: %w", err)
	}
	att := &Attestation{
		Subject: subject, Canonical: canonical, Reason: reason, ErasedAt: now,
		PropagatedBy:       now.Add(s.propagationSLA),
		ConfirmedOnStandby: confirmed,
		Retained:           retained,
	}
	if !req.RequestedAt.IsZero() {
		elapsed := now.Sub(req.RequestedAt)
		att.Compliance = &Compliance{
			RequestedAt:  req.RequestedAt,
			ActionedAt:   now,
			DueBy:        req.RequestedAt.Add(s.complianceWindow),
			Elapsed:      elapsed,
			Window:       s.complianceWindow,
			WithinWindow: elapsed <= s.complianceWindow,
		}
	}
	for rows.Next() {
		var id string
		var keyID *string
		if err := rows.Scan(&id, &keyID); err != nil {
			rows.Close()
			return nil, err
		}
		att.Identities = append(att.Identities, id)
		if wasHeld[id] != "" {
			att.KeysDestroyed = append(att.KeysDestroyed, wasHeld[id])
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(att.Identities) == 0 {
		return nil, fmt.Errorf("pgstore: unknown subject %s", subject)
	}

	dsRows, err := tx.Query(ctx, `
		SELECT DISTINCT d.dataset FROM dataset_sighting d
		  JOIN subject s ON s.subject_id = d.subject_id
		 WHERE s.canonical_id = $1 ORDER BY 1`, canonical)
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading datasets: %w", err)
	}
	for dsRows.Next() {
		var d string
		if err := dsRows.Scan(&d); err != nil {
			dsRows.Close()
			return nil, err
		}
		att.Datasets = append(att.Datasets, d)
	}
	dsRows.Close()
	if err := dsRows.Err(); err != nil {
		return nil, err
	}
	if att.Datasets == nil {
		att.Datasets = []string{}
	}
	if att.KeysDestroyed == nil {
		att.KeysDestroyed = []string{}
	}

	// The attestation is written in the transaction that destroys the keys.
	// One that could outlive its own erasure, or be written for one that did
	// not commit, is worse than none.
	// Announced inside this transaction, so it is delivered only if the
	// erasure commits.
	if err := notify(ctx, tx, ShredChannel, canonical); err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO erasure_event
			(subject_id, canonical_id, reason, identities, datasets, keys_destroyed,
			 retained_until, erased_at, key_destroyed)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		subject, canonical, reason, att.Identities, att.Datasets, att.KeysDestroyed,
		retainedUntil(retained), now, len(dropped) > 0,
	); err != nil {
		return nil, fmt.Errorf("pgstore: recording attestation: %w", err)
	}
	if err := writeNotes(ctx, tx, dropped); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("pgstore: commit: %w", err)
	}

	// Tombstone after the commit, never before: an index that says "erased"
	// for a transaction that then rolled back would refuse keys to someone who
	// was never erased, and no amount of retrying would fix it.
	//
	// This is the part Artio Custody does not have. Its mappings are never removed,
	// so its lookup structure can be append-only; Artio Keyring exists to remove
	// them, so every identifier in the group is remembered as erased rather
	// than dropped. Dropping would mean absence, and absence means "ask the
	// database", which on the next batch means minting a fresh key for someone
	// the attestation says is gone.
	s.index.NoteErased(att.Identities, now)
	s.tellSince(ctx, att, len(dropped) > 0)
	return att, nil
}

// SubjectState is what a read-only probe reports.
type SubjectState struct {
	Subject    string
	Canonical  string
	State      string // live | erased | unknown
	KeyID      string
	Group      []string
	Datasets   []string
	ShreddedAt *time.Time
}

// Subject reports what is known about a person, and changes nothing.
//
// The first implementation answered this by requesting a key, because a key
// request distinguishes live from erased without a dedicated call. That path
// mints on a miss, so asking about someone who had never appeared in a load
// created them and then reported them live — a true answer whose only cause
// was the question. An auditor sampling identifiers would have populated the
// vault with the sample.
//
// "unknown" is a distinct state for the same reason: no key has ever been
// issued is a different fact from live, and the old probe could not say it.
func (s *Store) Subject(ctx context.Context, subject string) (*SubjectState, error) {
	st := &SubjectState{Subject: subject, State: "unknown", Canonical: subject}

	var canonical string
	var keyID *string
	var hasKey bool
	var at *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT canonical_id, key_id, dek_ct IS NOT NULL, shredded_at
		  FROM subject WHERE subject_id = $1`, subject).
		Scan(&canonical, &keyID, &hasKey, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading subject: %w", err)
	}
	st.Canonical = canonical

	// The identity's state governs: a person is erased as a person, and an
	// identifier never shredded in its own right is still erased if its
	// identity was.
	var canonShredded *time.Time
	var canonKey *string
	var canonHasKey bool
	err = s.pool.QueryRow(ctx, `
		SELECT shredded_at, key_id, dek_ct IS NOT NULL
		  FROM subject WHERE subject_id = $1`, canonical).
		Scan(&canonShredded, &canonKey, &canonHasKey)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("pgstore: reading canonical: %w", err)
	}

	switch {
	case at != nil:
		st.State, st.ShreddedAt = "erased", at
	case canonShredded != nil:
		st.State, st.ShreddedAt = "erased", canonShredded
	case hasKey:
		st.State = "live"
		if keyID != nil {
			st.KeyID = *keyID
		}
	case canonHasKey:
		st.State = "live"
		if canonKey != nil {
			st.KeyID = *canonKey
		}
	}

	rows, err := s.pool.Query(ctx,
		`SELECT subject_id FROM subject WHERE canonical_id = $1 ORDER BY subject_id`, canonical)
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading group: %w", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		st.Group = append(st.Group, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	dsRows, err := s.pool.Query(ctx, `
		SELECT DISTINCT d.dataset FROM dataset_sighting d
		  JOIN subject s ON s.subject_id = d.subject_id
		 WHERE s.canonical_id = $1 ORDER BY 1`, canonical)
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading datasets: %w", err)
	}
	defer dsRows.Close()
	for dsRows.Next() {
		var d string
		if err := dsRows.Scan(&d); err != nil {
			return nil, err
		}
		st.Datasets = append(st.Datasets, d)
	}
	return st, dsRows.Err()
}

func retainedUntil(r *RetainedCopy) *time.Time {
	if r == nil {
		return nil
	}
	return &r.ExpiresAt
}
