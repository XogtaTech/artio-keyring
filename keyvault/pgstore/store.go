// Package pgstore is Artio Keyring's durable storage.
//
// Every invariant that matters is a constraint in the schema rather than a
// convention in this file. The service is the thing most likely to be wrong;
// the database is the thing that has to refuse anyway.
package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
	"github.com/xogtatech/artio-keyring/core/rotation"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

// ErrShredded is returned for any request that would issue a key for a subject
// whose key has been destroyed.
type ErrShredded struct {
	Subject    string
	ShreddedAt time.Time
}

func (e *ErrShredded) Error() string {
	return fmt.Sprintf("pgstore: subject %s was erased at %s",
		e.Subject, e.ShreddedAt.Format(time.RFC3339))
}

// Store is the durable key store.
type Store struct {
	pool           *pgxpool.Pool
	op             *subjectkey.Set
	restricted     *subjectkey.Set
	vaultName      string
	rotationPolicy rotation.Policy
	classes        Classes
	index          *Index
	listener       listener

	// coverage is the cached answer to "which KEK versions hold live keys", so a
	// readiness probe does not scan the subject table. See coverage.go.
	coverage            coverageCache
	keks                kekState // see kekcheck.go
	propagationSLA      time.Duration
	complianceWindow    time.Duration
	role                Role
	skipReplicationGate bool
	skipReason          string
	skipUntil           time.Time
	standbys            standbyProofs // see standby.go

	// Keys this vault actually created, against keys a caller asked for that
	// already existed. Without the split, a mint benchmark and a resolve
	// benchmark produce the same number and neither can be told apart.
	// The zero Counter records nowhere.
	minted, existing metrics.Counter

	// Which path each batch took, and why a batch left memory. Without these a
	// resolve that has quietly fallen back to the database looks the same on
	// /metrics as one that has not, and the only symptom is throughput.
	memBatches                                metrics.Counter
	dbAsk, dbSighting, dbRetention            metrics.Counter
	recheckOK, recheckReplaced, recheckFailed metrics.Counter
}

// Options configures a Store.
type Options struct {
	Pool *pgxpool.Pool
	// Operational and Restricted are KEK sets rather than single keys, so a
	// rotation can run while the vault serves: the current version wraps
	// everything new and every version opens what it wrapped.
	//
	// Restricted is required of a primary and refused for a read-only vault:
	// see ReadOnly.
	Operational *subjectkey.Set
	Restricted  *subjectkey.Set

	// ReadOnly builds a vault that serves a standby: it resolves keys that
	// already exist and nothing else. It does not hold the restricted KEK —
	// retention holds and investigations are made at the primary, so a
	// read-only vault never needs it, and a compromise of one must not yield
	// it. Restricted must be nil. The role is decided before the store is
	// built (ProbeRole), because it decides which keys the process loads.
	ReadOnly bool

	// VaultName is what an authorization must name to permit a rotation here.
	// A production vault and a standby holding the same data are different
	// vaults for this purpose: approval to rotate one is not approval to
	// rotate the other.
	VaultName string

	// RotationPolicy is how many people must approve a rotation, and on what
	// terms. Zero means the default: two reviewers, neither of them the
	// requester, both having approved the commit that merged.
	RotationPolicy rotation.Policy

	// PropagationSLA is how long an erasure may take to reach every vault
	// process. Zero takes DefaultPropagationSLA.
	PropagationSLA time.Duration

	// ComplianceWindow is how long the estate has to action an erasure request
	// from the day it was received. Zero takes DefaultComplianceWindow.
	ComplianceWindow time.Duration

	// Classes are the retention obligations this deployment recognises. A
	// class a load names but the deployment does not know is refused rather
	// than defaulted: guessing how long to keep someone's key is not a
	// decision this software gets to make.
	Classes Classes

	SkipRepGate   bool
	SkipRepReason string

	// Metrics receives the mint counters; nil means metrics.Default.
	Metrics *metrics.Registry
}

// LoadIndex rebuilds the resolve index from the database.
//
// Called at startup. Until it returns, every lookup falls through to Postgres,
// which is correct but slow — an index that has not looked must not be allowed
// to claim a subject is absent.
func (s *Store) LoadIndex(ctx context.Context) error { return s.index.Load(ctx, s) }

// ReloadIndex drops the resolve index and loads it again, for a process whose
// database has moved. In between, every lookup asks the database.
//
// The listener moves first. What another process changes from then on is heard,
// and what it changed before is in what the load reads.
func (s *Store) ReloadIndex(ctx context.Context) error {
	s.index.Invalidate()
	if err := s.listener.restart(ctx); err != nil {
		return err
	}
	return s.index.Load(ctx, s)
}

// UseMappedIndex points the store's index at a built file before it is loaded.
// An empty path keeps every subject in the heap, which is what a vault that has
// never built one does.
func (s *Store) UseMappedIndex(path string) { s.index.UseMappedFile(path) }

// IndexCoverage reports how many subjects the built file covers and how many
// the delta carries on top of it.
func (s *Store) IndexCoverage() (mapped, delta int) { return s.index.Mapped() }

// IndexPeople says how many people are in the index file, in memory beside it, and in neither.
func (s *Store) IndexPeople() People { return s.index.People() }

// LimitIndexMemory is how many people outside the index file are held in memory at most. Zero is
// as many as there is memory for.
func (s *Store) LimitIndexMemory(people int) { s.index.room.max.Store(int64(people)) }

// IndexHeld reports how many wrapped keys and dataset sightings the index
// holds in memory.
func (s *Store) IndexHeld() (keys, sightings int) { return s.index.Held() }

// IndexMappedKeys reports how many wrapped keys the mapped file holds.
func (s *Store) IndexMappedKeys() int { return s.index.MappedKeys() }

// IndexStats reports the index's size and how much traffic it absorbs.
func (s *Store) IndexStats() (live, erased int, hits, misses uint64) {
	return s.index.Stats()
}

// DefaultPropagationSLA is how long an erasure may take to reach every vault
// process before the estate is in breach of its own attestation.
//
// Twenty-four hours, and it is a promise rather than a measurement. In practice
// a shred reaches other processes in milliseconds over LISTEN/NOTIFY, and the
// periodic resync below bounds it even where notifications never arrive at all.
// Stating the weaker number is what makes it a guarantee: an estate can hold
// the vault to twenty-four hours without knowing anything about its transport,
// and the transport can fail entirely without the promise breaking.
//
// It is deliberately far inside what regulation asks. GDPR Article 17 is
// "without undue delay"; a day is not a delay anyone has to explain.
const DefaultPropagationSLA = 24 * time.Hour

// DefaultComplianceWindow is how long the estate has to action an erasure
// request, counted from the day the request was received.
//
// One month, which is what GDPR Article 12(3) allows before an extension has to
// be justified. It is deliberately not zero, and the reason matters: a
// controller cannot act on receipt even if it wanted to. It has to establish
// that the requester is who they say they are, check whether a retention
// obligation or a litigation hold overrides the request, and confirm which
// datasets are in scope. Erasing first and verifying afterwards is how you
// destroy the wrong person's data on the word of whoever sent an email.
//
// So the useful question about an erasure is never "was it instant" — it is
// "how long did you take, and was that inside the window". This is the number
// the answer is measured against, and it is a parameter because the window
// differs by regime and by the extension a controller has claimed.
const DefaultComplianceWindow = 30 * 24 * time.Hour

// ComplianceWindow reports how long the estate has to action a request.
func (s *Store) ComplianceWindow() time.Duration { return s.complianceWindow }

// PropagationSLA reports how long an erasure may take to reach every process.
func (s *Store) PropagationSLA() time.Duration { return s.propagationSLA }

// New returns a Store.
//
// SkipRepGate exists for tests against a single node and for a first-run
// import, and it demands a reason so that the reason appears in a log rather
// than in someone's memory.
func New(o Options) (*Store, error) {
	if o.Pool == nil {
		return nil, errors.New("pgstore: pool is required")
	}
	if o.Operational == nil {
		return nil, errors.New("pgstore: the operational KEK is required")
	}
	switch {
	case o.ReadOnly && o.Restricted != nil:
		return nil, errors.New("pgstore: a read-only vault does not hold the restricted KEK; " +
			"retention holds and investigations are made at the primary")
	case !o.ReadOnly && o.Restricted == nil:
		return nil, errors.New("pgstore: both KEKs are required")
	case !o.ReadOnly && o.Operational.Label() == o.Restricted.Label():
		return nil, errors.New("pgstore: the two KEKs must have different labels")
	}
	if o.SkipRepGate && strings.TrimSpace(o.SkipRepReason) == "" {
		return nil, errors.New("pgstore: skipping the replication gate requires a reason")
	}
	sla := o.PropagationSLA
	if sla <= 0 {
		sla = DefaultPropagationSLA
	}
	window := o.ComplianceWindow
	if window <= 0 {
		window = DefaultComplianceWindow
	}
	reg := o.Metrics
	if reg == nil {
		reg = metrics.Default
	}
	keys := reg.NewCounter("artio_keyring_subject_keys_total",
		"Subject keys by whether this vault created them or found them.", "outcome")
	batches := reg.NewCounter("artio_keyring_resolve_batches_total",
		"Key batches by the path that answered them: memory, or database with the reason.",
		"path", "reason")
	rechecks := reg.NewCounter("artio_keyring_identity_rechecks_total",
		"Vault identity rechecks made by the memory path, by outcome.", "outcome")
	role := RolePrimary
	if o.ReadOnly {
		role = RoleReadOnly
	}
	return &Store{
		role:        role,
		minted:      keys.With("minted"),
		existing:    keys.With("existing"),
		memBatches:  batches.With("memory", ""),
		dbAsk:       batches.With("database", "key_not_held"),
		dbSighting:  batches.With("database", "sighting_needed"),
		dbRetention: batches.With("database", "retention_class"),
		recheckOK:   rechecks.With("ok"), recheckReplaced: rechecks.With("replaced"),
		recheckFailed: rechecks.With("error"),
		pool:          o.Pool, op: o.Operational, restricted: o.Restricted,
		vaultName: o.VaultName, rotationPolicy: policyOr(o.RotationPolicy),
		classes:          o.Classes,
		index:            NewIndex(),
		propagationSLA:   sla,
		complianceWindow: window,
		// Set directly only for tests against a single node. A daemon reaches
		// this through AuthoriseSkip, which consults the ratchet, demands the
		// acknowledgement phrase, and time-boxes the result.
		skipReplicationGate: o.SkipRepGate,
		skipReason:          o.SkipRepReason,
	}, nil
}

// Key is one subject's data encryption key.
type Key struct {
	Subject string
	KeyID   string
	DEK     []byte
	Minted  bool
}

// Keys resolves or mints keys for subjects, recording which dataset asked.
//
// Minting is gated on synchronous replication, and so is attaching a retention
// hold (KeysWithRetention); resolving is not. A batch that
// contains even one new subject therefore needs a standby, while a batch of
// subjects already known proceeds during an outage — the degradation the
// design offers, applied per batch rather than per service.
func (s *Store) Keys(ctx context.Context, dataset string, subjects []string) ([]Key, error) {
	return s.KeysWithRetention(ctx, dataset, "", subjects)
}

// ErrVaultReplaced means the database is not the one this process loaded its
// index from.
//
// Fatal to the request rather than retryable. Continuing would mean serving
// keys from an index describing a database that is gone, and every value
// encrypted under them would be unreadable — with nothing anywhere reporting a
// problem. Stopping is the only safe answer.
var ErrVaultReplaced = errors.New("pgstore: the vault database has been replaced since this process loaded its index")

// ErrUnknownClass means a load named a retention class this deployment does
// not recognise.
var ErrUnknownClass = errors.New("pgstore: unknown retention class")

// KeysWithRetention is Keys, additionally attaching a retention obligation.
//
// The obligation attaches here rather than at mint time because that is when
// it arises: an existing customer taking a product that carries an AML duty
// acquires it on that load, not on the one that first gave them a key.
func (s *Store) KeysWithRetention(ctx context.Context, dataset, class string, subjects []string) ([]Key, error) {
	if len(subjects) == 0 {
		return nil, nil
	}
	days := 0
	if class = strings.TrimSpace(class); class != "" {
		d, known := s.classes[class]
		if !known {
			return nil, fmt.Errorf("%w: %q", ErrUnknownClass, class)
		}
		days = d
	}

	// The index answers first. Artio Custody resolves from shards and reaches
	// Postgres only to assign; this is the same, and like Artio Custody's it is a
	// correctness dependency rather than a cache — see Index.
	canonical := make(map[string]string, len(subjects))
	shredded := map[string]time.Time{}
	wrapped := make(map[string][]byte, len(subjects))
	keyIDs := make(map[string]string, len(subjects))
	versions := make(map[string]int, len(subjects))
	// The subjects whose key came from memory, so a failed unwrap knows which
	// ones to doubt and re-read.
	fromMemory := map[string]struct{}{}

	var ask []string
	loaded := s.index.Loaded()
	if loaded {
		seen := make(map[string]struct{}, len(subjects))
		for _, sub := range subjects {
			if _, dup := seen[sub]; dup {
				continue
			}
			seen[sub] = struct{}{}
			// An erased subject is refused from memory, and early: it must
			// not be answered while a query is in flight, and a nightly load
			// should not re-ask the table on every batch.
			//
			// A subject holding a key as its own canonical is answered from
			// the entry. Anything else — absent, aliased, keyless — is asked
			// of the table: absence means ask, never mint from a guess.
			k, at, ok, gone := s.index.ResolveKey(sub)
			switch {
			case gone:
				shredded[sub] = at
				canonical[sub] = sub
			case ok:
				canonical[sub] = sub
				wrapped[sub], keyIDs[sub], versions[sub] = k.ct, k.keyID, k.version
				fromMemory[sub] = struct{}{}
			default:
				ask = append(ask, sub)
			}
		}
		if len(ask) > 0 {
			s.index.miss()
		} else {
			s.index.hit()
		}
	} else {
		ask = subjects
	}

	// Which subjects still need a sighting row. The set sits in front of the
	// anti-join in sightingBatch: it spares the statement, not just its scan.
	var sightPending, distinct []string
	if dataset != "" && s.role != RoleReadOnly {
		distinct = make([]string, 0, len(subjects))
		seenSub := make(map[string]struct{}, len(subjects))
		for _, sub := range subjects {
			if _, dup := seenSub[sub]; dup {
				continue
			}
			seenSub[sub] = struct{}{}
			distinct = append(distinct, sub)
		}
		sightPending = distinct
		if loaded {
			// Not for a batch about to be refused: it records nothing, and
			// asking would open a transaction just to fail.
			if len(shredded) > 0 {
				sightPending = nil
			} else {
				sightPending = s.index.Unsighted(dataset, distinct)
			}
		}
	}

	var tx pgx.Tx
	if len(ask) == 0 && days == 0 && len(sightPending) == 0 {
		// A pure resolve: every subject is known, holds its own key, and has
		// nothing to record. No transaction, no identity check and no query —
		// nothing here touches the database, so there is nothing for the
		// check to protect. Erased subjects are refused just below.
		for _, sub := range subjects {
			if at, gone := shredded[sub]; gone {
				return nil, &ErrShredded{Subject: sub, ShreddedAt: at}
			}
		}
		if err := s.recheckVaultIdentity(ctx); err != nil {
			return nil, err
		}
		s.memBatches.Inc()
		return s.unwrapBatch(ctx, nil, subjects, subjects, wrapped, keyIDs, versions, fromMemory, nil)
	}

	switch {
	case len(ask) > 0:
		s.dbAsk.Inc()
	case len(sightPending) > 0:
		s.dbSighting.Inc()
	default:
		s.dbRetention.Inc()
	}
	if (days > 0 || len(ask) > 0) && s.role != RoleReadOnly {
		// It may mint or hold. Subjects that the index knows never wait for a standby.
		s.awaitStandbys(ctx)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("pgstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Cheap, and it is the difference between an index that is a performance
	// win and one that silently invents keys. One column read inside a
	// transaction we are opening anyway.
	if err := s.checkVaultIdentity(ctx, tx); err != nil {
		return nil, err
	}

	if len(ask) > 0 {
		c2, sh2, w2, k2, v2, err := s.loadSubjects(ctx, tx, ask)
		if err != nil {
			return nil, err
		}
		for k, v := range c2 {
			canonical[k] = v
		}
		for k, v := range sh2 {
			shredded[k] = v
		}
		for k, v := range w2 {
			wrapped[k] = v
		}
		for k, v := range k2 {
			keyIDs[k] = v
		}
		for k, v := range v2 {
			versions[k] = v
		}
	}
	for _, sub := range subjects {
		if _, ok := canonical[sub]; !ok {
			canonical[sub] = sub
		}
	}
	for _, sub := range subjects {
		// The canonical is checked as well as the identifier: a group is
		// erased as a person, and an identifier that has never been shredded
		// in its own right is still erased if its identity was.
		if at, gone := shredded[sub]; gone {
			return nil, &ErrShredded{Subject: sub, ShreddedAt: at}
		}
		if at, gone := shredded[canonical[sub]]; gone {
			return nil, &ErrShredded{Subject: sub, ShreddedAt: at}
		}
	}

	needMint := false
	for _, sub := range subjects {
		if _, have := wrapped[canonical[sub]]; !have {
			needMint = true
			break
		}
	}
	// enforcing decides both whether this batch may mint and how the keys it
	// mints are marked, so it is read once and used for both.
	enforcing := true
	if needMint && s.role == RoleReadOnly {
		// Naming the subjects, because the useful question for an operator is
		// which ones are missing — usually it means a load ran against the
		// decrypting region that should have run where keys are issued.
		var missing []string
		for _, sub := range subjects {
			if _, have := wrapped[canonical[sub]]; !have {
				missing = append(missing, sub)
				if len(missing) == 5 {
					break
				}
			}
		}
		return nil, fmt.Errorf(
			"%w: %d subject(s) hold no key here and this vault cannot mint (e.g. %v). "+
				"Encryption belongs where keys are issued; this vault decrypts",
			ErrReadOnly, len(missing), missing)
	}
	if needMint {
		// On tx, never through s.pool: this request already holds a pooled
		// connection inside an open transaction, and asking the pool for a
		// second one is how artio-keyringd deadlocked once concurrent callers
		// passed half the pool. One request, one connection, start to finish.
		e, err := s.replicationGate(ctx, tx)
		if err != nil {
			return nil, err
		}
		enforcing = e
	} else if days > 0 {
		// A hold on a subject that already has its key. Lost to a failover, the
		// key would be gone for good at the next erasure, or purged on the old
		// date, inside the obligation. A mint in the same batch has already run
		// the gate for the one commit both share.
		if err := s.needRestricted("retaining a key under a retention class"); err != nil {
			return nil, err
		}
		if _, err := s.durabilityGate(ctx, tx); err != nil {
			return nil, err
		}
	}

	// Everything below is set-based, one statement per batch.
	//
	// It used to be a statement per subject: one INSERT ... RETURNING for each
	// key minted, and one dataset_sighting insert for every subject on every
	// batch, warm or cold. Ten million subjects meant twenty million round
	// trips to Postgres, and the run took fifty-two minutes — which reads like
	// the cost of per-subject keys and is the cost of a loop.
	targets := make([]string, len(subjects))
	for i, sub := range subjects {
		if t := canonical[sub]; t != "" {
			targets[i] = t
		} else {
			targets[i] = sub
		}
	}

	// The identities in this batch that hold no key yet, deduplicated: a
	// column of ten million rows over two million people must not ask the
	// database to mint the same key eight million times.
	var mintFor []string
	seenTarget := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		if _, dup := seenTarget[t]; dup {
			continue
		}
		seenTarget[t] = struct{}{}
		if _, have := wrapped[t]; !have {
			mintFor = append(mintFor, t)
		}
	}
	fresh := map[string]bool{}
	if len(mintFor) > 0 {
		if err := s.mintBatch(ctx, tx, mintFor, !enforcing, wrapped, keyIDs, versions, fresh); err != nil {
			return nil, err
		}
	}

	// An identifier that resolves elsewhere is only read here. Its row is the
	// one that says so, written by Link, and a load must not write canonical_id
	// back: a link may have moved the identity since this load read it, and
	// undoing that takes the identifier out of the group an erasure destroys.
	if s.role != RoleReadOnly {
		for i, sub := range subjects {
			if sub == targets[i] {
				continue
			}
			if _, _, ok, gone := s.index.Lookup(targets[i]); ok && !gone {
				s.index.Note(sub, targets[i])
			}
		}
	}

	// A read-only vault records nothing. A dataset sighting is a fact about
	// where ciphertext was written, established at ingestion; the decrypting
	// side reads that ciphertext and has nothing to add to it. Skipping the
	// write is also what makes a pure resolve possible on a standby at all.
	if len(sightPending) > 0 {
		if err := s.sightingBatch(ctx, tx, sightPending, dataset); err != nil {
			return nil, err
		}
	}

	if days > 0 {
		for i, sub := range subjects {
			if err := s.applyHold(ctx, tx, sub, targets[i], class, days); err != nil {
				return nil, err
			}
		}
	}

	out, err := s.unwrapBatch(ctx, tx, subjects, targets, wrapped, keyIDs, versions, fromMemory, fresh)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("pgstore: commit: %w", err)
	}

	// Into memory only now the transaction has committed: a key noted for a
	// mint that then rolled back would be served for a row that does not
	// exist, and everything encrypted under it would be unreadable.
	var entries []KeyEntry
	for t := range seenTarget {
		if _, mem := fromMemory[t]; !mem && targetIsSelf(t, canonical) &&
			wrapped[t] != nil && keyIDs[t] != "" {
			entries = append(entries, KeyEntry{t, keyIDs[t], versions[t], wrapped[t]})
		}
	}
	s.index.NoteKeys(entries)
	if len(sightPending) > 0 {
		s.index.NoteSightings(dataset, sightPending)
	}
	return out, nil
}

// targetIsSelf reports whether t was requested as itself and resolved to
// itself, which is the only shape the key map holds.
func targetIsSelf(t string, canonical map[string]string) bool {
	c, ok := canonical[t]
	return ok && c == t
}

// unwrapBatch opens the key of each subject and builds the result.
//
// A key served from memory that will not open is doubted rather than trusted:
// the entry is dropped, the row is read again through the database inside a
// transaction (tx, or one begun here for a pure resolve) with the identity
// check, and the unwrap is retried once. A rotation that retired a KEK
// version in another process is the ordinary cause. Only a failure on the
// fresh row is an error.
func (s *Store) unwrapBatch(ctx context.Context, tx pgx.Tx, subjects []string,
	targets []string, wrapped map[string][]byte, keyIDs map[string]string,
	versions map[string]int, fromMemory map[string]struct{}, fresh map[string]bool) ([]Key, error) {

	out := make([]Key, len(subjects))
	unwrapped := make(map[string][]byte, len(subjects))
	for i, sub := range subjects {
		target := targets[i]
		dek, done := unwrapped[target]
		if !done {
			var err error
			// The version the row recorded, not a guess: during a rotation
			// the estate holds rows under both keys at once.
			dek, err = s.op.Unwrap(target, versions[target], wrapped[target])
			if err != nil {
				if _, mem := fromMemory[target]; !mem {
					return nil, fmt.Errorf("pgstore: unwrapping key for %s: %w", target, err)
				}
				s.index.DropKey(target)
				delete(fromMemory, target)
				if dek, err = s.rereadAndUnwrap(ctx, &tx, target, wrapped, keyIDs, versions); err != nil {
					return nil, err
				}
			}
			unwrapped[target] = dek
		}
		out[i] = Key{Subject: sub, KeyID: keyIDs[target], DEK: dek, Minted: fresh[target]}
	}
	return out, nil
}

// rereadAndUnwrap is the fallback for a stale memory entry. When called
// without a transaction it opens a short read-only one, and closes it again.
func (s *Store) rereadAndUnwrap(ctx context.Context, txp *pgx.Tx, target string,
	wrapped map[string][]byte, keyIDs map[string]string, versions map[string]int) ([]byte, error) {

	tx := *txp
	if tx == nil {
		var err error
		if tx, err = s.pool.Begin(ctx); err != nil {
			return nil, fmt.Errorf("pgstore: begin: %w", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := s.checkVaultIdentity(ctx, tx); err != nil {
			return nil, err
		}
	}
	_, sh, w, k, v, err := s.loadSubjects(ctx, tx, []string{target})
	if err != nil {
		return nil, err
	}
	if at, gone := sh[target]; gone {
		return nil, &ErrShredded{Subject: target, ShreddedAt: at}
	}
	ct, ok := w[target]
	if !ok {
		return nil, fmt.Errorf("pgstore: key for %s is gone from the table", target)
	}
	wrapped[target], keyIDs[target], versions[target] = ct, k[target], v[target]
	dek, err := s.op.Unwrap(target, v[target], ct)
	if err != nil {
		return nil, fmt.Errorf("pgstore: unwrapping key for %s: %w", target, err)
	}
	s.index.NoteKey(target, k[target], v[target], ct)
	return dek, nil
}

func (s *Store) loadSubjects(ctx context.Context, tx pgx.Tx, subjects []string) (
	canonical map[string]string, shredded map[string]time.Time,
	wrapped map[string][]byte, keyIDs map[string]string,
	versions map[string]int, err error) {

	canonical = map[string]string{}
	shredded = map[string]time.Time{}
	wrapped = map[string][]byte{}
	keyIDs = map[string]string{}
	versions = map[string]int{}

	// Two passes: the subjects themselves, then their canonicals, because a
	// canonical may not be in the requested set.
	rows, err := tx.Query(ctx, `
		SELECT subject_id, canonical_id, key_id, dek_ct, dek_version, shredded_at
		  FROM subject WHERE subject_id = ANY($1)`, subjects)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("pgstore: loading subjects: %w", err)
	}
	var wants []string
	for rows.Next() {
		var id, canon string
		var keyID *string
		var ct []byte
		var version *int
		var at *time.Time
		if err := rows.Scan(&id, &canon, &keyID, &ct, &version, &at); err != nil {
			rows.Close()
			return nil, nil, nil, nil, nil, fmt.Errorf("pgstore: scanning subject: %w", err)
		}
		canonical[id] = canon
		if at != nil {
			shredded[id] = *at
		}
		if ct != nil {
			wrapped[id] = ct
			if keyID != nil {
				keyIDs[id] = *keyID
			}
			if version != nil {
				versions[id] = *version
			}
		}
		if canon != id {
			wants = append(wants, canon)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	for _, sub := range subjects {
		if _, known := canonical[sub]; !known {
			canonical[sub] = sub
		}
	}
	if len(wants) == 0 {
		return canonical, shredded, wrapped, keyIDs, versions, nil
	}

	rows, err = tx.Query(ctx, `
		SELECT subject_id, key_id, dek_ct, dek_version, shredded_at
		  FROM subject WHERE subject_id = ANY($1)`, wants)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("pgstore: loading canonicals: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var keyID *string
		var ct []byte
		var version *int
		var at *time.Time
		if err := rows.Scan(&id, &keyID, &ct, &version, &at); err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("pgstore: scanning canonical: %w", err)
		}
		if at != nil {
			shredded[id] = *at
		}
		if ct != nil {
			wrapped[id] = ct
			if keyID != nil {
				keyIDs[id] = *keyID
			}
			if version != nil {
				versions[id] = *version
			}
		}
	}
	return canonical, shredded, wrapped, keyIDs, versions, rows.Err()
}

// mintBatch mints a key for every identity that lacks one, in one statement.
//
// unnest rather than a loop: this is the difference between one round trip per
// batch and one per person. The conflict clause is an update that COALESCEs,
// so a concurrent batch that minted first keeps its key and this one adopts it
// — the RETURNING value is authoritative, not the key this call generated.
//
// In subject order, the order lockIdentities, an erasure and a reveal lock
// rows in, so none of them can deadlock with a mint, or two mints with each
// other.
func (s *Store) mintBatch(ctx context.Context, tx pgx.Tx, targets []string,
	unreplicated bool, wrapped map[string][]byte, keyIDs map[string]string,
	versions map[string]int, fresh map[string]bool) error {

	ids := make([]string, len(targets))
	cts := make([][]byte, len(targets))
	mine := make(map[string]string, len(targets))
	for i, t := range targets {
		_, ct, _, err := s.op.Mint(t)
		if err != nil {
			return err
		}
		cts[i] = ct
		ids[i] = subjectkey.KeyID(ct)
		mine[t] = ids[i]
	}

	rows, err := tx.Query(ctx, `
		INSERT INTO subject
			(subject_id, canonical_id, key_id, dek_ct, dek_version, minted_unreplicated)
		SELECT u.sid, u.sid, u.kid, u.ct, $4, $5
		  FROM unnest($1::text[], $2::text[], $3::bytea[]) AS u(sid, kid, ct)
		 ORDER BY u.sid
		ON CONFLICT (subject_id) DO UPDATE
		   SET key_id      = COALESCE(subject.key_id, EXCLUDED.key_id),
		       dek_ct      = COALESCE(subject.dek_ct, EXCLUDED.dek_ct),
		       dek_version = COALESCE(subject.dek_version, EXCLUDED.dek_version),
		       minted_unreplicated = CASE WHEN subject.dek_ct IS NULL
		                                  THEN EXCLUDED.minted_unreplicated
		                                  ELSE subject.minted_unreplicated END
		RETURNING subject_id, key_id, dek_ct, dek_version`,
		targets, ids, cts, s.op.Version(), unreplicated)
	if err != nil {
		return fmt.Errorf("pgstore: minting %d keys: %w", len(targets), err)
	}
	defer rows.Close()

	var noted []string
	for rows.Next() {
		var id, keyID string
		var ct []byte
		var version *int
		if err := rows.Scan(&id, &keyID, &ct, &version); err != nil {
			return err
		}
		wrapped[id], keyIDs[id] = ct, keyID
		// The version the row holds, which differs from ours when this call
		// adopted a key a concurrent batch minted under another KEK version.
		versions[id] = s.op.Version()
		if version != nil {
			versions[id] = *version
		}
		fresh[id] = keyID == mine[id]
		if fresh[id] {
			s.minted.Inc()
		} else {
			s.existing.Inc()
		}
		noted = append(noted, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// One call for the batch, each shard locked once, rather than a lock per
	// minted subject while the rows are still streaming.
	s.index.NoteBatch(noted, noted)
	return nil
}

// sightingBatch records which datasets hold this batch's subjects.
func (s *Store) sightingBatch(ctx context.Context, tx pgx.Tx, subjects []string, dataset string) error {
	// The anti-join is what makes a warm batch cheap. On a resolve run every
	// subject already has its sighting, and ON CONFLICT DO NOTHING alone
	// still attempts the insert for each one: a speculative insertion, a
	// primary-key probe and a heap check, 20 µs and five buffers per subject
	// (165 ms for a batch of 8,192 on the 9 November estate). Filtering with
	// NOT EXISTS first turns the already-seen subjects into an index-only
	// probe, 4.4 µs and four buffers, and only the new ones reach the insert.
	// That statement was most of 33 cores of Postgres on the keyring box at
	// 1.06M rows/s, and the box's ceiling. ON CONFLICT stays for the race
	// between two batches first sighting the same subject.
	_, err := tx.Exec(ctx, `
		INSERT INTO dataset_sighting (subject_id, dataset)
		SELECT u.sid, $2 FROM unnest($1::text[]) AS u(sid)
		 WHERE NOT EXISTS (SELECT 1 FROM dataset_sighting d
		                    WHERE d.subject_id = u.sid AND d.dataset = $2)
		ON CONFLICT DO NOTHING`, subjects, dataset)
	if err != nil {
		return fmt.Errorf("pgstore: recording sightings: %w", err)
	}
	return nil
}

// IdentityRecheckInterval bounds how long a process may keep answering from
// memory without asking the database whether it is still the one the index was
// built from.
//
// A batch answered wholly from memory opens no transaction and so would never
// notice a replaced database; a stale process once served ten million subjects
// that way and wrote none of them. One second keeps that window short, and the
// cost is a single one-row query per process per second while traffic flows,
// and none at all while it is idle, because the check is made by the request
// that finds the interval elapsed.
const IdentityRecheckInterval = time.Second

// recheckVaultIdentity is the memory path's identity check: it asks the
// database only when IdentityRecheckInterval has passed since the last
// successful check, and goes through the pool because no transaction is open.
func (s *Store) recheckVaultIdentity(ctx context.Context) error {
	now := time.Now()
	last := s.index.checkedAt.Load()
	if now.UnixNano()-last < int64(IdentityRecheckInterval) {
		return nil
	}
	// Whoever moves the clock forward does the check; every other batch that
	// finds the interval elapsed in the same instant goes on from memory. Left
	// to race, a thousand concurrent batches would each ask, and the pool
	// would grow a connection per batch at every interval boundary.
	if !s.index.checkedAt.CompareAndSwap(last, now.UnixNano()) {
		return nil
	}
	want := s.index.VaultID()
	if want == "" {
		return nil
	}
	var got string
	if err := s.pool.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&got); err != nil {
		// Not confirmed, so the clock goes back and the next batch asks again.
		s.index.checkedAt.Store(last)
		s.recheckFailed.Inc()
		return fmt.Errorf("pgstore: reading vault identity: %w", err)
	}
	if got != want {
		s.index.Invalidate()
		s.recheckReplaced.Inc()
		return fmt.Errorf("%w: loaded from %s, now talking to %s", ErrVaultReplaced, want, got)
	}
	s.recheckOK.Inc()
	return nil
}

// checkVaultIdentity refuses to proceed if the database is not the one this
// process built its index from.
func (s *Store) checkVaultIdentity(ctx context.Context, tx pgx.Tx) error {
	want := s.index.VaultID()
	if want == "" {
		return nil // index not loaded; every lookup falls through anyway
	}
	var got string
	if err := tx.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&got); err != nil {
		return fmt.Errorf("pgstore: reading vault identity: %w", err)
	}
	if got != want {
		s.index.Invalidate()
		return fmt.Errorf("%w: loaded from %s, now talking to %s", ErrVaultReplaced, want, got)
	}
	s.index.checkedAt.Store(time.Now().UnixNano())
	return nil
}

// policyOr fills in the default, so a caller that never thought about rotation
// approval gets the strict answer rather than the empty one.
func policyOr(p rotation.Policy) rotation.Policy {
	if p.Approvals == 0 {
		return rotation.DefaultPolicy()
	}
	return p
}

// IndexLoaded reports whether the resolve index has been built from the
// database. Until it has, every lookup falls through, which is correct but
// slow enough that a vault should not be sent work yet.
func (s *Store) IndexLoaded() bool { return s.index.Loaded() }

// UseOperationalSet replaces the operational KEK set. For a caller that has
// been handed a new key, and for a test standing up a vault that is missing
// one.
func (s *Store) UseOperationalSet(set *subjectkey.Set) { s.op = set }
