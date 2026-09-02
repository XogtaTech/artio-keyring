package pgstore

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Index answers "does this subject already hold a key" without going to the
// database.
//
// Custody resolves from shards and touches Postgres only to assign; its logs
// read resolved_from_db=0 on essentially every batch. This is the same idea at
// Keyring's scale, and it is subject to the same warning Custody's shard code
// carries: it is a correctness dependency and not a cache. A false "this
// subject is new" verdict there costs a duplicate token; here it costs a
// duplicate key, and every row already written under the first becomes
// unreadable.
//
// What Custody does not have to solve is deletion. Its mappings are never
// removed, so its structure can be append-only. Keyring's whole purpose is
// removal, so this carries a tombstone layer: an erased subject is remembered
// as erased rather than forgotten, because forgetting it would let the next
// batch mint a fresh key for someone the estate has attested is gone.
type Index struct {
	mu sync.RWMutex

	// live maps a subject to the key material the database holds for it.
	live map[string]indexEntry

	// erased is the tombstone layer. Separate from live rather than an absence
	// from it, because absence means "ask the database" and erasure means
	// "refuse". Conflating the two is how an erased person gets a new key.
	erased map[string]time.Time

	// loaded says whether this index has been rebuilt from the database. Until
	// it has, every lookup must fall through: an empty index is not the same
	// claim as an index that has looked.
	loaded bool

	// syncedTo is how far this index is known to be current. It starts at the
	// moment of the load — not the moment a listener attaches — because the
	// gap a reconnection has to cover opens when the index is built, and a
	// process can be serving from it for some time before anything is
	// listening on its behalf.
	syncedTo time.Time

	// vaultID is the database this index was built from.
	vaultID string

	hits, misses uint64
}

type indexEntry struct {
	canonical string
	keyID     string
	wrapped   []byte
}

// NewIndex returns an index that has not been loaded, and so claims nothing.
func NewIndex() *Index {
	return &Index{live: map[string]indexEntry{}, erased: map[string]time.Time{}}
}

// Load rebuilds the index from the database.
//
// A full scan at startup, which is what makes the structure complete enough to
// be trusted. Custody's delta does the same on restart, and for the same
// reason: a partially-populated lookup that reports "new" for something the
// database already holds is worse than no lookup at all.
func (ix *Index) Load(ctx context.Context, s *Store) error {
	// Taken before the scan, not after: anything erased while the scan runs
	// must fall inside the window a listener later catches up on.
	loadedAt := time.Now().UTC()

	// Which database this index is about. Checked again on every mint, so a
	// process cannot go on answering from memory after the database it loaded
	// from has been replaced.
	var vaultID string
	if err := s.pool.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&vaultID); err != nil {
		return fmt.Errorf("pgstore: reading vault identity: %w", err)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT subject_id, canonical_id, key_id, dek_ct, shredded_at FROM subject`)
	if err != nil {
		return fmt.Errorf("pgstore: loading index: %w", err)
	}
	defer rows.Close()

	live := make(map[string]indexEntry, 1<<20)
	erased := map[string]time.Time{}
	for rows.Next() {
		var id, canon string
		var keyID *string
		var ct []byte
		var at *time.Time
		if err := rows.Scan(&id, &canon, &keyID, &ct, &at); err != nil {
			return fmt.Errorf("pgstore: scanning index: %w", err)
		}
		if at != nil {
			erased[id] = *at
			continue
		}
		e := indexEntry{canonical: canon}
		if keyID != nil {
			e.keyID = *keyID
		}
		if ct != nil {
			e.wrapped = ct
		}
		live[id] = e
	}
	if err := rows.Err(); err != nil {
		return err
	}

	ix.mu.Lock()
	ix.live, ix.erased, ix.loaded = live, erased, true
	ix.syncedTo = loadedAt
	ix.vaultID = vaultID
	ix.mu.Unlock()
	return nil
}

// SyncedTo reports how far this index is known to be current.
func (ix *Index) SyncedTo() time.Time {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.syncedTo
}

// AdvanceSync moves the watermark forward. Never backwards: a later
// reconnection must not narrow the window an earlier one already covered.
func (ix *Index) AdvanceSync(t time.Time) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if t.After(ix.syncedTo) {
		ix.syncedTo = t
	}
}

// VaultID reports which database this index was built from.
func (ix *Index) VaultID() string {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.vaultID
}

// Invalidate stops the index answering anything. Used when it is discovered to
// describe a database that is no longer there: an index that cannot be trusted
// must fall through to the database rather than keep serving.
func (ix *Index) Invalidate() {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.loaded = false
	ix.live = map[string]indexEntry{}
	ix.erased = map[string]time.Time{}
	ix.vaultID = ""
}

// Loaded reports whether the index has been rebuilt and may be trusted to say
// that a subject is absent.
func (ix *Index) Loaded() bool {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.loaded
}

// Lookup returns what is known about a subject.
//
// found=false means "ask the database", never "this subject is new" — the
// caller must not treat it as a licence to mint without the upsert that makes
// minting safe anyway.
func (ix *Index) Lookup(subject string) (e indexEntry, erasedAt time.Time, found, gone bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if !ix.loaded {
		return indexEntry{}, time.Time{}, false, false
	}
	if at, ok := ix.erased[subject]; ok {
		return indexEntry{}, at, true, true
	}
	e, ok := ix.live[subject]
	return e, time.Time{}, ok, false
}

// Note records a subject the database now holds.
func (ix *Index) Note(subject, canonical, keyID string, wrapped []byte) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	delete(ix.erased, subject)
	ix.live[subject] = indexEntry{canonical: canonical, keyID: keyID, wrapped: wrapped}
}

// NoteErased tombstones every identifier in an erased group.
//
// Called with the whole group, because erasure is of a person: leaving one
// identifier live in the index would let the next batch resolve through it and
// hand back a key for someone the attestation says is gone.
func (ix *Index) NoteErased(subjects []string, at time.Time) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	for _, s := range subjects {
		delete(ix.live, s)
		ix.erased[s] = at
	}
}

// Forget drops a subject so the next lookup falls through to the database.
// Used where the in-memory answer may have gone stale — a link rewrites
// canonical ids for a whole group, and re-reading is cheaper than reasoning
// about which entries moved.
func (ix *Index) Forget(subjects []string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	for _, s := range subjects {
		delete(ix.live, s)
	}
}

// Stats reports how much traffic the index is absorbing.
func (ix *Index) Stats() (live, erased int, hits, misses uint64) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return len(ix.live), len(ix.erased), ix.hits, ix.misses
}

func (ix *Index) hit()  { ix.mu.Lock(); ix.hits++; ix.mu.Unlock() }
func (ix *Index) miss() { ix.mu.Lock(); ix.misses++; ix.mu.Unlock() }
