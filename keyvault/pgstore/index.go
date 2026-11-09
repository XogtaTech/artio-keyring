package pgstore

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xogtatech/keyring/core/shardidx"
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

	// mapped is the built index: every subject the database held when it was
	// written, as identifiers on disk. Nil when no file has been built, in
	// which case delta carries everything.
	mapped *shardidx.Reader

	// delta is what the mapped file does not cover — subjects created after
	// its watermark, and everything minted since this process started.
	//
	// A correctness dependency rather than a cache, in Custody's phrase: a
	// lookup that answers "absent" for a subject minted seconds ago does not
	// merely miss, it mints a second key for someone who already has one.
	delta map[string]string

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

	// path is where the built file lives, empty when none is configured.
	path string

	// keys holds the wrapped DEK of every live subject that is its own
	// canonical, so a warm resolve is a map lookup and never a query.
	//
	// Ciphertext only, exactly the bytes of subject.dek_ct. The KEK stays in
	// the operational set and the plaintext DEK exists only for the length of
	// a request, so a heap dump of this process shows what a dump of the table
	// would: keys that cannot be opened without the KEK. Process memory only;
	// the mapped file stays identifiers.
	//
	// An entry means "this subject holds this key and is its own canonical as
	// of the last time the row was read". It is dropped, never patched, by
	// anything that cannot say what the row now holds: a link, a listener
	// note, an unwrap that failed.
	keys map[string]wrappedKey

	// sightings is, per dataset, the subjects that already have a
	// dataset_sighting row, so a warm batch does not ask the database to
	// confirm what it wrote last time. A fact about where ciphertext lives
	// and never revoked by anything but the subject's erasure.
	sightings map[string]map[string]struct{}

	// Atomic rather than under mu: a resolve answered from memory should take
	// the read lock once, not a write lock for its own accounting.
	hits, misses atomic.Uint64

	// checkedAt is when the database last confirmed the vault identity this
	// index was built from, as unix nanoseconds. Atomic because the memory
	// path reads it on every batch and must not take a write lock to do so.
	checkedAt atomic.Int64
}

// wrappedKey is one subject's key as the table holds it.
type wrappedKey struct {
	keyID   string
	version int
	ct      []byte
}

// NewIndex returns an index that has not been loaded, and so claims nothing.
func NewIndex() *Index {
	return &Index{
		delta: map[string]string{}, erased: map[string]time.Time{},
		keys: map[string]wrappedKey{}, sightings: map[string]map[string]struct{}{},
	}
}

// UseMappedFile points the index at a built file. Called before Load; an empty
// path keeps everything in the delta, which is what a vault that has never
// built one does.
func (ix *Index) UseMappedFile(path string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.path = path
}

// vaultMarker is how a vault id is written into a built file: a fixed 16 bytes
// so the header stays fixed width, and a digest so the file does not carry the
// identifier itself.
func vaultMarker(vaultID string) [16]byte {
	sum := sha256.Sum256([]byte(vaultID))
	var m [16]byte
	copy(m[:], sum[:16])
	return m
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

	// The built file, if there is one. A file from another database is refused
	// rather than served: it would answer confidently about subjects that do
	// not exist here.
	ix.mu.RLock()
	path := ix.path
	ix.mu.RUnlock()

	var mapped *shardidx.Reader
	watermark := time.Unix(0, 0).UTC()
	if path != "" {
		r, err := shardidx.Open(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// Not built yet. Everything goes in the delta, which is correct
			// and only costs memory — a vault configured with a path it has
			// not written must still start, or the first deployment of this
			// feature would be a vault that refuses to run.
		case err != nil:
			return fmt.Errorf("pgstore: opening mapped index: %w", err)
		default:
			if r.VaultID() != vaultMarker(vaultID) {
				r.Close()
				return fmt.Errorf(
					"pgstore: %s was built from a different database; rebuild it", path)
			}
			mapped = r
			watermark = time.Unix(0, r.Watermark()).UTC()
		}
	}

	// Tombstones in full, because an erasure must be authoritative however old
	// it is; live identifiers only past the watermark, because the file covers
	// the rest. Wrapped keys and sightings follow, and those are read for every
	// live subject: the file holds identifiers only and says nothing of keys.
	erased := map[string]time.Time{}
	rows, err := s.pool.Query(ctx,
		`SELECT subject_id, shredded_at FROM subject WHERE shredded_at IS NOT NULL`)
	if err != nil {
		return fmt.Errorf("pgstore: loading tombstones: %w", err)
	}
	for rows.Next() {
		var id string
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			rows.Close()
			return fmt.Errorf("pgstore: scanning tombstone: %w", err)
		}
		erased[id] = at
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	delta := map[string]string{}
	rows, err = s.pool.Query(ctx, `
		SELECT subject_id, canonical_id FROM subject
		 WHERE shredded_at IS NULL AND created_at > $1`, watermark)
	if err != nil {
		return fmt.Errorf("pgstore: loading delta: %w", err)
	}
	for rows.Next() {
		var id, canon string
		if err := rows.Scan(&id, &canon); err != nil {
			rows.Close()
			return fmt.Errorf("pgstore: scanning delta: %w", err)
		}
		delta[id] = canon
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	// Streamed row by row into the final maps, never collected into a slice:
	// production holds tens of millions of rows. Only a subject that is its own
	// canonical is kept, since a linked identifier resolves through another
	// row and its own key must not be served as the group's. The ciphertext is
	// copied because pgx may reuse the buffer under the next row.
	keys := map[string]wrappedKey{}
	rows, err = s.pool.Query(ctx, `
		SELECT subject_id, key_id, dek_ct, dek_version FROM subject
		 WHERE shredded_at IS NULL AND dek_ct IS NOT NULL AND canonical_id = subject_id`)
	if err != nil {
		return fmt.Errorf("pgstore: loading wrapped keys: %w", err)
	}
	for rows.Next() {
		var id string
		var keyID *string
		var ct []byte
		var version *int
		if err := rows.Scan(&id, &keyID, &ct, &version); err != nil {
			rows.Close()
			return fmt.Errorf("pgstore: scanning wrapped key: %w", err)
		}
		if keyID == nil || version == nil {
			continue // incomplete rows are asked about, never guessed at
		}
		keys[id] = wrappedKey{keyID: *keyID, version: *version, ct: append([]byte(nil), ct...)}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	sightings := map[string]map[string]struct{}{}
	rows, err = s.pool.Query(ctx, `SELECT subject_id, dataset FROM dataset_sighting`)
	if err != nil {
		return fmt.Errorf("pgstore: loading sightings: %w", err)
	}
	for rows.Next() {
		var id, dataset string
		if err := rows.Scan(&id, &dataset); err != nil {
			rows.Close()
			return fmt.Errorf("pgstore: scanning sighting: %w", err)
		}
		set := sightings[dataset]
		if set == nil {
			set = map[string]struct{}{}
			sightings[dataset] = set
		}
		set[id] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	ix.mu.Lock()
	if ix.mapped != nil {
		ix.mapped.Close()
	}
	ix.mapped, ix.delta, ix.erased, ix.loaded = mapped, delta, erased, true
	ix.keys, ix.sightings = keys, sightings
	ix.syncedTo = loadedAt
	ix.vaultID = vaultID
	ix.checkedAt.Store(loadedAt.UnixNano())
	ix.mu.Unlock()
	return nil
}

// Mapped reports how many subjects the built file covers, and how many the
// delta carries on top of it.
func (ix *Index) Mapped() (mapped, delta int) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if ix.mapped != nil {
		mapped = ix.mapped.Count()
	}
	return mapped, len(ix.delta)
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
	ix.delta = map[string]string{}
	ix.erased = map[string]time.Time{}
	ix.keys = map[string]wrappedKey{}
	ix.sightings = map[string]map[string]struct{}{}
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
func (ix *Index) Lookup(subject string) (canonical string, erasedAt time.Time, found, gone bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if at, ok := ix.erased[subject]; ok {
		return "", at, false, true
	}
	if c, ok := ix.delta[subject]; ok {
		return c, time.Time{}, true, false
	}
	if ix.mapped != nil {
		if e, ok := ix.mapped.Lookup(subject); ok {
			return e.Canonical, time.Time{}, true, false
		}
	}
	return "", time.Time{}, false, false
}

// Note records a subject the vault has just minted or resolved. Identifiers
// only: a caller that has key material records it separately with NoteKey,
// after its transaction commits. Any key entry already held is dropped, since a
// note that carries no key cannot say the old one is still right (a listener
// hearing of another process's change is the case that matters).
func (ix *Index) Note(subject, canonical string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	delete(ix.erased, subject)
	delete(ix.keys, subject)
	ix.delta[subject] = canonical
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
		delete(ix.delta, s)
		delete(ix.keys, s)
		for _, set := range ix.sightings {
			delete(set, s)
		}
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
		delete(ix.delta, s)
		delete(ix.keys, s)
	}
}

// ResolveKey answers a resolve from memory when it can. gone says the subject
// is erased and must be refused; ok says a wrapped key is held for it, as its
// own canonical, and no query is needed. Neither means ask the database.
func (ix *Index) ResolveKey(subject string) (k wrappedKey, erasedAt time.Time, ok, gone bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if at, was := ix.erased[subject]; was {
		return wrappedKey{}, at, false, true
	}
	k, ok = ix.keys[subject]
	return k, time.Time{}, ok, false
}

// NoteKey records the wrapped key a committed row holds. Refused for an
// erased subject, and while the index is not loaded: an erasure that landed
// between the read and this call must win, and an index that has not looked
// has no business accumulating entries a later Load will replace. The
// ciphertext is copied, so the caller's buffer stays its own.
func (ix *Index) NoteKey(subject, keyID string, version int, ct []byte) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if !ix.loaded {
		return
	}
	if _, gone := ix.erased[subject]; gone {
		return
	}
	ix.keys[subject] = wrappedKey{keyID: keyID, version: version, ct: append([]byte(nil), ct...)}
}

// DropKey forgets one subject's wrapped key so the next request reads the row.
func (ix *Index) DropKey(subject string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	delete(ix.keys, subject)
}

// RewrapKeys follows a rotation: a held entry takes the new ciphertext and
// version, an absent one stays absent. The key id is untouched because a
// re-wrap gives the same DEK a new envelope, not a new identity.
func (ix *Index) RewrapKeys(subjects []string, cts [][]byte, version int) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	for i, s := range subjects {
		if k, ok := ix.keys[s]; ok {
			k.version, k.ct = version, append([]byte(nil), cts[i]...)
			ix.keys[s] = k
		}
	}
}

// Unsighted returns the subjects that do not yet have a sighting row for the
// dataset, as far as memory knows.
func (ix *Index) Unsighted(dataset string, subjects []string) []string {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	set := ix.sightings[dataset]
	out := make([]string, 0, len(subjects))
	for _, s := range subjects {
		if _, have := set[s]; !have {
			out = append(out, s)
		}
	}
	return out
}

// NoteSightings records subjects whose sighting row has committed.
func (ix *Index) NoteSightings(dataset string, subjects []string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if !ix.loaded {
		return
	}
	set := ix.sightings[dataset]
	if set == nil {
		set = make(map[string]struct{}, len(subjects))
		ix.sightings[dataset] = set
	}
	for _, s := range subjects {
		if _, gone := ix.erased[s]; !gone {
			set[s] = struct{}{}
		}
	}
}

// Held reports how many wrapped keys and sightings the index holds.
func (ix *Index) Held() (keys, sightings int) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	for _, set := range ix.sightings {
		sightings += len(set)
	}
	return len(ix.keys), sightings
}

// Stats reports how much traffic the index is absorbing.
func (ix *Index) Stats() (live, erased int, hits, misses uint64) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.liveCount(), len(ix.erased), ix.hits.Load(), ix.misses.Load()
}

func (ix *Index) hit()  { ix.hits.Add(1) }
func (ix *Index) miss() { ix.misses.Add(1) }

// liveCount is how many subjects the index can answer for: the built file plus
// whatever the delta carries on top of it. Called with the lock held.
func (ix *Index) liveCount() int {
	n := len(ix.delta)
	if ix.mapped != nil {
		n += ix.mapped.Count()
	}
	return n
}
