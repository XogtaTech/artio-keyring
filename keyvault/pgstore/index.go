package pgstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xogtatech/artio-keyring/core/shardidx"
	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// Index answers "does this subject already hold a key" without going to the
// database.
//
// Artio Custody resolves from shards and touches Postgres only to assign; its logs
// read resolved_from_db=0 on essentially every batch. This is the same idea at
// Artio Keyring's scale, and it is subject to the same warning Artio Custody's shard code
// carries: it is a correctness dependency and not a cache. A false "this
// subject is new" verdict there costs a duplicate token; here it costs a
// duplicate key, and every row already written under the first becomes
// unreadable.
//
// What Artio Custody does not have to solve is deletion. Its mappings are never
// removed, so its structure can be append-only. Artio Keyring's whole purpose is
// removal, so this carries a tombstone layer: an erased subject is remembered
// as erased rather than forgotten, because forgetting it would let the next
// batch mint a fresh key for someone the estate has attested is gone.
//
// # Two layers: a mapped file, and a small delta
//
// The wrapped keys and dataset sightings of everything that existed at the last
// build live in a memory-mapped file (core/shardidx, version 2), 100 bytes a
// subject, so loading is an open and the kernel owns residency. Everything
// since lives in the delta, the sharded Go maps below: subjects minted after
// the file's watermark, keys and sightings noted by this process, tombstones,
// and the few file records known to be wrong. Reads consult the delta first and
// the file second. Writes go to the delta only, never the file, so a mint no
// longer inserts into a map the size of the estate; the one exception is that
// an erasure zeroes the subject's record and a rotation rewrites it in place,
// both so the file is never the thing that outlives them.
//
// The previous design held every wrapped key in those maps. Measured on ten
// boxes against 259M subjects it cost 540-625 bytes a subject, loaded in twelve
// minutes, and capped minting near 100k rows/s because new subjects were
// inserted under locks. Resolves from memory scaled well (3.75M rows/s on six
// boxes); the file keeps that and drops the rest.
//
// # mlockall
//
// The process locks its pages with mlockall(MCL_CURRENT|MCL_FUTURE) (see
// core/hygiene), and with MCL_FUTURE a file mapped afterwards is locked too:
// about 100 bytes a subject, 26 GB at 259M, plus the 8 bytes per 256 records of
// sparse prefixes. That is the residency the kernel would otherwise decide, and
// it is accounted against RLIMIT_MEMLOCK. Size the limit for it, or the open
// fails rather than the process paging key material out.
type Index struct {
	// mu guards the small, rarely written state: the sync watermark, the vault
	// identity and the path. The subject maps are not
	// under it; they are split across shards, each with its own lock, so a
	// mint batch noting thousands of subjects does not stall every resolve
	// behind one writer.
	mu sync.RWMutex

	// mapped is the built index: every subject the database held when it was
	// written, with the wrapped keys and sightings of the key-bearing ones. Nil
	// when no file has been built, in which case the delta carries everything.
	//
	// Atomic rather than under mu, so the read path takes no lock at all: a
	// reader loads the pointer once and the file does the rest. A replaced
	// reader is unmapped by the collector once nothing can still be reading it,
	// not at the swap, because a lookup in flight holds slices into the mapping.
	mapped atomic.Pointer[shardidx.Reader]

	// set is the sharded state: per shard, the delta (what the mapped file does
	// not cover, and everything minted since this process started — a
	// correctness dependency rather than a cache, in Artio Custody's phrase), the
	// erased tombstones (separate from live rather than an absence from it,
	// because absence means "ask the database" and erasure means "refuse"),
	// the wrapped keys, and the dataset sightings. Swapped whole by Load and
	// Invalidate, so neither has to lock 256 shards to replace them.
	set atomic.Pointer[shardSet]

	// changes orders erasures and links against a load. A load fills a set
	// nobody can see, from queries that may have been answered before a change
	// was committed, so a change made meanwhile is applied to the set in use and
	// kept here, and the load applies it again before its set is seen. Losing
	// one would hand out the key of someone the estate has attested is erased.
	// Both are rare, so one lock is enough; a mint needs none, because a subject
	// this index does not know is asked of the database.
	changes struct {
		sync.Mutex
		loading bool
		since   []func(*shardSet, *shardidx.Reader)
	}

	// loaded says whether this index has been rebuilt from the database. Until
	// it has, every lookup must fall through: an empty index is not the same
	// claim as an index that has looked. Atomic because the write paths read
	// it without taking mu.
	loaded atomic.Bool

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
	// notes is where a file that the vault does not know of is noted (KnowIndex).
	notes remains.HostNotes

	// room is how many of the people outside the file may be held, and held how many are. The others are
	// asked of the database, as far as this process knows of them: left are those for whom there
	// was no room, and away those who are held when they are asked for, as they were linked.
	room             room
	held, left, away atomic.Int64

	// Atomic rather than under mu: a resolve answered from memory should take
	// a read lock once, not a write lock for its own accounting.
	hits, misses atomic.Uint64

	// checkedAt is when the database last confirmed the vault identity this
	// index was built from, as unix nanoseconds. Atomic because the memory
	// path reads it on every batch.
	checkedAt atomic.Int64
}

// indexShards is how many ways the subject maps are split. A power of two so
// the shard is a mask; 256 keeps the chance that two concurrent batches meet on
// a shard low without making Stats and Invalidate walk a long array.
const indexShards = 256

// shard is one slice of the subject maps behind its own lock. Maps are
// allocated on first write, so an empty index costs nothing.
//
// delta is what is known of people without a key of their own here: whose they are. Somebody in
// keys is their own canonical, and is not in delta too.
type shard struct {
	mu        sync.RWMutex
	delta     map[string]string
	erased    map[string]time.Time
	keys      map[string]wrappedKey
	sightings map[string]map[string]struct{}

	// stale names subjects whose record in the mapped file must not be
	// believed: a link rewrote their canonical, an unwrap of their key failed,
	// or a rotation could not rewrite the file. Not a copy of the file, only the
	// exceptions to it, and an entry sends the subject to the database.
	stale map[string]struct{}
}

type shardSet [indexShards]shard

// shardOf picks a subject's shard with FNV-1a, inlined so the hot path does
// not allocate a hasher or copy the string.
func shardOf(subject string) int {
	h := uint32(2166136261)
	for i := 0; i < len(subject); i++ {
		h ^= uint32(subject[i])
		h *= 16777619
	}
	return int(h & (indexShards - 1))
}

// byShard groups the positions 0..n-1 by the shard of key(i), so a batch can
// take each shard's lock once.
func byShard(n int, key func(i int) string) *[indexShards][]int {
	var g [indexShards][]int
	for i := 0; i < n; i++ {
		sh := shardOf(key(i))
		g[sh] = append(g[sh], i)
	}
	return &g
}

// wrappedKey is one subject's key as the table holds it.
type wrappedKey struct {
	keyID   string
	version int
	ct      []byte
}

// KeyEntry is a wrapped key to be noted, for NoteKeys.
type KeyEntry struct {
	Subject string
	KeyID   string
	Version int
	CT      []byte
}

// NewIndex returns an index that has not been loaded, and so claims nothing.
func NewIndex() *Index {
	ix := &Index{}
	ix.set.Store(new(shardSet))
	return ix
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
// be trusted. Artio Custody's delta does the same on restart, and for the same
// reason: a partially-populated lookup that reports "new" for something the
// database already holds is worse than no lookup at all.
func (ix *Index) Load(ctx context.Context, s *Store) error {
	ix.changes.Lock()
	ix.changes.loading, ix.changes.since = true, nil
	ix.changes.Unlock()
	published := false
	defer func() {
		if !published {
			ix.changes.Lock()
			ix.changes.loading, ix.changes.since = false, nil
			ix.changes.Unlock()
		}
	}()

	// loadedAt is taken before the scan, not after: anything erased while the
	// scan runs must fall inside the window a listener later catches up on. It is
	// the database's time, which is what an erasure is recorded with.
	//
	// Which database this index is about. Checked again on every mint, so a
	// process cannot go on answering from memory after the database it loaded
	// from has been replaced.
	var vaultID string
	var loadedAt time.Time
	if err := s.pool.QueryRow(ctx, `SELECT vault_id, now() FROM vault_state`).Scan(&vaultID, &loadedAt); err != nil {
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
		// Read-write so an erasure can zero a record and a rotation can rewrite
		// one. A file that cannot be opened for writing is still served: its
		// tombstones refuse erased subjects and its rotated records are sent to
		// the database, which is slower and no less correct.
		r, err := shardidx.OpenRW(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			if ro, roErr := shardidx.Open(path); roErr == nil {
				r, err = ro, nil
			}
		}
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

	// Live identifiers, wrapped keys and sightings only past the watermark, because the file covers the
	// rest, and of those only what the file does not have. Every tombstone is read last, because an
	// erasure must be authoritative however old it is.
	//
	// The exception is a file with no keyed section — a version 1 file, or none
	// at all — which says nothing about keys or sightings, so those are read
	// for every live subject as they always were.
	//
	// Filled straight into a fresh shard set that nobody can see yet, so the
	// load takes no lock per row. With no keyed file the key maps are sized from
	// the planner's row estimate divided across the shards, which is a free
	// catalogue read where a count(*) over fifty million rows would be a scan;
	// with one they hold only what came after the build and are left to grow.
	keyWatermark := time.Unix(0, 0).UTC()
	if mapped != nil && mapped.HasKeys() {
		keyWatermark = watermark
	}
	set := new(shardSet)
	if keyWatermark.Unix() == 0 {
		// Not for more than there may be room for: what is not filled is locked too.
		keyHint := min(s.rowEstimate(ctx, "subject"), ix.room.hint())
		for n := range set {
			set[n].keys = make(map[string]wrappedKey, keyHint/indexShards)
		}
	}

	// Streamed row by row, never collected into a slice: production holds tens
	// of millions of rows. Only a subject that is its own canonical is kept,
	// since a linked identifier resolves through another row and its own key
	// must not be served as the group's. The ciphertext is copied because pgx
	// may reuse the buffer under the next row.
	//
	// The keys come first, as they are what saves a query. Once there is no room the rest of them
	// is not read, and each of those people is asked of the database.
	held, at, short := 0, 0, false
	room := func() bool {
		at++
		// Once short, it stays so: a collection makes room for a moment, and names without their keys
		// save no query.
		short = short || !ix.room.has(held, at%4096 == 1)
		return !short
	}
	know := func(id, canon string) { // somebody without a key that can be held
		sh := &set[shardOf(id)]
		held += 1 - sh.drop(id) // whom a query before this one saw with a key of their own
		if sh.delta == nil {
			sh.delta = map[string]string{}
		}
		sh.delta[id] = canon
	}
	var id, dataset, canon string
	var keyID *string
	var ct []byte
	var version *int
	seen := 0
	err := s.stream(ctx, `
		SELECT subject_id, key_id, dek_ct, dek_version FROM subject
		 WHERE shredded_at IS NULL AND dek_ct IS NOT NULL AND canonical_id = subject_id
		   AND created_at > $1`, []any{keyWatermark}, []any{&id, &keyID, &ct, &version}, func() bool {
		if !room() {
			return false
		}
		seen++
		if keyID == nil || version == nil {
			know(id, id) // incomplete rows are asked about, never guessed at
			return true
		}
		if keyWatermark.Unix() != 0 {
			// The watermark is from before the build, so the file can have them too.
			if rec, st := mapped.LookupKeyed(id); st == shardidx.KeyedLive && rec.KeyID == *keyID && rec.Version == *version && bytes.Equal(rec.CT, ct) {
				return true
			}
		}
		sh := &set[shardOf(id)]
		if sh.keys == nil {
			sh.keys = map[string]wrappedKey{}
		}
		sh.keys[id] = wrappedKey{keyID: *keyID, version: *version, ct: append([]byte(nil), ct...)}
		held++
		return true
	})
	if err != nil {
		return fmt.Errorf("pgstore: loading wrapped keys: %w", err)
	}
	err = s.stream(ctx, `
		SELECT subject_id, canonical_id FROM subject
		 WHERE shredded_at IS NULL AND (dek_ct IS NULL OR canonical_id <> subject_id) AND created_at > $1`, []any{watermark}, []any{&id, &canon}, func() bool {
		if !room() {
			return false
		}
		seen++
		if inFile(mapped, id) {
			return true // as it is there, or linked since and seen to below
		}
		know(id, canon)
		return true
	})
	if err != nil {
		return fmt.Errorf("pgstore: loading delta: %w", err)
	}
	err = s.stream(ctx,
		`SELECT subject_id, dataset FROM dataset_sighting WHERE first_seen > $1`, []any{keyWatermark}, []any{&id, &dataset}, func() bool {
			if !room() {
				return false
			}
			if bit := datasetBit(mapped, dataset); bit >= 0 && mapped.SightedIn(id, bit) {
				return true
			}
			sh := &set[shardOf(id)]
			if sh.sightings == nil {
				sh.sightings = map[string]map[string]struct{}{}
			}
			m := sh.sightings[dataset]
			if m == nil {
				m = map[string]struct{}{}
				sh.sightings[dataset] = m
			}
			m[id] = struct{}{}
			return true
		})
	if err != nil {
		return fmt.Errorf("pgstore: loading sightings: %w", err)
	}

	var unwritten error
	left, away := 0, 0
	// Groups linked since the file was built. The file holds each subject as its
	// own canonical, which a link since then may have changed; the link
	// listener only hears of links made while it was attached.
	//
	// There can be millions of them, and of the erased, so nobody is remembered for whom the file or a
	// key in memory would not answer. A record in the file is zeroed instead.
	if mapped != nil && mapped.HasKeys() {
		var counted bool // below, or not to be
		err := s.stream(ctx, `SELECT subject_id, canonical_id, shredded_at IS NOT NULL OR created_at > $1 AND $2`+linkedSince, []any{watermark, short}, []any{&id, &canon, &counted}, func() bool {
			sh := &set[shardOf(id)]
			if _, ok := sh.keys[id]; ok && canon != id { // linked while this was reading
				know(id, canon)
			}
			var answers bool
			if answers, unwritten = mustDoubt(mapped, id); unwritten != nil {
				return false
			}
			if e, ok := mapped.Lookup(id); answers && (!ok || e.Canonical != canon || canon == id) {
				sh.distrust(mapped, id)
			}
			if !counted && !sh.holds(id) && !inFile(mapped, id) {
				away++
			}
			return true
		})
		if err = errors.Join(err, unwritten); err != nil {
			return fmt.Errorf("pgstore: reading links since the build: %w", err)
		}
	}
	switch {
	case !short:
	case keyWatermark.Unix() == 0:
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM subject WHERE shredded_at IS NULL
			AND (created_at > $1 OR dek_ct IS NOT NULL AND canonical_id = subject_id)`, watermark).Scan(&left); err != nil {
			return fmt.Errorf("pgstore: counting who is not in the index file: %w", err)
		}
		left = max(0, left-seen)
	default:
		// Some who are younger than the watermark are in the file, and are no reason to warn.
		if err := s.stream(ctx, `SELECT subject_id FROM subject WHERE shredded_at IS NULL AND created_at > $1`, []any{watermark}, []any{&id}, func() bool {
			if sh := &set[shardOf(id)]; !sh.holds(id) && !inFile(mapped, id) {
				left++
			}
			return true
		}); err != nil {
			return fmt.Errorf("pgstore: counting who is not in the index file: %w", err)
		}
	}

	// The erased, last, so that nobody who was read above before their erasure stays. Their record in
	// the file is zeroed, so that the ciphertext does not outlive the erasure on disk. After that a
	// lookup finds nothing of them and the database refuses them, so their tombstone is kept only
	//   - while there is room, as it saves that query;
	//   - when the record cannot be zeroed;
	//   - when it is so young that a request can be under way that read their row before it.
	var gone time.Time
	young := loadedAt.Add(-resyncOverlap)
	err = s.stream(ctx, `SELECT subject_id, shredded_at FROM subject WHERE shredded_at IS NOT NULL`, nil, []any{&id, &gone}, func() bool {
		sh := &set[shardOf(id)]
		held -= sh.drop(id)
		var answers bool
		if answers, unwritten = mustDoubt(mapped, id); unwritten != nil {
			return false
		}
		if room() || answers || gone.After(young) {
			if sh.erased == nil {
				sh.erased = map[string]time.Time{}
			}
			sh.erased[id] = gone
		}
		return true
	})
	if err = errors.Join(err, unwritten); err != nil {
		return fmt.Errorf("pgstore: loading tombstones: %w", err)
	}

	if beforePublish != nil {
		beforePublish()
	}

	// Held until the set is in use, so that a change is either in since or
	// made to the new set.
	published = true
	ix.changes.Lock()
	defer ix.changes.Unlock()
	ix.left.Store(int64(left))
	ix.away.Store(int64(away))
	ix.held.Store(int64(held))
	for _, apply := range ix.changes.since {
		apply(set, mapped)
	}
	ix.changes.loading, ix.changes.since = false, nil

	ix.mu.Lock()
	ix.retire(ix.mapped.Swap(mapped))
	ix.set.Store(set)
	ix.loaded.Store(true)
	ix.syncedTo = loadedAt
	ix.vaultID = vaultID
	ix.checkedAt.Store(time.Now().UnixNano())
	ix.mu.Unlock()
	return nil
}

// stream reads a query's rows one by one into the same places, until each says that it is enough.
func (s *Store) stream(ctx context.Context, q string, args, into []any, each func() bool) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(into...); err != nil {
			return err
		}
		if !each() {
			stop() // or closing them would read all that is left
			return nil
		}
	}
	return rows.Err()
}

// mustDoubt sees to it that the file has no key for somebody, and says whether it still answers for
// them: with a key, where it cannot be written, or as a name of somebody else.
func mustDoubt(m *shardidx.Reader, id string) (answers bool, err error) {
	if m == nil {
		return false, nil
	}
	if m.Writable() {
		if _, err := m.Erase(id); err != nil {
			return true, fmt.Errorf("pgstore: zeroing a record in the index file: %w", err)
		}
	}
	return answersFor(m, id), nil
}

// answersFor is whether the file has something of somebody that a lookup would believe. A record
// that is just being written can.
func answersFor(m *shardidx.Reader, id string) bool { return m != nil && m.Has(id) }

func datasetBit(m *shardidx.Reader, dataset string) int {
	if m == nil {
		return -1
	}
	return m.DatasetBit(dataset)
}

// linkedSinceSQL is every member of every group linked since a point in time.
const linkedSinceSQL = `SELECT subject_id` + linkedSince

const linkedSince = ` FROM subject WHERE canonical_id IN (` + linkedGroups + `)`

const linkedGroups = `SELECT m.canonical_id FROM identity_link l
	                          JOIN subject m ON m.subject_id = l.master_id
	                         WHERE l.linked_at > $1`

// beforePublish, when a test sets it, runs once a load has read everything and
// before anyone can see it: the moment at which a change is easiest to lose.
var beforePublish func()

// retire lets go of a replaced reader. It is not unmapped here: a lookup that
// loaded the pointer before the swap may still be reading it, so the unmap waits
// for the collector to find nothing referring to the reader.
func (ix *Index) retire(old *shardidx.Reader) {
	if old != nil {
		runtime.SetFinalizer(old, func(r *shardidx.Reader) { _ = r.Close() })
	}
}

// rowEstimate is the planner's row count for a table, or zero when it has
// none. Read from the catalogue because it is only a sizing hint.
func (s *Store) rowEstimate(ctx context.Context, table string) int {
	var n int64
	if err := s.pool.QueryRow(ctx,
		`SELECT COALESCE(reltuples, 0)::bigint FROM pg_class WHERE oid = to_regclass($1)`,
		table).Scan(&n); err != nil || n < 0 {
		return 0
	}
	return int(n)
}

// Mapped reports how many subjects the built file covers, and how many the
// delta carries on top of it.
func (ix *Index) Mapped() (mapped, delta int) {
	set := ix.set.Load()
	for n := range set {
		set[n].mu.RLock()
		delta += len(set[n].delta) + len(set[n].keys)
		set[n].mu.RUnlock()
	}
	if m := ix.mapped.Load(); m != nil {
		mapped = m.Total()
	}
	return mapped, delta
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
	ix.loaded.Store(false)
	ix.retire(ix.mapped.Swap(nil))
	ix.set.Store(new(shardSet))
	ix.vaultID = ""
}

// Loaded reports whether the index has been rebuilt and may be trusted to say
// that a subject is absent.
func (ix *Index) Loaded() bool { return ix.loaded.Load() }

// Lookup returns what is known about a subject.
//
// found=false means "ask the database", never "this subject is new" — the
// caller must not treat it as a licence to mint without the upsert that makes
// minting safe anyway.
func (ix *Index) Lookup(subject string) (canonical string, erasedAt time.Time, found, gone bool) {
	sh := &ix.set.Load()[shardOf(subject)]
	sh.mu.RLock()
	if at, ok := sh.erased[subject]; ok {
		sh.mu.RUnlock()
		return "", at, false, true
	}
	c, ok := sh.delta[subject]
	if _, own := sh.keys[subject]; own {
		c, ok = subject, true
	}
	_, stale := sh.stale[subject]
	sh.mu.RUnlock()
	if ok {
		return c, time.Time{}, true, false
	}
	if stale {
		return "", time.Time{}, false, false
	}
	if m := ix.mapped.Load(); m != nil {
		if e, ok := m.Lookup(subject); ok {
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
//
// The file's record for the subject, if it has one, is distrusted as well: a
// note here usually means the subject now resolves elsewhere (an alias), and
// the file still says it is its own canonical with a key of its own.
func (ix *Index) Note(subject, canonical string) {
	room := ix.room.has(int(ix.held.Load()), false)
	sh, m := &ix.set.Load()[shardOf(subject)], ix.mapped.Load()
	sh.mu.Lock()
	more := sh.note(subject, canonical, room)
	sh.distrust(m, subject)
	sh.mu.Unlock()
	ix.moved(m, []string{subject}, []int{more}, room)
}

// moved counts people of whom this index knew and who came into memory (1) or left it (-1).
// Whoever is not in the file is in memory or only in the database.
func (ix *Index) moved(m *shardidx.Reader, subjects []string, by []int, room bool) {
	held, out := 0, 0
	for i, n := range by {
		held += n
		if n != 0 && !inFile(m, subjects[i]) {
			out -= n
		}
	}
	ix.count(held, out, room)
}

// count keeps the numbers: how many more are held, and how many more are in the database alone, for
// want of room or not. Whoever comes back is taken from the first of these while there are any:
// the warning is about them, and is to end.
func (ix *Index) count(held, out int, room bool) {
	if held != 0 {
		ix.held.Add(int64(held))
	}
	switch {
	case out > 0 && room:
		ix.away.Add(int64(out))
	case out > 0:
		ix.left.Add(int64(out))
	case out < 0:
		take(&ix.away, take(&ix.left, int64(-out)))
	}
}

// take takes n from a number, down to nothing, and says what is still to be taken. Somebody whom
// another daemon minted was never counted here.
func take(from *atomic.Int64, n int64) (rest int64) {
	for {
		was := from.Load()
		less := min(was, n)
		if from.CompareAndSwap(was, was-less) {
			return n - less
		}
	}
}

// inFile is whether somebody counts as one of the file's: a zeroed record is nobody's.
func inFile(m *shardidx.Reader, subject string) bool {
	return m != nil && m.HasKeys() && m.Has(subject)
}

// distrust marks a subject's file record as not to be believed, where there is one.
func (sh *shard) distrust(m *shardidx.Reader, subject string) {
	if !answersFor(m, subject) {
		return
	}
	if sh.stale == nil {
		sh.stale = map[string]struct{}{}
	}
	sh.stale[subject] = struct{}{}
}

// drop forgets what is held of somebody, and says how many people that was: one or nobody.
func (sh *shard) drop(subject string) int {
	if !sh.holds(subject) {
		return 0
	}
	delete(sh.delta, subject)
	delete(sh.keys, subject)
	return 1
}

func (sh *shard) holds(subject string) bool {
	_, ok := sh.keys[subject]
	if !ok {
		_, ok = sh.delta[subject]
	}
	return ok
}

// note says how many more people are held after it: one, nobody, or one less.
func (sh *shard) note(subject, canonical string, room bool) int {
	delete(sh.erased, subject)
	was := sh.drop(subject) // what it says is not so any more
	if !room {
		return -was
	}
	if sh.delta == nil {
		sh.delta = map[string]string{}
	}
	sh.delta[subject] = canonical
	return 1 - was
}

// NoteBatch is Note for a batch of people who were just minted, taking each shard's lock once. What
// it knows afterwards is exactly what calling Note for each pair in order would leave.
func (ix *Index) NoteBatch(subjects, canonicals []string) {
	set, m := ix.set.Load(), ix.mapped.Load()
	room := ix.room.has(int(ix.held.Load()), false)
	held, left := 0, 0
	g := byShard(len(subjects), func(i int) string { return subjects[i] })
	for n := range g {
		if len(g[n]) == 0 {
			continue
		}
		sh := &set[n]
		sh.mu.Lock()
		for _, i := range g[n] {
			held += sh.note(subjects[i], canonicals[i], room)
			if !room && !inFile(m, subjects[i]) {
				left++
			}
		}
		sh.mu.Unlock()
	}
	ix.count(held, left, room)
}

// NoteErased tombstones every identifier in an erased group.
//
// Called with the whole group, because erasure is of a person: leaving one
// identifier live in the index would let the next batch resolve through it and
// hand back a key for someone the attestation says is gone.
func (ix *Index) NoteErased(subjects []string, at time.Time) {
	ix.change(func(set *shardSet, m *shardidx.Reader) { ix.noteErased(set, m, subjects, at) })
}

// change makes a change that a load must not lose.
func (ix *Index) change(apply func(*shardSet, *shardidx.Reader)) {
	ix.changes.Lock()
	defer ix.changes.Unlock()
	if ix.changes.loading {
		ix.changes.since = append(ix.changes.since, apply)
	}
	apply(ix.set.Load(), ix.mapped.Load())
}

func (ix *Index) noteErased(set *shardSet, mapped *shardidx.Reader, subjects []string, at time.Time) {
	held, out, zeroed := 0, 0, 0
	defer func() {
		ix.count(held, out, true)
		take(&ix.away, int64(zeroed))
	}()
	g := byShard(len(subjects), func(i int) string { return subjects[i] })
	for n := range g {
		if len(g[n]) == 0 {
			continue
		}
		sh := &set[n]
		sh.mu.Lock()
		if sh.erased == nil {
			sh.erased = map[string]time.Time{}
		}
		for _, i := range g[n] {
			s := subjects[i]
			_, again := sh.erased[s]
			switch was := sh.drop(s); {
			case was > 0:
				held--
			case !again && mapped != nil && mapped.Erased(s):
				// Linked before, or another daemon that serves from this file was faster. Nobody who
				// waits for room is one less by that.
				zeroed++
			case !again && !inFile(mapped, s):
				out-- // they were in the database alone
			}
			for _, m := range sh.sightings {
				delete(m, s)
			}
			sh.erased[s] = at
		}
		sh.mu.Unlock()
	}
	// Zero the records after the tombstones are in place, so there is no moment
	// at which neither refuses the subject. The tombstone is what refuses; this
	// is so the wrapped key does not outlive the erasure in the file, which the
	// shred schedule treats as one of the three places key material lives. One
	// that fails here, a file opened read-only, and one that has been replaced
	// since are found by the next run of artio-keyringd clean (indexfile.go).
	if mapped != nil && mapped.Writable() {
		for _, s := range subjects {
			_, _ = mapped.Erase(s)
		}
	}
}

// Forget drops a subject so the next lookup falls through to the database.
// Used where the in-memory answer may have gone stale — a link rewrites
// canonical ids for a whole group, and re-reading is cheaper than reasoning
// about which entries moved.
func (ix *Index) Forget(subjects []string) {
	ix.change(func(set *shardSet, m *shardidx.Reader) { ix.forget(set, m, subjects) })
}

func (ix *Index) forget(set *shardSet, m *shardidx.Reader, subjects []string) {
	room := ix.room.has(int(ix.held.Load()), false)
	held, out := 0, 0
	g := byShard(len(subjects), func(i int) string { return subjects[i] })
	for n := range g {
		if len(g[n]) == 0 {
			continue
		}
		sh := &set[n]
		sh.mu.Lock()
		for _, i := range g[n] {
			s := subjects[i]
			known := sh.holds(s) || inFile(m, s)
			held -= sh.drop(s)
			// The file's record goes, as at a start: then nobody has to remember that it is wrong.
			if m != nil && m.Writable() {
				_, _ = m.Erase(s)
			}
			sh.distrust(m, s)
			if known && !inFile(m, s) {
				out++
			}
		}
		sh.mu.Unlock()
	}
	ix.count(held, out, room)
}

// ResolveKey answers a resolve from memory when it can: the delta first, then
// the mapped file. gone says the subject
// is erased and must be refused; ok says a wrapped key is held for it, as its
// own canonical, and no query is needed. Neither means ask the database.
func (ix *Index) ResolveKey(subject string) (k wrappedKey, erasedAt time.Time, ok, gone bool) {
	sh := &ix.set.Load()[shardOf(subject)]
	sh.mu.RLock()
	if at, was := sh.erased[subject]; was {
		sh.mu.RUnlock()
		return wrappedKey{}, at, false, true
	}
	k, ok = sh.keys[subject]
	_, stale := sh.stale[subject]
	sh.mu.RUnlock()
	if ok || stale {
		return k, time.Time{}, ok, false
	}
	// The delta had nothing, so the file is asked, with no lock held: it is
	// mapped and read-only to this path.
	if m := ix.mapped.Load(); m != nil && m.HasKeys() {
		if rec, st := m.LookupKeyed(subject); st == shardidx.KeyedLive {
			return wrappedKey{keyID: rec.KeyID, version: rec.Version, ct: rec.CT}, time.Time{}, true, false
		}
	}
	return wrappedKey{}, time.Time{}, false, false
}

// NoteKey records the wrapped key a committed row holds.
func (ix *Index) NoteKey(subject, keyID string, version int, ct []byte) {
	ix.NoteKeys([]KeyEntry{{Subject: subject, KeyID: keyID, Version: version, CT: ct}})
}

// NoteKeys records the wrapped keys of committed rows, each shard's lock taken
// once. Refused for an erased subject, and while the index is not loaded: an
// erasure that landed between the read and this call must win, and an index
// that has not looked has no business accumulating entries a later Load will
// replace. The ciphertext is copied, so the caller's buffer stays its own.
// Written to the delta only: the file is built, not appended to, and a mint
// must not touch a structure the size of the estate.
func (ix *Index) NoteKeys(entries []KeyEntry) {
	if !ix.loaded.Load() {
		return
	}
	set, m := ix.set.Load(), ix.mapped.Load()
	room := ix.room.has(int(ix.held.Load()), false)
	held, out, short := 0, 0, ix.left.Load()+ix.away.Load() > 0
	defer func() { ix.count(held, out, room) }()
	g := byShard(len(entries), func(i int) string { return entries[i].Subject })
	for n := range g {
		if len(g[n]) == 0 {
			continue
		}
		sh := &set[n]
		sh.mu.Lock()
		if sh.keys == nil {
			sh.keys = map[string]wrappedKey{}
		}
		for _, i := range g[n] {
			e := &entries[i]
			if _, gone := sh.erased[e.Subject]; gone {
				continue
			}
			if _, have := sh.keys[e.Subject]; !have {
				canon, known := sh.delta[e.Subject]
				if !room || known && canon != e.Subject {
					continue // no place, or linked since that row was read
				}
				if known {
					delete(sh.delta, e.Subject)
				} else {
					held++
					if short && !inFile(m, e.Subject) {
						out-- // they were in the database alone
					}
				}
			}
			sh.keys[e.Subject] = wrappedKey{keyID: e.KeyID, version: e.Version, ct: append([]byte(nil), e.CT...)}
		}
		sh.mu.Unlock()
	}
}

// DropKey forgets one subject's wrapped key so the next request reads the row.
// The file's record is distrusted too, or the next request would be handed the
// same ciphertext that just failed to open.
func (ix *Index) DropKey(subject string) {
	sh, m := &ix.set.Load()[shardOf(subject)], ix.mapped.Load()
	sh.mu.Lock()
	if _, have := sh.keys[subject]; have {
		delete(sh.keys, subject)
		if sh.delta == nil {
			sh.delta = map[string]string{}
		}
		sh.delta[subject] = subject // known still, and without a key
	}
	sh.distrust(m, subject)
	sh.mu.Unlock()
}

// RewrapKeys follows a rotation: a held entry takes the new ciphertext and
// version, an absent one stays absent. The key id is untouched because a
// re-wrap gives the same DEK a new envelope, not a new identity.
//
// A subject whose record is in the mapped file has it rewritten in place, so
// the file stays authoritative and a restart does not hand out the old
// envelope. That is the choice over marking such records stale: a rotation
// covers the whole estate, and a stale set the size of the estate is the heap
// cost this file exists to remove. Where the file cannot be written (opened
// read-only, or a version or wrap that does not fit a record) the record is
// marked stale instead and the next resolve reads the row.
func (ix *Index) RewrapKeys(subjects []string, cts [][]byte, version int) {
	m := ix.mapped.Load()
	set := ix.set.Load()
	g := byShard(len(subjects), func(i int) string { return subjects[i] })
	for n := range g {
		if len(g[n]) == 0 {
			continue
		}
		sh := &set[n]
		sh.mu.Lock()
		for _, i := range g[n] {
			if k, ok := sh.keys[subjects[i]]; ok {
				k.version, k.ct = version, append([]byte(nil), cts[i]...)
				sh.keys[subjects[i]] = k
			}
			if m != nil && m.HasKeys() {
				done, err := false, error(nil)
				if m.Writable() {
					done, err = m.Rewrap(subjects[i], version, cts[i])
				}
				if !m.Writable() || err != nil || (!done && fileHolds(m, subjects[i])) {
					sh.distrust(m, subjects[i])
				}
			}
		}
		sh.mu.Unlock()
	}
}

// fileHolds reports whether the file has a live record for a subject.
func fileHolds(m *shardidx.Reader, subject string) bool {
	_, st := m.LookupKeyed(subject)
	return st == shardidx.KeyedLive
}

// Unsighted returns the subjects that do not yet have a sighting row for the
// dataset, as far as memory knows.
func (ix *Index) Unsighted(dataset string, subjects []string) []string {
	set := ix.set.Load()
	m := ix.mapped.Load()
	bit := -1
	if m != nil {
		bit = m.DatasetBit(dataset)
	}
	out := make([]string, 0, len(subjects))
	for _, s := range subjects {
		sh := &set[shardOf(s)]
		sh.mu.RLock()
		_, have := sh.sightings[dataset][s]
		sh.mu.RUnlock()
		if !have && bit >= 0 {
			// The file's bitmap, for a subject that existed at the build and
			// a dataset the file names. Anything else is not claimed sighted
			// here and goes to the anti-join, which is always right.
			have = m.SightedIn(s, bit)
		}
		if !have {
			out = append(out, s)
		}
	}
	return out
}

// NoteSightings records subjects whose sighting row has committed.
func (ix *Index) NoteSightings(dataset string, subjects []string) {
	if !ix.loaded.Load() || !ix.room.has(int(ix.held.Load()), false) {
		return
	}
	set := ix.set.Load()
	g := byShard(len(subjects), func(i int) string { return subjects[i] })
	for n := range g {
		if len(g[n]) == 0 {
			continue
		}
		sh := &set[n]
		sh.mu.Lock()
		if sh.sightings == nil {
			sh.sightings = map[string]map[string]struct{}{}
		}
		m := sh.sightings[dataset]
		if m == nil {
			m = make(map[string]struct{}, len(g[n]))
			sh.sightings[dataset] = m
		}
		for _, i := range g[n] {
			if _, gone := sh.erased[subjects[i]]; !gone {
				m[subjects[i]] = struct{}{}
			}
		}
		sh.mu.Unlock()
	}
}

// People says where the people of this vault are, as far as this process knows: in the file, held in
// memory beside it, and neither, so that each is asked of the database. NoRoom are those of the last for
// whom there was no memory; the others are held once they are asked for. Built is when the file
// was, and zero where there is none.
type People struct {
	File, Memory, Database, NoRoom int
	Built                          time.Time
}

// OutsidePercent is how many of a hundred are not in the file, and at least one when anybody is not.
func (p People) OutsidePercent() int {
	out, all := p.Memory+p.Database, p.File+p.Memory+p.Database
	if out == 0 {
		return 0
	}
	return max(1, out*100/all)
}

// worthABuild is how many people outside the file are worth one, when they are a tenth of all too.
const worthABuild = 100_000

// Warning is what an operator should know of it, without a number of people. It is empty when
// there is nothing to do.
func (p People) Warning() string {
	switch {
	case p.NoRoom > 0:
		return "there is no memory for all people who are not in the index file, so some are asked of the database, which is slower: build the file anew and start again (-build-index)"
	case p.Memory+p.Database >= worthABuild && p.OutsidePercent() >= 10:
		return "many people are not in the index file, and each start needs memory for them: build it anew (-build-index)"
	}
	return ""
}

func (ix *Index) People() (p People) {
	if m := ix.mapped.Load(); m != nil && m.HasKeys() {
		p.File, p.Built = m.Total()-m.Zeroed(), time.Unix(0, m.Watermark()).UTC()
	}
	set := ix.set.Load()
	for n := range set {
		set[n].mu.RLock()
		p.Memory += len(set[n].delta) + len(set[n].keys)
		set[n].mu.RUnlock()
	}
	p.NoRoom = int(ix.left.Load())
	p.Database = p.NoRoom + int(ix.away.Load())
	return p
}

// Held reports how many wrapped keys and sightings the index holds in the heap:
// the delta, not the mapped file, which MappedKeys counts.
func (ix *Index) Held() (keys, sightings int) {
	set := ix.set.Load()
	for n := range set {
		set[n].mu.RLock()
		keys += len(set[n].keys)
		for _, m := range set[n].sightings {
			sightings += len(m)
		}
		set[n].mu.RUnlock()
	}
	return keys, sightings
}

// Stats reports how much traffic the index is absorbing.
func (ix *Index) Stats() (live, erased int, hits, misses uint64) {
	set := ix.set.Load()
	for n := range set {
		set[n].mu.RLock()
		live += len(set[n].delta) + len(set[n].keys)
		erased += len(set[n].erased)
		set[n].mu.RUnlock()
	}
	if m := ix.mapped.Load(); m != nil {
		live += m.Total() - m.Zeroed()
	}
	return live, erased, ix.hits.Load(), ix.misses.Load()
}

func (ix *Index) hit()  { ix.hits.Add(1) }
func (ix *Index) miss() { ix.misses.Add(1) }

// MappedKeys is how many key-bearing records the mapped file holds, erased
// ones included until the next build drops them.
func (ix *Index) MappedKeys() int {
	if m := ix.mapped.Load(); m != nil {
		return m.KeyedCount()
	}
	return 0
}
