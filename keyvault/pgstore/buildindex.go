package pgstore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/xogtatech/artio-keyring/core/shardidx"
	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// BuildIndex writes the mapped resolve index from the database.
//
// A batch job, not something a request does. It reads the table in pieces, each a query of its own,
// so that no long transaction holds up a VACUUM or a run of the clean-up. The table changes
// meanwhile, so the file is not of one instant. It is right all the same, as each change either
// is seen again by a reader or sends that person to the database:
//
//   - The watermark is from before the first piece, and before every transaction that was open then.
//     Whoever was created after it is read again by Load, whether the file has them or not.
//   - Whoever was erased since: Load reads every tombstone, and those records are zeroed here before
//     the file gets its name.
//   - Whoever was linked since: Load does the same for them (linkedSinceSQL), and so does this.
//   - Whoever was rotated since has the same key in an older wrap. It opens for as long as this
//     vault has that KEK, and after that the row is read.
//   - A sighting that is missing is looked for in the table.
//
// Two kinds of subject go in. A live subject that is its own canonical and
// holds a key becomes a fixed-width keyed record: its wrapped DEK, version, key
// id and a bitmap of the datasets it has been sighted in. Everything else that
// is live (an identifier that resolves to another, a subject without a key yet,
// a key that does not fit the record) is an identifier entry, as before.
// Shredded subjects are in neither; one shredded after the build is refused by
// the tombstone layer, and its record zeroed, until the next build drops it.
//
// The sighting bitmap names the first 64 datasets the scan meets. A vault with
// more has sightings in the rest that the file does not carry; the first batch
// for such a subject and dataset goes to the anti-join, which finds the row
// already there, and the delta remembers it from then on. Slower for those
// datasets, never wrong. A dataset whose name is longer than the file's table
// can hold (shardidx.MaxDatasetName) is left out the same way.
//
// Written to a temporary name and renamed, so a process that dies partway
// leaves the previous index in place rather than a truncated one. A reader that
// mapped a half-written file would answer confidently about a subject whose
// record was never flushed. The previous one keeps a name of its own until it is overwritten: it
// has the wrapped key of everybody who was there then, whoever is erased later included.
func (s *Store) BuildIndex(ctx context.Context, path string) (built int, err error) {
	return s.buildIndex(ctx, path, func() error { return nil })
}

// BuildIndexWhenItPays builds one when IndexPays says so, and says why or why not. It is asked again
// when no other index is being built, for which this may have waited: that one can have been the
// same file's, and a clean-up can have begun.
func (s *Store) BuildIndexWhenItPays(ctx context.Context, path string) (built int, paid bool, why string, err error) {
	no := errors.New("it does not pay")
	ask := func() error {
		if paid, why, err = s.IndexPays(ctx, path); err == nil && !paid {
			return no
		}
		return err
	}
	if err = ask(); err == nil {
		built, err = s.buildIndex(ctx, path, ask)
	}
	if errors.Is(err, no) {
		err = nil
	} else if errors.Is(err, ErrReplicationNotEnforced) { // each night again, so this is no fault
		built, paid, why, err = 0, false, err.Error(), nil
	}
	return built, paid, why, err
}

// enterTries is how often a build looks for a standby in sync, a second apart, before it refuses a new file.
const enterTries = 15

// buildIndex asks whether it is still to, once it is the only one that builds.
func (s *Store) buildIndex(ctx context.Context, path string, still func() error) (built int, err error) {
	// The file has everybody's wrapped key, and a standby has no way to write down that it
	// exists.
	if s.Role() == RoleReadOnly {
		return 0, fmt.Errorf("%w: build the index with the primary's DSN; a daemon that serves a standby can use the file", ErrReadOnly)
	}
	if err := plainIndex(path); err != nil {
		return 0, err
	}
	// Held to the end, on a session of its own: a file that is built from what the database had
	// before an erasure, and gets its name after it, has the erased key. A run of artio-keyringd
	// clean waits until none is being built.
	lock, err := s.namedConn(ctx, "artio-keyringd -build-index")
	if err != nil {
		return 0, fmt.Errorf("pgstore: connecting: %w", err)
	}
	defer func() { _ = lock.Close(context.WithoutCancel(ctx)) }()
	// Asked again and again: a statement that waits holds a snapshot, and with it up every VACUUM.
	for alone := false; !alone; {
		if err := lock.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, 0)`, int32(remains.IndexBuildLock)).Scan(&alone); err != nil {
			return 0, fmt.Errorf("pgstore: asking whether another index is being built: %w", err)
		}
		if !alone {
			if err := pause(ctx); err != nil {
				return 0, err
			}
		}
	}
	if err := still(); err != nil {
		return 0, err
	}
	// Before there is anything of it: no run says of an erased key that it is gone until a
	// daemon has looked into this file, or an operator says that it is deleted.
	if _, err := remains.OwnName(path + ".name"); err != nil {
		return 0, err
	}
	name, err := s.nameOf(ctx, path, slog.Default())
	if err != nil {
		return 0, err
	}
	release, err := takeIndexDir(ctx, path)
	if err != nil {
		return 0, err
	}
	defer release()
	if err := sweepIndex(ctx, path, nil, nil); err != nil {
		return 0, err
	}
	// A standby that has just connected takes a moment until it counts.
	host, abs := whereIs(path)
	known, err := remains.Known(ctx, s.pool, "index", name, abs+" on "+host)
	if err != nil {
		return 0, err
	}
	if known {
		if err := s.noteUnlessKept(ctx, name, path); err != nil {
			return 0, err
		}
	}
	for try := 1; !known; try++ {
		if known, err = s.enterIndex(ctx, name, path); err == nil && known {
			known, err = s.standbyHas(ctx) // or the vault could forget it again, in a failover
		}
		if err != nil {
			return 0, err
		} else if known || try == enterTries {
			break
		}
		if err := pause(ctx); err != nil {
			return 0, err
		}
	}
	if !known {
		return 0, fmt.Errorf("%w. The index file %s is a new one, and the vault writes that down before it makes it. Try again when the standby is there", ErrReplicationNotEnforced, path)
	}

	var vaultID string
	if err := s.pool.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&vaultID); err != nil {
		return 0, fmt.Errorf("pgstore: reading vault identity: %w", err)
	}

	// Taken from the database, not from this process: created_at and linked_at are written by
	// Postgres, so the watermark has to come from the same clock or the comparison is between two
	// of them. They are the time at which a transaction began, and it may commit after its piece
	// was read. So this is before the beginning of every one that is open now.
	watermark, err := s.beforeAllOpen(ctx)
	if err != nil {
		return 0, err
	}

	tmp := path + ".building"
	w, err := shardidx.Create(tmp, vaultMarker(vaultID), watermark.UnixNano())
	if err != nil {
		return 0, err
	}
	defer func() { _ = shardidx.Remove(tmp) }()
	defer w.Discard()
	if uid, gid, ok := indexOwner(path); ok {
		w.GiveTo(uid, gid)
	}

	var datasets []string
	bitOf := map[string]int{}
	after := ""
	for more := true; more; {
		n := 0
		var id, canonical string
		var keyID *string
		var ct []byte
		var version *int
		var seen []string
		rows, err := s.pool.Query(ctx, `
			SELECT s.subject_id, s.canonical_id, s.key_id, s.dek_ct, s.dek_version,
			       ARRAY(SELECT d.dataset FROM dataset_sighting d WHERE d.subject_id = s.subject_id AND s.dek_ct IS NOT NULL)
			  FROM subject s WHERE s.subject_id > $1 AND s.shredded_at IS NULL ORDER BY s.subject_id LIMIT $2`, after, buildPiece)
		if err != nil {
			return 0, fmt.Errorf("pgstore: reading subjects: %w", err)
		}
		_, err = pgx.ForEachRow(rows, []any{&id, &canonical, &keyID, &ct, &version, &seen}, func() error {
			n, after = n+1, id
			built++
			if ct == nil || canonical != id || keyID == nil || version == nil || !shardidx.Keyable(*keyID, *version, ct) {
				// Resolves elsewhere, or cannot be a fixed record. Kept as an identifier, so the subject
				// is still known and its key is asked of the table.
				return w.Add(shardidx.Entry{Subject: id, Canonical: canonical})
			}
			var bitmap uint64
			for _, d := range seen {
				b, ok := bitOf[d]
				if !ok {
					if len(datasets) == shardidx.MaxDatasets || len(d) > shardidx.MaxDatasetName {
						continue
					}
					b = len(datasets)
					bitOf[d] = b
					datasets = append(datasets, d)
				}
				bitmap |= 1 << uint(b)
			}
			return w.AddKeyed(shardidx.KeyedRecord{Subject: id, KeyID: *keyID, Version: *version, CT: ct, Sighted: bitmap})
		})
		if err != nil {
			return 0, fmt.Errorf("pgstore: reading subjects: %w", err)
		}
		more = n == buildPiece
		if afterPiece != nil {
			afterPiece(after)
		}
	}
	if err := w.SetDatasets(datasets); err != nil {
		return 0, err
	}
	if err := w.Close(); err != nil {
		return 0, err
	}
	// What was erased or linked while this was reading.
	var gone []string
	if err := s.pool.QueryRow(ctx, `SELECT ARRAY(SELECT DISTINCT i FROM erasure_event, unnest(identities) i WHERE live_store_gone_at IS NULL)
		|| ARRAY(`+linkedSinceSQL+`)`, watermark).Scan(&gone); err != nil {
		return 0, fmt.Errorf("pgstore: reading what changed meanwhile: %w", err)
	}
	if err := zeroRecords(tmp, gone); err != nil {
		return 0, err
	}
	if err := installIndex(tmp, path); err != nil {
		return 0, err
	}
	// The one before it. While a daemon serves from that, it stays, and goes when one starts.
	return built, sweepIndex(ctx, path, nil, nil)
}

// beforeAllOpen is a time before the beginning of every transaction that is open now or comes later.
//
// The clock is read first, in a statement of its own. One that begins after that is younger than
// the clock said, and one from before is seen, unless it has just begun and has not said so yet:
// that is what the margin is for. A role that may not see when another role's transaction began
// goes as far back as a resync does. An autovacuum, which has no role, writes nobody.
// A prepared transaction (PREPARE TRANSACTION) is not seen: nothing of Artio's makes one.
func (s *Store) beforeAllOpen(ctx context.Context) (time.Time, error) {
	var clock time.Time
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&clock); err != nil {
		return time.Time{}, fmt.Errorf("pgstore: reading the database clock: %w", err)
	}
	if afterClock != nil {
		afterClock()
	}
	var oldest *time.Time
	var hidden bool
	if err := s.pool.QueryRow(ctx, `SELECT min(xact_start), coalesce(bool_or(query = '<insufficient privilege>' OR state = 'disabled'), false)
		FROM pg_stat_activity WHERE datname = current_database() AND usesysid IS NOT NULL`).Scan(&oldest, &hidden); err != nil {
		return time.Time{}, fmt.Errorf("pgstore: reading which transactions are open: %w", err)
	}
	at := clock
	if oldest != nil && oldest.Before(at) {
		at = *oldest
	}
	if hidden {
		return at.Add(-resyncOverlap).UTC(), nil
	}
	return at.Add(-watermarkMargin).UTC(), nil
}

// watermarkMargin costs a start that it reads again whoever came in that time. A test makes it small.
var watermarkMargin = 10 * time.Second

// afterClock, when a test sets it, runs between the two.
var afterClock func()

// buildPiece is how many people are read at once. A test makes it small.
var buildPiece = 20_000

// afterPiece, when a test sets it, runs after each piece, with the last one that was in it.
var afterPiece func(last string)

// Whoever may be outside a file: by when they came, and by when they were linked. Each has an index of
// its own. One query for both would read the whole table.
const (
	youngSQL        = `SELECT subject_id FROM subject WHERE shredded_at IS NULL AND created_at > $1`
	oldAndLinkedSQL = `SELECT subject_id, created_at > $1` + linkedSince + ` AND shredded_at IS NULL`
)

// IndexPays is whether a new index file is worth a build, and says why or why not: when there is none
// or none that can be used, or when a tenth of the people are not in it or of its records are zeroed. It never is while a run
// of the clean-up is at work, which would wait for it.
func (s *Store) IndexPays(ctx context.Context, path string) (pays bool, why string, err error) {
	var cleaning bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks l, (SELECT hashtextextended('artio-keyringd -migrate ' || current_schema(), 0)) k(k)
		WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1 AND l.classid::bigint = (k >> 32) & 4294967295 AND l.objid::bigint = k & 4294967295
			AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()))`).Scan(&cleaning); err != nil {
		return false, "", fmt.Errorf("pgstore: asking whether a clean-up is at work: %w", err)
	}
	if cleaning {
		return false, "a run of the clean-up or a -migrate is at work", nil
	}
	r, err := shardidx.Open(path)
	if err != nil {
		return true, "there is none that can be used", nil // the build says it, if that is no way out
	}
	defer func() { _ = r.Close() }()
	var vaultID string
	if err := s.pool.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&vaultID); err != nil {
		return false, "", fmt.Errorf("pgstore: reading vault identity: %w", err)
	}
	if r.VaultID() != vaultMarker(vaultID) || !r.HasKeys() {
		return true, "the one there is of another vault, or of an older form", nil
	}
	// The watermark is from before the build, so some who are younger are in the file. Whoever was linked
	// since is not, or not as they are now, and is asked of the database.
	zeroed := r.Zeroed()
	p := People{File: r.Total() - zeroed}
	since := []any{time.Unix(0, r.Watermark()).UTC()}
	var id string
	var young bool
	err = s.stream(ctx, youngSQL, since, []any{&id}, func() bool {
		if !r.Has(id) {
			p.Memory++
		}
		return true
	})
	if err == nil {
		err = s.stream(ctx, oldAndLinkedSQL, since, []any{&id, &young}, func() bool {
			switch {
			case r.Has(id):
				p.File--
				p.Memory++
			case !young: // or counted above
				p.Memory++
			}
			return true
		})
	}
	if err != nil {
		return false, "", fmt.Errorf("pgstore: counting who is not in the index file: %w", err)
	}
	why = fmt.Sprintf("%d people are in it and %d are not, and %d of its records are empty", p.File, p.Memory, zeroed)
	return p.OutsidePercent() >= 10 || zeroed*10 >= r.Total() && zeroed > 0, why, nil
}
