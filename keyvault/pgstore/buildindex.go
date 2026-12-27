package pgstore

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/xogtatech/artio-keyring/core/shardidx"
	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// BuildIndex writes the mapped resolve index from the database.
//
// A batch job, not something a request does. It reads the database in one
// REPEATABLE READ transaction, so the file describes a single instant however
// long the scan takes and no subject can appear in it half-way through a link
// or a shred, writes the file, and records that instant as the watermark so a
// reader knows exactly what it does not cover: everything created after it
// belongs to the delta, which Load reads separately.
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
	if _, err := lock.Exec(ctx, `SELECT pg_advisory_lock($1, 0)`, int32(remains.IndexBuildLock)); err != nil {
		return 0, fmt.Errorf("pgstore: asking whether another index is being built: %w", err)
	}
	// Before there is anything of it: no run says of an erased key that it is gone until a
	// daemon has looked into this file, or an operator says that it is deleted.
	name, err := remains.OwnName(path + ".name")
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
	if err := s.enterIndex(ctx, name, path); err != nil {
		return 0, err
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return 0, fmt.Errorf("pgstore: begin build snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The first statement fixes the snapshot.
	var vaultID string
	if err := tx.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&vaultID); err != nil {
		return 0, fmt.Errorf("pgstore: reading vault identity: %w", err)
	}

	// Taken from the database, not from this process, and after the snapshot.
	//
	// created_at is written by Postgres, so the watermark has to come from the
	// same clock or the comparison is between two of them. The two differed by
	// 18ms here, which was enough to put every freshly-minted row after a
	// watermark taken microseconds later and build an index covering nothing.
	//
	// clock_timestamp() rather than now(): inside a transaction now() is the
	// time the transaction began, which is before its snapshot. A row created
	// in between is in neither the file nor the delta's window.
	//
	// A row whose transaction began before this instant and committed after the
	// snapshot is in neither the file nor the delta either. That is the safe
	// direction: absence means ask the database, and a mint is an upsert, so
	// the cost is a query for that subject and not a second key.
	var watermark time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&watermark); err != nil {
		return 0, fmt.Errorf("pgstore: reading the database clock: %w", err)
	}
	watermark = watermark.UTC()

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

	// Key-bearing subjects with their sightings in one pass: the join is
	// ordered by the primary keys on both sides, so the server streams it.
	rows, err := tx.Query(ctx, `
		SELECT s.subject_id, s.key_id, s.dek_ct, s.dek_version,
		       COALESCE(array_agg(d.dataset) FILTER (WHERE d.dataset IS NOT NULL), '{}')
		  FROM subject s
		  LEFT JOIN dataset_sighting d ON d.subject_id = s.subject_id
		 WHERE s.shredded_at IS NULL AND s.dek_ct IS NOT NULL
		   AND s.canonical_id = s.subject_id
		 GROUP BY s.subject_id`)
	if err != nil {
		return 0, fmt.Errorf("pgstore: reading keyed subjects: %w", err)
	}
	var datasets []string
	bitOf := map[string]int{}
	for rows.Next() {
		var id string
		var keyID *string
		var ct []byte
		var version *int
		var seen []string
		if err := rows.Scan(&id, &keyID, &ct, &version, &seen); err != nil {
			rows.Close()
			return 0, fmt.Errorf("pgstore: scanning keyed subject: %w", err)
		}
		if keyID == nil || version == nil || !shardidx.Keyable(*keyID, *version, ct) {
			// Cannot be a fixed record. Kept as an identifier, so the subject
			// is still known and its key is asked of the table.
			if err := w.Add(shardidx.Entry{Subject: id, Canonical: id}); err != nil {
				rows.Close()
				return 0, err
			}
			built++
			continue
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
		if err := w.AddKeyed(shardidx.KeyedRecord{
			Subject: id, KeyID: *keyID, Version: *version, CT: ct, Sighted: bitmap,
		}); err != nil {
			rows.Close()
			return 0, err
		}
		built++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if err := w.SetDatasets(datasets); err != nil {
		return 0, err
	}

	rows, err = tx.Query(ctx, `
		SELECT subject_id, canonical_id FROM subject
		 WHERE shredded_at IS NULL AND NOT (dek_ct IS NOT NULL AND canonical_id = subject_id)`)
	if err != nil {
		return 0, fmt.Errorf("pgstore: reading subjects: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, canonical string
		if err := rows.Scan(&id, &canonical); err != nil {
			return 0, fmt.Errorf("pgstore: scanning subject: %w", err)
		}
		if err := w.Add(shardidx.Entry{Subject: id, Canonical: canonical}); err != nil {
			return 0, err
		}
		built++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if err := w.Close(); err != nil {
		return 0, err
	}
	if err := installIndex(tmp, path); err != nil {
		return 0, err
	}
	// The one before it. While a daemon serves from that, it stays, and goes when one starts.
	return built, sweepIndex(ctx, path, nil, nil)
}
