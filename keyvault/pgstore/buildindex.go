package pgstore

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/xogtatech/keyring/core/shardidx"
)

// BuildIndex writes the mapped resolve index from the database.
//
// A batch job, not something a request does. It reads every live subject as of
// one instant, writes the file, and records that instant as the watermark so a
// reader knows exactly what it does not cover — everything created after it
// belongs to the delta, which Load reads separately.
//
// Written to a temporary name and renamed, so a process that dies partway
// leaves the previous index in place rather than a truncated one. A reader that
// mapped a half-written file would answer confidently about a subject whose
// blob run was never flushed.
func (s *Store) BuildIndex(ctx context.Context, path string) (built int, err error) {
	var vaultID string
	if err := s.pool.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&vaultID); err != nil {
		return 0, fmt.Errorf("pgstore: reading vault identity: %w", err)
	}

	// Taken from the database, not from this process.
	//
	// created_at is written by Postgres, so the watermark has to come from the
	// same clock or the comparison is between two of them. The two differed by
	// 18ms here, which was enough to put every freshly-minted row after a
	// watermark taken microseconds later and build an index covering nothing.
	//
	// Taken before the scan, so a subject created while the build runs falls
	// after it and lands in the delta. That is the safe direction: covered
	// twice costs a map entry, covered never mints a second key for someone
	// who already has one.
	var watermark time.Time
	if err := s.pool.QueryRow(ctx, `SELECT now()`).Scan(&watermark); err != nil {
		return 0, fmt.Errorf("pgstore: reading the database clock: %w", err)
	}
	watermark = watermark.UTC()

	tmp := path + ".building"
	w, err := shardidx.Create(tmp, vaultMarker(vaultID), watermark.UnixNano())
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp)

	rows, err := s.pool.Query(ctx, `
		SELECT subject_id, canonical_id FROM subject
		 WHERE shredded_at IS NULL AND created_at <= $1
		 ORDER BY subject_id`, watermark)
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
	if err := os.Rename(tmp, path); err != nil {
		return 0, fmt.Errorf("pgstore: installing index: %w", err)
	}
	return built, nil
}
