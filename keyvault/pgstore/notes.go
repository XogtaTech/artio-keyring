package pgstore

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// writeNotes notes, in the transaction that drops them, what is left of these wrapped keys in
// Postgres's files until a run of artio-keyringd clean: fingerprints, and nothing of the keys.
func writeNotes(ctx context.Context, tx pgx.Tx, wrapped [][]byte) error {
	for _, w := range wrapped {
		if _, err := tx.Exec(ctx, `INSERT INTO erased_note (marks) VALUES ($1)`, remains.Marks(w)); err != nil {
			return fmt.Errorf("pgstore: noting what an erasure leaves in the files: %w", err)
		}
	}
	return nil
}

// Remains is how many erasures wait for the evidence that they are gone from the live store.
type Remains struct {
	Waiting int
	Oldest  time.Time // when the first of them was erased; zero when none waits
	LastRun time.Time // zero when there was none
	Why     string    // what kept the last run from it
}

// Remains reads that.
func (s *Store) Remains(ctx context.Context) (r Remains, err error) {
	var oldest, last *time.Time
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*), min(erased_at), (SELECT max(ended_at) FROM clean_run),
		       coalesce((SELECT why FROM clean_run WHERE outcome = 'pending' AND id = (SELECT max(id) FROM clean_run WHERE ended_at IS NOT NULL)), '')
		  FROM erasure_event WHERE live_store_gone_at IS NULL`).Scan(&r.Waiting, &oldest, &last, &r.Why); err != nil {
		return r, fmt.Errorf("pgstore: reading which erasures wait: %w", err)
	}
	if oldest != nil {
		r.Oldest = *oldest
	}
	if last != nil {
		r.LastRun = *last
	}
	return r, nil
}
