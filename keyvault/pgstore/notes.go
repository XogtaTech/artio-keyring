package pgstore

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// note is a wrapped key that a transaction drops from the database.
type note struct {
	kek     string
	version int
	wrapped []byte
}

// writeNotes notes, in the transaction that drops them, what is left of those keys in
// Postgres's files until a run of artio-keyringd clean: fingerprints, and nothing of the keys.
func writeNotes(ctx context.Context, tx pgx.Tx, erasure *int64, notes []note) error {
	for _, n := range notes {
		if _, err := tx.Exec(ctx, `INSERT INTO erased_note (kek, kek_version, marks, erasure_id) VALUES ($1, $2, $3, $4)`,
			n.kek, n.version, remains.Marks(n.wrapped), erasure); err != nil {
			return fmt.Errorf("pgstore: noting what an erasure leaves in the files: %w", err)
		}
	}
	return nil
}

// RecordKEKs writes down which versions of each KEK this vault holds. While it holds one from
// before a rotation, what the rotation left of an erased key could still be opened, and no
// evidence says that the key is gone.
func (s *Store) RecordKEKs(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Written again at each start, so it is worth no wait for a standby.
		if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = local`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vault_kek`); err != nil {
			return fmt.Errorf("pgstore: recording the KEKs that are held: %w", err)
		}
		for kind, set := range map[string][]int{KindOperational: s.op.Versions(), KindRestricted: s.restrictedVersions()} {
			for _, v := range set {
				if _, err := tx.Exec(ctx, `INSERT INTO vault_kek (kind, version, system_id) SELECT $1, $2, system_identifier::text FROM pg_control_system()`, kind, v); err != nil {
					return fmt.Errorf("pgstore: recording the KEKs that are held: %w", err)
				}
			}
		}
		return nil
	})
}

func (s *Store) restrictedVersions() []int {
	_, all := s.RestrictedKEKVersions()
	return all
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
