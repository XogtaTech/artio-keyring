package pgstore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

// VaultID reads which vault this database is: the id made when the schema was
// applied, which a standby shares with its primary.
func VaultID(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var id string
	if err := pool.QueryRow(ctx, `SELECT vault_id::text FROM vault_state`).Scan(&id); err != nil {
		return "", fmt.Errorf("pgstore: reading vault identity (has -migrate been run?): %w", err)
	}
	return id, nil
}

// kekSampleRows is how many rows CheckKEKs tries per version, so one damaged
// row does not condemn a KEK.
const kekSampleRows = 5

// CheckKEKs reports a KEK that opens none of a sample of the rows recorded
// under its version.
//
// A KMS answers for a wrapped KEK's integrity and not for which KEK was put
// in: a custodian who wraps the wrong one, or someone who may encrypt with the
// KMS key and wraps one of their own, produces a file that opens. Serving
// would then wrap new subjects under it. A version no row records yet cannot
// be checked this way.
func (s *Store) CheckKEKs(ctx context.Context) error {
	if err := s.checkKEKs(ctx, s.op,
		`SELECT ARRAY[subject_id], dek_ct FROM subject
		  WHERE dek_version = $1 AND dek_ct IS NOT NULL AND shredded_at IS NULL LIMIT $2`); err != nil {
		return err
	}
	if s.restricted == nil {
		return nil
	}
	// A retained copy is sealed for the identifier whose key it was, which may
	// be another name of the same person (openRetained).
	return s.checkKEKs(ctx, s.restricted,
		`SELECT array_agg(n.subject_id), r.dek_ct
		   FROM (SELECT subject_id, dek_ct FROM retained_copy WHERE dek_version = $1 LIMIT $2) r
		   JOIN subject s ON s.subject_id = r.subject_id
		   JOIN subject n ON n.canonical_id = s.canonical_id
		  GROUP BY r.subject_id, r.dek_ct`)
}

func (s *Store) checkKEKs(ctx context.Context, set *subjectkey.Set, query string) error {
	for _, version := range set.Versions() {
		rows, err := s.pool.Query(ctx, query, version, kekSampleRows)
		if err != nil {
			return fmt.Errorf("pgstore: checking the %s KEK: %w", set.Label(), err)
		}
		tried, opened := 0, 0
		for rows.Next() {
			var names []string
			var ct []byte
			if err := rows.Scan(&names, &ct); err != nil {
				rows.Close()
				return fmt.Errorf("pgstore: checking the %s KEK: %w", set.Label(), err)
			}
			tried++
			for _, name := range names {
				if dek, err := set.Unwrap(name, version, ct); err == nil {
					zeroBytes(dek)
					opened++
					break
				}
			}
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("pgstore: checking the %s KEK: %w", set.Label(), err)
		}
		if tried > 0 && opened == 0 {
			return fmt.Errorf("pgstore: the %s KEK version %d opens none of %d rows recorded under it: "+
				"it is not the KEK that wrapped them", set.Label(), version, tried)
		}
	}
	return nil
}
