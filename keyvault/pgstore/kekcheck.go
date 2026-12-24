package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

// kekCheckTimeout bounds the sample of one KEK version, so what a start costs
// does not depend on the size of the vault. The query for subject keys reads a
// handful of index entries; what can still take long is an index full of dead
// entries just after a rotation, or retained copies, which have no index by
// version. A variable for the tests.
var kekCheckTimeout = 2 * time.Second

// Up to five rows per version, so one damaged row does not condemn a KEK.
//
// The operational query asks for "this version or the next one there is", in
// the order of subject_rotation_idx, and the caller drops the rows of another
// version. An equality would be simpler and is a trap: when the statistics
// still call a drained version common, or the plan is a generic one, Postgres
// expects to meet five matches at once and scans the whole table for them.
// Only the index gives this order, and it stops after five entries.
//
// A retained copy is sealed for the identifier whose key it was, which may be
// another name of the same person (openRetained), so all of them are tried.
// The limit is a literal so that the planner knows the joins start from five
// rows, whatever the plan mode.
const (
	operationalSampleSQL = `
		SELECT dek_version, ARRAY[subject_id], dek_ct FROM subject
		 WHERE dek_version >= $1 AND dek_ct IS NOT NULL AND shredded_at IS NULL
		 ORDER BY dek_version, subject_id LIMIT 5`
	restrictedSampleSQL = `
		SELECT r.dek_version, array_agg(n.subject_id), r.dek_ct
		  FROM (SELECT subject_id, dek_version, dek_ct FROM retained_copy WHERE dek_version = $1 LIMIT 5) r
		  JOIN subject s ON s.subject_id = r.subject_id
		  JOIN subject n ON n.canonical_id = s.canonical_id
		 GROUP BY r.subject_id, r.dek_version, r.dek_ct`
)

// KEKCheck is what CheckKEKs learned about one KEK version.
type KEKCheck struct {
	Kind    string
	Version int
	// Rows is how many rows recorded under the version were tried. Zero, when
	// Sampled, means there are none.
	Rows, Opened int
	// Sampled is false when the sample did not finish in time: nothing is
	// known about this version, and the caller must say so.
	Sampled bool
}

// CheckKEKs tries each KEK on a sample of the rows recorded under its version,
// and fails if one opens none of them.
//
// A KMS answers for a wrapped KEK's integrity and not for which KEK was put
// in: a custodian who wraps the wrong one, or someone who may encrypt with the
// KMS key and wraps one of their own, produces a file that opens. Serving
// would then wrap new subjects under it. A version no row records yet cannot
// be checked this way.
func (s *Store) CheckKEKs(ctx context.Context) ([]KEKCheck, error) {
	var out []KEKCheck
	for _, k := range []struct {
		set   *subjectkey.Set
		query string
	}{{s.op, operationalSampleSQL}, {s.restricted, restrictedSampleSQL}} {
		if k.set == nil {
			continue
		}
		for _, version := range k.set.Versions() {
			c, err := s.checkKEK(ctx, k.set, version, k.query)
			if err != nil {
				return out, fmt.Errorf("pgstore: checking the %s KEK version %d: %w", k.set.Label(), version, err)
			}
			out = append(out, c)
			if c.Rows > 0 && c.Opened == 0 {
				return out, fmt.Errorf("pgstore: the %s KEK version %d opens none of %d rows recorded under it: "+
					"it is not the KEK that wrapped them", c.Kind, version, c.Rows)
			}
		}
	}
	return out, nil
}

func (s *Store) checkKEK(ctx context.Context, set *subjectkey.Set, version int, query string) (KEKCheck, error) {
	c := KEKCheck{Kind: set.Label(), Version: version}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The server's own limit, which also covers waiting for a lock.
		if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`,
			strconv.FormatInt(kekCheckTimeout.Milliseconds(), 10)); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, query, version)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var recorded int
			var names []string
			var ct []byte
			if err := rows.Scan(&recorded, &names, &ct); err != nil {
				return err
			}
			if recorded != version {
				continue
			}
			c.Rows++
			for _, name := range names {
				if dek, err := set.Unwrap(name, version, ct); err == nil {
					zeroBytes(dek)
					c.Opened++
					break
				}
			}
		}
		return rows.Err()
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "57014" { // query_canceled: the timeout
		return KEKCheck{Kind: c.Kind, Version: version}, nil
	}
	c.Sampled = err == nil
	return c, err
}
