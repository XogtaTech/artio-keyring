package pgstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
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

	// A row above the vault's current version, by the same index and with the
	// same literal limit.
	operationalAboveSQL = `
		SELECT dek_version FROM subject
		 WHERE dek_version > $1 AND dek_ct IS NOT NULL AND shredded_at IS NULL
		 ORDER BY dek_version, subject_id LIMIT 1`
	restrictedAboveSQL = `SELECT dek_version FROM retained_copy WHERE dek_version > $1 LIMIT 1`
)

// KEKCheck is what CheckKEKs learned about one KEK version.
type KEKCheck struct {
	Kind    string
	Version int
	// Rows is how many rows recorded under the version were tried. Zero, when
	// Sampled, means there are none.
	Rows, Opened int
	// Sampled is false when a question did not finish in time: nothing is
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
//
// It fails as well if a row is recorded under a version above the current one:
// the newer KEK is missing here, and new subjects would go back under the one
// it superseded.
func (s *Store) CheckKEKs(ctx context.Context) ([]KEKCheck, error) {
	return s.CheckKEKsWithin(ctx, kekCheckTimeout)
}

// CheckKEKsWithin is CheckKEKs with limit for each question, for a caller that
// would sooner wait than not know.
func (s *Store) CheckKEKsWithin(ctx context.Context, limit time.Duration) ([]KEKCheck, error) {
	var out []KEKCheck
	for _, k := range []struct {
		set          *subjectkey.Set
		query, above string
	}{{s.op, operationalSampleSQL, operationalAboveSQL}, {s.restricted, restrictedSampleSQL, restrictedAboveSQL}} {
		if k.set == nil {
			continue
		}
		newer, known, err := s.rowAbove(ctx, limit, k.above, k.set.Version())
		if err != nil {
			return out, fmt.Errorf("pgstore: looking for rows above the %s KEK version %d: %w", k.set.Label(), k.set.Version(), err)
		}
		if newer != 0 {
			return out, fmt.Errorf("pgstore: a row is recorded under the %s KEK version %d, above this vault's current version %d: "+
				"the newer KEK is missing here", k.set.Label(), newer, k.set.Version())
		}
		for _, version := range k.set.Versions() {
			c, err := s.checkKEK(ctx, limit, k.set, version, k.query)
			if err != nil {
				return out, fmt.Errorf("pgstore: checking the %s KEK version %d: %w", k.set.Label(), version, err)
			}
			c.Sampled = c.Sampled && known
			out = append(out, c)
			if c.Rows > 0 && c.Opened == 0 {
				return out, fmt.Errorf("pgstore: the %s KEK version %d opens none of %d rows recorded under it: "+
					"it is not the KEK that wrapped them", c.Kind, version, c.Rows)
			}
		}
	}
	return out, nil
}

// MissingKEK is a KEK that rows are recorded under and that this vault does not have.
type MissingKEK struct {
	Kind    string
	Version int
	Rows    int // zero when they could not be counted in time
}

// MissingKEKs looks for rows under a version that this vault was not given. They cannot be
// opened here: a subject's values, or a copy that an investigation will need. unknown names a
// kind that could not be read within limit. A vault without the restricted KEK, which
// serves a standby, is not asked about it.
func (s *Store) MissingKEKs(ctx context.Context, limit time.Duration) (missing []MissingKEK, unknown []string, err error) {
	// Which versions there are takes a few probes of an index; how many rows, a read of them.
	live, err := s.coverageVersions(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, version := range slices.Sorted(maps.Keys(live)) {
		if slices.Contains(s.op.Versions(), version) {
			continue
		}
		m := MissingKEK{Kind: KindOperational, Version: version}
		timedOut, err := s.bounded(ctx, limit, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM subject WHERE dek_version = $1 AND dek_ct IS NOT NULL AND shredded_at IS NULL`,
				version).Scan(&m.Rows)
		})
		if err != nil {
			return missing, unknown, fmt.Errorf("pgstore: counting the keys under the operational KEK version %d: %w", version, err)
		}
		if timedOut {
			m.Rows = 0
		}
		missing = append(missing, m)
	}
	if s.restricted == nil {
		return missing, unknown, nil
	}
	var copies []MissingKEK
	timedOut, err := s.bounded(ctx, limit, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT dek_version, count(*) FROM retained_copy WHERE dek_version <> ALL($1) GROUP BY 1 ORDER BY 1`,
			s.restricted.Versions())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m := MissingKEK{Kind: KindRestricted}
			if err := rows.Scan(&m.Version, &m.Rows); err != nil {
				return err
			}
			copies = append(copies, m)
		}
		return rows.Err()
	})
	if err != nil {
		return missing, unknown, fmt.Errorf("pgstore: looking for retained copies under a KEK that is not here: %w", err)
	}
	if timedOut {
		return missing, append(unknown, KindRestricted), nil
	}
	return append(missing, copies...), unknown, nil
}

// bounded runs f in a transaction whose statements the server ends after
// limit, waiting for a lock included, and says whether it did.
func (s *Store) bounded(ctx context.Context, limit time.Duration, f func(pgx.Tx) error) (timedOut bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`,
			strconv.FormatInt(limit.Milliseconds(), 10)); err != nil {
			return err
		}
		return f(tx)
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "57014" { // query_canceled: the timeout
		return true, nil
	}
	return false, err
}

// rowAbove is a version above current that a row is recorded under, or zero.
// known is false when the question took too long.
func (s *Store) rowAbove(ctx context.Context, limit time.Duration, query string, current int) (version int, known bool, err error) {
	timedOut, err := s.bounded(ctx, limit, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, query, current).Scan(&version)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return version, !timedOut, err
}

func (s *Store) checkKEK(ctx context.Context, limit time.Duration, set *subjectkey.Set, version int, query string) (KEKCheck, error) {
	c := KEKCheck{Kind: set.Label(), Version: version}
	timedOut, err := s.bounded(ctx, limit, func(tx pgx.Tx) error {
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
	if timedOut {
		return KEKCheck{Kind: c.Kind, Version: version}, nil
	}
	c.Sampled = err == nil
	return c, err
}

// RowsUnderKEK is whether any row is recorded under a version of a KEK. While one is,
// that KEK is the only thing that opens it.
func RowsUnderKEK(ctx context.Context, pool *pgxpool.Pool, kind string, version int) (bool, error) {
	q := `SELECT EXISTS (SELECT 1 FROM subject WHERE dek_version = $1 AND dek_ct IS NOT NULL)`
	if kind == KindRestricted {
		q = `SELECT EXISTS (SELECT 1 FROM retained_copy WHERE dek_version = $1)`
	}
	var any bool
	if err := pool.QueryRow(ctx, q, version).Scan(&any); err != nil {
		return true, fmt.Errorf("asking for rows under the %s KEK version %d: %w", kind, version, err)
	}
	return any, nil
}
