package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/pgschema"
)

// What a column's change of type takes away, and withoutKeyStatistics puts back. As in
// core/pgschema/schema.sql, which a test compares them with.
const (
	rotationIndex    = `subject_rotation_idx ON subject (dek_version, subject_id) WHERE dek_ct IS NOT NULL AND shredded_at IS NULL`
	erasedConstraint = `subject_erased_holds_no_key CHECK (shredded_at IS NULL OR dek_ct IS NULL)`
)

// Migrate applies the schema, to a new database or to one of an earlier release, and takes
// the wrapped keys out of the planner's statistics. It can be cut anywhere and run again, and
// the vault can serve meanwhile.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	// First what a run that was cut left out: the schema's own CREATE INDEX would build it with
	// every write waiting.
	var old bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('subject') IS NOT NULL`).Scan(&old); err != nil {
		return fmt.Errorf("pgstore: looking for the schema: %w", err)
	}
	if old {
		if err := haveRotationIndex(ctx, pool); err != nil {
			return err
		}
	}
	if _, err := pool.Exec(ctx, pgschema.SQL); err != nil {
		return fmt.Errorf("pgstore: applying the schema: %w", err)
	}
	return withoutKeyStatistics(ctx, pool)
}

// withoutKeyStatistics has Postgres keep no statistics of the columns that hold wrapped keys.
// ANALYZE, which autovacuum runs by itself, copies about a hundred whole values of a column
// into pg_statistic, and nobody erases a person there. No query compares a wrapped key with
// anything, so the planner has no use for them.
//
// A target of 0 stops new ones, and leaves those that are there. PostgreSQL 18 lets a table's
// owner clear them. Before that a superuser can, and a change of the column's type does it for
// the owner, to the type that it has.
func withoutKeyStatistics(ctx context.Context, pool *pgxpool.Pool) error {
	for _, table := range []string{"subject", "retained_copy"} {
		if _, err := pool.Exec(ctx, `ALTER TABLE `+table+` ALTER COLUMN dek_ct SET STATISTICS 0`); err != nil {
			return fmt.Errorf("pgstore: turning off the statistics of %s: %w", table, err)
		}
		held, err := keyStatistics(ctx, pool, table)
		if err != nil {
			return err
		}
		if !held {
			continue
		}
		var clears bool
		if err := pool.QueryRow(ctx, `SELECT to_regprocedure('pg_clear_attribute_stats(text, text, text, boolean)') IS NOT NULL`).Scan(&clears); err != nil {
			return fmt.Errorf("pgstore: looking for pg_clear_attribute_stats: %w", err)
		}
		if clears {
			_, err = pool.Exec(ctx, `SELECT pg_clear_attribute_stats(current_schema()::text, $1, 'dek_ct', false)`, table)
		} else {
			err = sameType(ctx, pool, table)
		}
		if err != nil {
			return fmt.Errorf("pgstore: the statistics of %s still hold wrapped keys: %w", table, err)
		}
		if held, err = keyStatistics(ctx, pool, table); err != nil {
			return err
		}
		if held {
			return fmt.Errorf("pgstore: the statistics of %s still hold wrapped keys", table)
		}
	}
	// What sameType took away, now or in a run that was cut.
	if err := haveRotationIndex(ctx, pool); err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE subject VALIDATE CONSTRAINT subject_erased_holds_no_key`); err != nil {
		return fmt.Errorf("pgstore: validating subject_erased_holds_no_key: %w", err)
	}
	return nil
}

func keyStatistics(ctx context.Context, pool *pgxpool.Pool, table string) (held bool, err error) {
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stats
		WHERE schemaname = current_schema() AND tablename = $1 AND attname = 'dek_ct')`, table).Scan(&held); err != nil {
		return true, fmt.Errorf("pgstore: reading the statistics of %s: %w", table, err)
	}
	return held, nil
}

// sameType changes dek_ct from bytea to bytea, which rewrites nothing and drops the column's
// statistics. It would also build every index and check every constraint anew that names the
// column, with the table locked, for as long as that takes. So those are dropped in the same
// transaction, which takes milliseconds, and the caller makes them again beside the vault's
// work. Until then a rotation and the coverage read more than they would, and no row can
// break the constraint: Postgres checks new ones against it at once.
func sameType(ctx context.Context, pool *pgxpool.Pool, table string) error {
	steps := []string{`ALTER TABLE retained_copy ALTER COLUMN dek_ct TYPE bytea`}
	if table == "subject" {
		steps = []string{
			`DROP INDEX IF EXISTS subject_rotation_idx`,
			`ALTER TABLE subject DROP CONSTRAINT IF EXISTS subject_erased_holds_no_key`,
			`ALTER TABLE subject ALTER COLUMN dek_ct TYPE bytea`,
			`ALTER TABLE subject ADD CONSTRAINT ` + erasedConstraint + ` NOT VALID`,
		}
	}
	for try := 1; ; try++ {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			// While this waits for the lock, everybody after it waits as well.
			if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '1s'`); err != nil {
				return err
			}
			for _, q := range steps {
				if _, err := tx.Exec(ctx, q); err != nil {
					return err
				}
			}
			return nil
		})
		var pg *pgconn.PgError
		if err == nil || !errors.As(err, &pg) || pg.Code != "55P03" || try == 30 { // lock_not_available
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// haveRotationIndex makes the index that a rotation reads by, if it is not there, with nobody
// waiting. A build that was cut leaves one that is not valid.
func haveRotationIndex(ctx context.Context, pool *pgxpool.Pool) error {
	var there, valid bool
	if err := pool.QueryRow(ctx, `SELECT count(*) > 0, coalesce(bool_and(indisvalid), false)
		FROM pg_index WHERE indexrelid = to_regclass('subject_rotation_idx')`).Scan(&there, &valid); err != nil {
		return fmt.Errorf("pgstore: looking for subject_rotation_idx: %w", err)
	}
	if valid {
		return nil
	}
	if there {
		if _, err := pool.Exec(ctx, `DROP INDEX CONCURRENTLY subject_rotation_idx`); err != nil {
			return fmt.Errorf("pgstore: dropping a half-built subject_rotation_idx: %w", err)
		}
	}
	if _, err := pool.Exec(ctx, `CREATE INDEX CONCURRENTLY `+rotationIndex); err != nil {
		return fmt.Errorf("pgstore: building subject_rotation_idx: %w", err)
	}
	return nil
}
