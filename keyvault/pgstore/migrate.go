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
// the vault can serve meanwhile. say is told what can take long.
//
// All of it is on one connection, whose commits do not wait for a standby: Postgres waits with
// the locks of the transaction held, so with a standby that does not answer a change of a
// table would stop every reader of it. No key is written here, and what a failover loses the
// next run does again.
func Migrate(ctx context.Context, pool *pgxpool.Pool, say func(string)) error {
	pooled, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("pgstore: connecting: %w", err)
	}
	c := pooled.Hijack() // its settings and its lock end with it
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	if _, err := c.Exec(ctx, `SET synchronous_commit = local`); err != nil {
		return fmt.Errorf("pgstore: setting up the connection: %w", err)
	}
	l, err := strangers(ctx, c, say)
	if err != nil {
		return err
	}
	if err := alone(ctx, c, say); err != nil {
		return err
	}

	// First what a run that was cut left out: the schema's own CREATE INDEX would build it with
	// every write waiting.
	var old bool
	var first string // which tables to lock before the schema does, of those that are there
	if err := c.QueryRow(ctx, `SELECT to_regclass('subject') IS NOT NULL, coalesce((SELECT string_agg(t, ', ' ORDER BY n)
		FROM unnest(ARRAY['vault_state', 'subject', 'dump_target', 'vault_dump', 'dump_word', 'vault_database']) WITH ORDINALITY x(t, n) WHERE to_regclass(t) IS NOT NULL), '')`).Scan(&old, &first); err != nil {
		return fmt.Errorf("pgstore: looking for the schema: %w", err)
	}
	apply := []string{pgschema.SQL}
	if old {
		if err := haveRotationIndex(ctx, c, say); err != nil {
			return err
		}
	}
	if first != "" {
		// In the order of those who write beside this. A request that mints has the vault's state and then
		// the person; whoever records a dump has that table and then, by its trigger, the erasures,
		// and a word about a place has the vault's database after it. The schema has them the other
		// way round, and Postgres would end one of the two as a deadlock: a request, mostly.
		apply = []string{`LOCK TABLE ` + first + ` IN SHARE ROW EXCLUSIVE MODE`, pgschema.SQL}
	}
	if err := changeBy(ctx, c, func(tx pgx.Tx) error {
		for _, q := range apply {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return l.sameAsFresh(ctx, tx)
	}); err != nil {
		return fmt.Errorf("pgstore: applying the schema: %w", err)
	}
	if err := withoutKeyStatistics(ctx, c, say); err != nil {
		return err
	}
	return plainColumns(ctx, c)
}

// plainColumns has the two columns that a clean-up fills with zeros stored as they are given:
// a page of zeros would be compressed to nothing, or moved out of the table. What the vault
// itself writes there is a few bytes, which are stored plain anyway.
func plainColumns(ctx context.Context, c *pgx.Conn) error {
	for table, column := range map[string]string{"subject": "key_id", "retained_copy": "class"} {
		var plain bool
		if err := c.QueryRow(ctx, `SELECT attstorage = 'p' FROM pg_attribute WHERE attrelid = to_regclass($1) AND attname = $2`, table, column).Scan(&plain); err != nil {
			return fmt.Errorf("pgstore: how %s.%s is stored: %w", table, column, err)
		}
		if plain {
			continue
		}
		if err := change(ctx, c, `ALTER TABLE `+table+` ALTER COLUMN `+column+` SET STORAGE PLAIN`); err != nil {
			return fmt.Errorf("pgstore: how %s.%s is stored: %w", table, column, err)
		}
	}
	return nil
}

// alone waits until no other run is at work on this schema: a second one would take the
// first one's half-built index for a leftover. It asks again and again, as a session that
// waits for a lock has a snapshot, and the first one's index build waits for that.
func alone(ctx context.Context, c *pgx.Conn, say func(string)) error {
	for try := 0; ; try++ {
		var got bool
		if err := c.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('artio-keyringd -migrate ' || current_schema(), 0))`).Scan(&got); err != nil {
			return fmt.Errorf("pgstore: asking whether another -migrate is at work: %w", err)
		}
		if got {
			return nil
		}
		if try == 0 {
			say("another -migrate is at work on this database; waiting until it has ended")
		}
		if err := pause(ctx); err != nil {
			return err
		}
	}
}

func pause(ctx context.Context) error { return pauseFor(ctx, time.Second) }

func pauseFor(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// withoutKeyStatistics has Postgres keep no statistics of the columns that hold wrapped keys.
// ANALYZE, which autovacuum runs by itself, copies about a hundred whole values of a column
// into pg_statistic, and nobody erases a person there. No query compares a wrapped key with
// anything, so the planner has no use for them.
//
// A target of 0 stops new ones, and leaves those that are there. PostgreSQL 18 lets a table's
// owner clear them. Before that a superuser can, and a change of the column's type does it for
// the owner, to the type that it has.
func withoutKeyStatistics(ctx context.Context, c *pgx.Conn, say func(string)) error {
	for _, table := range []string{"subject", "retained_copy"} {
		if err := change(ctx, c, `ALTER TABLE `+table+` ALTER COLUMN dek_ct SET STATISTICS 0`); err != nil {
			return fmt.Errorf("pgstore: turning off the statistics of %s: %w", table, err)
		}
		held, err := keyStatistics(ctx, c, table)
		if err != nil {
			return err
		}
		if !held {
			continue
		}
		var clears bool
		if err := c.QueryRow(ctx, `SELECT to_regprocedure('pg_clear_attribute_stats(text, text, text, boolean)') IS NOT NULL`).Scan(&clears); err != nil {
			return fmt.Errorf("pgstore: looking for pg_clear_attribute_stats: %w", err)
		}
		if clears {
			_, err = c.Exec(ctx, `SELECT pg_clear_attribute_stats(current_schema()::text, $1, 'dek_ct', false)`, table)
		} else {
			err = sameType(ctx, c, table)
		}
		if err != nil {
			return fmt.Errorf("pgstore: the statistics of %s still hold wrapped keys: %w", table, err)
		}
		if held, err = keyStatistics(ctx, c, table); err != nil {
			return err
		}
		if held {
			return fmt.Errorf("pgstore: the statistics of %s still hold wrapped keys", table)
		}
	}
	// What sameType took away, now or in a run that was cut.
	if err := haveRotationIndex(ctx, c, say); err != nil {
		return err
	}
	if _, err := c.Exec(ctx, `ALTER TABLE subject VALIDATE CONSTRAINT subject_erased_holds_no_key`); err != nil {
		return fmt.Errorf("pgstore: validating subject_erased_holds_no_key: %w", err)
	}
	return nil
}

func keyStatistics(ctx context.Context, c *pgx.Conn, table string) (held bool, err error) {
	if err := c.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stats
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
func sameType(ctx context.Context, c *pgx.Conn, table string) error {
	if table != "subject" {
		return change(ctx, c, `ALTER TABLE retained_copy ALTER COLUMN dek_ct TYPE bytea`)
	}
	return change(ctx, c,
		`DROP INDEX IF EXISTS subject_rotation_idx`,
		`ALTER TABLE subject DROP CONSTRAINT IF EXISTS subject_erased_holds_no_key`,
		`ALTER TABLE subject ALTER COLUMN dek_ct TYPE bytea`,
		`ALTER TABLE subject ADD CONSTRAINT `+erasedConstraint+` NOT VALID`)
}

// lockTries is how often change tries, and lockPause how long it leaves the table to the others in between. Variables for the
// tests.
var (
	lockTries = 30
	lockPause = 5 * time.Second
)

// whoIsOpen is for an operator: what a change of a table, or an index that is built beside the work, may be waiting for.
const whoIsOpen = `SELECT pid, usename, application_name, xact_start, left(query, 80) FROM pg_stat_activity WHERE xact_start IS NOT NULL ORDER BY xact_start`

// change runs statements that lock a table, in one transaction. While it waits for the lock
// everybody who comes after it waits as well, so it gives up soon and tries again. Two
// seconds, as an autovacuum gives way after one (deadlock_timeout), and longer than that in between: with
// a second, the vault's requests stood still for two thirds of a long pg_dump.
func change(ctx context.Context, c *pgx.Conn, statements ...string) error {
	return changeBy(ctx, c, func(tx pgx.Tx) error {
		for _, q := range statements {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}

func changeBy(ctx context.Context, c *pgx.Conn, do func(pgx.Tx) error) error {
	for try := 1; ; try++ {
		err := pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '2s'`); err != nil {
				return err
			}
			return do(tx)
		})
		var pg *pgconn.PgError
		if err == nil || !errors.As(err, &pg) || pg.Code != "55P03" && pg.Code != "40P01" { // lock_not_available, deadlock_detected
			return err
		}
		if try >= lockTries {
			return fmt.Errorf("something has held the table all the while, such as a long read or a pg_dump. "+
				"Nothing was changed by this step: run -migrate again when that has ended. What is open, the oldest first: %s; (%w)", whoIsOpen, err)
		}
		if err := pauseFor(ctx, lockPause); err != nil {
			return err
		}
	}
}

// HasRotationIndex is whether the index that a rotation and the coverage read by is there and
// whole.
func (s *Store) HasRotationIndex(ctx context.Context) (bool, error) {
	_, valid, err := rotationIndexState(ctx, s.pool)
	return valid, err
}

func rotationIndexState(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (there, valid bool, err error) {
	if err := q.QueryRow(ctx, `SELECT count(*) > 0, coalesce(bool_and(indisvalid), false)
		FROM pg_index WHERE indexrelid = to_regclass('subject_rotation_idx')`).Scan(&there, &valid); err != nil {
		return false, false, fmt.Errorf("pgstore: looking for subject_rotation_idx: %w", err)
	}
	return there, valid, nil
}

// haveRotationIndex makes the index that a rotation reads by, if it is not there, with nobody
// waiting. A build that was cut leaves one that is not valid.
func haveRotationIndex(ctx context.Context, c *pgx.Conn, say func(string)) error {
	there, valid, err := rotationIndexState(ctx, c)
	if err != nil {
		return err
	}
	if valid {
		return nil
	}
	say("building subject_rotation_idx beside the vault's work. It waits for every transaction that is open now, a pg_dump for example, or one that somebody forgot. " +
		"If it takes long, this shows them, the oldest first: " + whoIsOpen + ";")
	if there {
		if _, err := c.Exec(ctx, `DROP INDEX CONCURRENTLY subject_rotation_idx`); err != nil {
			return fmt.Errorf("pgstore: dropping a half-built subject_rotation_idx: %w", err)
		}
	}
	if _, err := c.Exec(ctx, `CREATE INDEX CONCURRENTLY `+rotationIndex); err != nil {
		return fmt.Errorf("pgstore: building subject_rotation_idx: %w", err)
	}
	return nil
}
