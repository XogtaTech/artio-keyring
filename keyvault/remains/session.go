package remains

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The vault's tables belong to the daemon's login, and so does all that can be put on them: a
// trigger, a rule, a default, a check, an index on an expression, a view in the place of a table.
// Whatever reads or writes them runs that code, with the rights of whoever is connected. As
// Postgres's superuser that would be any command on this host. So there are two sessions:
//
//   - db is logged in as the owner of the tables, and is the only one that names one in a query.
//     Not by SET ROLE: the code could take that back, and a deferred trigger runs after it.
//     Once it is known where the tables are, it looks for a name there and in pg_catalog alone (only):
//     with another path, set for the login or the database, a run could read another table of the same
//     name, or count by a function or an operator that is not Postgres's, and say that a key is gone.
//   - super is Postgres's own superuser, for the checkpoints, the settings, the log, the places of
//     the files and the catalogs. It looks for every name in pg_catalog alone: the login owns the
//     database too, and could have set another path for it.
//
// What db brings back is that login's word. It goes to super as a parameter, and to no file.

// lockWait is how long a session waits for a lock. The daemon's login can lock its tables for as
// long as it likes, and a run that waits would say nothing, perhaps with the log let go.
const lockWait = 10 * time.Second

func waitsForLocks(c *pgx.ConnConfig) {
	c.RuntimeParams["lock_timeout"] = strconv.FormatInt(lockWait.Milliseconds(), 10)
}

// locked makes a lock that did not come a reason to be pending, and says who has it.
func (s *side) locked(ctx context.Context, err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "55P03" {
		return err
	}
	ctx, done := context.WithTimeout(context.WithoutCancel(ctx), lockWait)
	defer done()
	var who string
	if e := s.super.QueryRow(ctx, `
		SELECT coalesce(string_agg(DISTINCT format('%s of %s by pid %s (%s) since %s', l.mode, c.relname, l.pid, coalesce(a.usename, 'nobody'), a.xact_start), '; '), 'nobody any more')
		  FROM pg_locks l JOIN pg_class c ON c.oid = l.relation JOIN pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_stat_activity a ON a.pid = l.pid
		 WHERE l.granted AND l.database = $1 AND n.nspname = $2 AND l.mode IN ('ShareLock', 'ShareRowExclusiveLock', 'ExclusiveLock', 'AccessExclusiveLock')`,
		s.database, s.schema).Scan(&who); e != nil {
		who = "it could not be seen by whom: " + e.Error()
	}
	return pending("a table of the vault is locked, and was not free within %s: %s", lockWait, who)
}

// connectSuper is a session of the superuser.
func connectSuper(ctx context.Context, dsn, database string) (*pgx.Conn, error) {
	c, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("remains: the local database: %w", err)
	}
	if database != "" {
		c.Database = database
	}
	c.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	waitsForLocks(c)
	db, err := pgx.ConnectConfig(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("remains: this host's database, as its superuser: %w", err)
	}
	return db, nil
}

// connectOwner is a session of the login that owns the vault's tables, which has no more rights
// than that. Who it is, super says, and not the session itself. schema is where the tables are.
func connectOwner(ctx context.Context, super *pgx.Conn, dsn string) (db *pgx.Conn, schema string, err error) {
	c, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, "", errors.New("remains: the DSN of the vault's login cannot be read") // which it would quote
	}
	waitsForLocks(c)
	if db, err = pgx.ConnectConfig(ctx, c); err != nil {
		return nil, "", fmt.Errorf("remains: this host's database, as the vault's login: %w", err)
	}
	var subject uint32
	if err = db.QueryRow(ctx, `SELECT 'subject'::regclass::oid`).Scan(&subject); err == nil {
		var powerful bool
		err = super.QueryRow(ctx, `
			SELECT n.nspname, r.rolsuper FROM pg_stat_activity a JOIN pg_roles r ON r.oid = a.usesysid
			  JOIN pg_class c ON c.relowner = r.oid AND c.oid = $2 AND c.relname = 'subject' AND c.relkind = 'r' JOIN pg_namespace n ON n.oid = c.relnamespace
			 WHERE a.pid = $1 AND a.datname = current_database()`, int32(db.PgConn().PID()), subject).Scan(&schema, &powerful) // #nosec G115 -- a process number
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			err = errors.New("remains: the vault's login (-owner-dsn-file) does not own the table subject in this host's database, or is connected to another one")
		case err == nil && powerful:
			err = errors.New("remains: the vault's tables belong to a superuser of Postgres. They have to belong to a login of the vault's own, or what is put on them would run with every right")
		}
	}
	if err == nil {
		err = only(ctx, db, schema)
	}
	if err != nil {
		_ = db.Close(context.WithoutCancel(ctx))
		return nil, "", err
	}
	return db, schema, nil
}

// only has a session look for names in pg_catalog and then in the vault's schema, and nowhere else: pg_catalog comes first
// because it is not named, and a temporary table last because it is. current_schema() stays the vault's, which -migrate
// makes its lock of. The functions are named in full, as the path that is replaced can lead to another one.
func only(ctx context.Context, db *pgx.Conn, schema string) error {
	if _, err := db.Exec(ctx, `SELECT pg_catalog.set_config('search_path', pg_catalog.format('%I, pg_temp', $1::pg_catalog.text), false)`, schema); err != nil {
		return fmt.Errorf("remains: where the vault's tables are looked for: %w", err)
	}
	return nil
}

// table is the vault's table of that name, for super.
func (s *side) table(name string) string { return pgx.Identifier{s.schema, name}.Sanitize() }
