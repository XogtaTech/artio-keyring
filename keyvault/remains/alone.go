package remains

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/xogtatech/artio-keyring/core/pgschema"
)

// A pass and a search are of the vault's own tables. Nobody notes what else on the server has a
// key: an older vault under another name, a copy of a table from before a rotation. So a run
// ends pending while there is any such thing, and names it. The way out is to drop it, which
// removes its files on both servers; the log is let go after that. What was taken out of the
// server, with COPY to a file or a dump, no run can see.

var ownTable = regexp.MustCompile(`CREATE TABLE IF NOT EXISTS (\w+)`)

// alone is that the server has nothing with rows but the vault's own tables, and Postgres's.
func (r *run) alone(ctx context.Context) error {
	var databases, strangers []string
	if err := r.super.QueryRow(ctx, `SELECT coalesce(array_agg(datname::text ORDER BY datname), '{}') FROM pg_database
		WHERE datname <> ALL (ARRAY[current_database(), 'postgres', 'template0', 'template1'])`).Scan(&databases); err != nil {
		return fmt.Errorf("remains: looking for other databases: %w", err)
	}
	if len(databases) > 0 {
		return pending("the server has another database, whose files can have what was erased: %s. After a restore it can be the vault as it was before, set aside, and the only good copy. It has to go, but only once the vault is right and nobody needs that one any more", some(databases))
	}
	own := []string{}
	for _, m := range ownTable.FindAllStringSubmatch(pgschema.SQL, -1) {
		own = append(own, m[1])
	}
	if err := r.eachDatabase(ctx, func(db *pgx.Conn, name string) error {
		var here []string
		// A sequence has a number, and an index or a TOAST table is some table's.
		err := db.QueryRow(ctx, `SELECT coalesce(array_agg(what ORDER BY what), '{}') FROM (
			SELECT format('%s.%s', relnamespace::regnamespace, relname) FROM pg_class WHERE relkind IN ('r', 'm') AND oid >= 16384
			   AND NOT (current_database() = $1 AND relnamespace::regnamespace::text = quote_ident($3) AND relname = ANY ($2))
			UNION ALL SELECT 'large objects' WHERE pg_relation_size('pg_largeobject') > 0) x(what)`, r.super.Config().Database, own, r.schema).Scan(&here)
		for _, h := range here {
			strangers = append(strangers, h+" in "+name)
		}
		return err
	}); err != nil {
		return fmt.Errorf("remains: looking for tables that are not the vault's: %w", err)
	}
	if len(strangers) > 0 {
		// Postgres makes statistics of any table, with values in them.
		if _, err := r.db.Exec(ctx, `UPDATE clean_pass SET origin = '' WHERE of_table = 'pg_statistic'`); err != nil {
			return err
		}
		return pending("a table that is not the vault's can have what was erased: %s. It has to go once somebody has seen whose it is and that nobody needs it. For large objects: unlink them, and then VACUUM FULL pg_largeobject", some(strangers))
	}
	return nil
}

// eachDatabase is for each one that can be connected to: the vault's, and Postgres's own.
func (r *run) eachDatabase(ctx context.Context, do func(db *pgx.Conn, name string) error) error {
	var names []string
	if err := r.super.QueryRow(ctx, `SELECT coalesce(array_agg(datname::text), '{}') FROM pg_database WHERE datallowconn AND datname <> current_database()`).Scan(&names); err != nil {
		return err
	}
	if err := do(r.super, r.super.Config().Database); err != nil {
		return err
	}
	for _, name := range names {
		db, err := connectSuper(ctx, r.Local, name)
		if err != nil {
			return err
		}
		err = do(db, name)
		if err := errors.Join(err, db.Close(ctx)); err != nil {
			return err
		}
	}
	return nil
}

// statistics writes pg_statistic anew, once for these two servers. Releases before v1.7.0 let
// Postgres copy wrapped keys into it, and deleting them left their bytes: nobody noted those.
// Nothing new gets in while the two columns have no statistics.
//
// It is before the tables' pass, with nobody left who could see what was deleted before the
// run; and before the log is let go, which all of the new file goes through. Planning any query
// reads this table, so it does not wait long for the lock.
func (r *run) statistics(ctx context.Context) error {
	var on []string
	if err := r.super.QueryRow(ctx, `SELECT coalesce(array_agg(what), '{}') FROM (
		SELECT format('%s.%s has statistics', attrelid::regclass, attname) FROM pg_attribute WHERE attrelid IN ($1::text::regclass, $2::text::regclass) AND attname = 'dek_ct'
		   AND (attstattarget IS DISTINCT FROM 0 OR EXISTS (SELECT 1 FROM pg_statistic WHERE starelid = attrelid AND staattnum = attnum))
		UNION ALL SELECT format('%s has extended statistics', stxrelid::regclass) FROM pg_statistic_ext WHERE stxrelid IN ($1::text::regclass, $2::text::regclass)) x(what)`, r.table("subject"), r.table("retained_copy")).Scan(&on); err != nil {
		return fmt.Errorf("remains: looking for statistics of the keys: %w", err)
	}
	if len(on) > 0 {
		if _, err := r.db.Exec(ctx, `UPDATE clean_pass SET origin = '' WHERE of_table = 'pg_statistic'`); err != nil {
			return err
		}
		return pending("Postgres copies wrapped keys into its statistics: %s. artio-keyringd -migrate turns that off again; drop extended ones", some(on))
	}
	origin := r.origin(fmt.Sprintf("base/%d", r.database))
	var done bool
	if err := r.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM clean_pass WHERE of_table = 'pg_statistic' AND origin = $1)`, origin).Scan(&done); err != nil || done {
		return err
	}
	var before int64
	if err := r.super.QueryRow(ctx, `SELECT ($1::text::numeric % 4294967296)::bigint`, r.xid).Scan(&before); err != nil {
		return err
	}
	var old []string
	if err := r.eachDatabase(ctx, func(db *pgx.Conn, name string) error {
		return r.writeAnew(ctx, db, name, uint32(before), &old) // #nosec G115 -- it is less
	}); err != nil {
		return err
	}
	var here []string
	there, err := r.both(ctx, "files", old, func() (err error) { here, err = r.stillFiles(ctx, old); return err })
	if err != nil {
		return err
	}
	if left := append(here, there.Files...); len(left) > 0 {
		return pending("the old file of the statistics is still there: %s", some(left))
	}
	r.log.Info("the statistics are in new files", "run", r.id, "old", len(old))
	_, err = r.db.Exec(ctx, `INSERT INTO clean_pass (of_table, origin) VALUES ('pg_statistic', $1) ON CONFLICT (of_table) DO UPDATE SET origin = EXCLUDED.origin`, origin)
	return err
}

// writeAnew does so in one database, and looks whether a row came along that was deleted before
// the run: VACUUM FULL copies what an old snapshot could still see.
func (r *run) writeAnew(ctx context.Context, db *pgx.Conn, name string, before uint32, old *[]string) error {
	paths := func() (out []string, err error) {
		err = db.QueryRow(ctx, `SELECT array_agg(pg_relation_filepath(o) ORDER BY o) FROM (SELECT unnest(ARRAY[oid, reltoastrelid]) o FROM pg_class
			WHERE oid IN ('pg_statistic'::regclass, 'pg_statistic_ext_data'::regclass)) x`).Scan(&out)
		return out, err
	}
	was, err := paths()
	if err != nil {
		return err
	}
	if _, err := db.Exec(ctx, `SET lock_timeout = '2s'`); err != nil {
		return err
	}
	defer func() { _, _ = db.Exec(context.WithoutCancel(ctx), `RESET lock_timeout`) }()
	for _, rewrite := range []string{`VACUUM FULL pg_statistic`, `VACUUM FULL pg_statistic_ext_data`} {
		_, err := db.Exec(ctx, rewrite)
		var refused *pgconn.PgError
		if errors.As(err, &refused) && refused.Code == "55P03" {
			return pending("somebody has the statistics of the database %s in use, and they have to be written anew", name)
		} else if err != nil {
			return fmt.Errorf("remains: %s: %w", rewrite, err)
		}
	}
	if _, err := db.Exec(ctx, `CHECKPOINT`); err != nil {
		return err
	}
	now, err := paths()
	if err != nil {
		return err
	}
	for i, file := range now {
		if file == was[i] {
			return fmt.Errorf("remains: %s was not written anew; that takes Postgres's own superuser", file)
		}
		data, err := os.ReadFile(filepath.Join(r.DataDir, file)) // #nosec G304 -- the database's own
		if err != nil {
			return err
		}
		for at := 0; at+pageSize <= len(data); at += pageSize {
			if leftover(data[at:at+pageSize], before, r.groups) {
				return pending("a row of the statistics that was deleted came along into the new file %s, as an old snapshot could see it", file)
			}
		}
	}
	*old = append(*old, was...)
	return nil
}

// stillFiles is which of the files are there. Postgres empties a file when it drops it, and
// removes it at the checkpoint after the next.
func (s *side) stillFiles(ctx context.Context, files []string) (left []string, err error) {
	for i := 0; i < 20; i++ {
		if _, err := s.super.Exec(ctx, `CHECKPOINT`); err != nil {
			return nil, err
		}
		left = nil
		for _, f := range files {
			if !filepath.IsLocal(f) {
				return nil, fmt.Errorf("remains: %q is no file of the database", f)
			}
			if st, err := os.Stat(filepath.Join(s.DataDir, f)); err == nil && st.Size() > 0 {
				left = append(left, f)
			}
		}
		if len(left) == 0 {
			return nil, nil
		}
		if err := pause(ctx, 200*time.Millisecond); err != nil {
			return nil, err
		}
	}
	return left, nil
}
