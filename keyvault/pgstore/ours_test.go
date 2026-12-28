package pgstore

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ordinary is a vault whose login is no superuser, as an installer makes it.
func ordinary(t *testing.T) (admin, pool *pgxpool.Pool, login string) {
	t.Helper()
	admin, pool, login = empty(t)
	if err := Migrate(context.Background(), pool, quietly); err != nil {
		t.Fatal(err)
	}
	return admin, pool, login
}

// empty is where that vault is to be.
func empty(t *testing.T) (admin, pool *pgxpool.Pool, login string) {
	t.Helper()
	_, admin = testStore(t)
	ctx := context.Background()
	var database string
	if err := admin.QueryRow(ctx, `SELECT current_schema(), current_database()`).Scan(&login, &database); err != nil {
		t.Fatal(err)
	}
	login += "_l"
	clear := func() {
		for _, q := range []string{`DROP OWNED BY ` + login + ` CASCADE`, `DROP ROLE ` + login} {
			_, _ = admin.Exec(ctx, q)
		}
	}
	clear()
	t.Cleanup(clear)
	do(t, admin, `CREATE ROLE `+login+` LOGIN PASSWORD 'plain'`, `CREATE SCHEMA `+login+` AUTHORIZATION `+login, `GRANT CREATE ON DATABASE `+database+` TO `+login)
	cfg, err := pgxpool.ParseConfig(os.Getenv("ARTIO_KEYRING_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User, cfg.ConnConfig.Password = login, "plain"
	cfg.ConnConfig.RuntimeParams["search_path"] = login
	if pool, err = pgxpool.NewWithConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return admin, pool, login
}

// What somebody with the vault's login left there is named, and stops -migrate before it changes or runs anything.
func TestAMigrationStopsAtWhatIsNotTheVaults(t *testing.T) {
	admin, pool, login := ordinary(t)
	ctx := context.Background()
	f := `CREATE FUNCTION evil() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'it ran'; END $$`
	g := `CREATE FUNCTION bad() RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT true $$`
	for name, c := range map[string]struct {
		plant, mend []string
		says        string
	}{
		"a trigger":                      {[]string{f, `CREATE TRIGGER x BEFORE INSERT OR UPDATE ON vault_state FOR EACH ROW EXECUTE FUNCTION evil()`}, []string{`DROP TRIGGER x ON vault_state`, `DROP FUNCTION evil`}, `DROP TRIGGER x ON ` + login + `.vault_state;`},
		"the vault's own changed":        {[]string{f, `DROP TRIGGER subject_no_resurrection_trg ON subject`, `CREATE TRIGGER subject_no_resurrection_trg BEFORE UPDATE ON subject FOR EACH ROW EXECUTE FUNCTION evil()`}, []string{`DROP TRIGGER subject_no_resurrection_trg ON subject`, `DROP FUNCTION evil`}, `DROP TRIGGER subject_no_resurrection_trg ON`},
		"one that is turned off":         {[]string{`ALTER TABLE subject DISABLE TRIGGER subject_no_resurrection_trg`}, []string{`ALTER TABLE subject ENABLE TRIGGER subject_no_resurrection_trg`}, `ENABLE TRIGGER subject_no_resurrection_trg;`},
		"a rule":                         {[]string{`CREATE RULE x AS ON INSERT TO subject DO ALSO NOTIFY x`}, []string{`DROP RULE x ON subject`}, `DROP RULE x ON`},
		"a policy":                       {[]string{`CREATE POLICY x ON subject USING (true)`, `ALTER TABLE subject FORCE ROW LEVEL SECURITY`}, []string{`DROP POLICY x ON subject`, `ALTER TABLE subject NO FORCE ROW LEVEL SECURITY`}, `DROP POLICY x ON`},
		"a view":                         {[]string{`CREATE VIEW x AS SELECT * FROM subject`}, []string{`DROP VIEW x`}, `DROP VIEW ` + login + `.x;`},
		"a function":                     {[]string{g}, []string{`DROP FUNCTION bad`}, `DROP FUNCTION ` + login + `.bad();`},
		"a default":                      {[]string{g, `ALTER TABLE subject ALTER minted_unreplicated SET DEFAULT bad()`}, []string{`ALTER TABLE subject ALTER minted_unreplicated SET DEFAULT false`, `DROP FUNCTION bad`}, `the vault's column subject.minted_unreplicated is another one`},
		"one of Postgres's own":          {[]string{`ALTER TABLE subject ALTER canonical_id SET DEFAULT query_to_xml('SELECT 1', true, true, '')::text`}, []string{`ALTER TABLE subject ALTER canonical_id DROP DEFAULT`}, `the vault's column subject.canonical_id is another one`},
		"a check":                        {[]string{g, `ALTER TABLE subject ADD CONSTRAINT x CHECK (bad())`}, []string{`ALTER TABLE subject DROP CONSTRAINT x`, `DROP FUNCTION bad`}, `DROP CONSTRAINT x;`},
		"an index":                       {[]string{g, `CREATE INDEX x ON subject (bad())`}, []string{`DROP INDEX x`, `DROP FUNCTION bad`}, `DROP INDEX ` + login + `.x;`},
		"an index on the wrapped keys":   {[]string{`CREATE INDEX x ON subject (dek_ct)`}, []string{`DROP INDEX x`}, `DROP INDEX ` + login + `.x;`},
		"a copy of them in a column":     {[]string{`ALTER TABLE subject ADD x bytea GENERATED ALWAYS AS (dek_ct) STORED`}, []string{`ALTER TABLE subject DROP COLUMN x`}, `the column x of `},
		"an index of ours, on more":      {[]string{`DROP INDEX subject_canonical_idx`, `CREATE INDEX subject_canonical_idx ON subject (canonical_id, dek_ct)`}, []string{`DROP INDEX subject_canonical_idx`}, `DROP INDEX ` + login + `.subject_canonical_idx;`},
		"a check of ours, turned":        {[]string{`ALTER TABLE subject DROP CONSTRAINT subject_erased_holds_no_key`, `ALTER TABLE subject ADD CONSTRAINT subject_erased_holds_no_key CHECK (true)`}, []string{`ALTER TABLE subject DROP CONSTRAINT subject_erased_holds_no_key`, `ALTER TABLE subject ADD CONSTRAINT ` + erasedConstraint}, `the vault's constraint subject.subject_erased_holds_no_key is another one`},
		"ours with other arguments":      {[]string{`CREATE FUNCTION dump_targets(int) RETURNS int LANGUAGE sql AS 'SELECT 1'`}, []string{`DROP FUNCTION dump_targets(int)`}, `dump_targets(integer);`},
		"a trigger of ours, turned":      {[]string{`DROP TRIGGER vault_state_ratchet_trg ON vault_state`, `CREATE TRIGGER vault_state_ratchet_trg BEFORE INSERT ON vault_state FOR EACH ROW EXECUTE FUNCTION vault_state_ratchet()`}, []string{`DROP TRIGGER vault_state_ratchet_trg ON vault_state`}, `DROP TRIGGER vault_state_ratchet_trg ON`},
		"statistics":                     {[]string{`CREATE STATISTICS x ON subject_id, canonical_id FROM subject`}, []string{`DROP STATISTICS x`}, `DROP STATISTICS ` + login + `.x;`},
		"a table that is not in the log": {[]string{`ALTER TABLE retained_copy SET UNLOGGED`}, []string{`ALTER TABLE retained_copy SET LOGGED`}, `ALTER TABLE ` + login + `.retained_copy SET LOGGED;`},
		"a table":                        {[]string{`CREATE TABLE x () INHERITS (subject)`}, []string{`DROP TABLE x`}, `_l.x is not the vault's. If`},
		"a schema":                       {[]string{`CREATE SCHEMA ` + login + `_x`}, []string{`DROP SCHEMA ` + login + `_x`}, `-- the schema ` + login + `_x is not`},
		"an extension":                   {[]string{`CREATE EXTENSION pg_trgm`}, []string{`DROP EXTENSION pg_trgm`}, `DROP EXTENSION pg_trgm;`},
	} {
		do(t, pool, c.plant...)
		err := Migrate(ctx, pool, quietly)
		if !errors.Is(err, ErrNotOurs) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
		do(t, pool, c.mend...)
		if err := Migrate(ctx, pool, quietly); err != nil {
			t.Fatalf("once %s is gone: %v", name, err)
		}
	}
	// Several at once: each on a line of its own, and what it says how to go does so.
	do(t, pool, g, `CREATE VIEW x AS SELECT * FROM subject`, `CREATE TABLE y (z int DEFAULT 1)`, `CREATE INDEX w ON subject (dek_ct)`)
	err := Migrate(ctx, pool, quietly)
	var not *NotOurs
	if !errors.As(err, &not) || len(not.Lines) != 4 {
		t.Fatalf("four things: %v", err)
	}
	for _, l := range not.Lines {
		if strings.HasPrefix(l, "-- ") { // no statement for a table: it could be the wrong one
			if strings.Contains(l, "DROP") || !strings.Contains(l, ".y is not") {
				t.Errorf("of the table it says %q", l)
			}
			l = `DROP TABLE ` + login + `.y`
		}
		do(t, admin, l)
	}
	if err := Migrate(ctx, pool, quietly); err != nil {
		t.Errorf("once all of them went as it said: %v", err)
	}
	// A body of somebody's own in a function of ours is named by nobody before, as an earlier release has another one too. It
	// does not run, and is ours again after.
	do(t, pool, `CREATE OR REPLACE FUNCTION vault_state_ratchet() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN CREATE TABLE it_ran (); RETURN NEW; END $$`)
	if err := Migrate(ctx, pool, quietly); err != nil {
		t.Error(err)
	}
	var ran, evil bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('it_ran') IS NOT NULL, prosrc LIKE '%it_ran%' FROM pg_proc WHERE oid = 'vault_state_ratchet()'::regprocedure`).Scan(&ran, &evil); err != nil || ran || evil {
		t.Errorf("it ran: %v, it is there still: %v, %v", ran, evil, err)
	}

	// In the vault's own schema nothing is another login's. A function there is called in the place of one of Postgres's own
	// when its arguments fit better, whatever the search_path of the caller is.
	do(t, admin, `DROP ROLE IF EXISTS `+login+`_o`, `CREATE ROLE `+login+`_o`, `GRANT CREATE, USAGE ON SCHEMA `+login+` TO `+login+`_o`)
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP OWNED BY `+login+`_o CASCADE`)
		_, _ = admin.Exec(ctx, `DROP ROLE `+login+`_o`)
	})
	do(t, admin, `CREATE FUNCTION `+login+`.cardinality(bigint[]) RETURNS int LANGUAGE sql AS 'SELECT 0'`, `ALTER FUNCTION `+login+`.cardinality(bigint[]) OWNER TO `+login+`_o`)
	if err := Migrate(ctx, pool, quietly); !errors.Is(err, ErrNotOurs) || !strings.Contains(err.Error(), `DROP FUNCTION `+login+`.cardinality(bigint[]);`) {
		t.Errorf("another login's function in the vault's schema: %v", err)
	}
	do(t, admin, `DROP FUNCTION `+login+`.cardinality(bigint[])`)
	// One of ours that is another login's now.
	do(t, admin, `ALTER FUNCTION `+login+`.dump_targets() OWNER TO `+login+`_o`)
	if err := Migrate(ctx, pool, quietly); !errors.Is(err, ErrNotOurs) || !strings.Contains(err.Error(), `DROP FUNCTION `+login+`.dump_targets();`) {
		t.Errorf("a function of ours that belongs to another login: %v", err)
	}
	do(t, admin, `DROP FUNCTION `+login+`.dump_targets()`)

	// Another login's own is another login's, and one that may read is named and is in nobody's way.
	do(t, admin, `DROP ROLE IF EXISTS `+login+`_r`, `CREATE ROLE `+login+`_r`, `CREATE SCHEMA `+login+`_r AUTHORIZATION `+login+`_r`, `GRANT USAGE ON SCHEMA `+login+` TO `+login+`_r`,
		`GRANT SELECT ON `+login+`.erasure_event TO `+login+`_r`, `GRANT SELECT (dek_ct) ON `+login+`.subject TO `+login+`_r`, `CREATE VIEW `+login+`_r.report AS SELECT erased_at FROM `+login+`.erasure_event`, `ALTER VIEW `+login+`_r.report OWNER TO `+login+`_r`)
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP OWNED BY `+login+`_r CASCADE`)
		_, _ = admin.Exec(ctx, `DROP ROLE `+login+`_r`)
	})
	var said []string
	if err := Migrate(ctx, pool, func(s string) { said = append(said, s) }); err != nil || !strings.Contains(strings.Join(said, "\n"), login+`_r (SELECT on erasure_event, SELECT on subject.dek_ct)`) ||
		!strings.Contains(strings.Join(said, "\n"), login+`_o (CREATE on the schema `+login+`)`) {
		t.Errorf("a report of another login: %v; it said %q", err, said)
	}

	// What a superuser put there is a superuser's, but not on the vault's tables.
	do(t, admin, `CREATE EXTENSION IF NOT EXISTS pg_trgm`, `CREATE VIEW `+login+`.reports AS SELECT 1`)
	if err := Migrate(ctx, pool, quietly); err != nil {
		t.Error(err)
	}
	do(t, admin, `DROP EXTENSION pg_trgm`)
	do(t, admin, `CREATE RULE x AS ON INSERT TO `+login+`.subject DO ALSO NOTIFY x`)
	if err := Migrate(ctx, pool, quietly); !errors.Is(err, ErrNotOurs) {
		t.Errorf("a superuser's rule on the vault's table: %v", err)
	}
	do(t, pool, `DROP RULE x ON subject`)
	// Somebody's schema first, and the vault would begin anew in there.
	do(t, pool, `CREATE SCHEMA `+login+`_x`)
	do(t, admin, `ALTER ROLE `+login+` SET search_path = `+login+`_x, `+login)
	cfg := pool.Config()
	delete(cfg.ConnConfig.RuntimeParams, "search_path")
	other, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	// Also when it has such a table of its own. Then the vault's tables would be the strangers, and nothing may be said that
	// takes them away.
	for _, plant := range []string{`SELECT 1`, `CREATE TABLE ` + login + `_x.subject (LIKE ` + login + `.subject)`} {
		do(t, pool, plant)
		for name, p := range map[string]*pgxpool.Pool{"that schema first": other, "the vault's first": pool} {
			err := Migrate(ctx, p, quietly)
			if plant == `SELECT 1` && p == pool {
				continue // an empty schema of the login's, which is named above
			}
			if err == nil || errors.Is(err, ErrNotOurs) || strings.Contains(err.Error(), "DROP") || !strings.Contains(err.Error(), "search_path leads to") {
				t.Errorf("%s, after %s: %v", name, plant, err)
			}
		}
	}
	do(t, pool, `DROP SCHEMA `+login+`_x CASCADE`)
}

// A vault that was begun with an earlier release, with people in it, becomes one of this release: nothing of that release's
// own is in the way.
func TestAnUpgradeFromEachEarlierSchema(t *testing.T) {
	files, err := os.ReadDir("testdata/schemas")
	if err != nil || len(files) < 5 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		t.Run(strings.ReplaceAll(strings.TrimSuffix(f.Name(), ".sql"), ".", "_"), func(t *testing.T) {
			_, pool, _ := empty(t)
			ctx := context.Background()
			schema, err := os.ReadFile("testdata/schemas/" + f.Name())
			if err != nil {
				t.Fatal(err)
			}
			do(t, pool, string(schema))
			s := newStore(t, pool)
			who := []string{"a:1", "a:2", "a:3"}
			// As those releases took people in: the statements of now know later tables.
			for _, id := range who {
				_, key, _, err := s.op.Mint(id)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO subject (subject_id, canonical_id, key_id, dek_ct, dek_version) VALUES ($1, $1, 'k-' || $1, $2, 1)`, id, key); err != nil {
					t.Fatal(err)
				}
			}
			for _, run := range []string{"the upgrade", "the next one"} {
				if err := Migrate(ctx, pool, quietly); err != nil {
					t.Fatalf("%s: %v", run, err)
				}
			}
			if keys, err := s.Keys(ctx, "d", append(who, "a:4")); err != nil || len(keys) != 4 {
				t.Errorf("%d keys, %v", len(keys), err)
			}
			if _, err := s.Shred(ctx, "a:1", "ticket-1"); err != nil {
				t.Errorf("erasing: %v", err)
			}
		})
	}
}

// Postgres quotes some names and not others, and a vault can be in a schema of any.
func TestAVaultInASchemaThatHasToBeQuoted(t *testing.T) {
	admin, _, login := empty(t)
	ctx := context.Background()
	for _, name := range []string{"user", "The  Vault's"} {
		in := pgx.Identifier{name}.Sanitize()
		do(t, admin, `DROP SCHEMA IF EXISTS `+in+` CASCADE`, `CREATE SCHEMA `+in+` AUTHORIZATION `+login)
		t.Cleanup(func() { _, _ = admin.Exec(ctx, `DROP SCHEMA IF EXISTS `+in+` CASCADE`) })
		cfg, err := pgxpool.ParseConfig(os.Getenv("ARTIO_KEYRING_TEST_DSN"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.User, cfg.ConnConfig.Password = login, "plain"
		cfg.ConnConfig.RuntimeParams["search_path"] = in
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			// Another schema of the login's is there, and is empty: that is what it names, and nothing of the vault's.
			do(t, admin, `DROP SCHEMA IF EXISTS `+login+` CASCADE`)
			if err := Migrate(ctx, pool, quietly); err != nil {
				t.Errorf("in %s: %v", in, err)
			}
		}
		pool.Close()
		do(t, admin, `DROP SCHEMA `+in+` CASCADE`)
	}
}
