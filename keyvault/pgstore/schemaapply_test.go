package pgstore

import (
	"context"
	"testing"

	"github.com/xogtatech/artio-keyring/core/pgschema"
)

// A vault upgraded to a binary carrying a new table should gain it by starting.
// Applying the schema twice must therefore succeed — the second application is
// what an upgrade looks like.
func TestTheSchemaAppliesToADatabaseThatAlreadyHasIt(t *testing.T) {
	_, pool := testStore(t)
	ctx := context.Background()

	// testStore already applied it once; this is the upgrade.
	if _, err := pool.Exec(ctx, pgschema.SQL); err != nil {
		t.Fatalf("re-applying the schema failed, so an existing vault cannot "+
			"gain a new table by upgrading: %v", err)
	}

	// And the data survives, which is the thing that would make this dangerous
	// if it were wrong.
	if _, err := pool.Exec(ctx,
		`INSERT INTO subject (subject_id, canonical_id) VALUES ('probe:1', 'probe:1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, pgschema.SQL); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM subject WHERE subject_id = 'probe:1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Error("re-applying the schema lost data")
	}
}

// A re-applied schema must not mint a new vault_id. That identifier is what
// tells a running process its database was replaced underneath it, and
// reseeding it on an upgrade would make an upgrade indistinguishable from a
// restore from somebody else's backup.
func TestReapplyingTheSchemaKeepsTheVaultIdentity(t *testing.T) {
	_, pool := testStore(t)
	ctx := context.Background()

	var before string
	if err := pool.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, pgschema.SQL); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := pool.QueryRow(ctx, `SELECT vault_id FROM vault_state`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Errorf("the vault identity changed on re-apply: %s became %s", before, after)
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vault_state`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Errorf("vault_state holds %d rows, want exactly one", rows)
	}
}

// A function of the schema takes nothing from whoever calls it: with something of the same name first in the caller's
// search_path, it uses the vault's table and Postgres's function all the same.
func TestTheSchemasFunctionsKeepToTheirOwnPath(t *testing.T) {
	_, pool := testStore(t)
	ctx := context.Background()
	var schema string
	var open []string
	if err := pool.QueryRow(ctx, `SELECT current_schema(), coalesce((SELECT array_agg(proname::text) FROM pg_proc WHERE pronamespace = current_schema()::regnamespace
		AND NOT coalesce(proconfig::text LIKE '%search_path=pg_catalog, %pg_temp%', false)), '{}')`).Scan(&schema, &open); err != nil {
		t.Fatal(err)
	}
	if len(open) > 0 {
		t.Errorf("without a search_path of their own: %v", open)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_proc WHERE pronamespace = current_schema()::regnamespace`).Scan(&n); err != nil || n < 7 {
		t.Fatalf("%d functions, %v: this shows nothing", n, err)
	}

	c, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	if _, err := c.Exec(ctx, `INSERT INTO dump_target (id, about) VALUES (repeat('a', 32), 'a place')`); err != nil {
		t.Fatal(err)
	}
	evil := schema + "_evil"
	defer func() {
		_, _ = c.Exec(ctx, `SET search_path = `+schema)
		_, _ = c.Exec(ctx, `DROP SCHEMA `+evil+` CASCADE`)
	}()
	for _, q := range []string{
		`DROP SCHEMA IF EXISTS ` + evil + ` CASCADE`, `CREATE SCHEMA ` + evil,
		`CREATE TABLE ` + evil + `.dump_target (id text)`,
		`CREATE FUNCTION ` + evil + `.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$ SELECT 'epoch'::timestamptz $$`,
		`SET search_path = ` + evil + `, ` + schema + `, pg_catalog`,
		`INSERT INTO ` + schema + `.dump_target (id, about) VALUES (repeat('b', 32), 'another')`,
	} {
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	var waits, epoch int
	if err := c.QueryRow(ctx, `SELECT (SELECT count(*) FROM `+schema+`.dump_targets() t WHERE length(t) = 32), (SELECT count(*) FROM `+schema+`.dump_target WHERE known_at < '2000-01-01')`).Scan(&waits, &epoch); err != nil {
		t.Fatal(err)
	}
	if waits != 2 || epoch != 0 {
		t.Errorf("a date waits for %d places and there are 2; %d have a time that the caller made up", waits, epoch)
	}
}
