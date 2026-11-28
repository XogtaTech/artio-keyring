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
