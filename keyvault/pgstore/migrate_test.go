package pgstore

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// inStatistics counts the wrapped keys in the planner's statistics, of either table.
func inStatistics(t *testing.T, pool *pgxpool.Pool) (n int) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), `
		SELECT coalesce(sum(coalesce(cardinality(histogram_bounds::text::text[]), 0) + coalesce(cardinality(most_common_vals::text::text[]), 0)), 0)
		  FROM pg_stats WHERE schemaname = current_schema() AND attname = 'dek_ct'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// definitions are the indexes and constraints of the two tables, and whether they are valid.
func definitions(t *testing.T, pool *pgxpool.Pool) (out string) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), `
		SELECT string_agg(d, E'\n' ORDER BY d) FROM (
			SELECT pg_get_indexdef(indexrelid) || indisvalid FROM pg_index WHERE indrelid IN ('subject'::regclass, 'retained_copy'::regclass)
			UNION ALL SELECT conname || pg_get_constraintdef(oid) || convalidated FROM pg_constraint WHERE conrelid IN ('subject'::regclass, 'retained_copy'::regclass)) x(d)`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func do(t *testing.T, pool *pgxpool.Pool, statements ...string) {
	t.Helper()
	for _, q := range statements {
		if _, err := pool.Exec(context.Background(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// A vault of an earlier release has about a hundred wrapped keys in each table's statistics,
// for whoever may read pg_stats, and an erasure leaves them there. An upgrade takes them out,
// and no ANALYZE brings any back. All else is as the schema has it.
func TestTheStatisticsHoldNoWrappedKey(t *testing.T) {
	s, pool := testStore(t) // with the schema of v1.6.6, which has not changed since
	ctx := context.Background()
	s.classes = Classes{"aml": 1825}
	who := make([]string, 400)
	for i := range who {
		who[i] = fmt.Sprintf("customer:%03d", i)
	}
	if _, err := s.KeysWithRetention(ctx, "d", "aml", who); err != nil {
		t.Fatal(err)
	}
	before := definitions(t, pool)
	do(t, pool, `ANALYZE subject, retained_copy`)
	if n := inStatistics(t, pool); n < 200 {
		t.Fatalf("%d wrapped keys are in the statistics before: this test shows nothing", n)
	}
	if _, err := s.Shred(ctx, who[0], "ticket-1"); err != nil {
		t.Fatal(err)
	}

	for _, run := range []string{"an upgrade", "the next one"} {
		if err := Migrate(ctx, pool); err != nil {
			t.Fatal(run, err)
		}
		do(t, pool, `ANALYZE subject, retained_copy`)
		if n := inStatistics(t, pool); n != 0 {
			t.Errorf("after %s %d wrapped keys are in the statistics", run, n)
		}
		if after := definitions(t, pool); after != before {
			t.Errorf("after %s the tables are\n%s\nand were\n%s", run, after, before)
		}
	}
	if keys, err := s.Keys(ctx, "d", who[1:]); err != nil || len(keys) != len(who)-1 {
		t.Errorf("%d keys, %v", len(keys), err)
	}

	// A run that was cut: between the change and what comes after it, and in the build.
	for what, cut := range map[string][]string{
		"before the index":  {`DROP INDEX subject_rotation_idx`, `ALTER TABLE subject DROP CONSTRAINT subject_erased_holds_no_key`, `ALTER TABLE subject ADD CONSTRAINT ` + erasedConstraint + ` NOT VALID`},
		"while it is built": {`UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'subject_rotation_idx'::regclass`},
	} {
		do(t, pool, cut...)
		if err := Migrate(ctx, pool); err != nil {
			t.Fatal(what, err)
		}
		if after := definitions(t, pool); after != before {
			t.Errorf("cut %s, and run again, the tables are\n%s\nand were\n%s", what, after, before)
		}
	}
}

// A new vault never has any.
func TestANewVaultKeepsNoStatisticsOfWrappedKeys(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	var schema string
	if err := pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	do(t, pool, `DROP SCHEMA `+schema+` CASCADE`, `CREATE SCHEMA `+schema)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "d", subjectsN(400)); err != nil {
		t.Fatal(err)
	}
	do(t, pool, `ANALYZE subject`)
	if n := inStatistics(t, pool); n != 0 {
		t.Errorf("%d wrapped keys are in the statistics", n)
	}
}
