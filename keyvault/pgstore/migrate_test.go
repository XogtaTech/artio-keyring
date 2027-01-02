package pgstore

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func quietly(string) {}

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
		if err := Migrate(ctx, pool, quietly); err != nil {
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
		if err := Migrate(ctx, pool, quietly); err != nil {
			t.Fatal(what, err)
		}
		if after := definitions(t, pool); after != before {
			t.Errorf("cut %s, and run again, the tables are\n%s\nand were\n%s", what, after, before)
		}
	}
}

// withOldStatistics is a vault as v1.6.6 leaves it, with 400 people and their wrapped keys in
// the statistics too.
func withOldStatistics(t *testing.T, s *Store, pool *pgxpool.Pool) (who []string) {
	t.Helper()
	who = subjectsN(400)
	if _, err := s.Keys(context.Background(), "d", who); err != nil {
		t.Fatal(err)
	}
	do(t, pool, `ANALYZE subject`)
	if inStatistics(t, pool) == 0 {
		t.Fatal("no wrapped key is in the statistics before: this test shows nothing")
	}
	return who
}

// Somebody reads for long, as a pg_dump does. That is waited for, a while; then the run says
// what it is, and has changed nothing.
func TestAMigrationGivesWayToALongReader(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	who := withOldStatistics(t, s, pool)
	before := definitions(t, pool)
	defer func(n int) { lockTries = n }(lockTries)
	lockTries = 1

	reader, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Rollback(ctx) }()
	if _, err := reader.Exec(ctx, `SELECT count(*) FROM subject`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool, quietly); err == nil || !strings.Contains(err.Error(), "pg_dump") || !strings.Contains(err.Error(), whoIsOpen) {
		t.Errorf("with a reader in the way: %v", err)
	}
	if after := definitions(t, pool); after != before {
		t.Errorf("the tables are\n%s\nand were\n%s", after, before)
	}
	if _, err := s.Resolve(ctx, who[:1], nil); err != nil {
		t.Error(err)
	}
	if err := reader.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool, quietly); err != nil {
		t.Fatal(err)
	}
	if n := inStatistics(t, pool); n != 0 {
		t.Errorf("%d wrapped keys are in the statistics", n)
	}
}

// Of several at once each finds a whole schema when it is through.
func TestMigrationsAtOnce(t *testing.T) {
	s, pool := testStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	withOldStatistics(t, s, pool)
	before := definitions(t, pool)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Migrate(ctx, pool, quietly); err != nil {
				t.Errorf("run %d: %v", i, err)
			}
			if n := inStatistics(t, pool); n != 0 {
				t.Errorf("run %d: %d wrapped keys are in the statistics", i, n)
			}
		}()
	}
	wg.Wait()
	if after := definitions(t, pool); after != before {
		t.Errorf("the tables are\n%s\nand were\n%s", after, before)
	}
}

// The standby does not answer. The run goes through, and people who have a key are served all
// the while: a commit that waits for a standby waits with its locks.
func TestDRAMigrationWaitsForNoStandby(t *testing.T) {
	s, pool, standbyNames := drStore(t)
	who := withOldStatistics(t, s, pool)
	standbyNames("nobody")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	through := make(chan error, 1)
	go func() { through <- Migrate(ctx, pool, quietly) }()
	for reads := 0; ; reads++ {
		one, done := context.WithTimeout(ctx, 3*time.Second)
		_, err := s.Resolve(one, who[:1], nil)
		done()
		if err != nil {
			t.Fatalf("read %d of an existing person: %v", reads, err)
		}
		select {
		case err := <-through:
			if err != nil {
				t.Fatal(err)
			}
			if n := inStatistics(t, pool); n != 0 || reads == 0 {
				t.Errorf("%d wrapped keys are in the statistics; %d reads meanwhile", n, reads)
			}
			return
		default:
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
	if err := Migrate(ctx, pool, quietly); err != nil {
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

// An upgrade beside a vault that serves waits for whoever is at work, and ends nobody's request. Each has
// a lock already, and then asks for one that the schema would have by then.
func TestAnUpgradeEndsNobodysRequest(t *testing.T) {
	for name, c := range map[string][2]string{
		// As a mint does it: the vault's state first (gate.go), and then the person.
		"who mints": {`UPDATE vault_state SET only_row = only_row`, `INSERT INTO subject (subject_id, canonical_id) VALUES ('customer:new', 'customer:new')`},
		// As the triggers of these tables do it.
		"who records a dump":      {`LOCK TABLE vault_dump IN ROW EXCLUSIVE MODE`, `SELECT count(*) FROM erasure_event`},
		"who has a word on dumps": {`LOCK TABLE dump_word IN ROW EXCLUSIVE MODE`, `LOCK TABLE vault_database IN ROW EXCLUSIVE MODE`},
	} {
		t.Run(name, func(t *testing.T) { upgradeBeside(t, c[0], c[1]) })
	}
}

func upgradeBeside(t *testing.T, first, second string) {
	tries := lockTries
	defer func() { lockTries = tries }()
	lockTries = 1 // or an upgrade that was ended as a deadlock would be through the next time
	_, pool := testStore(t)
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, first); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Migrate(ctx, pool, quietly) }()
	for until := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		var waits bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waits); err != nil {
			t.Fatal(err)
		}
		if waits {
			break
		}
		if time.Now().After(until) {
			t.Fatal("the upgrade waits for nobody: this shows nothing")
		}
	}
	if _, err := tx.Exec(ctx, second); err != nil {
		t.Errorf("the request: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Errorf("the request: %v", err)
	}
	if err := <-done; err != nil {
		t.Errorf("the upgrade: %v", err)
	}
}

// A clean-up tells a row that was changed since from one that VACUUM left by the number of its group of
// transactions (keyvault/remains, run.go). With a lock FOR KEY SHARE, which a foreign key takes, an old
// change would get a new number, and the clean-up would say too early that a key is gone.
func TestNoForeignKeyLeadsToTheKeys(t *testing.T) {
	_, pool := testStore(t)
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND confrelid IN ('subject'::regclass, 'retained_copy'::regclass)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d foreign keys lead to subject or retained_copy (%v)", n, err)
	}
	for _, dir := range []string{".", "../remains", "../api", "../../core/pgschema"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.*"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for i, line := range strings.Split(string(raw), "\n") {
				said := strings.TrimSpace(line)
				if strings.Contains(said, "FOR KEY SHARE") && !strings.HasPrefix(said, "//") && !strings.HasPrefix(said, "--") {
					t.Errorf("%s:%d locks FOR KEY SHARE", file, i+1)
				}
			}
		}
	}
}
