package pgstore

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// An erasure never fails for want of what only fills its answer. The vault's login is an ordinary
// one here, on a server where not everybody may ask for the server's name.
func TestAnErasureStandsWhateverCannotBeRead(t *testing.T) {
	_, admin := testStore(t)
	ctx := context.Background()
	var schema, database string
	if err := admin.QueryRow(ctx, `SELECT current_schema(), current_database()`).Scan(&schema, &database); err != nil {
		t.Fatal(err)
	}
	login := schema + "_l"
	quiet := func(q string) { _, _ = admin.Exec(ctx, q) }
	quiet(`DROP OWNED BY ` + login + ` CASCADE`)
	quiet(`DROP ROLE ` + login)
	do(t, admin, `CREATE ROLE `+login+` LOGIN PASSWORD 'plain'`)
	do(t, admin, `CREATE SCHEMA `+login+` AUTHORIZATION `+login, `GRANT CREATE ON DATABASE `+database+` TO `+login)
	do(t, admin, `REVOKE EXECUTE ON FUNCTION pg_control_system() FROM PUBLIC`)
	t.Cleanup(func() {
		quiet(`GRANT EXECUTE ON FUNCTION pg_control_system() TO PUBLIC`)
		quiet(`DROP OWNED BY ` + login + ` CASCADE`)
		quiet(`DROP ROLE ` + login)
	})
	cfg, err := pgxpool.ParseConfig(os.Getenv("ARTIO_KEYRING_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User, cfg.ConnConfig.Password = login, "plain"
	cfg.ConnConfig.RuntimeParams["search_path"] = login
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool, quietly); err != nil {
		t.Fatalf("-migrate without that right: %v", err)
	}
	s := newStore(t, pool)
	people := []string{"z:0", "a:1", "b:2", "c:3", "d:4", "e:5"}
	if _, err := s.Keys(ctx, "d", people); err != nil {
		t.Fatal(err)
	}
	erase := func(id string, live, dumps, waits bool, why string) {
		t.Helper()
		att, err := s.Shred(ctx, id, "DSR")
		if err != nil {
			t.Errorf("%s was not erased: %v", id, err)
			return
		}
		var gone bool
		if err := admin.QueryRow(ctx, `SELECT dek_ct IS NULL AND shredded_at IS NOT NULL AND EXISTS (SELECT 1 FROM `+login+`.erasure_event WHERE subject_id = $1 AND key_destroyed)
			FROM `+login+`.subject WHERE subject_id = $1`, id).Scan(&gone); err != nil || !gone {
			t.Errorf("%s: erased and recorded %v (%v)", id, gone, err)
		}
		if att.LiveStoreUnread != live || att.DumpsUnread != dumps || att.WaitForUnread != waits || (att.Unread == nil) != (why == "") || why != "" && !strings.Contains(att.Unread.Error(), why) {
			t.Errorf("%s: unread are the live store %v, the dumps %v, the places %v: %v", id, att.LiveStoreUnread, att.DumpsUnread, att.WaitForUnread, att.Unread)
		}
	}
	erase("z:0", false, false, false, "") // it waits for 'unknown', as nothing says where this vault is
	do(t, admin, `GRANT EXECUTE ON FUNCTION pg_control_system() TO `+login)
	if err := Migrate(ctx, pool, quietly); err != nil {
		t.Fatal(err)
	}
	erase("a:1", false, false, false, "")
	do(t, admin, `REVOKE EXECUTE ON FUNCTION pg_control_system() FROM `+login)
	erase("b:2", false, false, true, "permission denied for function pg_control_system")
	do(t, admin, `GRANT EXECUTE ON FUNCTION pg_control_system() TO `+login)

	// Nor for a table that somebody holds, or that is not there.
	tellWithin = 300 * time.Millisecond
	defer func() { tellWithin = 5 * time.Second }()
	held, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := held.Exec(ctx, `LOCK TABLE vault_dump`); err != nil {
		t.Fatal(err)
	}
	erase("c:3", false, true, true, "whether there is a record of dumps")
	if err := held.Rollback(ctx); err != nil && err != pgx.ErrTxClosed {
		t.Fatal(err)
	}
	do(t, pool, `ALTER TABLE clean_word RENAME TO kept`)
	erase("d:4", true, false, false, "servers and files")
	do(t, pool, `ALTER TABLE kept RENAME TO clean_word`)
	erase("e:5", false, false, false, "")
}
