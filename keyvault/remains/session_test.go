package remains

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The login that owns the vault's tables can have a path of its own, in which something of the same name comes first. What a run
// reads and counts by is the vault's tables and Postgres's own functions and operators all the same.
func TestTheOwnersPathIsNotTaken(t *testing.T) {
	dsn := os.Getenv("ARTIO_KEYRING_TEST_DSN")
	if dsn == "" {
		t.Skip("ARTIO_KEYRING_TEST_DSN names no Postgres")
	}
	ctx := context.Background()
	super, err := connectSuper(ctx, dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	login := fmt.Sprintf("Path %d", time.Now().UnixNano())
	vault, evil := pgx.Identifier{login}.Sanitize(), pgx.Identifier{login + " evil"}.Sanitize()
	do := func(q string) {
		t.Helper()
		if _, err := super.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() {
		for _, q := range []string{`DROP SCHEMA IF EXISTS ` + evil + ` CASCADE`, `DROP SCHEMA IF EXISTS ` + vault + ` CASCADE`, `DROP ROLE IF EXISTS ` + vault} {
			if _, err := super.Exec(ctx, q); err != nil {
				t.Errorf("%s: %v", q, err)
			}
		}
	})
	do(`CREATE ROLE ` + vault + ` LOGIN PASSWORD 'path'`)
	do(`CREATE SCHEMA ` + vault + ` AUTHORIZATION ` + vault)
	do(`CREATE SCHEMA ` + evil + ` AUTHORIZATION ` + vault)
	do(`CREATE TABLE ` + vault + `.subject (id int)`)
	do(`CREATE TABLE ` + vault + `.clean_place (kind text, name text, about text, system_id text)`)
	do(`CREATE TABLE ` + vault + `.clean_word (name text, about text, system_id text, said_by text, os_user text)`)
	do(`CREATE TABLE ` + vault + `.erased_note (run int)`)
	do(`CREATE TABLE ` + evil + `.erased_note (run int)`) // with nobody in it
	do(`CREATE TABLE ` + evil + `.clean_place (kind text, name text, about text, system_id text)`)
	do(`INSERT INTO ` + vault + `.erased_note VALUES (1)`)
	do(`INSERT INTO ` + vault + `.clean_place VALUES ('index', 'x', 'a file', '1')`)
	do(`CREATE FUNCTION ` + evil + `.never(bigint, bigint) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT false'`)
	do(`CREATE OPERATOR ` + evil + `.= (LEFTARG = bigint, RIGHTARG = bigint, FUNCTION = ` + evil + `.never)`)
	do(`CREATE FUNCTION ` + evil + `.pg_is_in_recovery() RETURNS boolean LANGUAGE sql AS 'SELECT true'`)
	for _, name := range []string{"subject", "clean_place", "clean_word", "erased_note"} {
		do(`ALTER TABLE ` + vault + `.` + name + ` OWNER TO ` + vault)
	}
	do(`GRANT ALL ON ALL TABLES IN SCHEMA ` + evil + ` TO ` + vault)
	do(`ALTER ROLE ` + vault + ` SET search_path = ` + evil + `, ` + vault + `, pg_catalog`)

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(login, "path")
	plain, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	const asks = `SELECT 1::bigint = 1::bigint, pg_is_in_recovery(), (SELECT count(*) FROM erased_note), current_schema()::text`
	var same, standby bool
	var notes int
	var schema string
	if err := plain.QueryRow(ctx, asks).Scan(&same, &standby, &notes, &schema); err != nil || same || !standby || notes != 0 {
		t.Errorf("the path does not lead astray: this shows nothing (%v, %v, %d, %v)", same, standby, notes, err)
	}
	_ = plain.Close(ctx)

	db, of, err := connectOwner(ctx, super, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(ctx) }()
	if err := db.QueryRow(ctx, asks).Scan(&same, &standby, &notes, &schema); err != nil {
		t.Fatal(err)
	}
	if of != login || schema != login || !same || standby || notes != 1 {
		t.Errorf("in %q, looking in %q: equal numbers are %v, a standby is %v, %d notes", of, schema, same, standby, notes)
	}

	if err := Forget(ctx, u.String(), "index:x", "the test"); err != nil {
		t.Error(err)
	}
	var left int
	if err := super.QueryRow(ctx, `SELECT count(*) FROM `+vault+`.clean_place`).Scan(&left); err != nil || left != 0 {
		t.Errorf("a place that was forgotten is still asked for: %d, %v", left, err)
	}

	// The login that answers the primary, too.
	s := &side{Options: Options{Primary: func() (string, error) { return u.String(), nil }}, schema: login}
	to, err := s.primary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = to.Close(ctx) }()
	if err := to.QueryRow(ctx, asks).Scan(&same, &standby, &notes, &schema); err != nil || !same || standby || notes != 1 || !strings.HasPrefix(schema, "Path ") {
		t.Errorf("the login that answers: %v, %v, %d, %q, %v", same, standby, notes, schema, err)
	}
}
