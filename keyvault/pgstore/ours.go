package pgstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/xogtatech/artio-keyring/core/pgschema"
)

// The vault's login owns its tables, so whoever steals it can leave something there that runs with the vault's rights, a
// trigger or a function in a default, or that keeps keys where no erasure goes, an index or a copy of a column. A new
// password does not take that away. So -migrate, which every install and every upgrade runs, looks first, and stops at what
// is not the vault's. It drops nothing: whose a thing is, people have to find out.
//
// It compares with this release's own schema, made anew beside the vault's and taken back again. What Postgres says of each
// table's columns, constraints, indexes, triggers and rules has to be the same in both. So there is no list to keep.
//
//   - Before anything is changed or can run (strangers): nothing may be there that this release does not make, or of another
//     kind than it makes it. A function of an earlier release has another body, which nothing calls until it is made anew.
//   - After the schema is applied, in the same transaction (sameAsFresh): now the bodies too. If one is another, all of it
//     is taken back.

// ErrNotOurs is that the vault's database has something in it that is not the vault's.
var ErrNotOurs = errors.New("in the vault's database is something that this release does not put there")

// NotOurs says what there is, for a person: more than a line.
type NotOurs struct {
	Lines []string // each a statement that removes it, or a comment
}

// Things is how many there are. What is said about one is indented under it.
func (e *NotOurs) Things() (n int) {
	for _, l := range e.Lines {
		if !strings.HasPrefix(l, about) {
			n++
		}
	}
	return n
}

const about = "--     "

func (e *NotOurs) Unwrap() error { return ErrNotOurs }

func (e *NotOurs) Error() string {
	return ErrNotOurs.Error() + `, and that somebody with the vault's login could have. It runs with the vault's rights, or keeps
what the vault erases, and a new password does not take it away. Nothing was changed, and a vault that is running goes on.

  1. Find out whose each thing is before you do anything else, and keep a copy of it. In psql, \d+ <name> shows a table, a
     view or an index, and \sf <name> a function. If nobody here made it, somebody may have the password of the vault's login.
  2. Take it away as Postgres's superuser, with search_path set to pg_catalog. Never with CASCADE, which would take the
     vault's own along. These are the statements; one that begins with -- is for you to decide:

       ` + strings.Join(e.Lines, "\n       ") + `

  3. Run this again.

This database is the vault's alone. Something of your own, a view for a report for instance, belongs to another login, which
gets the right to read what it needs, or into another database. An index of your own on the vault's tables has no place: it
would keep the keys of people who are erased.`
}

// described is what Postgres says of an object, and how it goes.
type described struct{ says, goes string }

// describe is of the tables named, in a schema: everything on them, and the functions of that schema. Of what is there and
// is of no table, only a function can be the vault's.
const describe = `
WITH ours AS (SELECT c.oid, relname, c.oid::regclass::text AS name, relrowsecurity OR relforcerowsecurity AS secured FROM pg_class c WHERE relnamespace = quote_ident($1)::regnamespace AND relkind = 'r' AND ($2::text[] IS NULL OR relname = ANY ($2)))
SELECT 'table ' || ours.relname, CASE relpersistence WHEN 'p' THEN 'it is in the log, and so on the standby' ELSE 'it is not in the log: a standby has none of it, and a crash empties it' END, format('ALTER TABLE %s SET LOGGED;', name), ''
	FROM ours JOIN pg_class c ON c.oid = ours.oid
UNION ALL SELECT 'column ' || relname || '.' || attname, concat_ws(' ', format_type(atttypid, atttypmod), CASE WHEN attnotnull THEN 'NOT NULL' END, attidentity::text, attgenerated::text, pg_get_expr(adbin, adrelid)),
	'', format('-- the column %I of %s is not the vault''s. It goes with ALTER TABLE ... DROP COLUMN', attname, name)
	FROM pg_attribute JOIN ours ON attrelid = ours.oid LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum WHERE attnum > 0 AND NOT attisdropped
UNION ALL SELECT 'constraint ' || relname || '.' || conname, replace(pg_get_constraintdef(c.oid), ' NOT VALID', ''), d.d, d.d
	FROM pg_constraint c JOIN ours ON conrelid = ours.oid, format('ALTER TABLE %s DROP CONSTRAINT %I;', name, conname) AS d(d) WHERE contype <> 'n'
UNION ALL SELECT 'index ' || i.relname, pg_get_indexdef(i.oid), d.d, d.d
	FROM pg_index JOIN ours ON indrelid = ours.oid JOIN pg_class i ON i.oid = indexrelid, format('DROP INDEX %s;', i.oid::regclass) AS d(d)
UNION ALL SELECT 'trigger ' || relname || '.' || tgname, pg_get_triggerdef(t.oid), d.d, d.d
	FROM pg_trigger t JOIN ours ON tgrelid = ours.oid, format('DROP TRIGGER %I ON %s;', tgname, name) AS d(d) WHERE NOT tgisinternal
UNION ALL SELECT 'use of the trigger ' || relname || '.' || tgname, tgenabled::text, format('ALTER TABLE %s ENABLE TRIGGER %I;', name, tgname), ''
	FROM pg_trigger JOIN ours ON tgrelid = ours.oid WHERE NOT tgisinternal
UNION ALL SELECT 'rule ' || relname || '.' || rulename, '', d.d, d.d FROM pg_rewrite JOIN ours ON ev_class = ours.oid, format('DROP RULE %I ON %s;', rulename, name) AS d(d)
UNION ALL SELECT 'policy ' || relname || '.' || polname, '', d.d, d.d FROM pg_policy JOIN ours ON polrelid = ours.oid, format('DROP POLICY %I ON %s;', polname, name) AS d(d)
UNION ALL SELECT 'row security of ' || relname, '', d.d, d.d FROM ours, format('ALTER TABLE %s DISABLE ROW LEVEL SECURITY, NO FORCE ROW LEVEL SECURITY;', name) AS d(d) WHERE secured
UNION ALL SELECT 'function ' || proname || '(' || pg_get_function_identity_arguments(oid) || ')', CASE WHEN prokind IN ('f', 'p') THEN pg_get_functiondef(oid) ELSE prokind::text END, d.d, d.d
	FROM pg_proc, format('DROP ROUTINE %s;', oid::regprocedure) AS d(d) WHERE pronamespace = quote_ident($1)::regnamespace`

func read(ctx context.Context, tx pgx.Tx, schema string, tables []string) (map[string]described, error) {
	rows, err := tx.Query(ctx, describe, schema, tables)
	if err != nil {
		return nil, err
	}
	out := map[string]described{}
	var name, says, changed, extra *string
	_, err = pgx.ForEachRow(rows, []any{&name, &says, &changed, &extra}, func() error {
		if name != nil && says != nil && changed != nil && extra != nil { // one that has gone since this began says nothing
			out[*name] = described{*says, *changed + "\n" + *extra}
		}
		return nil
	})
	return out, err
}

const catalogOnly = `SET LOCAL search_path = pg_catalog, pg_temp`

// fresh is this release's schema as Postgres describes it, as if it were in the schema named. It is made beside the vault's,
// and taken back.
func fresh(ctx context.Context, c *pgx.Conn, schema string) (is map[string]described, tables []string, err error) {
	n := make([]byte, 8)
	if _, err := rand.Read(n); err != nil {
		return nil, nil, err
	}
	beside := "artio_fresh_" + hex.EncodeToString(n)
	back := errors.New("taken back")
	err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		for _, q := range []string{`CREATE SCHEMA ` + beside, `SET LOCAL search_path = ` + beside, `SET LOCAL client_min_messages = error`, pgschema.SQL, catalogOnly} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		if is, err = read(ctx, tx, beside, nil); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT relname::text FROM pg_class WHERE relkind = 'r' AND relnamespace = $1::text::regnamespace`, beside)
		if err != nil {
			return err
		}
		if tables, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		return back
	})
	if !errors.Is(err, back) {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "42501" {
			return nil, nil, fmt.Errorf("pgstore: -migrate compares the vault with this release's schema, which it makes in a schema beside it for a moment, and may not: %w. "+
				"Give the vault's login CREATE on its database: GRANT CREATE ON DATABASE ... TO ...", err)
		}
		return nil, nil, fmt.Errorf("pgstore: making this release's schema beside the vault's: %w", err)
	}
	// As it would be in the vault's: the name is one that is nowhere else.
	var ident string
	if err := c.QueryRow(ctx, `SELECT pg_catalog.quote_ident($1)`, schema).Scan(&ident); err != nil {
		return nil, nil, err
	}
	literal := strings.ReplaceAll(schema, `'`, `''`)
	inLiteral := regexp.MustCompile(`'` + beside + `\.`) // the name of a sequence, in a default
	for k, d := range is {
		d.says = strings.ReplaceAll(d.says, `'`+beside+`'`, `'`+literal+`'`)
		d.says = inLiteral.ReplaceAllLiteralString(d.says, `'`+strings.ReplaceAll(ident, `'`, `''`)+`.`)
		d.says = strings.ReplaceAll(d.says, beside, ident)
		is[k] = d
	}
	return is, tables, nil
}

// dropped are the tables of earlier releases, which the schema drops.
var dropped = regexp.MustCompile(`(?m)^DROP TABLE IF EXISTS (\w+);`)

// others is what there is beside the tables and functions of the vault that its login made, or a role that the login can be;
// and in the vault's own schema what anybody made but a superuser: a function there can be called in the place of one of
// Postgres's own, whatever the search_path is, when its arguments fit better. What a superuser made is taken for what it is,
// and so is what another login has in a schema of its own. Where the vault's login is a superuser, as on a development
// machine, it is what is in the vault's schema.
//
// Of a table or a schema it gives no statement: one that is taken for a stranger by mistake would be gone.
const others = `
WITH me AS (SELECT oid, rolsuper FROM pg_roles WHERE rolname = current_user),
objects AS (
	SELECT classid, objid, objsubid FROM pg_shdepend JOIN pg_roles r ON r.oid = refobjid AND NOT rolsuper, me
	 WHERE NOT me.rolsuper AND dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) AND refclassid = 'pg_authid'::regclass AND deptype = 'o'
		AND (pg_has_role(r.oid, 'MEMBER') OR EXISTS (SELECT 1 FROM pg_depend n WHERE n.classid = pg_shdepend.classid AND n.objid = pg_shdepend.objid AND n.refclassid = 'pg_namespace'::regclass AND n.refobjid = quote_ident($1)::regnamespace))
	UNION SELECT classid, objid, objsubid FROM pg_depend, me WHERE rolsuper AND refclassid = 'pg_namespace'::regclass AND refobjid = quote_ident($1)::regnamespace AND deptype = 'n'
),
named AS (
	SELECT d.*, i.identity, CASE i.type WHEN 'statistics object' THEN 'STATISTICS' WHEN 'composite type' THEN 'TYPE' WHEN 'foreign-data wrapper' THEN 'FOREIGN DATA WRAPPER' ELSE upper(i.type) END AS type
	FROM objects d, pg_identify_object(d.classid, d.objid, d.objsubid) i
	 WHERE i.identity IS NOT NULL -- one that has gone since this began has none
		AND d.objid >= 16384 AND classid NOT IN ('pg_default_acl'::regclass, 'pg_largeobject'::regclass)
		AND NOT (classid = 'pg_namespace'::regclass AND objid = quote_ident($1)::regnamespace)
		AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = d.classid AND e.objid = d.objid AND e.deptype = 'e')
)
SELECT CASE WHEN type = 'VIEW' OR type = 'MATERIALIZED VIEW' THEN 1 WHEN type = 'TYPE' THEN 3 WHEN type = 'SCHEMA' THEN 5 ELSE 4 END, CASE type WHEN 'SCHEMA' THEN format('-- the schema %s is not the vault''s. Once nothing is in it that somebody needs, it can go', identity) ELSE format('DROP %s %s;', type, identity) END FROM named n
 WHERE classid <> 'pg_class'::regclass AND NOT (classid = 'pg_proc'::regclass AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid = objid AND pronamespace = quote_ident($1)::regnamespace AND pg_has_role(proowner, 'MEMBER')
	AND 'function ' || proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' = ANY ($3::text[])))
UNION ALL SELECT CASE WHEN relkind IN ('v', 'm') THEN 1 WHEN relkind = 'c' THEN 3 ELSE 4 END, format('DROP %s %s;', type, identity) FROM named n JOIN pg_class c ON c.oid = objid
 WHERE classid = 'pg_class'::regclass AND relkind IN ('v', 'm', 'f', 'S', 'c') AND NOT EXISTS (SELECT 1 FROM pg_depend p WHERE p.classid = n.classid AND p.objid = n.objid AND p.refclassid = n.classid AND p.deptype IN ('a', 'i'))
UNION ALL SELECT 2, format('-- the table %s is not the vault''s. If somebody needs its rows, take them to a database of their own before it goes', identity) FROM named n JOIN pg_class c ON c.oid = objid
 WHERE classid = 'pg_class'::regclass AND relkind IN ('r', 'p') AND NOT (relnamespace = quote_ident($1)::regnamespace AND relkind = 'r' AND relname = ANY ($2::text[]))
UNION ALL SELECT 0, format('ROLLBACK PREPARED %L;', gid) FROM pg_prepared_xacts JOIN pg_roles r ON rolname = owner WHERE database = current_database() AND NOT rolsuper AND pg_has_role(r.oid, 'MEMBER')
ORDER BY 1, 2`

// compare is what the vault has that is not as in the schema of this release.
func compare(real, want map[string]described, bodies bool) (lines []string) {
	for _, name := range slices.Sorted(maps.Keys(real)) {
		is := real[name]
		should, ours := want[name]
		if strings.HasPrefix(name, "function ") && (!ours || !bodies) { // one that is not ours is among the others
			continue
		}
		changed, extra, _ := strings.Cut(is.goes, "\n")
		switch {
		case !ours && extra != "":
			lines = append(lines, extra)
		case ours && is.says != should.says:
			// An index or a trigger of ours is made anew by the next run. The rest is for somebody to set right: without its
			// default a table of the vault takes no row.
			if kind, _, _ := strings.Cut(name, " "); kind == "column" || kind == "constraint" || kind == "function" {
				changed = "-- the vault's " + name + " is another one"
			}
			lines = append(lines, changed, about+"it is:        "+is.says, about+"and would be: "+should.says)
		}
	}
	return lines
}

var control = regexp.MustCompile(`[[:cntrl:]]`)

// oneLine is a statement as one, without what a terminal would take for more than text.
func oneLine(s string) string {
	lead := ""
	if strings.HasPrefix(s, about) {
		lead, s = about, s[len(about):]
	}
	s = strings.Map(func(r rune) rune {
		if r == '\u202e' || r == '\u2028' || r == '\u2029' {
			return '?'
		}
		return r
	}, control.ReplaceAllString(s, " "))
	if r := []rune(s); len(r) > 400 && lead != "" {
		s = string(r[:400]) + " ..."
	}
	return lead + s
}

func notOurs(lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	for i, l := range lines {
		lines[i] = oneLine(l)
	}
	return &NotOurs{lines}
}

// look is what a vault's schema is compared with.
type look struct {
	schema string
	want   map[string]described
	tables []string
}

// strangers looks before anything is changed, and before anything can run that somebody left.
func strangers(ctx context.Context, c *pgx.Conn, say func(string)) (*look, error) {
	l := &look{}
	if err := c.QueryRow(ctx, `SELECT pg_catalog.current_schema()::pg_catalog.text`).Scan(&l.schema); err != nil {
		return nil, fmt.Errorf("pgstore: which schema the vault is in: %w", err)
	}
	// With a schema first in the search_path that is another one, the vault's own tables would be the strangers, and
	// -migrate would make a new and empty vault. Then nothing else is said, so that nobody follows it.
	var in []string
	if err := c.QueryRow(ctx, `SELECT coalesce(pg_catalog.array_agg(DISTINCT n.nspname::pg_catalog.text), '{}') FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) c.relnamespace JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) c.relowner
		WHERE c.relname OPERATOR(pg_catalog.=) ANY (ARRAY['subject', 'vault_state']::pg_catalog.name[]) AND c.relkind OPERATOR(pg_catalog.=) 'r' AND NOT r.rolsuper AND pg_catalog.pg_has_role(r.oid, 'MEMBER')`).Scan(&in); err != nil {
		return nil, fmt.Errorf("pgstore: which schema the vault is in: %w", err)
	}
	if len(in) > 1 || len(in) == 1 && in[0] != l.schema {
		return nil, fmt.Errorf("pgstore: the login of the vault has tables of a vault in %s, and its search_path leads to %s. Nothing was changed. Find out which is the vault's: the one with its people. "+
			"See what sets that path (\\drds in psql, and the DSN), and set it right, or have somebody take the other tables away who knows whose they are", strings.Join(in, " and in "), l.schema)
	}
	var err error
	if l.want, l.tables, err = fresh(ctx, c, l.schema); err != nil {
		return nil, err
	}
	var functions []string
	for name := range l.want {
		if strings.HasPrefix(name, "function ") {
			functions = append(functions, name)
		}
	}
	known := slices.Clone(l.tables)
	for _, m := range dropped.FindAllStringSubmatch(pgschema.SQL, -1) {
		known = append(known, m[1])
	}
	var lines []string
	var grants string
	err = changeBy(ctx, c, func(tx pgx.Tx) error {
		lines = nil
		if _, err := tx.Exec(ctx, catalogOnly); err != nil {
			return err
		}
		real, err := read(ctx, tx, l.schema, l.tables)
		if err != nil {
			return err
		}
		lines = compare(real, l.want, false)
		rows, err := tx.Query(ctx, others, l.schema, known, functions)
		if err != nil {
			return err
		}
		var order int
		var line string
		if _, err := pgx.ForEachRow(rows, []any{&order, &line}, func() error { lines = append(lines, line); return nil }); err != nil {
			return err
		}
		// Not in the way, and worth a line: somebody can have given himself a way in that needs no password of the vault's.
		return tx.QueryRow(ctx, `SELECT coalesce(string_agg(line, '; ' ORDER BY line), '') FROM (
			SELECT CASE grantee WHEN 0 THEN 'everybody' ELSE pg_get_userbyid(grantee)::text END || ' (' || string_agg(DISTINCT privilege_type || ' on ' || what, ', ') || ')' FROM (
				SELECT relname::text AS what, relowner AS owner, relacl AS acl FROM pg_class WHERE relnamespace = quote_ident($1)::regnamespace AND relname = ANY ($2::text[])
				UNION ALL SELECT relname || '.' || attname, relowner, attacl FROM pg_class JOIN pg_attribute ON attrelid = pg_class.oid WHERE relnamespace = quote_ident($1)::regnamespace AND relname = ANY ($2::text[])
				UNION ALL SELECT 'the schema ' || nspname, nspowner, nspacl FROM pg_namespace WHERE nspname = $1) o, aclexplode(acl)
			 WHERE grantee <> owner AND (what NOT LIKE 'the schema %' OR privilege_type = 'CREATE') GROUP BY grantee) x(line)`, l.schema, l.tables).Scan(&grants)
	})
	if err != nil {
		return nil, fmt.Errorf("pgstore: looking for what is not the vault's: %w", err)
	}
	if err := notOurs(lines); err != nil {
		return nil, err
	}
	if grants != "" {
		say("others may use the vault's tables as well. Take away what nobody here gave: " + oneLine(grants))
	}
	return l, nil
}

// sameAsFresh looks once more when the schema is applied, in that transaction: at the bodies of the functions too.
func (l *look) sameAsFresh(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, catalogOnly); err != nil {
		return err
	}
	real, err := read(ctx, tx, l.schema, l.tables)
	if err != nil {
		return err
	}
	lines := compare(real, l.want, true)
	for name := range l.want {
		if _, there := real[name]; !there && !strings.HasPrefix(name, "index subject_rotation_idx") {
			lines = append(lines, "-- it lacks: "+name)
		}
	}
	return notOurs(lines)
}
