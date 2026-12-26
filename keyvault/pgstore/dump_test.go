package pgstore

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// One place that keeps dumps, and that it answered.
const (
	one      = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
	two      = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"
	atOne    = `'{` + one + `}'`
	placeOne = `INSERT INTO dump_target (id, about) VALUES ('` + one + `', 'kd@one') ON CONFLICT DO NOTHING`
)

// refused is that the database does not take a statement, in those words.
func refused(t *testing.T, pool *pgxpool.Pool, words, q string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), q); err == nil || !strings.Contains(err.Error(), words) {
		t.Errorf("%s: %v, want a refusal with %q", q, err, words)
	}
}

// The record of a dump is written once, and dated once.
func TestTheRecordOfADumpIsEvidence(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	who := []string{"a:1", "b:2", "c:3"}
	if _, err := s.Keys(ctx, "d", who); err != nil {
		t.Fatal(err)
	}
	for _, id := range who {
		if _, err := s.Shred(ctx, id, "DSR"); err != nil {
			t.Fatal(err)
		}
	}
	do(t, pool, `INSERT INTO purge_event (subject_id, class, expired_at, reason) VALUES ('x', 'aml', now(), 'expired')`)
	refused(t, pool, "has nowhere to go", `INSERT INTO vault_dump VALUES (7, now(), '{}', '{}')`)
	do(t, pool, placeOne)
	do(t, pool, `INSERT INTO vault_dump (number, begun_at, erasures, purges) VALUES (7, '2100-01-01Z', '{1,2}', '{1}')`)
	for _, c := range [][2]string{
		{"does not come after", `INSERT INTO vault_dump VALUES (7, now(), '{}', '{}')`},
		{"does not come after", `INSERT INTO vault_dump VALUES (6, now(), '{3}', '{}')`},
		{"cannot be gone", `INSERT INTO vault_dump VALUES (8, now(), '{3}', '{}', now())`},
		{"twice, or one that there is not", `INSERT INTO vault_dump VALUES (8, now(), '{3,3}', '{}')`},
		{"twice, or one that there is not", `INSERT INTO vault_dump VALUES (8, now(), '{3,4}', '{}')`},
		{"twice, or one that there is not", `INSERT INTO vault_dump VALUES (8, now(), '{3,NULL}', '{}')`},
		{"twice, or one that there is not", `INSERT INTO vault_dump VALUES (8, now(), '{3}', '{2}')`},
		{"an earlier one was without", `INSERT INTO vault_dump VALUES (8, now(), '{2,3}', '{}')`},
		{"an earlier one was without", `INSERT INTO vault_dump VALUES (8, now(), '{3}', '{1}')`},
		{"only its date is written", `UPDATE vault_dump SET number = 9`},
		{"only its date is written", `UPDATE vault_dump SET erasures = '{1}', older_gone_at = now()`},
		{"only its date is written", `UPDATE vault_dump SET purges = '{}'`},
		{"only its date is written", `UPDATE vault_dump SET begun_at = now() - interval '1 day', older_gone_at = now()`},
		{"is not deleted", `DELETE FROM vault_dump`},
		{"is not deleted", `TRUNCATE vault_dump`},
	} {
		refused(t, pool, c[0], c[1])
	}
	// The times are the database's own, whatever is given, and none is before what the row names.
	recent := func(what, q string) {
		t.Helper()
		var ok bool
		if err := pool.QueryRow(ctx, q).Scan(&ok); err != nil || !ok {
			t.Errorf("%s is not the database's own time (%v)", what, err)
		}
	}
	recent("the beginning", `SELECT begun_at BETWEEN now() - interval '1 minute' AND now() FROM vault_dump WHERE number = 7`)
	for _, c := range [][3]string{
		{"erasure 1 was made", `UPDATE erasure_event SET erased_at = now() + interval '1 hour' WHERE id = 1`, `UPDATE erasure_event SET erased_at = now() WHERE id = 1`},
		{"purge 1 was made", `UPDATE purge_event SET purged_at = now() + interval '1 hour'`, `UPDATE purge_event SET purged_at = now()`},
	} {
		do(t, pool, c[1])
		refused(t, pool, c[0], `UPDATE vault_dump SET older_gone_at = '2100-01-01Z', answered = `+atOne+` WHERE number = 7`)
		do(t, pool, c[2])
	}
	do(t, pool, `UPDATE vault_dump SET older_gone_at = '2020-01-01Z', answered = `+atOne+` WHERE number <= 7 AND older_gone_at IS NULL`)
	recent("the date", `SELECT older_gone_at BETWEEN begun_at AND now() FROM vault_dump WHERE number = 7`)
	refused(t, pool, "and that once", `UPDATE vault_dump SET older_gone_at = now() + interval '1 day'`)
	refused(t, pool, "and that once", `UPDATE vault_dump SET older_gone_at = NULL`)
	do(t, pool, `ALTER TABLE vault_dump DISABLE TRIGGER USER`)
	do(t, pool, `INSERT INTO vault_dump VALUES (8, now() + interval '1 hour', '{}', '{}')`) // the clock was ahead
	do(t, pool, `ALTER TABLE vault_dump ENABLE TRIGGER USER`)
	refused(t, pool, "before the dump began", `UPDATE vault_dump SET older_gone_at = now(), answered = `+atOne+` WHERE number = 8`)

	// Two at once: the second waits, and sees what the first one named.
	refused(t, pool, "READ COMMITTED", `BEGIN ISOLATION LEVEL REPEATABLE READ; INSERT INTO vault_dump VALUES (9, now(), '{3}', '{}')`)
	first, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(ctx) }()
	if _, err := first.Exec(ctx, `INSERT INTO vault_dump VALUES (9, now(), '{3}', '{}')`); err != nil {
		t.Fatal(err)
	}
	second := make(chan error, 1)
	go func() {
		_, err := pool.Exec(ctx, `INSERT INTO vault_dump VALUES (10, now(), '{3}', '{}')`)
		second <- err
	}()
	select {
	case err := <-second:
		t.Errorf("the second did not wait: %v", err)
		_ = first.Rollback(ctx)
	case <-time.After(300 * time.Millisecond):
		if err := first.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-second; err == nil || !strings.Contains(err.Error(), "an earlier one was without") {
			t.Errorf("two at once named the same erasure: %v", err)
		}
	}
	if err := Migrate(ctx, pool, quietly); err != nil { // and over an upgrade
		t.Fatal(err)
	}
	refused(t, pool, "is not deleted", `DELETE FROM vault_dump WHERE number = 9`)
}

// Whoever erases a person once more is told since when the key is gone: from every erasure that
// destroyed one, and from none that has no date.
func TestSinceWhenAKeyIsGone(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"a:1", "b:2"}); err != nil {
		t.Fatal(err)
	}
	again := func(id, live, dumps string, recorded bool) {
		t.Helper()
		att, err := s.Shred(ctx, id, "once more")
		if err != nil {
			t.Fatal(err)
		}
		day := func(at *time.Time) string {
			if at == nil {
				return ""
			}
			return at.UTC().Format(time.DateOnly)
		}
		if day(att.LiveStoreGoneAt) != live || day(att.DumpsGoneAt) != dumps || att.DumpsRecorded != recorded {
			t.Errorf("%s: gone from the live store %q, from the dumps %q, recorded %v; want %q, %q, %v",
				id, day(att.LiveStoreGoneAt), day(att.DumpsGoneAt), att.DumpsRecorded, live, dumps, recorded)
		}
	}
	dated := func(number int, day string) { // as the trigger does it, on that day
		t.Helper()
		do(t, pool, `ALTER TABLE vault_dump DISABLE TRIGGER USER`)
		do(t, pool, fmt.Sprintf(`UPDATE vault_dump SET older_gone_at = '%sZ' WHERE number = %d`, day, number))
		do(t, pool, `ALTER TABLE vault_dump ENABLE TRIGGER USER`)
	}
	again("a:1", "", "", false) // the first time: it destroys the key
	again("a:1", "", "", false)
	do(t, pool, `UPDATE erasure_event SET erased_at = '2026-01-01Z'`)
	do(t, pool, `UPDATE erasure_event SET live_store_gone_at = '2026-01-02Z' WHERE id = 1`)
	again("a:1", "2026-01-02", "", false)
	do(t, pool, placeOne)
	do(t, pool, `INSERT INTO vault_dump (number, begun_at, erasures, purges) VALUES (4, now(), '{}', '{}'), (5, now(), '{1,2,3}', '{}'), (6, now(), '{}', '{}')`)
	again("a:1", "2026-01-02", "", true)
	dated(4, "2026-01-20") // its dumps are older than the key's erasure
	again("a:1", "2026-01-02", "", true)
	dated(6, "2026-02-03") // the fifth failed
	again("a:1", "2026-01-02", "2026-02-03", true)
	// The clock was ahead at the erasure: no date is before it, and the first one after it counts.
	do(t, pool, `UPDATE erasure_event SET erased_at = '2026-02-10Z' WHERE id = 1`)
	again("a:1", "2026-02-10", "", true)
	do(t, pool, `INSERT INTO vault_dump VALUES (7, now(), '{}', '{}')`)
	dated(7, "2026-02-11")
	again("a:1", "2026-02-10", "2026-02-11", true)
	do(t, pool, `UPDATE erasure_event SET erased_at = '2026-01-01Z' WHERE id = 1`)
	// Two rows with the same erasure, however they came to be there: the first is the one.
	do(t, pool, `ALTER TABLE vault_dump DISABLE TRIGGER USER`)
	do(t, pool, `INSERT INTO vault_dump VALUES (8, now(), '{1}', '{}')`)
	again("a:1", "2026-01-02", "2026-02-03", true)
	do(t, pool, `DELETE FROM vault_dump WHERE number = 8`)
	do(t, pool, `ALTER TABLE vault_dump ENABLE TRIGGER USER`)
	// Another person, and one who was erased after the last dump.
	again("b:2", "", "", true)
	do(t, pool, `UPDATE erasure_event SET erased_at = '2026-01-01Z', live_store_gone_at = '2026-01-02Z' WHERE live_store_gone_at IS NULL`)
	again("b:2", "2026-01-02", "", true)

	// A person whose keys went in two erasures: it is gone when both have a date. Also when the
	// second key had no key_id, or when a release wrote it that did not say whether there was one.
	do(t, pool, `ALTER TABLE subject DISABLE TRIGGER subject_no_resurrection_trg`)
	again("a:1", "2026-01-02", "2026-02-03", true)
	do(t, pool, `UPDATE subject SET shredded_at = NULL WHERE subject_id = 'a:1'`)
	if _, err := s.Keys(ctx, "d", []string{"a:1"}); err != nil {
		t.Fatal(err)
	}
	do(t, pool, `UPDATE subject SET key_id = NULL WHERE subject_id = 'a:1'`)
	again("a:1", "", "", true)
	var named, destroyed bool
	if err := pool.QueryRow(ctx, `SELECT keys_destroyed <> '{}', key_destroyed FROM erasure_event ORDER BY id DESC LIMIT 1`).Scan(&named, &destroyed); err != nil || named || !destroyed {
		t.Errorf("a key without a key_id: named %v, recorded as destroyed %v, %v", named, destroyed, err)
	}
	again("a:1", "", "", true)
	do(t, pool, `UPDATE erasure_event SET key_destroyed = NULL WHERE key_destroyed AND keys_destroyed = '{}'`)
	again("a:1", "", "", true)

	// The person comes back with a dump from before the erasure, which has the record up to then,
	// and is erased again. That key is in the live store and in that dump, whatever was said before.
	do(t, pool, `UPDATE subject SET shredded_at = NULL WHERE subject_id = 'a:1'`)
	do(t, pool, `DELETE FROM erasure_event WHERE canonical_id = 'a:1'`)
	if _, err := s.Keys(ctx, "d", []string{"a:1"}); err != nil {
		t.Fatal(err)
	}
	again("a:1", "", "", true)
	again("a:1", "", "", true)
}

// A date needs the answer of every place that may keep a dump, or somebody's word that nothing is left
// there. The words are written once, each date has the ones that there were, and the answer to an
// erasure names them, and without a date whom it waits for.
func TestADateNeedsEveryPlaceOrAWord(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"a:1", "b:2"}); err != nil {
		t.Fatal(err)
	}
	said := func(target, by string) string {
		return fmt.Sprintf(`INSERT INTO dump_word (target, about, said_by, said_at, said_in) VALUES ('%s', 'kd@there', '%s', '2199-01-01Z', 77)`, target, by)
	}
	date := func(number int, answered string) string {
		return fmt.Sprintf(`UPDATE vault_dump SET older_gone_at = now(), relied_on = '{77}', answered = '{%s}' WHERE number = %d`, answered, number)
	}
	answer := func(id, words, waits string) *Attestation {
		t.Helper()
		att, err := s.Shred(ctx, id, "once more")
		if err != nil {
			t.Fatal(err)
		}
		var all []struct {
			Target, By, About string
			At                time.Time
		}
		if err := json.Unmarshal(att.DumpsWord, &all); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, w := range all {
			got = append(got, w.By)
			if w.Target == "" || w.About != "kd@there" || time.Since(w.At).Abs() > time.Minute {
				t.Errorf("%s: the answer has %+v", id, w)
			}
		}
		if strings.Join(got, " ") != words || strings.Join(att.DumpsWaitFor, " ") != waits {
			t.Errorf("%s: relies on the word of %q and waits for %q, want %q and %q (date %v)", id, got, att.DumpsWaitFor, words, waits, att.DumpsGoneAt)
		}
		return att
	}
	answer("a:1", "", "") // which destroys the key; nobody keeps a dump
	do(t, pool, placeOne)
	do(t, pool, placeOne) // each night
	do(t, pool, `INSERT INTO dump_target (id, about, known_at) VALUES ('`+two+`', 'kd@two', '2199-01-01Z')`)
	do(t, pool, `INSERT INTO vault_dump (number, begun_at, erasures, purges, answered) VALUES (1, now(), '{}', '{}', `+atOne+`), (2, now(), '{1}', '{}', NULL)`)
	answer("a:1", "", one+" "+two)

	// The host that was the standby sees one of them, and knows of the other.
	refused(t, pool, "have not answered: "+two, date(2, one))
	refused(t, pool, "have not answered: "+one+", "+two, `UPDATE vault_dump SET older_gone_at = now() WHERE number = 2`)
	refused(t, pool, "are not in dump_target: "+strings.Repeat("0c", 16)+", NULL", date(2, one+","+two+","+strings.Repeat("0c", 16)+",NULL"))
	do(t, pool, said(two, "ann"))
	refused(t, pool, "somebody had said that nothing is left there: "+two, date(2, one+","+two))
	answer("a:1", "ann", one)
	refused(t, pool, "READ COMMITTED", `BEGIN ISOLATION LEVEL REPEATABLE READ; `+date(2, one))
	do(t, pool, date(2, one))
	answer("a:1", "ann", "")
	refused(t, pool, "only its date is written", `UPDATE vault_dump SET relied_on = '{}', answered = '{}' WHERE number = 2`)

	// All of it is written once, with the database's own time and name.
	var own bool
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) = 1 AND bool_and(said_at < now() AND said_in = (SELECT max(id) FROM vault_database)) FROM dump_word)
		AND (SELECT count(*) = 2 AND bool_and(known_at < now()) FROM dump_target) AND (SELECT count(*) = 1 AND bool_and(database = vault_database_here()) FROM vault_database)
		AND (SELECT relied_on = '{1}' AND answered = `+atOne+` FROM vault_dump WHERE number = 2) AND (SELECT answered IS NULL FROM vault_dump WHERE number = 1)`).Scan(&own); err != nil || !own {
		t.Errorf("times, names and what a date has are not the database's own (%v)", err)
	}
	refused(t, pool, "and not in elsewhere", `INSERT INTO vault_database (database) VALUES ('elsewhere')`)
	for _, q := range []string{`UPDATE dump_word SET said_by = 'eve'`, `DELETE FROM dump_word`, `TRUNCATE dump_word`, `UPDATE dump_target SET about = 'x'`, `DELETE FROM dump_target`,
		`TRUNCATE dump_target`, `UPDATE vault_database SET began_at = now()`, `DELETE FROM vault_database`, `TRUNCATE vault_database`} {
		refused(t, pool, "is not changed or deleted", q)
	}
	refused(t, pool, "dump_word_target_check", said("a disk", "ann"))
	refused(t, pool, "dump_word_said_by_check", said(two, " "))
	refused(t, pool, "dump_target_id_check", `INSERT INTO dump_target (id, about) VALUES ('unknown', '')`)

	// A word that came after a date is not in it, and no clock leaves one out: the person's key was
	// made while it was ahead.
	do(t, pool, said(two, "bob"))
	answer("b:2", "ann bob", one)
	do(t, pool, `UPDATE subject SET created_at = now() + interval '40 days'`)
	do(t, pool, `INSERT INTO vault_dump (number, begun_at, erasures, purges) SELECT 3, now(), array_agg(id), '{}' FROM erasure_event WHERE subject_id = 'b:2'`)
	do(t, pool, date(3, one))
	answer("b:2", "ann bob", "")
	answer("a:1", "ann", "")
	do(t, pool, `INSERT INTO clean_word (name, about, system_id, said_by, os_user) VALUES ('server:x', '', '1', 'cid', 'cid')`)
	if att := answer("b:2", "ann bob", ""); !strings.Contains(string(att.OperatorsWord), `"cid"`) || att.DumpsWordUnknown {
		t.Errorf("the live store's word is %s, dumps unknown %v", att.OperatorsWord, att.DumpsWordUnknown)
	}

	// A vault that went back does not know of a place that came later. The word for that counts until it
	// goes back again. First into a new database, before -migrate and after it.
	do(t, pool, `INSERT INTO vault_dump VALUES (4, now(), '{}', '{}')`)
	do(t, pool, `ALTER TABLE vault_database DISABLE TRIGGER USER`)
	do(t, pool, `UPDATE vault_database SET database = 'the one before'`)
	do(t, pool, `ALTER TABLE vault_database ENABLE TRIGGER USER`)
	refused(t, pool, "have not answered: unknown", date(4, one))
	if err := Migrate(ctx, pool, quietly); err != nil {
		t.Fatal(err)
	}
	refused(t, pool, "have not answered: unknown", date(4, one))
	answer("b:2", "ann bob", "")
	do(t, pool, said("unknown", "dan"))
	may := func(waits string) {
		t.Helper()
		var got string
		if err := pool.QueryRow(ctx, `SELECT array_to_string(ARRAY(SELECT dump_targets()), ' ')`).Scan(&got); err != nil || got != waits {
			t.Errorf("a date waits for %q, want %q (%v)", got, waits, err)
		}
	}
	may(one)
	// Then in place, which the nightly run notices and writes down.
	broke := `INSERT INTO vault_database (database, began_at) VALUES (vault_database_here() || ' without dump 9 of 2026-01-01', '2199-01-01Z') ON CONFLICT DO NOTHING`
	do(t, pool, broke)
	may(one + " unknown")
	refused(t, pool, "have not answered: unknown", date(4, one))
	do(t, pool, said("unknown", "eli"))
	do(t, pool, broke) // the next night
	may(one)
	// Somebody says it in a restored database before -migrate: that is not asked again after it.
	do(t, pool, `ALTER TABLE vault_database DISABLE TRIGGER USER`)
	do(t, pool, `UPDATE vault_database SET database = 'before ' || id`)
	do(t, pool, `ALTER TABLE vault_database ENABLE TRIGGER USER`)
	may(one + " unknown")
	do(t, pool, said("unknown", "gus"))
	if err := Migrate(ctx, pool, quietly); err != nil {
		t.Fatal(err)
	}
	may(one)
	do(t, pool, date(4, one))
	do(t, pool, said(one, "fay"))
	refused(t, pool, "has nowhere to go", `INSERT INTO vault_dump VALUES (5, now(), '{}', '{}')`)

	// A date from before the words were recorded does not say that there was none.
	do(t, pool, `ALTER TABLE vault_dump DISABLE TRIGGER USER`)
	do(t, pool, `UPDATE vault_dump SET relied_on = NULL WHERE number = 3`)
	do(t, pool, `UPDATE vault_dump SET older_gone_at = NULL WHERE number = 4`)
	if att := answer("b:2", "", ""); !att.DumpsWordUnknown {
		t.Error("a date from before the words reads as if nobody's was needed")
	}
}
