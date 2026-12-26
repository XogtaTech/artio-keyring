package pgstore

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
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
	do(t, pool, `INSERT INTO vault_dump (number, begun_at, erasures, purges) VALUES (7, now(), '{1,2}', '{1}')`)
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
	do(t, pool, `UPDATE vault_dump SET older_gone_at = now() WHERE number <= 7 AND older_gone_at IS NULL`)
	refused(t, pool, "and that once", `UPDATE vault_dump SET older_gone_at = now() + interval '1 day'`)
	refused(t, pool, "and that once", `UPDATE vault_dump SET older_gone_at = NULL`)
	do(t, pool, `INSERT INTO vault_dump (number, begun_at, erasures, purges) VALUES (9, now() - interval '1 year', '{3}', '{}')`) // a clock can jump
	if err := Migrate(ctx, pool, quietly); err != nil {                                                                           // and over an upgrade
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
	again("a:1", "", "", false) // the first time: it destroys the key
	again("a:1", "", "", false)
	do(t, pool, `UPDATE erasure_event SET live_store_gone_at = '2026-01-02Z' WHERE id = 1`)
	again("a:1", "2026-01-02", "", false)
	do(t, pool, `INSERT INTO vault_dump (number, begun_at, erasures, purges) VALUES (4, now(), '{}', '{}'), (5, now(), '{1,2,3}', '{}'), (6, now(), '{}', '{}')`)
	again("a:1", "2026-01-02", "", true)
	do(t, pool, `UPDATE vault_dump SET older_gone_at = '2026-01-20Z' WHERE number = 4`) // its dumps are older than the key's erasure
	again("a:1", "2026-01-02", "", true)
	do(t, pool, `UPDATE vault_dump SET older_gone_at = '2026-02-03Z' WHERE number = 6`) // the fifth failed
	again("a:1", "2026-01-02", "2026-02-03", true)
	// Another person, and one who was erased after the last dump.
	again("b:2", "", "", true)
	do(t, pool, `UPDATE erasure_event SET live_store_gone_at = '2026-01-02Z' WHERE live_store_gone_at IS NULL`)
	again("b:2", "2026-01-02", "", true)

	// A person whose keys went in two erasures: it is gone when both have a date.
	do(t, pool, `INSERT INTO erasure_event (subject_id, canonical_id, reason, identities, datasets, keys_destroyed) VALUES ('a:1', 'a:1', 'DSR', '{a:1}', '{}', '{dek-2}')`)
	again("a:1", "", "", true)

	// The person comes back with a dump from before the erasure, which has the record up to then,
	// and is erased again. That key is in the live store and in that dump, whatever was said before.
	do(t, pool, `ALTER TABLE subject DISABLE TRIGGER subject_no_resurrection_trg`)
	do(t, pool, `UPDATE subject SET shredded_at = NULL WHERE subject_id = 'a:1'`)
	do(t, pool, `DELETE FROM erasure_event WHERE canonical_id = 'a:1'`)
	if _, err := s.Keys(ctx, "d", []string{"a:1"}); err != nil {
		t.Fatal(err)
	}
	again("a:1", "", "", true)
	again("a:1", "", "", true)
}
