package pgstore

import (
	"context"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

type noted struct {
	KEK     string  `db:"kek"`
	Version int     `db:"kek_version"`
	Marks   []int64 `db:"marks"`
	Erasure *int64  `db:"erasure_id"`
}

func notesOf(t *testing.T, s *Store) []noted {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), `SELECT kek, kek_version, marks, erasure_id FROM erased_note ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByName[noted])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func wrappedOf(t *testing.T, s *Store, table, subject string) (ct []byte) {
	t.Helper()
	if err := s.pool.QueryRow(context.Background(), `SELECT dek_ct FROM `+table+` WHERE subject_id = $1`, subject).Scan(&ct); err != nil {
		t.Fatal(err)
	}
	return ct
}

// Whatever drops a wrapped key notes it, in the same transaction: an erasure that of each of
// the person's identifiers, and a purge that of the copy.
func TestWhatDropsAWrappedKeyNotesIt(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	s.classes = Classes{"aml": 1825}
	if _, err := s.KeysWithRetention(ctx, "d", "aml", []string{"a:1", "b:2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Link(ctx, "a:1", "b:2", "MDM", "M-1"); err != nil {
		t.Fatal(err)
	}
	want := [][]int64{remains.Marks(wrappedOf(t, s, "subject", "a:1")), remains.Marks(wrappedOf(t, s, "subject", "b:2"))}
	copied := remains.Marks(wrappedOf(t, s, "retained_copy", "a:1"))
	if _, err := s.Shred(ctx, "a:1", "ticket-1"); err != nil {
		t.Fatal(err)
	}
	got := notesOf(t, s)
	if len(got) != 2 {
		t.Fatalf("%d notes of a person with two keys", len(got))
	}
	var event int64
	if err := pool.QueryRow(ctx, `SELECT id FROM erasure_event WHERE noted`).Scan(&event); err != nil {
		t.Fatal(err)
	}
	for _, n := range got {
		if n.KEK != KindOperational || n.Version != 1 || n.Erasure == nil || *n.Erasure != event ||
			!slices.ContainsFunc(want, func(w []int64) bool { return slices.Equal(w, n.Marks) }) {
			t.Errorf("the note is %+v", n)
		}
	}
	if _, err := s.Purge(ctx, "a:1", "court order", true); err != nil {
		t.Fatal(err)
	}
	got = notesOf(t, s)
	if len(got) != 3 || got[2].KEK != KindRestricted || got[2].Erasure != nil || !slices.Equal(got[2].Marks, copied) {
		t.Errorf("after the purge the notes are %+v", got)
	}
	if r, err := s.Remains(ctx); err != nil || r.Waiting != 1 || r.Oldest.IsZero() || !r.LastRun.IsZero() {
		t.Errorf("%+v, %v", r, err)
	}
}

// Another load of a person who is held leaves the copy as it is. When it is not of the key
// that the person has now, or under an older KEK, it is made anew and the old one noted.
func TestARetainedCopyIsMadeAnewOnlyWhenItHasTo(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	s.classes = Classes{"aml": 1825, "long": 3650}
	load := func(class string) {
		t.Helper()
		if _, err := s.KeysWithRetention(ctx, "d", class, []string{"a:1"}); err != nil {
			t.Fatal(err)
		}
	}
	load("aml")
	first := wrappedOf(t, s, "retained_copy", "a:1")
	load("aml")
	load("long")
	if !slices.Equal(first, wrappedOf(t, s, "retained_copy", "a:1")) || len(notesOf(t, s)) != 0 {
		t.Error("a load made the copy anew")
	}
	var class string
	if err := pool.QueryRow(ctx, `SELECT class FROM retained_copy WHERE subject_id = 'a:1'`).Scan(&class); err != nil || class != "long" {
		t.Errorf("the copy is held as %q, %v; the longer obligation governs", class, err)
	}

	// Another key, as after a link: the copy is of what was the person's before.
	if _, err := s.Keys(ctx, "d", []string{"b:2"}); err != nil {
		t.Fatal(err)
	}
	other, err := s.op.Unwrap("b:2", 1, wrappedOf(t, s, "subject", "b:2"))
	if err != nil {
		t.Fatal(err)
	}
	ct, _, err := s.restricted.Wrap("a:1", other)
	if err != nil {
		t.Fatal(err)
	}
	do(t, pool, `UPDATE retained_copy SET dek_ct = '\x`+hexOf(ct)+`' WHERE subject_id = 'a:1'`)
	load("aml")
	if n := notesOf(t, s); len(n) != 1 || n[0].KEK != KindRestricted || !slices.Equal(n[0].Marks, remains.Marks(ct)) {
		t.Errorf("a copy of another key was replaced, and the notes are %+v", n)
	}
	inv, err := s.Investigate(ctx, "a:1", "FIU", "case-1")
	if err != nil {
		t.Fatal(err)
	}
	if now, err := s.op.Unwrap("a:1", 1, wrappedOf(t, s, "subject", "a:1")); err != nil || !slices.Equal(now, inv.DEK) {
		t.Errorf("the copy does not have the key that the person has now, %v", err)
	}

	growRestricted(t, s, 2)
	load("aml")
	if n := notesOf(t, s); len(n) != 2 || n[1].Version != 1 {
		t.Errorf("a copy under an older KEK was replaced, and the notes are %+v", n)
	}
	if err := s.RecordKEKs(ctx); err != nil {
		t.Fatal(err)
	}
	var held string
	if err := pool.QueryRow(ctx, `SELECT string_agg(kind || version, ' ' ORDER BY kind, version) FROM vault_kek`).Scan(&held); err != nil || held != "operational1 restricted1 restricted2" {
		t.Errorf("held: %q, %v", held, err)
	}
}

func hexOf(b []byte) (out string) {
	const digits = "0123456789abcdef"
	for _, c := range b {
		out += string(digits[c>>4]) + string(digits[c&15])
	}
	return out
}
