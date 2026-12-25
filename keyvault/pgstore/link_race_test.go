package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- test only: seeded shuffles of test identifiers, no key material
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// after runs do once, on the first query containing match, once its rows have
// been read and before the caller's next statement: a forced interleaving,
// not a timed one.
type after struct {
	match string
	do    func()
	fired atomic.Bool
}

type matched struct{}

func (a *after) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, matched{}, strings.Contains(d.SQL, a.match))
}

func (a *after) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if hit, _ := ctx.Value(matched{}).(bool); hit && a.fired.CompareAndSwap(false, true) {
		a.do()
	}
}

// interleaved is s with do run after its first query containing match.
func interleaved(t *testing.T, s *Store, match string, do func()) *Store {
	t.Helper()
	a := &after{match: match, do: do}
	cfg := s.pool.Config()
	cfg.ConnConfig.Tracer = a
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if !a.fired.Load() {
			t.Errorf("the interleaving never happened: no query contains %q", match)
		}
	})
	i, err := New(Options{Pool: pool, Operational: s.op, Restricted: s.restricted, Classes: s.classes,
		SkipRepGate: true, SkipRepReason: "single-node test database"})
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func mustLink(t *testing.T, s *Store, subject, master string) {
	t.Helper()
	if _, err := s.Link(context.Background(), subject, master, "MDM", "M-1"); err != nil {
		t.Fatalf("linking %s to %s: %v", subject, master, err)
	}
}

func mustKeys(t *testing.T, s *Store, dataset string, subjects ...string) {
	t.Helper()
	if _, err := s.Keys(context.Background(), dataset, subjects); err != nil {
		t.Fatal(err)
	}
}

func liveKeys(t *testing.T, s *Store) string {
	t.Helper()
	var out string
	if err := s.pool.QueryRow(context.Background(), `SELECT coalesce(string_agg(
		subject_id || '->' || canonical_id, ' ' ORDER BY subject_id), '')
		FROM subject WHERE dek_ct IS NOT NULL`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// identityFile reads one of the statements an operator runs.
func identityFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "identity", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// broken runs check.sql: "identifier: problem[, erased in part]" per row.
func broken(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), identityFile(t, "check.sql"))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, problem, canonical string
		var key, erased bool
		if err := rows.Scan(&id, &problem, &canonical, &key, &erased); err != nil {
			t.Fatal(err)
		}
		line := id + ": " + problem
		if erased {
			line += ", erased in part"
		}
		out = append(out, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// mustErase erases subject and requires that nothing of the vault's one
// person survives, whichever identifier the request names, and that the
// attestation covers all of them.
func mustErase(t *testing.T, s *Store, subject string, everyone ...string) {
	t.Helper()
	att, err := s.Shred(context.Background(), subject, "DSR-1")
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(slices.Values(att.Identities))
	if !slices.Equal(got, everyone) {
		t.Errorf("the attestation covers %v, want %v", got, everyone)
	}
	if left := liveKeys(t, s); left != "" {
		t.Errorf("keys survive the attested erasure: %s", left)
	}
	if b := broken(t, s); len(b) > 0 {
		t.Errorf("the vault is left inconsistent: %v", b)
	}
}

// A load that read a subject's identity before a link moved it must not write
// that identity back: the erasure of the person would miss the subject.
func TestALoadDoesNotUndoAConcurrentLink(t *testing.T) {
	for by, erase := range map[string]string{"by master": "MC:2", "by subject": "a:1"} {
		t.Run(by, func(t *testing.T) {
			s, _ := testStore(t)
			mustKeys(t, s, "d", "a:1")
			mustLink(t, s, "a:1", "MC:1")
			mustKeys(t, s, "d", "a:1") // MC:1 holds a key too

			load := interleaved(t, s, "SELECT subject_id, canonical_id, key_id", func() {
				mustLink(t, s, "MC:1", "MC:2")
			})
			mustKeys(t, load, "another dataset", "a:1")

			if b := broken(t, s); len(b) > 0 {
				t.Errorf("the load undid the link: %v", b)
			}
			mustErase(t, s, erase, "MC:1", "MC:2", "a:1")
		})
	}
}

// The same hole without a race: a master that was linked onwards is not its
// own canonical, and pointing a subject at it left the subject outside.
func TestLinkToAMasterThatWasLinkedOnwards(t *testing.T) {
	s, _ := testStore(t)
	mustKeys(t, s, "d", "a:1")
	mustLink(t, s, "MC:1", "MC:2")
	mustLink(t, s, "a:1", "MC:1")
	mustErase(t, s, "MC:2", "MC:1", "MC:2", "a:1")
}

// beforeLocks is Link's first query, before it locks anything.
const beforeLocks = "shredded_at IS NOT NULL FROM subject WHERE subject_id = ANY"

func TestTwoLinksAtOnceMakeOnePerson(t *testing.T) {
	for _, tc := range []struct {
		name        string
		other, onto string
		erase       string
		everyone    []string
	}{
		{"the master moves", "MC:1", "MC:2", "MC:2", []string{"MC:1", "MC:2", "a:1"}},
		{"the subject gets another master", "a:1", "MC:2", "MC:1", []string{"MC:1", "MC:2", "a:1"}},
		{"the other way round", "MC:1", "a:1", "a:1", []string{"MC:1", "a:1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := testStore(t)
			mustKeys(t, s, "d", tc.everyone...)
			link := interleaved(t, s, beforeLocks, func() { mustLink(t, s, tc.other, tc.onto) })
			mustLink(t, link, "a:1", "MC:1")
			mustErase(t, s, tc.erase, tc.everyone...)
		})
	}
}

// An erasure that lands while a link is under way is seen by it: a live
// subject must not join an erased person, whose attestation is already out.
func TestALinkSeesAnErasureThatOvertookIt(t *testing.T) {
	s, _ := testStore(t)
	mustKeys(t, s, "d", "MC:1", "a:1")
	link := interleaved(t, s, beforeLocks, func() {
		if _, err := s.Shred(context.Background(), "MC:1", "DSR-1"); err != nil {
			t.Error(err)
		}
	})
	if _, err := link.Link(context.Background(), "a:1", "MC:1", "MDM", "M-1"); !errors.Is(err, ErrLinkRefused) {
		t.Errorf("err = %v, want ErrLinkRefused", err)
	}
	if b := broken(t, s); len(b) > 0 {
		t.Errorf("the vault is left inconsistent: %v", b)
	}
}

// An erasure waiting for a link to finish covers the group as the link left
// it. The link holds its commit until the database shows the erasure waiting.
func TestAnErasureWaitsForALinkAndCoversIt(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	mustKeys(t, s, "d", "MC:1", "MC:2", "a:1")
	mustLink(t, s, "a:1", "MC:1")

	type result struct {
		att *Attestation
		err error
	}
	done := make(chan result, 1)
	link := interleaved(t, s, "INSERT INTO identity_link", func() {
		go func() {
			att, err := s.Shred(ctx, "a:1", "DSR-1")
			done <- result{att, err}
		}()
		waitForDR(t, "the erasure to wait for the link", func() bool {
			var n int
			err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock'
				  AND query LIKE '%ORDER BY subject_id FOR UPDATE'`).Scan(&n)
			return err == nil && n == 1
		})
	})
	mustLink(t, link, "MC:1", "MC:2")
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if len(r.att.Identities) != 3 {
		t.Errorf("the attestation covers %v, want all three", r.att.Identities)
	}
	if left := liveKeys(t, s); left != "" {
		t.Errorf("keys survive the attested erasure: %s", left)
	}
}

// What earlier releases could leave behind, written directly. check.sql finds
// each, an erasure covers the person even before the repair, and repair.sql
// makes the vault sound and names who must be erased again.
func TestBrokenIdentitiesAreFoundErasedAndRepaired(t *testing.T) {
	for _, tc := range []struct {
		name, damage string
		found        []string
		again        []string
		everyone     []string // what an erasure covers without the repair; nil to skip
	}{
		{"sound", ``, nil, nil, []string{"MC:1", "MC:2", "a:1"}},
		{"a load undid a link", `UPDATE subject SET canonical_id = 'MC:1' WHERE subject_id = 'a:1'`,
			[]string{"a:1: not linked to its master", "a:1: points past its canonical"}, nil,
			[]string{"MC:1", "MC:2", "a:1"}},
		{"and the person was then erased", `
			UPDATE subject SET canonical_id = 'MC:1' WHERE subject_id = 'a:1';
			UPDATE subject SET dek_ct = NULL, shredded_at = now() WHERE canonical_id = 'MC:2'`,
			[]string{"a:1: key left by an erasure, erased in part",
				"a:1: not linked to its master, erased in part",
				"a:1: points past its canonical, erased in part"},
			[]string{"a:1"}, []string{"MC:1", "MC:2", "a:1"}},
		{"an erased identifier was linked to a live one", `
			UPDATE subject SET dek_ct = NULL, shredded_at = now() WHERE subject_id = 'a:1'`,
			[]string{"MC:1: key left by an erasure, erased in part", "MC:2: key left by an erasure, erased in part"},
			[]string{"MC:1", "MC:2"}, []string{"MC:1", "MC:2", "a:1"}},
		{"two opposite links", `
			UPDATE subject SET canonical_id = 'MC:1' WHERE subject_id = 'a:1';
			UPDATE subject SET canonical_id = 'a:1' WHERE subject_id = 'MC:1';
			UPDATE subject SET canonical_id = 'MC:1' WHERE subject_id = 'MC:2'`,
			[]string{"MC:1: not linked to its master", "MC:1: points past its canonical",
				"MC:2: points past its canonical", "a:1: not linked to its master",
				"a:1: points past its canonical"}, nil,
			[]string{"MC:1", "MC:2", "a:1"}},
		{"a link was overwritten", `UPDATE subject SET canonical_id = 'MC:1' WHERE subject_id = 'MC:1'`,
			[]string{"MC:1: not linked to its master", "a:1: not linked to its master"}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setup := func(t *testing.T) (*Store, *pgxpool.Pool) {
				s, pool := testStore(t)
				mustKeys(t, s, "d", "MC:1", "MC:2", "a:1", "bystander:1", "bystander:2")
				mustLink(t, s, "bystander:1", "bystander:2")
				mustLink(t, s, "a:1", "MC:1")
				mustLink(t, s, "MC:1", "MC:2")
				if _, err := pool.Exec(context.Background(), tc.damage); err != nil {
					t.Fatal(err)
				}
				return s, pool
			}
			t.Run("repair", func(t *testing.T) {
				s, pool := setup(t)
				if got := broken(t, s); !slices.Equal(got, tc.found) {
					t.Errorf("check found\n%q, want\n%q", got, tc.found)
				}
				again := repair(t, pool)
				if !slices.Equal(again, tc.again) {
					t.Errorf("repair asks to erase %q again, want %q", again, tc.again)
				}
				if got := broken(t, s); slices.ContainsFunc(got, func(l string) bool {
					return !strings.Contains(l, "key left by an erasure")
				}) || len(got) != len(tc.again) {
					t.Errorf("after the repair the check still finds %q", got)
				}
				att, err := s.Shred(context.Background(), "a:1", "DSR-2")
				if err != nil {
					t.Fatal(err)
				}
				if len(att.Identities) != 3 {
					t.Errorf("the erasure covers %v, want all three", att.Identities)
				}
				if got := broken(t, s); len(got) > 0 {
					t.Errorf("after the erasure the check still finds %q", got)
				}
				if left := liveKeys(t, s); left != "bystander:1->bystander:2 bystander:2->bystander:2" {
					t.Errorf("live keys: %s, want the bystanders' alone", left)
				}
			})
			if tc.everyone == nil {
				return
			}
			t.Run("erase without the repair", func(t *testing.T) {
				s, _ := setup(t)
				att, err := s.Shred(context.Background(), "a:1", "DSR-2")
				if err != nil {
					t.Fatal(err)
				}
				if got := slices.Sorted(slices.Values(att.Identities)); !slices.Equal(got, tc.everyone) {
					t.Errorf("the erasure covers %v, want %v", got, tc.everyone)
				}
			})
		})
	}
}

// repair runs repair.sql as psql would and returns what it asks to erase again.
func repair(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	conn, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	results, err := conn.Conn().PgConn().Exec(context.Background(), identityFile(t, "repair.sql")).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var again []string
	for _, r := range results {
		if len(r.FieldDescriptions) == 1 && r.FieldDescriptions[0].Name == "erase_again" {
			for _, row := range r.Rows {
				again = append(again, string(row[0]))
			}
		}
	}
	return again
}

// Mints, links, erasures, rotations and reveals over the same few people, in
// every order: none deadlocks, and the vault is sound at the end.
func TestIdentityWritesDoNotDeadlock(t *testing.T) {
	s := oneConnStore(t, 16, true)
	grow(t, s, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	names := make([]string, 12)
	for i := range names {
		names[i] = fmt.Sprintf("s:%02d", i)
	}
	pick := func(r *rand.Rand, n int) []string {
		var out []string
		for _, i := range r.Perm(len(names))[:n] {
			out = append(out, names[i])
		}
		return out
	}
	allowed := func(err error) bool {
		var gone *ErrShredded
		var pg *pgconn.PgError
		return err == nil || errors.As(err, &gone) || errors.Is(err, ErrLinkRefused) ||
			strings.Contains(err.Error(), "unknown subject") ||
			// A mint that lost to an erasure is stopped by the trigger.
			errors.As(err, &pg) && pg.Code == "23001"
	}
	for round := range 15 {
		for i := range names {
			names[i] = fmt.Sprintf("r%d:%02d", round, i)
		}
		var wg sync.WaitGroup
		run := func(op string, times int, f func(r *rand.Rand, i int) error) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := rand.New(rand.NewPCG(uint64(round), uint64(len(op)))) // #nosec G404 -- shuffles test inputs
				for i := range times {
					if err := f(r, i); !allowed(err) {
						t.Errorf("%s: %v", op, err)
					}
				}
			}()
		}
		for _, op := range []string{"mint", "mint 2", "mint three"} {
			run(op, 12, func(r *rand.Rand, i int) error {
				_, err := s.Keys(ctx, fmt.Sprintf("%s %d", op, i), pick(r, 6))
				return err
			})
		}
		for _, op := range []string{"link", "link 2", "link three"} {
			run(op, 8, func(r *rand.Rand, _ int) error {
				p := pick(r, 2)
				_, err := s.Link(ctx, p[0], p[1], "MDM", "M-1")
				return err
			})
		}
		run("reveal", 12, func(r *rand.Rand, _ int) error {
			tx, err := s.pool.Begin(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()
			_, _, err = s.lookupSubjects(ctx, tx, true, pick(r, 6))
			return err
		})
		run("rotate", 4, func(*rand.Rand, int) error {
			_, _, _, err := s.rotateBatch(ctx, 1, 5, "")
			return err
		})
		run("erase", 2, func(r *rand.Rand, _ int) error {
			time.Sleep(time.Duration(r.IntN(20)) * time.Millisecond)
			_, err := s.Shred(ctx, pick(r, 1)[0], "DSR")
			return err
		})
		wg.Wait()
	}
	if b := broken(t, s); len(b) > 0 {
		t.Errorf("the vault is left inconsistent: %q", b)
	}
}

// A read that finds its subject linked looks at the whole person next. A link
// or an erasure landing in between is seen whole or not at all: the value
// opens, or the person is erased, and never "unknown" or "does not open".
func TestAReadSeesAWholePerson(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		do   func(*testing.T, *Store)
		gone bool
	}{
		"a link moves the person": {func(t *testing.T, s *Store) { mustLink(t, s, "MC:1", "MC:2") }, false},
		"the person is erased": {func(t *testing.T, s *Store) {
			if _, err := s.Shred(ctx, "MC:1", "DSR-1"); err != nil {
				t.Error(err)
			}
		}, true},
	} {
		// After the subject's own row is read, and again half way through
		// reading the rest, where only the snapshot protects it.
		for _, at := range []struct{ when, match string }{
			{"before the person is read", "SELECT subject_id, canonical_id, key_id"},
			{"while the person is read", "UNION ALL"},
		} {
			t.Run(name+" "+at.when, func(t *testing.T) {
				s, _ := testStore(t)
				mustKeys(t, s, "d", "a:1")
				mustLink(t, s, "a:1", "MC:1")
				keys, err := s.Keys(ctx, "d", []string{"a:1"})
				if err != nil {
					t.Fatal(err)
				}
				read := interleaved(t, s, at.match, func() { tc.do(t, s) })
				got, err := read.Resolve(ctx, []string{"a:1"}, []string{keys[0].KeyID})
				var gone *ErrShredded
				switch {
				case err == nil && bytes.Equal(got[0].DEK, keys[0].DEK):
					if tc.gone && at.when == "before the person is read" {
						t.Error("the key came back after the erasure")
					}
				case tc.gone && errors.As(err, &gone):
				default:
					t.Errorf("err = %v, want the key%s", err, map[bool]string{true: " or an erasure"}[tc.gone])
				}
			})
		}
	}
}
