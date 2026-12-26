package pgstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

// heldAndErased are three people under a hold, of whom one is erased since: only the
// retained copy has that one's key.
func heldAndErased(t *testing.T, s *Store) []string {
	t.Helper()
	ctx := context.Background()
	who := []string{"customer:held-1", "customer:held-2", "customer:erased"}
	s.classes = Classes{"aml": 1825}
	if _, err := s.KeysWithRetention(ctx, "d", "aml", who); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "d", []string{"customer:free"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "customer:erased", "ticket-1"); err != nil {
		t.Fatal(err)
	}
	return who
}

func TestTheRowsUnderARestrictedKEKAreTheRetainedCopies(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	heldAndErased(t, s)
	under := func(kind string, version int) bool {
		t.Helper()
		in, err := RowsUnderKEK(ctx, pool, kind, version)
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	grow(t, s, 2)
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 100, 0, nil); err != nil {
		t.Fatal(err)
	}
	if under("operational", 1) {
		t.Error("operational v1: rows, after a rotation")
	}
	if !under("restricted", 1) {
		t.Error("restricted v1: no rows, and every retained copy is under it")
	}
	if _, err := pool.Exec(ctx, `DELETE FROM retained_copy WHERE subject_id <> 'customer:erased'`); err != nil {
		t.Fatal(err)
	}
	if !under("restricted", 1) {
		t.Error("restricted v1: no rows, and the copy of an erased person is under it")
	}
}

func growRestricted(t *testing.T, s *Store, version int) {
	t.Helper()
	keks := []*subjectkey.KEK{randomKEK(t, "restricted", version)}
	for _, v := range s.restricted.Versions() {
		keks = append(keks, s.restricted.KEK(v))
	}
	grown, err := subjectkey.NewSet(keks...)
	if err != nil {
		t.Fatal(err)
	}
	s.restricted = grown
}

// A rotation of the operational KEK leaves every retained copy where it was, and says
// nothing of the restricted one. That one has a rotation of its own, with an approval of its
// own; after it every copy still opens to the key it was made of, an erased person's too.
func TestRetainedCopiesRotateByThemselves(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	who := heldAndErased(t, s)
	// One whose copy is of another name's key: linked before the hold.
	if _, err := s.Link(ctx, "customer:other-name", "customer:held-1", "master", "ticket-2"); err != nil {
		t.Fatal(err)
	}
	who = append(who, "customer:other-name")
	if _, err := s.KeysWithRetention(ctx, "d", "aml", []string{"customer:held-1"}); err != nil {
		t.Fatal(err)
	}
	type copied struct{ dek, keyID, class, expires string }
	read := func() map[string]copied {
		t.Helper()
		out := map[string]copied{}
		for _, id := range who {
			inv, err := s.Investigate(ctx, id, "FIU", "case-1")
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			out[id] = copied{string(inv.DEK), inv.KeyID, inv.Class, inv.ExpiresAt.String()}
		}
		return out
	}
	before := read()

	grow(t, s, 2)
	growRestricted(t, s, 2)
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 100, 0, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.RetirableOf(ctx, KindRestricted); err != nil || len(got) != 0 {
		t.Errorf("after the operational rotation the restricted versions %v can go, %v", got, err)
	}
	if c, err := s.CoverageOf(ctx, KindRestricted); err != nil || c.ByVersion[1] != len(who) {
		t.Errorf("%d copies are under version 1, %v; want %d", c.ByVersion[1], err, len(who))
	}

	// The approval of the one is none of the other.
	if p, err := s.RotateKind(ctx, KindRestricted, 1, "", approved(1, 2), 100, 0, nil); err == nil || p.Rewrapped != 0 {
		t.Errorf("the operational KEK's approval moved %d copies, %v", p.Rewrapped, err)
	}
	auth := approved(1, 2)
	auth.Request.Vault = s.RotationScope(KindRestricted)
	p, err := s.RotateKind(ctx, KindRestricted, 1, "", auth, 2, 0, nil)
	if err != nil || p.Rewrapped != len(who) || p.Remaining != 0 {
		t.Fatalf("moved %d, left %d, %v; want %d", p.Rewrapped, p.Remaining, err, len(who))
	}
	if got, err := s.RetirableOf(ctx, KindRestricted); err != nil || !slices.Equal(got, []int{1}) {
		t.Errorf("the restricted versions %v can go, %v; want 1", got, err)
	}
	// Without the old KEK, as after it was destroyed.
	if s.restricted, err = subjectkey.NewSet(s.restricted.KEK(2)); err != nil {
		t.Fatal(err)
	}
	if after := read(); !maps.Equal(before, after) {
		t.Error("a copy is not what it was: its key, its class, its expiry or whose it is")
	}
	var repository string
	if err := pool.QueryRow(ctx, `SELECT repository FROM rotation_event ORDER BY id DESC LIMIT 1`).Scan(&repository); err != nil ||
		repository != auth.Repository {
		t.Errorf("the record of it says %q, %v", repository, err)
	}
	if _, err := s.RotateKind(ctx, "other", 1, "", auth, 2, 0, nil); err == nil {
		t.Error("a kind that there is not was rotated")
	}
}

// The loss that a rotation of one KEK, taken for both, comes to.
func TestAKEKThatIsNotHereAndRowsUnderIt(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	heldAndErased(t, s)
	look := func() string {
		t.Helper()
		missing, unknown, err := s.MissingKEKs(ctx, time.Minute)
		if err != nil || len(unknown) > 0 {
			t.Fatal(unknown, err)
		}
		return fmt.Sprint(missing)
	}
	if got := look(); got != "[]" {
		t.Errorf("a vault with all its KEKs lacks %s", got)
	}
	var err error
	if s.restricted, err = subjectkey.NewSet(randomKEK(t, "restricted", 2)); err != nil {
		t.Fatal(err)
	}
	if got := look(); got != "[{restricted 1 3}]" {
		t.Errorf("without the restricted version 1 it lacks %s", got)
	}
	if err := s.RefreshCoverage(ctx); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.CachedCoverage(ctx); !slices.Equal(s.UnopenableRestrictedFrom(c), []int{1}) || len(s.RetirableRestrictedFrom(c)) != 0 {
		t.Errorf("the snapshot says %v", c)
	}
	if s.op, err = subjectkey.NewSet(randomKEK(t, "operational", 3)); err != nil {
		t.Fatal(err)
	}
	if got := look(); got != "[{operational 1 3} {restricted 1 3}]" {
		t.Errorf("without either it lacks %s", got)
	}
	s.restricted = nil // a vault on a standby
	if got := look(); got != "[{operational 1 3}]" {
		t.Errorf("without the right to know of copies it lacks %s", got)
	}
	_ = pool
}

// The same of the subjects' keys, which the vault serves by.
func TestADamagedKeyKeepsNoOtherUnderTheOldKEK(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	who := []string{"customer:1", "customer:2", "customer:3", "customer:4"}
	keys, err := s.Keys(ctx, "d", who)
	if err != nil {
		t.Fatal(err)
	}
	for _, damaged := range []string{who[0], who[2]} {
		if _, err := pool.Exec(ctx, `UPDATE subject SET dek_ct = set_byte(dek_ct, 20, get_byte(dek_ct, 20) # 1) WHERE subject_id = $1`, damaged); err != nil {
			t.Fatal(err)
		}
	}
	grow(t, s, 2)
	for run, moves := range []int{2, 0} {
		p, err := s.Rotate(ctx, 1, approved(1, 2), 1, 0, nil)
		if err != nil || p.Rewrapped != moves || p.Remaining != 2 || p.Unopened != 2 || !slices.Equal(p.UnopenedOf, []string{who[0], who[2]}) || p.Last != "" {
			t.Errorf("run %d: %+v, %v", run, p, err)
		}
	}
	if got, err := s.RetirableOf(ctx, KindOperational); err != nil || len(got) != 0 {
		t.Errorf("the operational versions %v can go, %v", got, err)
	}
	startsWithWhatIsLeft(t, s, KindOperational)
	// The ones that moved are the keys they were, read from the rows alone.
	if s.op, err = subjectkey.NewSet(s.op.KEK(2)); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{1, 3} {
		id := who[i]
		var ct []byte
		var version int
		if err := pool.QueryRow(ctx, `SELECT dek_ct, dek_version FROM subject WHERE subject_id = $1`, id).Scan(&ct, &version); err != nil {
			t.Fatal(err)
		}
		dek, err := s.op.Unwrap(id, version, ct)
		if err != nil || keys[i].Subject != id || !slices.Equal(dek, keys[i].DEK) {
			t.Errorf("%s: version %d, %v", id, version, err)
		}
	}
}

// One copy that does not open stays where it is and is counted; it keeps no other one there,
// in whatever batch it stands, and a later run ends as well.
func TestADamagedCopyKeepsNoOtherUnderTheOldKEK(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	who := heldAndErased(t, s)
	slices.Sort(who)
	if _, err := pool.Exec(ctx, `UPDATE retained_copy SET dek_ct = set_byte(dek_ct, 20, get_byte(dek_ct, 20) # 1) WHERE subject_id = $1`, who[0]); err != nil {
		t.Fatal(err)
	}
	growRestricted(t, s, 2)
	auth := approved(1, 2)
	auth.Request.Vault = s.RotationScope(KindRestricted)
	for run, moves := range []int{len(who) - 1, 0} {
		p, err := s.RotateKind(ctx, KindRestricted, 1, "", auth, 1, 0, nil)
		if err != nil || p.Rewrapped != moves || p.Remaining != 1 || p.Unopened != 1 || !slices.Equal(p.UnopenedOf, who[:1]) || p.Last != "" {
			t.Errorf("run %d: %+v, %v", run, p, err)
		}
	}
	if got, err := s.RetirableOf(ctx, KindRestricted); err != nil || len(got) != 0 {
		t.Errorf("the restricted versions %v can go, %v", got, err)
	}
	startsWithWhatIsLeft(t, s, KindRestricted)
	for _, id := range who[1:] {
		if _, err := s.Investigate(ctx, id, "FIU", "case-1"); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// What is under the operational KEK is what the vault serves by, so it does not wait for the
// other question.
func TestTheVaultIsReadyWithoutKnowingOfTheCopies(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	heldAndErased(t, s)
	if _, err := pool.Exec(ctx, `ALTER TABLE retained_copy RENAME TO elsewhere`); err != nil {
		t.Fatal(err)
	}
	c, err := s.CachedCoverage(ctx)
	if err != nil || !c.Has(1) || c.Retained != nil {
		t.Errorf("%+v, %v", c, err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE elsewhere RENAME TO retained_copy`); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshCoverage(ctx); err != nil {
		t.Fatal(err)
	}
	if c, err := s.CachedCoverage(ctx); err != nil || !c.Retained[1] {
		t.Errorf("asked again: %+v, %v", c, err)
	}
}

// More damaged rows than one call looks at, in front of the healthy ones: each call ends, and
// the next goes on behind it.
func TestARotationGetsPastManyDamagedRows(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	s.classes = Classes{"aml": 1825}
	who := subjectsN(7)
	if _, err := s.KeysWithRetention(ctx, "d", "aml", who); err != nil {
		t.Fatal(err)
	}
	slices.Sort(who)
	for _, table := range []string{"subject", "retained_copy"} {
		if _, err := pool.Exec(ctx, `UPDATE `+table+` SET dek_ct = set_byte(dek_ct, 20, get_byte(dek_ct, 20) # 1) WHERE subject_id = ANY($1)`, who[:5]); err != nil {
			t.Fatal(err)
		}
	}
	grow(t, s, 2)
	growRestricted(t, s, 2)
	for _, kind := range []string{KindOperational, KindRestricted} {
		auth := approved(1, 2)
		auth.Request.Vault = s.RotationScope(kind)
		var moved, unopened, calls int
		for after := ""; ; {
			p, err := s.RotateKind(ctx, kind, 1, after, auth, 1, 2, nil)
			if err != nil {
				t.Fatal(kind, err)
			}
			if got := p.Rewrapped + p.Unopened; got > 2 {
				t.Errorf("%s: a call of 2 looked at %d", kind, got)
			}
			moved, unopened, calls = moved+p.Rewrapped, unopened+p.Unopened, calls+1
			if after = p.Last; after == "" || calls > 9 {
				break
			}
		}
		if moved != 2 || unopened != 5 || calls != 4 {
			t.Errorf("%s: moved %d, left %d, in %d calls", kind, moved, unopened, calls)
		}
		// A version that is not here is said to be that.
		if _, err := s.RotateKind(ctx, kind, 7, "", auth, 1, 2, nil); !errors.Is(err, ErrKEKNotHeld) {
			t.Errorf("%s: version 7, which nobody has: %v", kind, err)
		}
	}
}

// startsWithWhatIsLeft: under version 1 there are only the rows now that a rotation left because
// they do not open. That is no reason to refuse a start, and it is said. So it is with a wrong KEK
// in the place of version 1: nothing that is left would open with the right one either, and what
// moved is under version 2. Before the rotation came to its end that is no longer so.
func startsWithWhatIsLeft(t *testing.T, s *Store, kind string) {
	t.Helper()
	ctx := context.Background()
	set := &s.op
	if kind == KindRestricted {
		set = &s.restricted
	}
	was := *set
	defer func() { *set = was }()
	for _, prior := range []*subjectkey.KEK{was.KEK(1), randomKEK(t, kind, 1)} {
		var err error
		if *set, err = subjectkey.NewSet(prior, was.KEK(2)); err != nil {
			t.Fatal(err)
		}
		s.keks.wrong = nil
		checks, err := s.CheckKEKs(ctx)
		if err != nil || !slices.ContainsFunc(checks, func(c KEKCheck) bool {
			return c.Kind == kind && c.Version == 1 && c.LeftBehind && !c.Wrong()
		}) {
			t.Errorf("after the rotation a start has %+v, %v", checks, err)
		}
		s.FinishKEKChecks(ctx, checks, nil, time.Second, time.Second, nil, nil)
		if s.KEKsWrong()[kind] != 1 || len(s.KEKsUnchecked()) != 0 {
			t.Errorf("it is not said that a KEK opens nothing: %v, open %v", s.KEKsWrong(), s.KEKsUnchecked())
		}
		// The way out is the person's erasure, or the purge of the copy: tried in the api's tests.
		// More rows than the rotation left, and one that did not get to the end.
		for _, q := range []string{
			`UPDATE rotation_event SET remaining = remaining - 1`,
			`UPDATE rotation_event SET rewrapped = 20000 WHERE id = (SELECT max(id) FROM rotation_event)`,
			`UPDATE rotation_event SET from_version = 7`,
		} {
			tx, err := s.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `CREATE TABLE kept_events AS SELECT * FROM rotation_event`); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CheckKEKs(ctx); err == nil || !strings.Contains(err.Error(), "opens none") {
				t.Errorf("after %s: %v", q, err)
			}
			if _, err := s.pool.Exec(ctx, `DELETE FROM rotation_event`); err != nil {
				t.Fatal(err)
			}
			if _, err := s.pool.Exec(ctx, `INSERT INTO rotation_event SELECT * FROM kept_events`); err != nil {
				t.Fatal(err)
			}
			if _, err := s.pool.Exec(ctx, `DROP TABLE kept_events`); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A rotation that was cut in the middle, as by a caller that went away between two calls. With the
// right prior KEK a start goes through, a damaged key among the others or not. With a wrong one it
// is refused, although a rotation is on record: most of those under it could be served. And
// nothing excuses the KEK in use.
func TestAStartInTheMiddleOfARotation(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	who := subjectsN(9)
	if _, err := s.Keys(ctx, "d", who); err != nil {
		t.Fatal(err)
	}
	damage := func(where string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE subject SET dek_ct = set_byte(dek_ct, 20, get_byte(dek_ct, 20) # 1) WHERE `+where); err != nil {
			t.Fatal(err)
		}
	}
	damage(`subject_id = (SELECT max(subject_id) FROM subject)`)
	grow(t, s, 2)
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 2, 4, nil); err != nil {
		t.Fatal(err)
	}
	// A call that saw 20,000 rows and has five left.
	if _, err := pool.Exec(ctx, `UPDATE rotation_event SET rewrapped = 20000`); err != nil {
		t.Fatal(err)
	}
	checks, err := s.CheckKEKs(ctx)
	if err != nil || checks[0].Rows != 5 || checks[0].Opened != 4 || checks[0].LeftBehind {
		t.Errorf("with the right KEKs: %+v, %v", checks, err)
	}
	right := s.op
	if s.op, err = subjectkey.NewSet(randomKEK(t, KindOperational, 1), right.KEK(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckKEKs(ctx); err == nil || !strings.Contains(err.Error(), "version 1 opens none of 5") {
		t.Errorf("with a wrong prior one: %v", err)
	}

	// To the end, and once more to another version: two that are not in use, and what is left.
	s.op = right
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 100, 0, nil); err != nil {
		t.Fatal(err)
	}
	damage(`subject_id = (SELECT min(subject_id) FROM subject)`)
	grow(t, s, 3)
	if p, err := s.Rotate(ctx, 2, approved(2, 3), 100, 0, nil); err != nil || p.Remaining != 1 {
		t.Fatal(p, err)
	}
	if checks, err = s.CheckKEKs(ctx); err != nil || !checks[0].LeftBehind || !checks[1].LeftBehind || checks[2].Opened != 5 {
		t.Errorf("one left under each of two: %+v, %v", checks, err)
	}
	// The other KEK's rotation comes later and leaves nothing: that says nothing of this one.
	other := approved(1, 2)
	other.MergeCommit = strings.Repeat("ab", 20)
	if err := s.recordRotation(ctx, RotationProgress{Kind: KindRestricted, From: 1, To: 2, Rewrapped: 7}, other); err != nil {
		t.Fatal(err)
	}
	if checks, err = s.CheckKEKs(ctx); err != nil || !checks[0].LeftBehind {
		t.Errorf("after a rotation of the other KEK: %+v, %v", checks, err)
	}
	// More than it left: somebody brought rows back.
	if _, err := pool.Exec(ctx, `INSERT INTO subject (subject_id, canonical_id, key_id, dek_ct, dek_version) VALUES ('z:1', 'z:1', 'k', '\x01', 1), ('z:2', 'z:2', 'k', '\x01', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckKEKs(ctx); err == nil || !strings.Contains(err.Error(), "A rotation left 1 rows under it that did not open, and there are 3 now") {
		t.Errorf("more than a rotation left: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM subject WHERE subject_id LIKE 'z:%'`); err != nil {
		t.Fatal(err)
	}
	damage(`dek_version = 3`)
	if _, err := s.CheckKEKs(ctx); err == nil || !strings.Contains(err.Error(), "version 3 opens none") {
		t.Errorf("the KEK in use opens nothing: %v", err)
	}
}
