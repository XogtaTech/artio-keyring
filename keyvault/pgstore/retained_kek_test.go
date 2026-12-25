package pgstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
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
