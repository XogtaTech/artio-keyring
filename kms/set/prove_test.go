package set

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// damage changes one key's file, as a disk or a copy that broke off does.
func damage(t *testing.T, file string) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(b))
	last := map[bool]string{true: "B", false: "A"}[s[len(s)-12] == 'A']
	put(t, file, s[:len(s)-12]+last+s[len(s)-11:])
}

func put(t *testing.T, file, s string) {
	t.Helper()
	_ = os.Remove(file)
	if err := os.WriteFile(file, []byte(s+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
}

// copies are how many directories in the base have a set that opens to these keys.
func (w *world) copies(want Keys) (n int) {
	sets, _ := filepath.Glob(filepath.Join(w.base, "set-*", "current"))
	for _, s := range sets {
		if holds(ctx, log, s, want) == nil {
			n++
		}
	}
	return n
}

// lost is a KMS that is gone for good.
func (w *world) lost(name string) { delete(w.kms, name) }

// A set that was damaged after it was prepared has the same names. It does not go live, and the good one stays.
func TestADamagedSetIsNotActivated(t *testing.T) {
	for what, spoil := range map[string]func(t *testing.T, w *world, dir string){
		"a key that does not open": func(t *testing.T, _ *world, dir string) { damage(t, filepath.Join(dir, "current", "op.1")) },
		"an empty key":             func(t *testing.T, _ *world, dir string) { put(t, filepath.Join(dir, "current", "res.1"), "") },
		"a key that is missing": func(t *testing.T, _ *world, dir string) {
			if err := os.Remove(filepath.Join(dir, "current", "op.1")); err != nil {
				t.Fatal(err)
			}
		},
		"another key under the same name": func(t *testing.T, w *world, dir string) {
			s, err := Load(filepath.Join(dir, "current"))
			if err != nil {
				t.Fatal(err)
			}
			d, err := wrapAll(ctx, log, vaultID, Keys{{"op", 1}: key(77)}, Target{KMS: "memory", Keys: s.Meta.Keys, Identity: filepath.Join(s.Dir, identityDir), Custodian: w.identity("a", "wrap")}, openedPins(t, s.Dir))
			if err != nil {
				t.Fatal(err)
			}
			put(t, filepath.Join(dir, "current", "op.1"), d.forms[Key{"op", 1}])
		},
	} {
		t.Run(what, func(t *testing.T) {
			w, a, _ := installed(t)
			dir, err := PrepareRewrap(ctx, log, w.base, a.target.Custodian, "")
			if err != nil {
				t.Fatal(err)
			}
			spoil(t, w, dir)
			before := w.linked()
			told := false
			c := Command{Activating: func(context.Context, string, Keys, []Key) error { told = true; return nil }}
			if _, err := w.run(c, "activate", "-prepared", dir); err == nil {
				t.Errorf("activate: %v", err)
			}
			if told {
				t.Error("the vault's database was told of a set that is damaged")
			}
			if w.linked() != before {
				t.Error("the vault uses the damaged set")
			}
			_ = Tidy(ctx, log, w.base, nil)
			w.opens(plain())
		})
	}
}

// The new keys and the database's word are of one opening: a set with a new key that is damaged elsewhere is not told of.
func TestActivatingIsNotToldOfADamagedSet(t *testing.T) {
	w, a, _ := installed(t)
	told := 0
	c := Command{New: func(string) ([]byte, error) { return key(9), nil }, Activating: func(context.Context, string, Keys, []Key) error { told++; return nil }}
	dir, err := w.run(c, "add", "-kind", "op", "-custodian", a.target.Custodian)
	if err != nil {
		t.Fatal(err)
	}
	damage(t, filepath.Join(dir, "current", "op.1"))
	if _, err := w.run(c, "activate", "-prepared", dir); err == nil || told != 0 {
		t.Errorf("told %d times, err = %v", told, err)
	}
	w.opens(plain())
}

// While the previous KMS is kept its set is the way back, and counts as much.
func TestADamagedPreviousSetIsNotActivated(t *testing.T) {
	for what, spoil := range map[string]func(dir string) error{
		"damaged": func(dir string) error { damage(t, filepath.Join(dir, "previous", "op.1")); return nil },
		"short":   func(dir string) error { return os.Remove(filepath.Join(dir, "previous", "op.1")) },
		"gone":    func(dir string) error { return os.RemoveAll(filepath.Join(dir, "previous")) },
	} {
		t.Run(what, func(t *testing.T) {
			w, a, b := installed(t)
			w.move(a, b)
			dir, err := PrepareRewrap(ctx, log, w.base, b.target.Custodian, a.target.Custodian)
			if err != nil {
				t.Fatal(err)
			}
			if err := spoil(dir); err != nil {
				t.Fatal(err)
			}
			before := w.linked()
			if err := Activate(w.base, dir); err == nil || w.linked() != before {
				t.Errorf("err = %v", err)
			}
			w.must(PrepareBack(ctx, log, w.base))
			w.opens(plain())
		})
	}
}

// The first move makes the way back, so there is none yet to compare it with.
func TestAMoveHasItsWayBack(t *testing.T) {
	w, a, b := installed(t)
	dir, err := PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target)))
	if err != nil {
		t.Fatal(err)
	}
	prev := filepath.Join(dir, "previous")
	if err := os.Rename(prev, prev+".was"); err != nil {
		t.Fatal(err)
	}
	if err := Activate(w.base, dir); err == nil {
		t.Fatal("moved, and there is no way back")
	}
	if err := os.Rename(prev+".was", prev); err != nil {
		t.Fatal(err)
	}
	w.must(dir, nil)
	w.must(PrepareBack(ctx, log, w.base))
	w.opens(plain())
}

// Tidy by itself: the set in use has every name, and not every key. A release before this one could make it so.
func TestTidyDeletesNoKeyThatTheVaultCannotOpen(t *testing.T) {
	for what, spoil := range map[string]func(w *world, a *approver, cur string){
		"it does not open": func(_ *world, _ *approver, cur string) { damage(t, filepath.Join(cur, "op.1")) },
		"it opens to another": func(w *world, a *approver, cur string) {
			d, err := wrapAll(ctx, log, vaultID, Keys{{"op", 1}: key(77)}, a.target, openedPins(t, cur))
			if err != nil {
				t.Fatal(err)
			}
			put(t, filepath.Join(cur, "op.1"), d.forms[Key{"op", 1}])
		},
	} {
		t.Run(what, func(t *testing.T) {
			w, a, _ := installed(t)
			w.must2(PrepareRewrap(ctx, log, w.base, a.target.Custodian, ""))
			spoil(w, a, filepath.Join(w.base, link, "current"))
			if w.copies(plain()) != 1 {
				t.Fatal("there is no earlier set to lose")
			}
			err := Tidy(ctx, log, w.base, unused)
			if w.copies(plain()) != 1 {
				t.Fatalf("tidy deleted the last good set; err = %v", err)
			}
			if what == "it does not open" && err == nil {
				t.Error("and said nothing of a set in use that does not open")
			}
		})
	}
}

func openedPins(t *testing.T, dir string) wrapped.Pins {
	t.Helper()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	keys, pins, err := s.Open(ctx, log)
	if err != nil {
		t.Fatal(err)
	}
	keys.Clear()
	return pins
}

// An earlier set whose KMS does not answer cannot be compared, so it stays, until a person says that the KMS is lost.
func TestAKMSThatDoesNotAnswerIsNoReasonToDelete(t *testing.T) {
	w, a, b := installed(t)
	w.must2(PrepareRewrap(ctx, log, w.base, a.target.Custodian, "")) // an earlier set with forms of its own
	w.must2(PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target))))
	was := w.kms["a"]
	w.lost("a")
	if err := Tidy(ctx, log, w.base, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(w.sets()); n != 2 { // the one that was a copy of the previous set is gone, as that has the same bytes
		t.Errorf("%d sets are left while their KMS does not answer", n)
	}
	w.kms["a"] = was
	if err := Tidy(ctx, log, w.base, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(w.sets()); n != 1 {
		t.Errorf("%d sets are left once it answers", n)
	}
	w.opens(plain())
}

func (w *world) sets() []string {
	s, _ := filepath.Glob(filepath.Join(w.base, "set-*"))
	return s
}

// The KMS in use does not answer: nothing at all is deleted, and that is said.
func TestTidyWithoutTheKMSInUse(t *testing.T) {
	w, a, _ := installed(t)
	first := w.linked()
	w.must2(PrepareRewrap(ctx, log, w.base, a.target.Custodian, ""))
	was := w.kms["a"]
	w.lost("a")
	before := len(w.sets())
	for _, args := range [][]string{{"tidy"}, {"tidy", "-kms-lost", first}} {
		if _, err := w.run(Command{}, args...); err == nil || len(w.sets()) != before {
			t.Errorf("%v: err = %v, and %d of %d sets are left", args, err, len(w.sets()), before)
		}
	}
	w.kms["a"] = was
	if _, err := w.run(Command{}, "tidy"); err != nil || len(w.sets()) != 1 {
		t.Errorf("err = %v, and %d sets are left", err, len(w.sets()))
	}
}

// With nothing to delete no KMS is asked.
func TestTidyWithNothingToDo(t *testing.T) {
	w, _, _ := installed(t)
	w.lost("a")
	if err := Tidy(ctx, log, w.base, nil); err != nil {
		t.Error(err)
	}
}

// The KMS that the vault left is lost for good. A person says so; that it is silent is not enough.
func TestAPersonSaysThatAKMSIsLost(t *testing.T) {
	w, a, b := installed(t)
	w.must2(PrepareRewrap(ctx, log, w.base, a.target.Custodian, ""))
	first := w.linked()
	dir, err := PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target)))
	if err != nil {
		t.Fatal(err)
	}
	w.lost("a")
	if _, err := w.run(Command{}, "activate", "-prepared", dir); err == nil || w.linked() != first || !strings.Contains(err.Error(), "-kms-lost") {
		t.Errorf("err = %v, and the vault is at %s", err, w.linked())
	}
	// The word is about the KMS that is left, and not about the one it goes to.
	was := w.kms["b"]
	w.lost("b")
	if _, err := w.run(Command{}, "activate", "-kms-lost", first, "-prepared", dir); err == nil {
		t.Error("a set that does not open was taken on somebody's word")
	}
	w.kms["b"] = was
	if _, err := w.run(Command{}, "activate", "-kms-lost", first, "-prepared", dir); err != nil {
		t.Fatal(err)
	}
	w.opens(plain())
	if _, err := w.run(Command{}, "tidy"); err != nil || len(w.sets()) < 2 {
		t.Errorf("err = %v, and %d sets are left", err, len(w.sets()))
	}
	if _, err := w.run(Command{}, "activate", "-kms-lost", filepath.Base(dir), "-prepared", dir); err == nil {
		t.Error("the word was about another set")
	}
	// It is about one set, and the others stay.
	for left := len(w.sets()); left > 1; left-- {
		for _, s := range w.sets() {
			if n := filepath.Base(s); n != w.linked() {
				if _, err := w.run(Command{}, "tidy", "-kms-lost", n); err != nil || len(w.sets()) != left-1 {
					t.Errorf("err = %v, and %d sets are left", err, len(w.sets()))
				}
				break
			}
		}
	}
	w.opens(plain())
	if _, err := w.run(Command{}, "tidy", "-kms-lost", "set-0123456789abcdef"); err == nil {
		t.Error("the word is about a set that is not there")
	}
}

// The word does not cover a set that opens and has another key.
func TestTheWordIsNotForAnotherKey(t *testing.T) {
	w, a, _ := installed(t)
	first := w.linked()
	w.must2(PrepareRewrap(ctx, log, w.base, a.target.Custodian, ""))
	d, err := wrapAll(ctx, log, vaultID, Keys{{"op", 1}: key(77)}, a.target, openedPins(t, Current(w.base)))
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(Current(w.base), "op.1"), d.forms[Key{"op", 1}])
	if _, err := w.run(Command{}, "tidy", "-kms-lost", first); err == nil {
		t.Error("the word was not refused")
	}
	if w.copies(plain()) != 1 {
		t.Error("the last set with the vault's key was deleted")
	}
	// Nor for one that does not open, as its login has ended, while its KMS is the one in use and answers.
	settings := filepath.Join(w.base, first, "current", identityDir, settingsFile)
	was, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	put(t, settings, "AT=a\nMAY=nothing")
	if _, err := w.run(Command{}, "tidy", "-kms-lost", first); err == nil {
		t.Error("the word was not refused")
	}
	put(t, settings, string(was))
	if w.copies(plain()) != 1 {
		t.Error("the last set with the vault's key was deleted, and its KMS had answered")
	}
}

// The way back needs the previous KMS alone, and no word: that is what it is for.
func TestTheWayBackNeedsNoWord(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	was := w.kms["b"]
	w.lost("b")
	w.must2(PrepareBack(ctx, log, w.base))
	w.opens(plain())
	// The set it left cannot be compared while that KMS is silent, so it stays.
	if err := Tidy(ctx, log, w.base, nil); err != nil || len(w.sets()) != 2 {
		t.Errorf("err = %v, and %d sets are left", err, len(w.sets()))
	}
	w.kms["b"] = was
	if err := Tidy(ctx, log, w.base, nil); err != nil || len(w.sets()) != 1 {
		t.Errorf("once it answers: err = %v, and %d sets are left", err, len(w.sets()))
	}
}

// A login that has ended does not open the set in use, and the renewed one is of the same keys as they are stored.
func TestARenewedIdentityNeedsNoWord(t *testing.T) {
	w, _, _ := installed(t)
	dir, err := PrepareIdentity(ctx, log, w.base, w.identity("a", "open renewed"), false)
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(Current(w.base), identityDir, settingsFile)
	put(t, settings, "AT=a\nMAY=nothing")
	w.must2(dir, nil)
	w.opens(plain())
}

// The approver gives up the previous KMS. If its set opens, and to other keys than the vault's, one of the two is wrong,
// and nobody has said which.
func TestNoRetirementOfASetWithOtherKeys(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	prev := filepath.Join(w.base, link, "previous")
	approval := a.approve(w.request(Retire, Target{}))
	d, err := wrapAll(ctx, log, vaultID, Keys{{"op", 1}: key(77)}, a.target, openedPins(t, prev))
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(prev, "op.1"), d.forms[Key{"op", 1}])
	if _, err := PrepareRetire(ctx, log, w.base, approval); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Errorf("err = %v", err)
	}
	put(t, filepath.Join(prev, identityDir, settingsFile), "AT=a\nMAY=nothing") // and one that does not answer is the approver's to give up, as before
	if _, err := PrepareRetire(ctx, log, w.base, approval); err != nil {
		t.Error(err)
	}
}
