package set

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

const vaultID = "11111111-2222-3333-4444-555555555555"

var (
	ctx = context.Background()
	log = slog.New(slog.DiscardHandler)
)

// world is some KMSs in memory, the identities they know, and a vault's base.
type world struct {
	t    *testing.T
	kms  map[string]*kmstest.Memory
	base string
	dir  string
}

// identity is a KMS as one of its identities reaches it.
type identity struct {
	*kmstest.Memory
	may string // of: wrap open approve
}

func (i identity) Create(ctx context.Context, key, aad string) (kms.DataKey, error) {
	if !i.allowed("wrap", key) {
		return kms.DataKey{}, errors.New("status 403")
	}
	return i.Memory.Create(ctx, key, aad)
}

func (i identity) Open(ctx context.Context, key, sealed, aad string) ([]byte, string, error) {
	if !i.allowed("open", key) {
		return nil, "", errors.New("status 403")
	}
	return i.Memory.Open(ctx, key, sealed, aad)
}

func (i identity) allowed(what, key string) bool {
	if strings.HasSuffix(key, "/approver") {
		what = "approve"
	}
	return strings.Contains(i.may, what)
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, kms: map[string]*kmstest.Memory{}, dir: t.TempDir()}
	w.base = filepath.Join(w.dir, "vault")
	if err := os.Mkdir(w.base, 0o700); err != nil {
		t.Fatal(err)
	}
	was := connect
	t.Cleanup(func() { connect = was })
	connect = func(name string, s kms.Settings) (kms.Provider, error) {
		m := w.kms[s.Get("AT")]
		if m == nil {
			return nil, errors.New("no such KMS")
		}
		if s.Get("X_FILE") != "" { // a login, as a KMS elsewhere has one
			if v, err := s.Secret("X"); err != nil || v != "the login" {
				return nil, fmt.Errorf("the login: %q, %w", v, err)
			}
		}
		return identity{m, s.Get("MAY")}, nil
	}
	for _, name := range []string{"a", "b", "c"} {
		w.kms[name] = &kmstest.Memory{Name: name}
	}
	return w
}

func (w *world) identity(at, may string) string {
	dir := filepath.Join(w.dir, "identities", at+"-"+strings.ReplaceAll(may, " ", "-"))
	_ = os.MkdirAll(dir, 0o700)
	if err := os.WriteFile(filepath.Join(dir, settingsFile), []byte("AT="+at+"\nMAY="+may+"\n"), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return dir
}

// approver makes one at a KMS and returns the target for it, and the approver's own
// keeper and key file.
type approver struct {
	w       *world
	at      string
	keyFile string
	target  Target
}

func (a *approver) keeper() *wrapped.Keeper {
	k, err := Meta{KMS: "memory", Keys: map[string]string{ApproverKind: a.at + "/approver"}}.keeper(a.w.identity(a.at, "approve"), log)
	if err != nil {
		a.w.t.Fatal(err)
	}
	return k
}

func (w *world) approver(at string) *approver {
	a := &approver{w: w, at: at}
	var err error
	var pin string
	if a.keyFile, pin, err = NewApprover(ctx, a.keeper()); err != nil {
		w.t.Fatal(err)
	}
	a.target = Target{KMS: "memory", Keys: map[string]string{"op": at + "/op", "res": at + "/res"},
		Identity: w.identity(at, "open"), Custodian: w.identity(at, "wrap"), Approver: pin}
	return a
}

func (a *approver) approve(request []byte) string {
	s, err := Approve(ctx, a.keeper(), a.keyFile, request)
	if err != nil {
		a.w.t.Fatal(err)
	}
	return s
}

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func plain() Keys { return Keys{{"op", 1}: key(1), {"op", 2}: key(2), {"res", 1}: key(3)} }

func (w *world) must(dir string, err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
	if err := Activate(w.base, dir); err != nil {
		w.t.Fatal(err)
	}
	if err := Tidy(ctx, log, w.base, nil); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) request(action string, to Target) []byte {
	w.t.Helper()
	r, err := Request(ctx, log, w.base, action, to, time.Hour)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) move(from, to *approver) {
	w.t.Helper()
	w.must(PrepareSwitch(ctx, log, w.base, to.target, from.approve(w.request(Switch, to.target))))
}

// opens is what the vault reads at a start.
func (w *world) opens(want Keys) {
	w.t.Helper()
	if err := holds(ctx, log, filepath.Join(w.base, link, "current"), want); err != nil {
		w.t.Errorf("the vault: %v", err)
	}
}

func (w *world) at() string {
	b, _ := os.ReadFile(filepath.Join(w.base, link, "current", identityDir, settingsFile))
	return strings.TrimPrefix(strings.SplitN(string(b), "\n", 2)[0], "AT=")
}

// snapshot is every file a vault has, but for the request.
// snapshot leaves out the lock as well, which is no state.
func (w *world) snapshot() string {
	var b strings.Builder
	_ = filepath.WalkDir(w.base, func(p string, e os.DirEntry, _ error) error {
		if e.Name() == requestFile || e.Name() == lockFile {
			return nil
		}
		raw, _ := os.ReadFile(p)
		fmt.Fprintf(&b, "%s %x\n", p, raw)
		return nil
	})
	return b.String()
}

func (w *world) refused(what, words string, err error, before string) {
	w.t.Helper()
	switch {
	case err == nil:
		w.t.Errorf("%s: went through", what)
	case !strings.Contains(err.Error(), words):
		w.t.Errorf("%s: refused with %q, want %q", what, err, words)
	}
	if w.snapshot() != before {
		w.t.Errorf("%s: refused, and something changed", what)
	}
}

func installed(t *testing.T) (*world, *approver, *approver) {
	w := newWorld(t)
	a, b := w.approver("a"), w.approver("b")
	w.must(Init(ctx, log, w.base, vaultID, plain(), a.target))
	w.opens(plain())
	return w, a, b
}

func TestSwitchBackAndRetire(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	w.opens(plain())
	if w.at() != "b" {
		t.Fatalf("on %s", w.at())
	}
	// The new KMS is gone, and its key with it: what a recovery is for.
	w.kms["b"] = &kmstest.Memory{Name: "b"}
	w.must(PrepareBack(ctx, log, w.base))
	w.opens(plain())
	if w.at() != "a" {
		t.Fatalf("on %s after back", w.at())
	}
	// What was left is given up: no approval was asked, and it stands in nobody's way.
	add := Keys{{"op", 3}: key(4)}
	w.must(PrepareAdd(ctx, log, w.base, add, a.target.Custodian, ""))
	all := plain()
	all[Key{"op", 3}] = key(4)
	w.opens(all)

	b = w.approver("b")
	w.move(a, b)
	request := w.request(Retire, Target{})
	// A rotation in between does not void what the approver is being asked.
	w.must(PrepareAdd(ctx, log, w.base, Keys{{"res", 2}: key(5)}, b.target.Custodian, a.target.Custodian))
	all[Key{"res", 2}] = key(5)
	w.must(PrepareRetire(ctx, log, w.base, a.approve(request)))
	delete(w.kms, "a")
	w.opens(all)
	before := w.snapshot()
	_, err := PrepareBack(ctx, log, w.base)
	w.refused("back to a retired KMS", "no previous set", err, before)
	// New keys are made without it, beside old ones that name it.
	w.must(PrepareAdd(ctx, log, w.base, Keys{{"op", 4}: key(6)}, b.target.Custodian, ""))
	all[Key{"op", 4}] = key(6)
	w.opens(all)
	c := w.approver("c")
	w.move(b, c)
	w.opens(all)
}

// Whoever has the vault host and the operator's directory, and not the approver.
func TestOnlyTheApproverMovesAVault(t *testing.T) {
	w, a, b := installed(t)
	good := a.approve(w.request(Switch, b.target))
	before := w.snapshot()
	try := func(what, words string, to Target, approval string) {
		t.Helper()
		_, err := PrepareSwitch(ctx, log, w.base, to, approval)
		w.refused(what, words, err, before)
	}
	try("no approval", "not an approval", b.target, "")
	mine := w.approver("b")
	forged, err := Approve(ctx, mine.keeper(), mine.keyFile, w.requestFrom(mine.target))
	if err != nil {
		t.Fatal(err)
	}
	try("signed by another approver", "not signed by the approver", b.target, forged)
	if _, err := Approve(ctx, b.keeper(), b.keyFile, w.request(Switch, b.target)); err == nil {
		t.Error("another approver signed a request that is not for them")
	}
	try("an approval of an earlier request", "not of the request that is open", b.target, good)
	for _, may := range []string{"open", "wrap"} {
		k, _ := Meta{KMS: "memory", Keys: map[string]string{ApproverKind: "a/approver"}}.keeper(w.identity("a", may), log)
		if _, err := Approve(ctx, k, a.keyFile, w.request(Switch, b.target)); err == nil {
			t.Errorf("the identity that may %s approved", may)
		}
	}
	good = a.approve(w.request(Switch, b.target))
	other := b.target
	other.Keys = map[string]string{"op": "b/mine", "res": "b/res"}
	try("another key than approved", "something else", other, good)
	other = b.target
	other.Identity = w.identity("c", "open")
	try("another KMS than approved", "something else", other, good)
	other = b.target
	other.Approver = mine.target.Approver
	try("another approver than approved", "something else", other, good)
	other.Approver = "artio-approver-v1." + strings.Split(b.target.Approver, ".")[1] + ".AAAA"
	try("an approver nobody proved", "holder has signed", other, good)
	r, err := Request(ctx, log, w.base, Switch, b.target, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	try("an expired approval", "was valid until", b.target, a.approve(r))

	// The pin edited in the keys on the host.
	pin, _ := PinOf(a.target.Approver)
	theirs, _ := PinOf(mine.target.Approver)
	w.rewrite(func(s string) string { return strings.ReplaceAll(s, pin, theirs) })
	if _, err := look(ctx, log, w.base); err == nil {
		t.Error("the keys open with another approver written into them")
	}
	w.rewrite(func(s string) string { return strings.ReplaceAll(s, theirs, pin) })

	good = a.approve(w.request(Switch, b.target))
	w.must(PrepareSwitch(ctx, log, w.base, b.target, good))
	if _, err := PrepareSwitch(ctx, log, w.base, b.target, good); err == nil {
		t.Error("an approval was used twice")
	}
}

// requestFrom is a request as a forger would write one, of their own approver.
func (w *world) requestFrom(t Target) []byte {
	raw := string(w.request(Switch, t))
	s, _ := parse([]byte(raw))
	pin, _ := PinOf(t.Approver)
	return []byte(strings.Replace(raw, `"approver": "`+s.From.Approver, `"approver": "`+pin, 1))
}

func (w *world) rewrite(edit func(string) string) {
	for _, n := range []string{"op.1", "op.2", "res.1"} {
		p := filepath.Join(w.base, link, "current", n)
		b, _ := os.ReadFile(p)
		_ = os.Remove(p)
		if err := os.WriteFile(p, []byte(edit(string(b))), 0o400); err != nil {
			w.t.Fatal(err)
		}
	}
}

// While the previous KMS is kept: a rotation needs it, a third one is refused, and
// losing its set does not make a vault that has none.
func TestWhileThePreviousKMSIsKept(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	c := w.approver("c")
	before := w.snapshot()
	_, err := Request(ctx, log, w.base, Switch, c.target, time.Hour)
	w.refused("a third KMS", "refused until it is: request-retire, and then retire", err, before)

	add := Keys{{"op", 3}: key(4)}
	w.kms["a"].Err, w.kms["a"].Failures = errors.New("gone"), -1
	_, err = PrepareAdd(ctx, log, w.base, add, b.target.Custodian, a.target.Custodian)
	w.refused("a rotation with the previous KMS down", "possible again when that KMS answers", err, before)
	w.opens(plain()) // and the vault goes on
	w.kms["a"].Failures = 0
	_, err = PrepareAdd(ctx, log, w.base, add, b.target.Custodian, w.identity("a", "open"))
	w.refused("a previous custodian that may not wrap", "no key was made", err, before)

	w.must(PrepareAdd(ctx, log, w.base, add, b.target.Custodian, a.target.Custodian))
	all := plain()
	all[Key{"op", 3}] = key(4)
	w.opens(all)
	delete(w.kms, "b")
	w.must(PrepareBack(ctx, log, w.base))
	w.opens(all)

	w.kms["b"] = &kmstest.Memory{Name: "b"}
	b = w.approver("b")
	w.move(a, b)
	if err := os.RemoveAll(filepath.Join(w.base, link, "previous")); err != nil {
		t.Fatal(err)
	}
	w.opens(all) // a start needs the current set alone
	before = w.snapshot()
	_, err = PrepareAdd(ctx, log, w.base, Keys{{"op", 4}: key(9)}, b.target.Custodian, "")
	w.refused("a rotation with the previous set deleted", "not retired, and its set is not here", err, before)
	_, err = Request(ctx, log, w.base, Switch, c.target, time.Hour)
	w.refused("a move with the previous set deleted", "not retired, and its set is not here", err, before)
	// Its approver can still give it up.
	w.must(PrepareRetire(ctx, log, w.base, a.approve(w.request(Retire, Target{}))))
	w.must(PrepareAdd(ctx, log, w.base, Keys{{"op", 4}: key(9)}, b.target.Custodian, ""))
	w.move(b, c)
}

// What retired A after a first move to B says nothing of A after a later one.
func TestARetirementIsOfOneMove(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	w.must(PrepareRetire(ctx, log, w.base, a.approve(w.request(Retire, Target{}))))
	old, err := os.ReadFile(filepath.Join(w.base, link, "current", retirementFile))
	if err != nil {
		t.Fatal(err)
	}
	w.move(b, a)
	w.must(PrepareRetire(ctx, log, w.base, b.approve(w.request(Retire, Target{}))))
	w.move(a, b)
	// Slipped into the set, it retires nothing.
	if err := os.WriteFile(filepath.Join(w.base, link, "current", retirementFile), old, 0o400); err != nil {
		t.Fatal(err)
	}
	c := w.approver("c")
	before := w.snapshot()
	_, err = Request(ctx, log, w.base, Switch, c.target, time.Hour)
	w.refused("an earlier retirement", "another move", err, before)
}

// Even with its set put back, from an older copy, a retired KMS stays retired.
func TestARetiredKMSStaysRetired(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	kept := filepath.Join(w.dir, "copy")
	if err := copyTree(filepath.Join(w.base, link, "previous"), kept); err != nil {
		t.Fatal(err)
	}
	w.must(PrepareRetire(ctx, log, w.base, a.approve(w.request(Retire, Target{}))))
	if err := copyTree(kept, filepath.Join(w.base, link, "previous")); err != nil {
		t.Fatal(err)
	}
	before := w.snapshot()
	_, err := PrepareBack(ctx, log, w.base)
	w.refused("back to a retired KMS", "was retired", err, before)
}

// A target that does not work leaves the vault as it is.
func TestASwitchThatFailsChangesNothing(t *testing.T) {
	w, a, b := installed(t)
	down := kms.Unavailable(errors.New("down"))
	for what, c := range map[string]struct {
		words string
		to    func(t *Target)
		kms   string
	}{
		"a target identity that may not open": {"status 403", func(t *Target) { t.Identity = w.identity("b", "nothing") }, ""},
		"a custodian that may not wrap":       {"status 403", func(t *Target) { t.Custodian = w.identity("b", "open") }, ""},
		"a custodian somewhere else":          {"another place", func(t *Target) { t.Custodian = w.identity("c", "wrap") }, ""},
		"the target down":                     {"did not", func(*Target) {}, "b"},
		"the source down":                     {"did not", func(*Target) {}, "a"},
	} {
		to := b.target
		c.to(&to)
		approval := a.approve(w.request(Switch, to))
		before := w.snapshot()
		if c.kms != "" {
			w.kms[c.kms].Err, w.kms[c.kms].Failures = down, -1
		}
		short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		_, err := PrepareSwitch(short, log, w.base, to, approval)
		cancel()
		if c.kms != "" {
			w.kms[c.kms].Failures = 0
			if err == nil {
				t.Errorf("%s: went through", what)
			}
			c.words = ""
		}
		w.refused(what, c.words, err, before)
	}
	w.opens(plain())
}

// Whatever is on disk when a change is killed, the vault has a whole set.
func TestActivateTakesOnlyWhatComesFromTheSetInUse(t *testing.T) {
	w, a, b := installed(t)
	dir, err := PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target)))
	if err != nil {
		t.Fatal(err)
	}
	w.opens(plain()) // prepared, and killed there
	if w.at() != "a" {
		t.Fatal("prepared, and already in use")
	}
	// A rotation in between: the prepared set lacks its key.
	w.must2(PrepareAdd(ctx, log, w.base, Keys{{"op", 3}: key(4)}, a.target.Custodian, ""))
	if err := Activate(w.base, dir); err == nil {
		t.Error("a set prepared from an older state took the place of a newer one")
	}
	// One with no approval in it.
	dir, err = PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "current", approvalFile)); err != nil {
		t.Fatal(err)
	}
	if err := Activate(w.base, dir); err == nil {
		t.Error("a set of another KMS without an approval was taken")
	}
	if err := Tidy(ctx, log, w.base, nil); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(w.base, "set-*")); len(left) != 1 {
		t.Errorf("%d directories left", len(left))
	}
}

// must2 is must without the tidying.
func (w *world) must2(dir string, err error) {
	w.t.Helper()
	if err == nil {
		err = Activate(w.base, dir)
	}
	if err != nil {
		w.t.Fatal(err)
	}
}

func TestIdentityIsRenewedOnlyIfItOpensTheKeys(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	before := w.snapshot()
	_, err := PrepareIdentity(ctx, log, w.base, w.identity("c", "open"), false)
	w.refused("an identity for another KMS", "was not taken", err, before)
	w.must(PrepareIdentity(ctx, log, w.base, w.identity("b", "open renewed"), false))
	w.opens(plain())
	w.must(PrepareBack(ctx, log, w.base)) // it kept the previous set
	w.opens(plain())
}

// What the approver reads came from the vault host.
func TestWordsAreText(t *testing.T) {
	w, _, b := installed(t)
	to := b.target
	to.Keys = map[string]string{"op": "b/op\x1b[2J\r\nvault: nothing to see", "res": "b/res"}
	words, err := Words(w.request(Switch, to))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(words, "\x1b\r") || !strings.HasPrefix(words, "WARNING") {
		t.Errorf("control characters reach the approver, or without a warning: %q", words)
	}
	for _, l := range strings.Split(words, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "vault: nothing") {
			t.Errorf("a value wrote a line of its own:\n%s", words)
		}
	}
	for _, want := range []string{"MOVE the vault", vaultID, "memory:a", "memory:b", "op.1, op.2, res.1"} {
		if !strings.Contains(words, want) {
			t.Errorf("the request does not say %q:\n%s", want, words)
		}
	}
}

func unused(context.Context, Key, []byte) (bool, error) { return false, nil }

func TestRewrapAndRemoveUnderBoth(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	form := func(side, n string) string {
		b, err := os.ReadFile(filepath.Join(w.base, link, side, n))
		if err != nil {
			return ""
		}
		return string(b)
	}
	cur, prev := form("current", "op.1"), form("previous", "op.1")
	w.must(PrepareRewrap(ctx, log, w.base, b.target.Custodian, a.target.Custodian))
	w.opens(plain())
	if form("current", "op.1") == cur || form("previous", "op.1") == prev {
		t.Error("a key was not wrapped again")
	}
	before := w.snapshot()
	for _, n := range []Key{{"op", 2}, {"res", 1}, {"op", 7}} {
		_, err := PrepareRemove(ctx, log, w.base, []Key{n}, unused)
		w.refused("removing "+n.String(), "not an older version", err, before)
	}
	for what, needed := range map[string]func(context.Context, Key, []byte) (bool, error){
		"a version rows are under":        func(context.Context, Key, []byte) (bool, error) { return true, nil },
		"a database that cannot be asked": func(context.Context, Key, []byte) (bool, error) { return false, errors.New("down") },
	} {
		_, err := PrepareRemove(ctx, log, w.base, []Key{{"op", 1}}, needed)
		w.refused(what, map[bool]string{true: "still need", false: "did not say"}[strings.HasPrefix(what, "a version")], err, before)
	}
	w.must(PrepareRemove(ctx, log, w.base, []Key{{"op", 1}}, unused))
	left := plain()
	delete(left, Key{"op", 1})
	w.opens(left)
	if form("previous", "op.1") != "" {
		t.Error("the previous set still has it")
	}
	w.must(PrepareBack(ctx, log, w.base))
	w.opens(left)
}

// A vault that was not restarted since a version was removed goes on writing rows under it.
// The last copy of that version is in an earlier set, and stays while it is so.
func TestTidyAsksBeforeTheLastCopyOfARemovedVersionGoes(t *testing.T) {
	w, a, _ := installed(t)
	w.must2(PrepareAdd(ctx, log, w.base, Keys{{"op", 3}: key(4)}, a.target.Custodian, ""))
	w.must2(PrepareRemove(ctx, log, w.base, []Key{{"op", 2}}, unused))
	copies := func() int {
		has, _ := filepath.Glob(filepath.Join(w.base, "set-*", "current", "op.2"))
		return len(has)
	}
	if copies() == 0 {
		t.Fatal("there is no earlier copy to lose")
	}
	for what, needed := range map[string]Needed{
		"rows written since":              func(context.Context, Key, []byte) (bool, error) { return true, nil },
		"a database that cannot be asked": func(context.Context, Key, []byte) (bool, error) { return false, errors.New("down") },
		"nobody to ask it":                nil,
	} {
		if err := Tidy(ctx, log, w.base, needed); err != nil {
			t.Fatal(err)
		}
		if copies() == 0 {
			t.Fatalf("%s: tidy removed the last copy of op.2", what)
		}
	}
	asked := ""
	if err := Tidy(ctx, log, w.base, func(_ context.Context, n Key, k []byte) (bool, error) {
		if !bytes.Equal(k, plain()[n]) {
			t.Errorf("asked with another key than %s", n)
		}
		asked += n.String()
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	if copies() != 0 || !strings.HasPrefix(asked, "op.2") {
		t.Errorf("%d copies are left, asked about %q", copies(), asked)
	}
}

// Every directory of a new set is on the disk before the link names it, or a power cut
// could leave the vault with a link to files that are not there.
func TestANewSetIsSyncedBeforeItIsUsed(t *testing.T) {
	w, a, b := installed(t)
	was := synced
	t.Cleanup(func() { synced = was })
	var done []string
	synced = func(dir string) {
		at, _ := os.Readlink(filepath.Join(w.base, link))
		rel, _ := filepath.Rel(w.base, dir)
		done = append(done, at+" "+rel)
	}
	old, _ := os.Readlink(filepath.Join(w.base, link))
	dir, err := PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target)))
	if err != nil {
		t.Fatal(err)
	}
	if err := Activate(w.base, dir); err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(dir)
	for _, d := range []string{name, name + "/current", name + "/current/identity", name + "/previous", name + "/previous/identity", "."} {
		if !slices.Contains(done, old+" "+d) {
			t.Errorf("%s was not synced while the old set was in use: %q", d, done)
		}
	}
	if done[len(done)-1] != name+" ." {
		t.Errorf("the last sync was %q, want the directory with the new link", done[len(done)-1])
	}
}

// relay is somebody's own server that speaks the KMS's API, and passes on to the real one
// what it cannot open itself. The keys open through it.
type relay struct {
	own  *kmstest.Memory
	real kms.Provider
	saw  int
}

func (r *relay) Create(c context.Context, k, a string) (kms.DataKey, error) {
	r.saw++
	return r.own.Create(c, k, a)
}

func (r *relay) Open(c context.Context, k, s, a string) ([]byte, string, error) {
	r.saw++
	if dk, ref, err := r.own.Open(c, k, s, a); err == nil {
		return dk, ref, nil
	}
	return r.real.Open(c, k, s, a)
}

func (r *relay) Where(string) (kms.Where, error) { return kms.Where{Address: "memory:relay"}, nil }
func (r *relay) Close(context.Context) error     { return nil }

// relayed is an identity whose settings name a relay to a KMS.
func (w *world) relayed(to string) (*relay, string) {
	r := &relay{own: &kmstest.Memory{Name: "relay"}, real: identity{w.kms[to], "wrap open"}}
	was := connect
	connect = func(name string, s kms.Settings) (kms.Provider, error) {
		if s.Get("AT") == "relay" {
			return r, nil
		}
		return was(name, s)
	}
	return r, w.identity("relay", "wrap open")
}

// No command takes settings for another place than the approver signed for, whatever
// they are for, and nothing is asked there.
func TestOtherPlacesAreRefused(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	r, dir := w.relayed("b")
	approval := func() string { return a.approve(w.request(Retire, Target{})) }
	w.must(PrepareRetire(ctx, log, w.base, approval()))
	before := w.snapshot()
	add := Keys{{"op", 3}: key(9)}
	_, err := PrepareIdentity(ctx, log, w.base, dir, false)
	w.refused("identity", "signed for", err, before)
	_, err = PrepareAdd(ctx, log, w.base, add, dir, "")
	w.refused("add", "another place", err, before)
	_, err = PrepareRewrap(ctx, log, w.base, dir, "")
	w.refused("rewrap", "another place", err, before)
	c := w.approver("c")
	_, dir = w.relayed("c")
	to := c.target
	good := b.approve(w.request(Switch, to))
	to.Custodian = dir
	_, err = PrepareSwitch(ctx, log, w.base, to, good)
	w.refused("switch", "another place", err, before)
	if r.saw != 0 {
		t.Errorf("the relay was asked %d times", r.saw)
	}
	// Edited in the set in use, the vault does not start on it.
	p := filepath.Join(w.base, link, "current", identityDir, settingsFile)
	_ = os.Remove(p)
	if err := os.WriteFile(p, []byte("AT=relay\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenCurrent(ctx, log, Current(w.base)); !errors.Is(err, wrapped.ErrPlace) {
		t.Errorf("a start with an edited address: %v", err)
	}
}

func (w *world) keep(dir string) string {
	w.t.Helper()
	to, err := os.MkdirTemp(w.dir, "kept-")
	if err == nil {
		err = os.Remove(to)
	}
	if err == nil {
		err = copyTree(dir, to)
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return to
}

// putBack puts a kept directory under the base, as it could be from a copy.
func (w *world) putBack(kept, from string) string {
	w.t.Helper()
	to := filepath.Join(w.base, "set-0000000000000000")
	_ = os.RemoveAll(to)
	if err := copyTree(kept, to); err != nil {
		w.t.Fatal(err)
	}
	if from != "" { // and said to be made from the state there is
		_ = os.Remove(filepath.Join(to, fromFile))
		if err := os.WriteFile(filepath.Join(to, fromFile), []byte(from), 0o400); err != nil {
			w.t.Fatal(err)
		}
	}
	return to
}

func (w *world) state() string {
	w.t.Helper()
	a, err := LoadActive(w.base)
	if err != nil {
		w.t.Fatal(err)
	}
	d, err := a.digest()
	if err != nil {
		w.t.Fatal(err)
	}
	return d
}

// A to B, back because B is no longer trusted. What approved the move approves no other.
func TestAnApprovalIsOfOneMove(t *testing.T) {
	w, a, b := installed(t)
	request := w.request(Switch, b.target)
	approval := a.approve(request)
	dir, err := PrepareSwitch(ctx, log, w.base, b.target, approval)
	if err != nil {
		t.Fatal(err)
	}
	kept := w.keep(dir)
	w.must(dir, nil)
	w.must(PrepareBack(ctx, log, w.base))
	reopen := func() {
		_ = os.Remove(filepath.Join(w.base, requestFile))
		if err := os.WriteFile(filepath.Join(w.base, requestFile), request, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reopen()
	if _, err := PrepareSwitch(ctx, log, w.base, b.target, approval); err == nil {
		t.Error("with the request file put back, the used approval was taken again")
	}
	for _, from := range []string{"", w.state()} {
		reopen()
		if err := Activate(w.base, w.putBack(kept, from)); err == nil {
			t.Fatalf("the earlier set was taken again (from %q)", from)
		}
	}
	if w.at() != "a" {
		t.Errorf("on %s", w.at())
	}
	_ = os.RemoveAll(filepath.Join(w.base, "set-0000000000000000"))
	w.move(a, b) // a new approval is
	w.opens(plain())
}

func TestActivateAsksAgain(t *testing.T) {
	w, a, b := installed(t)
	r, err := Request(ctx, log, w.base, Switch, b.target, 1500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := PrepareSwitch(ctx, log, w.base, b.target, a.approve(r))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1600 * time.Millisecond)
	if err := Activate(w.base, dir); err == nil {
		t.Error("a move was activated after its approval had run out")
	}
	w.move(a, b)
	back, err := PrepareBack(ctx, log, w.base)
	if err != nil {
		t.Fatal(err)
	}
	kept := w.keep(back)
	w.must2(PrepareRetire(ctx, log, w.base, a.approve(w.request(Retire, Target{}))))
	if err := Activate(w.base, back); err == nil {
		t.Error("a way back prepared before the retirement was taken after it")
	}
	if err := Activate(w.base, w.putBack(kept, w.state())); err == nil {
		t.Error("and with its state edited")
	}
	if w.at() != "b" {
		t.Errorf("on %s", w.at())
	}
}

// Two changes prepared from one state: the second would take the first one's key away.
func TestAnOlderChangeDoesNotUndoANewerOne(t *testing.T) {
	w, a, _ := installed(t)
	other, err := PrepareRewrap(ctx, log, w.base, a.target.Custodian, "")
	if err != nil {
		t.Fatal(err)
	}
	w.must2(PrepareAdd(ctx, log, w.base, Keys{{"op", 3}: key(4)}, a.target.Custodian, ""))
	if err := Activate(w.base, other); err == nil {
		t.Error("a set without the newest key took the place of the one that has it")
	}
	all := plain()
	all[Key{"op", 3}] = key(4)
	w.opens(all)
	// However it came about, tidying keeps a set that alone has a version.
	in, _ := os.Readlink(filepath.Join(w.base, link))
	left, _ := filepath.Glob(filepath.Join(w.base, "set-*", usedFile))
	for _, p := range left {
		if d := filepath.Dir(p); filepath.Base(d) != in {
			if err := flip(w.base, d); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := Tidy(ctx, log, w.base, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(w.base, in, "current", "op.3")); err != nil {
		t.Error("tidy removed the only op.3")
	}
}

func TestTheLeftoversOfAKilledRotationGo(t *testing.T) {
	w, _, _ := installed(t)
	d := filepath.Join(w.base, staging+"123")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Tidy(ctx, log, w.base, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d); err == nil {
		t.Error("they hold an identity, and stay")
	}
}

// The previous KMS's credential ends as well, and is needed to go back and to rotate.
func TestThePreviousIdentityIsRenewed(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	before := w.snapshot()
	_, err := PrepareIdentity(ctx, log, w.base, w.identity("b", "open"), true)
	w.refused("the current KMS's as the previous one's", "signed for", err, before)
	w.must(PrepareIdentity(ctx, log, w.base, w.identity("a", "open again"), true))
	got, _ := os.ReadFile(filepath.Join(w.base, link, "previous", identityDir, settingsFile))
	if !strings.Contains(string(got), "open again") {
		t.Errorf("the previous identity is %q", got)
	}
	w.must(PrepareBack(ctx, log, w.base))
	w.opens(plain())
}

func TestOneCommandAtATime(t *testing.T) {
	w, _, b := installed(t)
	unlock, err := lock(w.base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Request(ctx, log, w.base, Switch, b.target, time.Hour); err == nil {
		t.Error("two commands at once")
	}
	unlock()
	w.request(Switch, b.target)
}

// A Cyrillic letter in a host name looks like a Latin one.
func TestLookAlikesAreShown(t *testing.T) {
	w, _, b := installed(t)
	to := b.target
	to.Keys = map[string]string{"op": "v\u0430ult/op", "res": "b/res"}
	words, err := Words(w.request(Switch, to))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(words, "WARNING") || !strings.Contains(words, `v\u0430ult/op`) {
		t.Errorf("not shown:\n%s", words)
	}
	words, _ = Words(w.request(Switch, b.target))
	if strings.Contains(words, "WARNING") {
		t.Errorf("a warning about nothing:\n%s", words)
	}
}

// The CA is part of the place, and its end is said in time.
func TestTheCA(t *testing.T) {
	ca := func(until time.Time) []byte {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(until.Unix()), NotBefore: time.Now().Add(-time.Hour), NotAfter: until, IsCA: true, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, c, c, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	soon, later := ca(time.Now().Add(30*24*time.Hour)), ca(time.Now().Add(3000*24*time.Hour))
	read := func(b []byte) (string, time.Time) {
		p := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		f, until, err := readCA(p)
		if err != nil {
			t.Fatal(err)
		}
		return f, until
	}
	one, _ := read(soon)
	both, until := read(append(bytes.Clone(soon), later...))
	turned, _ := read(append([]byte("# a comment\n"), append(bytes.Clone(later), soon...)...))
	if one == both || both != turned {
		t.Error("a fingerprint is not of which certificates there are, and that alone")
	}
	if time.Until(until) < caWarning {
		t.Error("a file with the next CA as well ends with the first one")
	}
	w, _, _ := installed(t)
	p := filepath.Join(w.dir, "ca.pem")
	if err := os.WriteFile(p, soon, 0o600); err != nil {
		t.Fatal(err)
	}
	was := connect
	connect = func(name string, s kms.Settings) (kms.Provider, error) {
		pr, err := was(name, s)
		return withCA{pr, p}, err
	}
	var out bytes.Buffer
	if err := Status(log, w.base, &out); err != nil || !strings.Contains(out.String(), "ends on") {
		t.Errorf("status: %v\n%s", err, out.String())
	}
}

type withCA struct {
	kms.Provider
	file string
}

func (p withCA) Where(k string) (kms.Where, error) {
	w, err := p.Provider.Where(k)
	w.CAFile = p.file
	return w, err
}

// On a machine whose identity is the platform's, custodian and vault are one.
func TestOneLoginForTwoIsSaid(t *testing.T) {
	w := newWorld(t)
	a := w.approver("a")
	var out bytes.Buffer
	say := slog.New(slog.NewTextHandler(&out, nil))
	if _, err := Init(ctx, say, w.base, vaultID, plain(), a.target); err != nil || strings.Contains(out.String(), "same login") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	a.target.Identity = w.identity("a", "open wrap")
	a.target.Custodian = a.target.Identity
	if _, err := Init(ctx, say, w.base, vaultID, plain(), a.target); err != nil || !strings.Contains(out.String(), "same login") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

// An approval, and who an approver is, have one spelling each.
func TestAnApprovalHasOneSpelling(t *testing.T) {
	w, a, b := installed(t)
	approval := strings.TrimSpace(a.approve(w.request(Switch, b.target)))
	pin, err := PinOf(a.target.Approver)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := approved(approval, pin); err != nil {
		t.Fatal(err)
	}
	for _, other := range kmstest.Spellings(approval) {
		if _, _, err := approved(other, pin); err == nil && strings.TrimSpace(other) != approval {
			t.Errorf("approved by %q", other)
		}
	}
	proof := strings.TrimSpace(a.target.Approver)
	for _, other := range kmstest.Spellings(proof) {
		if _, err := PinOf(other); err == nil && strings.TrimSpace(other) != proof {
			t.Errorf("an approver by %q", other)
		}
	}
}

// linked is the directory in use.
func (w *world) linked() string { l, _ := os.Readlink(filepath.Join(w.base, link)); return l }

// run is the command of a vault whose database keeps a record of its versions.
func (w *world) run(c Command, args ...string) (string, error) {
	w.t.Helper()
	var out bytes.Buffer
	c.Program, c.Kinds, c.Log, c.Stdout, c.Stderr = "x", []string{"op", "res"}, log, &out, io.Discard
	err := c.Run(ctx, append([]string{args[0], "-base", w.base}, args[1:]...))
	return strings.TrimSpace(out.String()), err
}

// A number names one key for ever, also when the set is an older one that was put back.
func TestANumberIsNotUsedAgain(t *testing.T) {
	w, a, _ := installed(t)
	known := 0
	c := Command{New: func(string) ([]byte, error) { return key(9), nil }, Highest: func(context.Context, string) (int, error) { return known, nil }}
	add := func() Key {
		t.Helper()
		dir, err := w.run(c, "add", "-kind", "op", "-custodian", a.target.Custodian)
		if err != nil {
			t.Fatal(err)
		}
		s, err := Load(filepath.Join(dir, "current"))
		if err != nil {
			t.Fatal(err)
		}
		names, err := s.Names("op")
		if err != nil {
			t.Fatal(err)
		}
		return names[len(names)-1]
	}
	if n := add(); n.Version != 3 {
		t.Errorf("made %s", n)
	}
	known = 7
	if n := add(); n.Version != 8 {
		t.Errorf("made %s, and the database knows of op.7", n)
	}
	c.Highest = func(context.Context, string) (int, error) { return 0, errors.New("no database") }
	if _, err := w.run(c, "add", "-kind", "op", "-custodian", a.target.Custodian); err == nil {
		t.Error("made a key and did not know which numbers were used")
	}
	// Removed ones count too.
	c.Highest = nil
	c.Disposable = func(context.Context, Key) (bool, error) { return true, nil }
	c.Needed = unused
	dir, err := w.run(c, "remove", "-key", "op.2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.run(c, "activate", "-prepared", dir); err != nil {
		t.Fatal(err)
	}
	if n := add(); n.Version != 3 {
		t.Errorf("made %s, and op.2 was removed", n)
	}
}

// The newest goes only if it was never in use, and never the last of its kind.
func TestTheNewestIsRemovedOnlyIfItWasNeverUsed(t *testing.T) {
	w, _, _ := installed(t)
	c := Command{Needed: unused}
	if _, err := w.run(c, "remove", "-key", "op.2"); err == nil {
		t.Error("removed the newest")
	}
	never := false
	c.Disposable = func(_ context.Context, n Key) (bool, error) { return never, nil }
	if _, err := w.run(c, "remove", "-key", "op.2"); err == nil {
		t.Error("removed the newest, which was in use")
	}
	never = true
	if _, err := w.run(c, "remove", "-key", "op.2", "-key", "op.1"); err == nil {
		t.Error("removed every op")
	}
	if _, err := w.run(c, "remove", "-key", "res.1"); err == nil {
		t.Error("removed the only res")
	}
	if _, err := w.run(c, "remove", "-key", "op.2"); err != nil {
		t.Error(err)
	}
}

// Whoever keeps the record is told before the link moves, and can stop it.
func TestActivatingIsAskedFirst(t *testing.T) {
	w, a, b := installed(t)
	var said []string
	var refuse error
	c := Command{New: func(string) ([]byte, error) { return key(9), nil }, Needed: unused,
		Activating: func(_ context.Context, vault string, added Keys, removed []Key) error {
			said = append(said, fmt.Sprint(vault == vaultID, added.names(), stringsOf(removed)))
			for n, k := range added {
				if n.Version == 3 && !bytes.Equal(k, key(9)) {
					t.Errorf("%s is another key", n)
				}
			}
			return refuse
		}}
	dir, err := w.run(c, "add", "-kind", "op", "-custodian", a.target.Custodian)
	if err != nil {
		t.Fatal(err)
	}
	before := w.linked()
	refuse = errors.New("no database")
	if _, err := w.run(c, "activate", "-prepared", dir); err == nil || w.linked() != before {
		t.Errorf("err = %v, and the vault is at %s", err, w.linked())
	}
	refuse = nil
	if _, err := w.run(c, "activate", "-prepared", dir); err != nil {
		t.Fatal(err)
	}
	if dir, err = w.run(c, "remove", "-key", "op.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.run(c, "activate", "-prepared", dir); err != nil {
		t.Fatal(err)
	}
	if want := "[true [op.3] []|true [op.3] []|true [] [op.1]]"; strings.Join(strings.Fields(fmt.Sprint("[", strings.Join(said, "|"), "]")), " ") != strings.Join(strings.Fields(want), " ") {
		t.Errorf("told %q", said)
	}
	// A move changes no key.
	said = nil
	w.must(PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target))))
	if len(said) != 0 {
		t.Errorf("told %q of a move", said)
	}
}

func TestNoMoveWhileAPlainCopyMayBeThere(t *testing.T) {
	w, _, b := installed(t)
	args := []string{"request-switch", "-kms", b.target.KMS, "-identity", b.target.Identity, "-custodian", b.target.Custodian, "-approver", b.target.Approver}
	for kind, name := range b.target.Keys {
		args = append(args, "-kms-key", kind+"="+name)
	}
	c := Command{PlainIs: "a safe"}
	if _, err := w.run(c, args...); err == nil || !strings.Contains(err.Error(), "a safe") {
		t.Errorf("err = %v", err)
	}
	still := errors.New("KEK_FILE names one")
	c.PlainThere = func() error { return still }
	if _, err := w.run(c, "forgotten"); !errors.Is(err, still) {
		t.Errorf("recorded, and there is a copy: %v", err)
	}
	still = nil
	for range 2 {
		if _, err := w.run(c, "forgotten"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.run(c, args...); err != nil {
		t.Error(err)
	}
}

// However the request came about, the move itself asks as well.
func TestNoSwitchWhileAPlainCopyMayBeThere(t *testing.T) {
	w, a, b := installed(t)
	approval := filepath.Join(w.dir, "approval")
	if err := os.WriteFile(approval, []byte(a.approve(w.request(Switch, b.target))), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"switch", "-approval", approval, "-kms", b.target.KMS, "-identity", b.target.Identity, "-custodian", b.target.Custodian, "-approver", b.target.Approver}
	for kind, name := range b.target.Keys {
		args = append(args, "-kms-key", kind+"="+name)
	}
	c := Command{PlainIs: "a safe"}
	if _, err := w.run(c, args...); err == nil || !strings.Contains(err.Error(), "a safe") {
		t.Errorf("err = %v", err)
	}
	if _, err := w.run(c, "forgotten"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.run(c, args...); err != nil {
		t.Error(err)
	}
}

// What was said of the keys of an earlier set says nothing of this one's, which come from a
// plain copy.
func TestTheFirstSetForgetsNothing(t *testing.T) {
	w := newWorld(t)
	record := filepath.Join(w.base, forgottenFile)
	if err := os.WriteFile(record, []byte("earlier\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.must(Init(ctx, log, w.base, vaultID, plain(), w.approver("a").target))
	if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an old record of destroyed keys stays: %v", err)
	}
}

// check by kind needs that kind's identity alone.
func TestCheckByKind(t *testing.T) {
	w, _, _ := installed(t)
	if out, err := w.run(Command{}, "check", "-kind", "op"); err != nil || strings.Contains(out, "res.1") || !strings.Contains(out, "op.1") {
		t.Errorf("%q, %v", out, err)
	}
}

// With the previous KMS retired, new keys do not name the move that left it any more. So
// after a rotation, or once all are wrapped again, no key of the set does, and it is still
// the same vault on the same KMS.
func TestKeysChangeAfterARetirement(t *testing.T) {
	for name, change := range map[string]func(*world, *approver) (string, error){
		"rewrap": func(w *world, b *approver) (string, error) {
			return PrepareRewrap(ctx, log, w.base, b.target.Custodian, "")
		},
		"the last old one goes": func(w *world, b *approver) (string, error) {
			w.must2(PrepareAdd(ctx, log, w.base, Keys{{"op", 3}: key(4), {"res", 2}: key(5)}, b.target.Custodian, ""))
			return PrepareRemove(ctx, log, w.base, []Key{{"op", 1}, {"op", 2}, {"res", 1}}, unused)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, a, b := installed(t)
			w.must(PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target))))
			w.must(PrepareRetire(ctx, log, w.base, a.approve(w.request(Retire, Target{}))))
			dir, err := change(w, b)
			if err != nil {
				t.Fatal(err)
			}
			if err := Activate(w.base, dir); err != nil {
				t.Fatal(err)
			}
			// And it can move on.
			w.must(PrepareSwitch(ctx, log, w.base, a.target, b.approve(w.request(Switch, a.target))))
		})
	}
	// With the previous KMS kept, a set whose keys do not name it is no change of this vault.
	w, a, b := installed(t)
	w.must(PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target))))
	now, err := LoadActive(w.base)
	if err != nil {
		t.Fatal(err)
	}
	d, err := now.Current.with(ctx, log, plain(), plain(), b.target.Custodian, wrapped.Pins{Approver: mustPin(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(t.TempDir(), "next")
	if err := d.write(next); err != nil {
		t.Fatal(err)
	}
	set, err := Load(next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := follows(now.Current, set, w.base); err == nil {
		t.Error("a set that forgot the previous KMS was taken, and it was not retired")
	}
}

func mustPin(t *testing.T, a *approver) string {
	t.Helper()
	pin, err := PinOf(a.target.Approver)
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

// The same with a login for each kind of key, one of which has had no new key since the
// retirement: all its keys name the move, and none of the other kind's does.
func TestOneKindChangesAfterARetirement(t *testing.T) {
	w, a, b := installed(t)
	for _, x := range []*approver{a, b} {
		dir := filepath.Join(w.dir, "each-"+x.at)
		for _, kind := range []string{"op", "res"} {
			if err := os.MkdirAll(filepath.Join(dir, kind), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, kind, settingsFile), []byte("AT="+x.at+"\nMAY=open\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		x.target.Identity = dir
	}
	w.must(PrepareSwitch(ctx, log, w.base, b.target, a.approve(w.request(Switch, b.target))))
	w.must(PrepareRetire(ctx, log, w.base, a.approve(w.request(Retire, Target{}))))
	w.must(PrepareAdd(ctx, log, w.base, Keys{{"op", 3}: key(4)}, b.target.Custodian, ""))
	w.must(PrepareRemove(ctx, log, w.base, []Key{{"op", 1}, {"op", 2}}, unused))
	w.opens(Keys{{"op", 3}: key(4), {"res", 1}: key(3)})
	w.must(PrepareAdd(ctx, log, w.base, Keys{{"op", 4}: key(5)}, b.target.Custodian, ""))
	w.must(PrepareSwitch(ctx, log, w.base, a.target, b.approve(w.request(Switch, a.target))))
}

// From the review. After a retirement and a rewrap no key names the move any more. What was
// refused before has to be refused still.
func TestAfterARetirementAndARewrapTheSameIsRefused(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	inUse := func() string {
		l, err := os.Readlink(filepath.Join(w.base, link))
		if err != nil {
			t.Fatal(err)
		}
		return filepath.Join(w.base, l)
	}
	s, err := look(ctx, log, w.base)
	if err != nil {
		t.Fatal(err)
	}
	pins := s.live()
	pins.Previous, pins.Move = "", ""
	if d, err := s.Current.with(ctx, log, s.keys, nil, b.target.Custodian, pins); err != nil {
		t.Log("wrapping without the previous one:", err)
	} else {
		dir, err := build(w.base, w.state(), d, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := Activate(w.base, dir); err == nil {
			t.Error("the previous KMS was forgotten without its approver")
		}
	}
	before := w.keep(inUse())
	w.must(PrepareRetire(ctx, log, w.base, a.approve(w.request(Retire, Target{}))))
	retired := w.keep(inUse())
	w.must(PrepareRewrap(ctx, log, w.base, b.target.Custodian, ""))
	cur, err := Load(Current(w.base))
	if err != nil {
		t.Fatal(err)
	}
	if said, err := cur.said(); err != nil || said.Move != "" || said.Previous != "" {
		t.Errorf("after the rewrap the keys name move %q, previous %q, %v", said.Move, said.Previous, err)
	}
	for name, dir := range map[string]string{"from before the retirement": before, "retired, before the rewrap": retired} {
		for _, from := range []string{"", w.state()} { // as it was, and said to be of the state there is
			if err := Activate(w.base, w.putBack(dir, from)); err == nil {
				t.Errorf("activated a copy %s", name)
			}
		}
	}
	if err := copyTree(filepath.Join(before, "previous"), filepath.Join(inUse(), "previous")); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareBack(ctx, log, w.base); err == nil {
		t.Error("back after a retirement")
	}
	if err := os.RemoveAll(filepath.Join(inUse(), "previous")); err != nil {
		t.Fatal(err)
	}
	c := w.approver("c")
	w.move(b, c)
	w.must(PrepareBack(ctx, log, w.base))
	if w.at() != "b" {
		t.Error("back is on", w.at())
	}
}

// A set remembers which versions there were through a move: the newest can be among them,
// when it was never in use, and the database may be an older one.
func TestAMoveKeepsWhatWasRemoved(t *testing.T) {
	w, a, b := installed(t)
	c := Command{New: func(string) ([]byte, error) { return key(9), nil }, Needed: unused,
		Disposable: func(context.Context, Key) (bool, error) { return true, nil }}
	dir, err := w.run(c, "remove", "-key", "op.2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.run(c, "activate", "-prepared", dir); err != nil {
		t.Fatal(err)
	}
	w.move(a, b)
	if dir, err = w.run(c, "add", "-kind", "op", "-custodian", b.target.Custodian, "-previous-custodian", a.target.Custodian); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "current", "op.3")); err != nil {
		t.Errorf("a new key got the number of one that was removed: %v", err)
	}
}
