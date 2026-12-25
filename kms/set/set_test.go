package set

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	if err := Tidy(w.base); err != nil {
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
func (w *world) snapshot() string {
	var b strings.Builder
	_ = filepath.WalkDir(w.base, func(p string, e os.DirEntry, _ error) error {
		if e.Name() == requestFile {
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
	if err := os.WriteFile(filepath.Join(w.base, requestFile), request, 0o600); err != nil {
		t.Fatal(err) // Activate closed it; the same one asked again
	}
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
	w.refused("a third KMS", "previous KMS that is not retired", err, before)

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
		"a target identity of another KMS":    {"current set", func(t *Target) { t.Custodian = w.identity("c", "wrap") }, ""},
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
	if err := Tidy(w.base); err != nil {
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
	_, err := PrepareIdentity(ctx, log, w.base, w.identity("c", "open"))
	w.refused("an identity for another KMS", "was not taken", err, before)
	w.must(PrepareIdentity(ctx, log, w.base, w.identity("b", "open renewed")))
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
	if strings.ContainsAny(words, "\x1b\r") {
		t.Errorf("control characters reach the approver: %q", words)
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
		_, err := PrepareRemove(ctx, log, w.base, []Key{n})
		w.refused("removing "+n.String(), "not an older version", err, before)
	}
	w.must(PrepareRemove(ctx, log, w.base, []Key{{"op", 1}}))
	left := plain()
	delete(left, Key{"op", 1})
	w.opens(left)
	if form("previous", "op.1") != "" {
		t.Error("the previous set still has it")
	}
	w.must(PrepareBack(ctx, log, w.base))
	w.opens(left)
}

// A site that reads gets no more than it uses, and has to open it as itself.
func TestDerive(t *testing.T) {
	w, a, b := installed(t)
	w.move(a, b)
	out := filepath.Join(w.dir, "site")
	if err := Derive(ctx, log, w.base, w.identity("b", "nothing"), out, []string{"op"}); err == nil {
		t.Error("derived for an identity that opens nothing")
	}
	if err := Derive(ctx, log, w.base, w.identity("b", "open as site"), out, []string{"op"}); err != nil {
		t.Fatal(err)
	}
	vault, keys, err := OpenCurrent(ctx, log, out, "op")
	if err != nil || vault != vaultID || len(keys) != 2 {
		t.Errorf("vault %q, %d keys, %v", vault, len(keys), err)
	}
	if _, err := os.Stat(filepath.Join(out, "res.1")); err == nil {
		t.Error("it has a key it does not use")
	}
}

// Every directory of a new set is on the disk before the link names it, or a power cut
// could leave the vault with a link to files that are not there.
func TestANewSetIsSyncedBeforeItIsUsed(t *testing.T) {
	w, a, b := installed(t)
	was := syncDir
	t.Cleanup(func() { syncDir = was })
	var synced []string
	syncDir = func(dir string) error {
		at, _ := os.Readlink(filepath.Join(w.base, link))
		rel, _ := filepath.Rel(w.base, dir)
		synced = append(synced, at+" "+rel)
		return was(dir)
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
		if !slices.Contains(synced, old+" "+d) {
			t.Errorf("%s was not synced while the old set was in use: %q", d, synced)
		}
	}
	if synced[len(synced)-1] != name+" ." {
		t.Errorf("the last sync was %q, want the directory with the new link", synced[len(synced)-1])
	}
}
