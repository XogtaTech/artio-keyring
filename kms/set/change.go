package set

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// Target is a KMS a vault is to use: which, its key for each kind, and the vault's
// identity for it, a directory as Set has one.
type Target struct {
	KMS      string
	Keys     map[string]string
	Identity string
	// Custodian is the identity that may wrap and not open, and Approver what
	// NewApprover gave for this KMS.
	Custodian, Approver string
}

// state is a vault's keys as a change starts from them: all open, and what they say
// of the KMS before.
type state struct {
	*Active
	keys Keys
	pins wrapped.Pins
	// kept is whether there is a previous KMS that nobody retired. Its set is then
	// Previous, unless err is why not.
	kept bool
	err  error
}

func look(ctx context.Context, log *slog.Logger, base string) (*state, error) {
	a, err := LoadActive(base)
	if err != nil {
		return nil, err
	}
	s := &state{Active: a}
	if s.keys, s.pins, err = a.Current.Open(ctx, log); err != nil {
		return nil, err
	}
	s.kept, s.err = a.Current.keepsPrevious(s.pins)
	if s.kept && a.Previous == nil {
		s.err = errors.New("the vault's keys name a previous KMS that was not retired, and its set is not here: restore it from the operator's copy, or have its approver retire it")
	}
	if s.err != nil {
		s.keys.Clear()
		return nil, s.err
	}
	return s, nil
}

// keepsPrevious is whether the keys of a set, whose pins these are, name a previous
// KMS that its approver has not retired.
func (s *Set) keepsPrevious(pins wrapped.Pins) (bool, error) {
	if pins.Previous == "" {
		return false, nil
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, retirementFile)) // #nosec G304 -- the vault's own key directory
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	st, _, err := approved(string(b), pins.Previous)
	if err != nil {
		return true, fmt.Errorf("the retirement of the previous KMS: %w", err)
	}
	if st.Action != Retire || st.Vault != s.Vault || st.Move != pins.Move {
		return true, errors.New("the retirement of the previous KMS is of another vault or another move")
	}
	return false, nil
}

// live are the pins for a key made now: without a previous KMS that was retired.
func (s *state) live() wrapped.Pins {
	if s.kept {
		return s.pins
	}
	return wrapped.Pins{Approver: s.pins.Approver}
}

// Init makes a vault's first set, of keys that were kept elsewhere until now. There is
// no KMS yet whose approver could be asked: whoever runs it has the keys in the clear.
func Init(ctx context.Context, log *slog.Logger, base, vault string, keys Keys, to Target) (dir string, err error) {
	unlock, err := lock(base)
	if err != nil {
		return "", err
	}
	defer unlock()
	if _, err := os.Lstat(filepath.Join(base, link)); !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%s has a key set already", base)
	}
	// These keys have a plain copy, whatever was recorded of an earlier set's.
	if err := os.Remove(filepath.Join(base, forgottenFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	pin, err := PinOf(to.Approver)
	if err != nil {
		return "", err
	}
	d, err := wrapAll(ctx, log, vault, keys, to, wrapped.Pins{Approver: pin})
	if err != nil {
		return "", err
	}
	return proved(ctx, log, base, nothingYet, d, nil, keys)
}

// wrapAll wraps keys for a target, with its custodian.
func wrapAll(ctx context.Context, log *slog.Logger, vault string, keys Keys, to Target, pins wrapped.Pins) (*draft, error) {
	d := &draft{Meta: Meta{Vault: vault, KMS: to.KMS, Keys: to.Keys}, forms: map[Key]string{}, from: to.Identity, files: map[string]string{}}
	if len(keys) == 0 {
		return d, nil
	}
	seen := map[string]bool{}
	for _, name := range to.Keys {
		if seen[name] {
			return nil, fmt.Errorf("the KMS key %s is to wrap two kinds of the vault's keys: whoever may open one could open both. Give each its own", name)
		}
		seen[name] = true
	}
	k, err := d.keeper(to.Custodian, log)
	if err != nil {
		return nil, fmt.Errorf("the custodian: %w", err)
	}
	defer k.Close(ctx)
	// The custodian has to go where the vault's identity goes, which is what an approver
	// signed for: what it asks for passes through there in the clear.
	for kind := range to.Keys {
		id, err := d.keeper(identityFor(to.Identity, kind), log)
		if err != nil {
			return nil, fmt.Errorf("the identity for %s: %w", kind, err)
		}
		if id.Places[kind] != k.Places[kind] {
			return nil, fmt.Errorf("the custodian's settings name another place for the %s key than the vault's identity: %w", kind, wrapped.ErrPlace)
		}
		// As with a machine's own identity, which is one for all. It works, and there is
		// no custodian then.
		if sameLogin(to.Custodian, identityFor(to.Identity, kind)) {
			log.Warn("the custodian and the vault are the same login to the KMS: whoever has the vault host can wrap its keys as well as open them", "kms", to.KMS, "kind", kind)
		}
	}
	// Never a reason to fail: an identity that may only wrap cannot read a key's
	// settings, and need not.
	for kind, name := range to.Keys {
		for _, w := range k.Warnings(ctx, kind) {
			log.Warn("KMS key "+name+": "+w, "kind", kind)
		}
	}
	for n, key := range keys {
		if d.forms[n], err = k.Wrap(ctx, wrapped.Binding{VaultID: vault, Kind: n.Kind, Version: n.Version}, pins, key); err != nil {
			return nil, fmt.Errorf("wrapping %s: %w", n, err)
		}
	}
	return d, nil
}

// nothingYet is what a first set is made from.
const nothingYet = "nothing"

// proved builds a directory and opens every key in it, with the vault's identity from
// there: each has to be the one it was made from.
func proved(ctx context.Context, log *slog.Logger, base, from string, current *draft, previous *Set, keys Keys) (dir string, err error) {
	dir, err = build(base, from, current, previous)
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(dir)
			dir = ""
		}
	}()
	for _, side := range []string{"current", "previous"} {
		if side == "previous" && previous == nil {
			break
		}
		if err := holds(ctx, log, filepath.Join(dir, side), keys); err != nil {
			return dir, fmt.Errorf("the %s set: %w", side, err)
		}
	}
	return dir, nil
}

// holds is whether a set opens to exactly these keys.
func holds(ctx context.Context, log *slog.Logger, dir string, keys Keys, kinds ...string) error {
	s, err := Load(dir)
	if err != nil {
		return err
	}
	got, _, err := s.Open(ctx, log, kinds...)
	if err != nil {
		return err
	}
	defer got.Clear()
	if !slices.Equal(got.names(), keys.names()) {
		return fmt.Errorf("it has the keys %s, and not %s", strings.Join(got.names(), " "), strings.Join(keys.names(), " "))
	}
	for n, key := range keys {
		if subtle.ConstantTimeCompare(got[n], key) != 1 {
			return fmt.Errorf("%s does not open to the key the vault uses", n)
		}
	}
	return nil
}

// side describes a KMS for a statement, with where each key is.
func (m Meta) side(identity, pin, digest string, log *slog.Logger) (Side, error) {
	side := Side{KMS: m.KMS, Keys: map[string]KMSKey{}, Approver: pin, Digest: digest}
	for kind, name := range m.Keys {
		k, err := m.keeper(identityFor(identity, kind), log)
		if err != nil {
			return Side{}, err
		}
		if side.Keys[kind], _, err = m.where(k.Provider, name); err != nil {
			return Side{}, err
		}
	}
	return side, nil
}

// statement is what a change from here asks the approver of the KMS in question for:
// for a switch the one in use, for a retirement the one before.
func (s *state) statement(action string, to Target, log *slog.Logger) (Statement, error) {
	st := Statement{Product: product, Action: action, Vault: s.Current.Vault}
	cur := s.Current
	digest, err := cur.digest()
	if err != nil {
		return st, err
	}
	here, err := cur.side(filepath.Join(cur.Dir, identityDir), s.pins.Approver, digest, log)
	if err != nil {
		return st, err
	}
	if action == Retire {
		// Not the digest nor the keys: a rotation before it is used does not change
		// what is given up.
		here.Digest = ""
		st.To, st.Move = here, s.pins.Move
		if s.Previous == nil {
			// It is gone. Who decides over it is in the keys.
			st.From = Side{KMS: "(its set is not on the vault host)", Approver: s.pins.Previous}
			return st, nil
		}
		st.From, err = s.Previous.side(filepath.Join(s.Previous.Dir, identityDir), s.pins.Previous, "", log)
		return st, err
	}
	st.From, st.Keys = here, s.keys.names()
	pin, err := PinOf(to.Approver)
	if err != nil {
		return st, err
	}
	st.To, err = Meta{Vault: cur.Vault, KMS: to.KMS, Keys: to.Keys}.side(to.Identity, pin, "", log)
	return st, err
}

// Request writes the request for an approval, and returns it. It is open until it is
// used or another takes its place.
func Request(ctx context.Context, log *slog.Logger, base, action string, to Target, valid time.Duration) ([]byte, error) {
	unlock, err := lock(base)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, err := lookFor(ctx, log, base, action)
	if err != nil {
		return nil, err
	}
	defer s.keys.Clear()
	st, err := s.statement(action, to, log)
	if err != nil {
		return nil, err
	}
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	st.Random, st.Expires = hex.EncodeToString(n), time.Now().Add(valid).UTC().Truncate(time.Second)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	path := filepath.Join(base, requestFile)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return raw, writeFile(path, raw)
}

// lookFor is look for an action, and whether the vault is in a state for it.
func lookFor(ctx context.Context, log *slog.Logger, base, action string) (*state, error) {
	s, err := look(ctx, log, base)
	if err != nil && action == Retire {
		// The set of the previous KMS may be what is lost. Its approver decides all the
		// same; only the keys' pins are needed.
		s, err = lookWithoutPrevious(ctx, log, base)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case action == Switch && s.kept:
		err = errors.New("the vault has a previous KMS that is not retired; a third one is refused until it is: request-retire, and then retire with its approver's signature")
	case action == Retire && !s.kept:
		err = errors.New("the vault has no previous KMS to retire")
	}
	if err != nil {
		s.keys.Clear()
		return nil, err
	}
	return s, nil
}

func lookWithoutPrevious(ctx context.Context, log *slog.Logger, base string) (*state, error) {
	cur, err := Load(filepath.Join(base, link, "current"))
	if err != nil {
		return nil, err
	}
	s := &state{Active: &Active{Base: base, Current: cur}}
	if s.keys, s.pins, err = cur.Open(ctx, log); err != nil {
		return nil, err
	}
	s.kept, err = cur.keepsPrevious(s.pins)
	if err != nil {
		s.keys.Clear()
	}
	return s, err
}

// allowed checks an approval for what is about to be done, against the pin in the
// vault's own keys and the request this host made.
func (s *state) allowed(approval, action, pin string, to Target, log *slog.Logger) (Statement, error) {
	st, err := usable(s.Base, approval, pin)
	if err != nil {
		return st, err
	}
	want, err := s.statement(action, to, log)
	if err != nil {
		return st, err
	}
	if !st.same(want) {
		return st, errors.New("the approval is of something else: the vault's keys, or the KMS it is to move to, are not what the request said")
	}
	return st, nil
}

// usable is whether an approval is by pin's holder, of the request that is open here,
// and not too old.
func usable(base, approval, pin string) (Statement, error) {
	st, signed, err := approved(approval, pin)
	if err != nil {
		return st, err
	}
	open, err := os.ReadFile(filepath.Join(base, requestFile)) // #nosec G304 -- the vault's own key directory
	if err != nil || subtle.ConstantTimeCompare(open, signed) != 1 {
		return st, errors.New("the approval is not of the request that is open on this host; it was used, or a later request took its place")
	}
	if !time.Now().Before(st.Expires) {
		return st, fmt.Errorf("the approval was valid until %s", st.Expires.Format(time.RFC1123))
	}
	return st, nil
}

// PrepareSwitch builds a vault's set under another KMS, another key there or another
// approver, beside the one in use, and proves it. Nothing changes until Activate.
func PrepareSwitch(ctx context.Context, log *slog.Logger, base string, to Target, approval string) (dir string, err error) {
	unlock, err := lock(base)
	if err != nil {
		return "", err
	}
	defer unlock()
	s, err := lookFor(ctx, log, base, Switch)
	if err != nil {
		return "", err
	}
	defer s.keys.Clear()
	st, err := s.allowed(approval, Switch, s.pins.Approver, to, log)
	if err != nil {
		return "", err
	}
	d, err := wrapAll(ctx, log, s.Current.Vault, s.keys, to,
		wrapped.Pins{Approver: st.To.Approver, Previous: s.pins.Approver, Move: st.Random})
	if err != nil {
		return "", err
	}
	d.files[approvalFile] = strings.TrimSpace(approval) + "\n"
	removed, err := s.Current.lines(removedFile)
	if err != nil {
		return "", err
	}
	if len(removed) > 0 {
		d.files[removedFile] = strings.Join(removed, "\n") + "\n"
	}
	from, err := s.digest()
	if err != nil {
		return "", err
	}
	return proved(ctx, log, base, from, d, s.Current, s.keys)
}

// PrepareBack builds the way back to the previous KMS. It needs that KMS alone: not
// the one in use, which may be why, and no approval. The set it leaves is given up, and
// the one it goes to says so: what approved the move it came back from is of a vault
// that had not made it.
func PrepareBack(ctx context.Context, log *slog.Logger, base string) (dir string, err error) {
	unlock, err := lock(base)
	if err != nil {
		return "", err
	}
	defer unlock()
	a, err := LoadActive(base)
	if err != nil && (a == nil || a.Current == nil) {
		return "", err
	}
	if err != nil || a.Previous == nil {
		return "", errors.Join(errors.New("there is no previous set to go back to"), err)
	}
	keys, pins, err := a.Previous.Open(ctx, log)
	if err != nil {
		return "", err
	}
	defer keys.Clear()
	// The keys in use cannot be opened to ask, so their names and what they say in the
	// clear are compared. A retirement is final wherever it is found.
	if err := a.sameNames(); err != nil {
		return "", err
	}
	said, err := a.Current.said()
	if err != nil {
		return "", err
	}
	if said.Previous != pins.Approver {
		return "", errors.New("the previous set is not of the KMS that the vault's keys name as the one before")
	}
	if kept, err := a.Current.keepsPrevious(said.Pins); err != nil || !kept {
		return "", errors.Join(errors.New("the previous KMS was retired; there is no way back to it"), err)
	}
	d, err := a.Previous.with(ctx, log, nil, nil, "", wrapped.Pins{})
	if err != nil {
		return "", err
	}
	d.files[abandonedFile] += said.Move + "\n"
	from, err := a.digest()
	if err != nil {
		return "", err
	}
	return proved(ctx, log, base, from, d, nil, keys)
}

// spoken is what a set's keys say in the clear, unproved: their pins, and the place of
// each kind.
type spoken struct {
	wrapped.Pins
	places map[string]string
}

func (s *Set) said() (sp spoken, err error) {
	names, err := s.Names()
	if err != nil {
		return sp, err
	}
	sp.places = map[string]string{}
	var all []wrapped.Pins
	for _, n := range names {
		form, err := os.ReadFile(filepath.Join(s.Dir, n.String())) // #nosec G304 -- a key's own file
		if err != nil {
			return sp, err
		}
		p, err := wrapped.Said(string(form))
		if err != nil {
			return sp, fmt.Errorf("%s: %w", n, err)
		}
		if at := sp.places[n.Kind]; at != "" && at != p.Place {
			return sp, fmt.Errorf("the %s keys of a set are of two places", n.Kind)
		}
		sp.places[n.Kind] = p.Place
		all = append(all, p)
	}
	sp.Pins, err = wrapped.Join(all...)
	return sp, err
}

func (a *Active) sameNames() error {
	cur, err1 := a.Current.Names()
	prev, err2 := a.Previous.Names()
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	if !slices.Equal(cur, prev) {
		return fmt.Errorf("the previous set has the keys %s and the one in use %s: a key was made that the previous KMS does not have",
			strings.Join(stringsOf(prev), " "), strings.Join(stringsOf(cur), " "))
	}
	return nil
}

// PrepareAdd builds the sets with new keys: a rotation. Under a previous KMS that is
// kept the keys are wrapped as well, with its custodian, or none is made.
func PrepareAdd(ctx context.Context, log *slog.Logger, base string, add Keys, custodian, previousCustodian string) (dir string, err error) {
	return prepareKeys(ctx, log, base, custodian, previousCustodian, "no key was made", func(have Keys) (wrap, all Keys, err error) {
		all = maps.Clone(have)
		for n, key := range add {
			if have[n] != nil {
				return nil, nil, fmt.Errorf("there is a %s already", n)
			}
			all[n] = key
		}
		return add, all, nil
	})
}

// PrepareRewrap builds the sets with every key wrapped again, under the KMS key's
// current version: so that an older version can be retired there.
func PrepareRewrap(ctx context.Context, log *slog.Logger, base, custodian, previousCustodian string) (dir string, err error) {
	return prepareKeys(ctx, log, base, custodian, previousCustodian, "nothing was wrapped again", func(have Keys) (wrap, all Keys, err error) {
		return have, have, nil
	})
}

// PrepareRemove builds the sets without old versions that no row needs any more, which
// needed asks the vault's database: it gets the key as well, which it does not keep. The newest of a kind stays.
func PrepareRemove(ctx context.Context, log *slog.Logger, base string, remove []Key, needed Needed) (dir string, err error) {
	return prepareRemove(ctx, log, base, remove, needed, nil)
}

// prepareRemove is PrepareRemove, and takes the newest as well if disposable says that it
// was never in use.
func prepareRemove(ctx context.Context, log *slog.Logger, base string, remove []Key, needed Needed,
	disposable func(context.Context, Key) (bool, error)) (dir string, err error) {
	return prepareKeys(ctx, log, base, "", "", "nothing was removed", func(have Keys) (wrap, all Keys, err error) {
		all = maps.Clone(have)
		for _, n := range remove {
			newer, others := false, 0
			for o := range all {
				newer = newer || (o.Kind == n.Kind && o.Version > n.Version)
				if o.Kind == n.Kind && o != n {
					others++
				}
			}
			if !newer && have[n] != nil && others > 0 && disposable != nil {
				if newer, err = disposable(ctx, n); err != nil {
					return nil, nil, fmt.Errorf("nothing was removed: the vault's database did not say whether %s was ever in use: %w", n, err)
				}
			}
			if have[n] == nil || !newer {
				return nil, nil, fmt.Errorf("%s is not an older version that the vault has", n)
			}
			if in, err := needed(ctx, n, have[n]); err != nil {
				return nil, nil, fmt.Errorf("nothing was removed: the vault's database did not say whether %s is needed: %w", n, err)
			} else if in {
				return nil, nil, fmt.Errorf("nothing was removed: rows of the vault still need %s", n)
			}
			delete(all, n)
		}
		return nil, all, nil
	})
}

// prepareKeys builds sets with other keys than the ones in use, the same ones under
// both KMSs. choose says which of them are to be wrapped and which there are to be.
func prepareKeys(ctx context.Context, log *slog.Logger, base, custodian, previousCustodian, nothing string,
	choose func(have Keys) (wrap, all Keys, err error)) (dir string, err error) {
	unlock, err := lock(base)
	if err != nil {
		return "", err
	}
	defer unlock()
	s, err := look(ctx, log, base)
	if err != nil {
		return "", fmt.Errorf("%s: %w", nothing, err)
	}
	defer s.keys.Clear()
	wrap, all, err := choose(s.keys)
	if err != nil {
		return "", err
	}
	from, err := s.digest()
	if err != nil {
		return "", err
	}
	current, err := s.Current.with(ctx, log, wrap, all, custodian, s.live())
	if err != nil {
		return "", fmt.Errorf("%s: %w", nothing, err)
	}
	if !s.kept {
		return proved(ctx, log, base, from, current, nil, all)
	}
	const again = "It is possible again when that KMS answers, or when its approver has retired it"
	if err := holds(ctx, log, s.Previous.Dir, s.keys); err != nil {
		return "", fmt.Errorf("%s: the previous KMS is kept, so its set has to have the same keys, and it does not open the ones it has: %w. %s", nothing, err, again)
	}
	_, pins, err := openPins(ctx, log, s.Previous)
	if err != nil {
		return "", err
	}
	previous, err := s.Previous.with(ctx, log, wrap, all, previousCustodian, wrapped.Pins{Approver: pins.Approver})
	if err != nil {
		return "", fmt.Errorf("%s: the previous KMS is kept, and did not wrap it: %w. %s", nothing, err, again)
	}
	staged, err := os.MkdirTemp(base, staging)
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(staged)
	if err := previous.write(filepath.Join(staged, "set")); err != nil {
		return "", err
	}
	return proved(ctx, log, base, from, current, &Set{Dir: filepath.Join(staged, "set"), Meta: previous.Meta}, all)
}

func openPins(ctx context.Context, log *slog.Logger, s *Set) (Keys, wrapped.Pins, error) {
	keys, pins, err := s.Open(ctx, log)
	keys.Clear()
	return nil, pins, err
}

// with is this set as a draft, with the keys of wrap wrapped now and the others as they
// are. all, if not nil, are the ones it is to have.
func (s *Set) with(ctx context.Context, log *slog.Logger, wrap, all Keys, custodian string, pins wrapped.Pins) (*draft, error) {
	d, err := wrapAll(ctx, log, s.Vault, wrap, Target{KMS: s.KMS, Keys: s.Meta.Keys, Identity: filepath.Join(s.Dir, identityDir), Custodian: custodian}, pins)
	if err != nil {
		return nil, err
	}
	names, err := s.Names()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if all != nil && all[n] == nil {
			d.files[removedFile] += n.String() + "\n"
			continue
		}
		if d.forms[n] != "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.Dir, n.String())) // #nosec G304 -- a key's own file
		if err != nil {
			return nil, err
		}
		d.forms[n] = strings.TrimSpace(string(b))
	}
	for _, f := range records {
		b, err := os.ReadFile(filepath.Join(s.Dir, f)) // #nosec G304 -- as above
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		d.files[f] = string(b) + d.files[f]
	}
	return d, nil
}

// PrepareRetire builds the sets without the previous one, once its approver has signed
// that it is given up. The keys go on naming it; the signature stays beside them.
func PrepareRetire(ctx context.Context, log *slog.Logger, base, approval string) (dir string, err error) {
	unlock, err := lock(base)
	if err != nil {
		return "", err
	}
	defer unlock()
	s, err := lookFor(ctx, log, base, Retire)
	if err != nil {
		return "", err
	}
	defer s.keys.Clear()
	if _, err := s.allowed(approval, Retire, s.pins.Previous, Target{}, log); err != nil {
		return "", err
	}
	// Whether it answers is not asked: it may be gone, and its approver has decided. But with other keys in it one of the
	// two is wrong, and the one that is given up may be the right one.
	if s.Previous != nil {
		if err := s.Previous.agrees(ctx, log, s.keys); errors.Is(err, errOther) {
			return "", fmt.Errorf("the previous KMS was not given up: its set opens, and has another key than the one in use: %w", err)
		} else if err != nil {
			log.Warn("the previous KMS does not open its set, which was not compared before it is given up", "reason", err.Error())
		}
	}
	d, err := s.Current.with(ctx, log, nil, nil, "", wrapped.Pins{})
	if err != nil {
		return "", err
	}
	d.files[retirementFile] = strings.TrimSpace(approval) + "\n"
	from, err := s.digest()
	if err != nil {
		return "", err
	}
	return proved(ctx, log, base, from, d, nil, s.keys)
}

// PrepareIdentity builds the sets with a renewed identity, for the KMS in use or the
// previous one. Settings for another place do not open the keys (wrapped.Pins.Place),
// and are refused before anything is asked there.
func PrepareIdentity(ctx context.Context, log *slog.Logger, base, identity string, ofPrevious bool) (dir string, err error) {
	unlock, err := lock(base)
	if err != nil {
		return "", err
	}
	defer unlock()
	a, err := LoadActive(base)
	if err != nil {
		return "", err
	}
	cur, err := a.Current.with(ctx, log, nil, nil, "", wrapped.Pins{})
	if err != nil {
		return "", err
	}
	previous, renewed := a.Previous, "current"
	if ofPrevious {
		if previous == nil {
			return "", errors.New("the vault has no previous set")
		}
		renewed = "previous"
		d, err := previous.with(ctx, log, nil, nil, "", wrapped.Pins{})
		if err != nil {
			return "", err
		}
		d.from = identity
		staged, err := os.MkdirTemp(base, staging)
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(staged)
		previous = &Set{Dir: filepath.Join(staged, "set"), Meta: d.Meta}
		if err := d.write(previous.Dir); err != nil {
			return "", err
		}
	} else {
		cur.from = identity
	}
	from, err := a.digest()
	if err != nil {
		return "", err
	}
	if dir, err = build(base, from, cur, previous); err != nil {
		return "", err
	}
	s, err := Load(filepath.Join(dir, renewed))
	if err == nil {
		_, _, err = openPins(ctx, log, s)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("the identity does not open the vault's keys now, and was not taken: %w", err)
	}
	return dir, nil
}

// Activate makes a prepared directory the one in use, and closes the request.
//
// It may be long after, and other commands may have run. So it takes only what was made
// from the state the vault is in now, and asks again what allowed it: an approval that
// is still good, of the request that is open, or a previous KMS that nobody retired.
//
// The files can be other ones by then as well. So it opens the set, and compares it with
// the one in use (mayFollow), before anything changes.
func Activate(base, dir string) error {
	return activate(context.Background(), slog.Default(), base, dir, nil, "")
}

// activate is Activate. told is Command.Activating, and lost names the set in use
// if a person says that its KMS is gone for good.
func activate(ctx context.Context, log *slog.Logger, base, dir string, told func(context.Context, string, Keys, []Key) error, lost string) error {
	unlock, err := lock(base)
	if err != nil {
		return err
	}
	defer unlock()
	if filepath.Dir(filepath.Clean(dir)) != filepath.Clean(base) || !strings.HasPrefix(filepath.Base(dir), "set-") {
		return fmt.Errorf("%s is not a prepared set of %s", dir, base)
	}
	next, err := Load(filepath.Join(dir, "current"))
	if err != nil {
		return err
	}
	from, err := os.ReadFile(filepath.Join(dir, fromFile)) // #nosec G304 -- a prepared directory of ours
	if err != nil {
		return fmt.Errorf("%s was not prepared here: %w", dir, err)
	}
	state, closes := nothingYet, true
	var had []Key
	var now *Active
	if _, err := os.Lstat(filepath.Join(base, link)); err == nil {
		now, err = LoadActive(base)
		if err != nil {
			return err
		}
		if state, err = now.digest(); err != nil {
			return err
		}
		if had, err = now.Current.Names(); err != nil {
			return err
		}
		if closes, err = follows(now.Current, next, base); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if strings.TrimSpace(string(from)) != state {
		return errors.New("the vault's keys have changed since this was prepared. Prepare it again")
	}
	keys, _, err := next.Open(ctx, log)
	if err != nil {
		return fmt.Errorf("nothing has changed: the prepared set does not open with its KMS, %s: %w", next.KMS, err)
	}
	defer keys.Clear()
	if now != nil {
		if err := mayFollow(ctx, log, now, dir, next, keys, lost); err != nil {
			return fmt.Errorf("nothing has changed: %w", err)
		}
	}
	if told != nil {
		if err := next.tell(ctx, keys, had, told); err != nil {
			return fmt.Errorf("nothing has changed: %w", err)
		}
	}
	used := filepath.Join(dir, usedFile)
	if err := os.WriteFile(used, nil, 0o400); err != nil && !errors.Is(err, fs.ErrPermission) { // there from a try before
		return err
	}
	if err := errors.Join(own(base, dir), syncTree(dir)); err != nil {
		return err
	}
	if err := flip(base, dir); err != nil {
		return err
	}
	if !closes {
		return nil
	}
	if err := os.Remove(filepath.Join(base, requestFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// tell calls told with which of a set's keys are new and what is not in it any more, if anything is.
func (s *Set) tell(ctx context.Context, keys Keys, had []Key, told func(context.Context, string, Keys, []Key) error) error {
	var removed []Key
	for _, n := range had {
		if keys[n] == nil {
			removed = append(removed, n)
		}
	}
	added := Keys{}
	for n, k := range keys {
		if !slices.Contains(had, n) {
			added[n] = k
		}
	}
	if len(removed)+len(added) == 0 {
		return nil
	}
	return told(ctx, s.Vault, added, removed)
}

// follows is whether a set may take the place of the one in use, by what both say, and
// whether an open request is done with then: a rotation or a renewed identity leaves it.
func follows(now, next *Set, base string) (closes bool, err error) {
	if now.Vault != next.Vault {
		return false, errors.New("the prepared set is of another vault")
	}
	was, err := now.said()
	if err != nil {
		return false, err
	}
	is, err := next.said()
	if err != nil {
		return false, err
	}
	kept, err := now.keepsPrevious(was.Pins)
	if err != nil {
		return false, err
	}
	record := func(s *Set, f string) string {
		b, _ := os.ReadFile(filepath.Join(s.Dir, f)) // #nosec G304 -- a set's own file
		return string(b)
	}
	digest, err := now.digest()
	if err != nil {
		return false, err
	}
	gone, err := next.lines(abandonedFile)
	if err != nil {
		return false, err
	}
	approval := record(next, approvalFile)
	switch {
	case was.Approver == is.Approver && (was.Move == is.Move || (!kept && is.Move == "" && is.Previous == "")) &&
		maps.Equal(was.places, is.places) && approval == record(now, approvalFile):
		// The same KMS, in the same place: a rotation, an identity, or a retirement. After a
		// retirement no new key names the move, and in the end none does.
		if r := record(next, retirementFile); r != record(now, retirementFile) {
			if !kept {
				return false, errors.New("the previous KMS was retired already")
			}
			st, err := usable(base, r, was.Previous)
			if err != nil {
				return false, err
			}
			if st.Action != Retire || st.Vault != now.Vault || st.Move != was.Move {
				return false, errors.New("the approval is not of giving up this vault's previous KMS")
			}
			return true, nil
		}
		return false, nil
	case is.Approver == was.Previous && was.Move != "" && slices.Contains(gone, was.Move):
		if !kept {
			return false, errors.New("the previous KMS was retired; there is no way back to it")
		}
		return true, nil
	}
	st, err := usable(base, approval, was.Approver)
	if err != nil {
		return false, fmt.Errorf("the prepared set is of another KMS, or of another way to this one: %w", err)
	}
	if st.Action != Switch || st.Vault != now.Vault || st.From.Digest != digest || st.Random != is.Move || st.To.Approver != is.Approver {
		return false, errors.New("the approval is not of a move from the set in use to this one. Prepare it again")
	}
	for kind, at := range st.To.Keys {
		if (Meta{KMS: st.To.KMS}).place(at) != is.places[kind] {
			return false, fmt.Errorf("the prepared %s keys are of another place than the approval", kind)
		}
	}
	return true, nil
}

// Forgotten records that the vault's keys are nowhere but in its sets.
func Forgotten(base string) error {
	unlock, err := lock(base)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := Load(Current(base)); err != nil {
		return err
	}
	path := filepath.Join(base, forgottenFile)
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	return errors.Join(writeFile(path, []byte(time.Now().UTC().Format(time.RFC3339)+"\n")), syncDir(base))
}

// Needed asks a vault's database whether a row still needs a key. It gets the key as well,
// which it does not keep.
type Needed func(ctx context.Context, n Key, key []byte) (bool, error)

// Tidy removes what changes left behind that were stopped or are done. An earlier set goes only
// when each of its keys is in the set in use, compared and not by name. The last copy of a
// version that was removed goes only when the database says once more that no row needs it:
// a vault that was not restarted since goes on writing rows under it.
func Tidy(ctx context.Context, log *slog.Logger, base string, needed Needed) error {
	unlock, err := lock(base)
	if err != nil {
		return err
	}
	defer unlock()
	return tidy(ctx, log, base, needed, "")
}
