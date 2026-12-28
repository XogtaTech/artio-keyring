package set

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Before a set goes live, and before one is deleted, its keys are compared and not only their names. A file with the right
// name can be damaged, or hold another key.

// errOther is that a set opens, and to another key than the one it is compared with.
var errOther = errors.New("it is another key than the vault's")

// form is a key as it is stored, and "" where it is not there.
func (s *Set) form(n Key) (string, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, n.String())) // #nosec G304 -- a key's own file
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(b)), err
}

// sameForm is whether a key is stored in one of these sets, byte for byte as it is in s.
func (s *Set) sameForm(n Key, in ...*Set) (bool, error) {
	form, err := s.form(n)
	if err != nil || form == "" {
		return false, err
	}
	for _, o := range in {
		if o == nil {
			continue
		}
		if f, err := o.form(n); err != nil {
			return false, err
		} else if f == form && o.Vault == s.Vault {
			return true, nil
		}
	}
	return false, nil
}

// agrees is whether each key that s shares with keys is the same one. A key that is stored there byte for byte as in one of
// the known sets need not be opened: that set was opened to keys, or it is there already and stays, so nothing is lost by it.
// What is not of that kind needs the KMS of s.
func (s *Set) agrees(ctx context.Context, log *slog.Logger, keys Keys, known ...*Set) error {
	names, err := s.Names()
	if err != nil {
		return err
	}
	var open []Key
	for _, n := range names {
		if keys[n] == nil {
			continue
		}
		same, err := s.sameForm(n, known...)
		if err != nil {
			return err
		}
		if !same {
			open = append(open, n)
		}
	}
	if len(open) == 0 {
		return nil
	}
	got, _, err := s.Open(ctx, log)
	if err != nil {
		return err
	}
	defer got.Clear()
	for _, n := range open {
		if subtle.ConstantTimeCompare(got[n], keys[n]) != 1 {
			return fmt.Errorf("%s: %w", n, errOther)
		}
	}
	return nil
}

// mayFollow is whether a prepared set, which has been opened to keys, has all that the one in use has: every key that was not
// removed, and the same ones. The set for the way back as well, where the vault has one. lost is the directory whose KMS a
// person says is gone for good; it counts where that is the one in use, and does not open.
func mayFollow(ctx context.Context, log *slog.Logger, now *Active, dir string, next *Set, keys Keys, lost string) error {
	had, err := now.Current.Names()
	if err != nil {
		return err
	}
	gone, err := next.lines(removedFile)
	if err != nil {
		return err
	}
	for _, n := range had {
		if keys[n] == nil && !slices.Contains(gone, n.String()) {
			return fmt.Errorf("the prepared set lacks %s, and does not say that it was removed", n)
		}
	}
	if err := now.Current.agrees(ctx, log, keys, next); errors.Is(err, errOther) {
		return fmt.Errorf("the prepared set has another key than the one in use: %w", err)
	} else if err != nil {
		back, berr := now.isBack(next)
		if berr != nil {
			return berr
		}
		switch {
		case back:
			// The KMS in use may be why. The set that the vault goes back to has had the same keys all the while.
			if err := now.Previous.agrees(ctx, log, keys, next); err != nil {
				return fmt.Errorf("the prepared set cannot be compared with the previous one: %w", err)
			}
		case lost != "" && isDir(now.Base, lost):
			log.Warn("the set in use does not open, and was not compared: somebody says that its KMS is lost", "reason", err.Error())
		default:
			in, lerr := os.Readlink(filepath.Join(now.Base, link))
			if lerr != nil {
				return lerr
			}
			return fmt.Errorf("the prepared set cannot be compared with the one in use, as that does not open with its KMS, %s: %w. Try again when that answers. "+
				"If it is lost for good, the operator can state that to this command with -kms-lost %s", now.Current.KMS, err, in)
		}
	}
	return now.previousMayFollow(ctx, log, dir, next, keys)
}

// isBack is whether a set is of the way back to the previous one.
func (a *Active) isBack(next *Set) (bool, error) {
	if a.Previous == nil {
		return false, nil
	}
	was, err := a.Current.said()
	if err != nil {
		return false, err
	}
	is, err := next.said()
	if err != nil {
		return false, err
	}
	gone, err := next.lines(abandonedFile)
	return was.Move != "" && is.Approver == was.Previous && slices.Contains(gone, was.Move), err
}

// previousMayFollow is mayFollow for the set of the previous KMS, in the directory of the prepared one.
func (a *Active) previousMayFollow(ctx context.Context, log *slog.Logger, dir string, next *Set, keys Keys) error {
	said, err := next.said()
	if err != nil {
		return err
	}
	kept, err := next.keepsPrevious(said.Pins)
	if err != nil {
		return err
	}
	// What the way back had until now it has to have still: the previous set, or for a move the one in use.
	was := a.Previous
	if now, err := a.Current.said(); err != nil {
		return err
	} else if now.Move != said.Move && said.Move != "" {
		was = a.Current
	}
	prev := filepath.Join(dir, "previous")
	if _, err := os.Lstat(prev); errors.Is(err, fs.ErrNotExist) {
		if kept && was != nil {
			return errors.New("the prepared set names a previous KMS that is kept, and the set for it is not there")
		}
		return nil
	} else if err != nil {
		return err
	}
	p, err := Load(prev)
	if err != nil {
		return err
	}
	if was != nil {
		names, err := was.Names()
		if err != nil {
			return err
		}
		for _, n := range names {
			if form, err := p.form(n); err != nil {
				return err
			} else if form == "" && keys[n] != nil {
				return fmt.Errorf("the prepared set for the previous KMS lacks %s", n)
			}
		}
	}
	if err := p.agrees(ctx, log, keys, a.Current, a.Previous); err != nil {
		return fmt.Errorf("the prepared set for the previous KMS, %s: %w", p.KMS, err)
	}
	return nil
}

// spare is nil when every key that an earlier set has is in the set in use, whose keys these are: the same key, and not only
// its name. A version that was removed is spare when the vault's database says once more that no row needs it. lost is a
// person's word that the KMS of this set, which does not open, is gone for good; then its names count. It does not count for
// a set that opens, nor for a removed version, nor where the KMS is the one in use, in the same place: that has just answered.
func spare(ctx context.Context, log *slog.Logger, dir string, inUse *Active, keys Keys, removed []string, needed Needed, lost bool) error {
	for _, side := range []string{"current", "previous"} {
		at := filepath.Join(dir, side)
		entries, err := os.ReadDir(at)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		var files []string
		for _, e := range entries {
			if keyFile.MatchString(e.Name()) {
				files = append(files, e.Name())
			}
		}
		if len(files) == 0 {
			continue
		}
		s, err := Load(at)
		if err != nil {
			return err
		}
		names, err := s.Names()
		if err != nil {
			return err
		}
		if len(names) != len(files) {
			return fmt.Errorf("it has a kind of key that its description does not name: %s", strings.Join(files, " "))
		}
		if s.Vault != inUse.Current.Vault {
			return errors.New("it is of another vault")
		}
		for _, n := range names {
			if keys[n] != nil {
				continue
			}
			if !slices.Contains(removed, n.String()) {
				return fmt.Errorf("it has %s, which the vault's set does not", n)
			}
			if err := s.unneeded(ctx, log, n, needed); err != nil {
				return fmt.Errorf("it has the last copy of %s, which was removed: %w", n, err)
			}
		}
		// Of the previous set in use a copy stays there, whether its KMS answers or not.
		if err := s.agrees(ctx, log, keys, inUse.Current, inUse.Previous); errors.Is(err, errOther) {
			return fmt.Errorf("the set in use has another key: %w", err)
		} else if err != nil {
			here, serr := s.samePlace(inUse.Current)
			if serr != nil {
				return fmt.Errorf("it does not open, and does not say where its KMS is: %w", errors.Join(err, serr))
			}
			if here {
				return fmt.Errorf("it does not open, though its KMS is the one in use, %s, which answers: %w. If its login has ended, renew that and run this again. Else a file of it is damaged: see with artio-keyringd -check-keks that the set in use opens the vault's rows, keep a copy of the directory, and then remove it by hand", s.KMS, err)
			}
			if !lost {
				return fmt.Errorf("it does not open with its KMS, %s, so its keys were not compared: %w. If that KMS is lost for good, the operator can state that to this command with -kms-lost %s", s.KMS, err, filepath.Base(dir))
			}
			log.Warn("an earlier key set does not open and was not compared: somebody says that its KMS is lost", "directory", dir, "reason", err.Error())
		}
	}
	return nil
}

// samePlace is whether a set has a kind of key with the same KMS, in the same place, as another one.
func (s *Set) samePlace(o *Set) (bool, error) {
	a, err := s.said()
	if err != nil {
		return false, err
	}
	b, err := o.said()
	if err != nil {
		return false, err
	}
	for kind, at := range a.places {
		if at == b.places[kind] {
			return true, nil
		}
	}
	return false, nil
}

// isDir is whether a name that a person gave is of the directory in use.
func isDir(base, name string) bool {
	in, err := os.Readlink(filepath.Join(base, link))
	return err == nil && filepath.Base(filepath.Clean(name)) == in
}

// unneeded is nil when the database says that no row needs that key of an earlier set.
func (s *Set) unneeded(ctx context.Context, log *slog.Logger, n Key, needed Needed) error {
	if needed == nil {
		return errors.New("nobody can ask the vault's database")
	}
	keys, _, err := s.Open(ctx, log)
	if err != nil {
		return fmt.Errorf("its KMS does not open it, so the vault's database cannot be asked: %w", err)
	}
	defer keys.Clear()
	in, err := needed(ctx, n, keys[n])
	if err == nil && in {
		err = errors.New("rows of the vault are under it. Restart the vault if it was not since the version was removed; the rows need that version back")
	}
	return err
}
