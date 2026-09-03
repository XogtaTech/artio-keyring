package subjectkey

import (
	"fmt"
	"sort"
)

// Set is the KEKs one vault can unwrap with, and the one it wraps with.
//
// A rotation cannot be atomic. Re-wrapping ten million DEKs takes time, and for
// the length of it some rows are under the old KEK and some under the new — so
// a vault that holds one key can only rotate by stopping. Holding several is
// what makes a grace period possible: the current version wraps everything new,
// every version can open what it wrapped, and the rotation moves rows between
// them while the vault keeps serving.
//
// # Unwrapping is by recorded version, never by trying
//
// Each row records the version that wrapped it, and Unwrap uses that version
// alone. Trying every key until one works would still answer correctly, and
// would hide the two failures worth catching: a row whose recorded version is
// wrong, and a rotation that updated the ciphertext without updating the
// version. Both would read fine until the old key was retired, which is exactly
// when nothing can be recovered.
//
// # One label per set
//
// Every KEK in a set must share a label. The operational and restricted keys
// exist to be separately held and separately authorised; a set that mixed them
// would let a key intended for an investigation open the estate's routine data,
// which is the boundary the two labels are for.
type Set struct {
	label     string
	current   *KEK
	byVersion map[int]*KEK
	retiring  map[int]bool
}

// NewSet gathers KEKs into a set. The highest version becomes current, which is
// what everything new is wrapped under.
func NewSet(keks ...*KEK) (*Set, error) {
	if len(keks) == 0 {
		return nil, fmt.Errorf("subjectkey: a KEK set needs at least one key")
	}
	set := &Set{byVersion: map[int]*KEK{}, retiring: map[int]bool{}}
	for _, kek := range keks {
		if kek == nil {
			return nil, fmt.Errorf("subjectkey: a KEK set may not hold a nil key")
		}
		if set.label == "" {
			set.label = kek.Label()
		}
		if kek.Label() != set.label {
			return nil, fmt.Errorf(
				"subjectkey: a KEK set holds one label; got %q beside %q",
				kek.Label(), set.label)
		}
		if _, clash := set.byVersion[kek.Version()]; clash {
			return nil, fmt.Errorf(
				"subjectkey: two KEKs claim version %d; a version names one key",
				kek.Version())
		}
		set.byVersion[kek.Version()] = kek
		if set.current == nil || kek.Version() > set.current.Version() {
			set.current = kek
		}
	}
	return set, nil
}

// Label is the set's label, shared by every key in it.
func (s *Set) Label() string { return s.label }

// Current is the KEK everything new is wrapped under.
func (s *Set) Current() *KEK { return s.current }

// Versions lists the versions this set can unwrap, oldest first.
func (s *Set) Versions() []int {
	out := make([]int, 0, len(s.byVersion))
	for version := range s.byVersion {
		out = append(out, version)
	}
	sort.Ints(out)
	return out
}

// Wrap seals a DEK under the current version, and reports which version that
// was so the caller can record it beside the ciphertext. A ciphertext whose
// version was not recorded is unopenable once the key is retired.
func (s *Set) Wrap(subject string, dek []byte) (wrapped []byte, version int, err error) {
	wrapped, err = s.current.Wrap(subject, dek)
	if err != nil {
		return nil, 0, err
	}
	return wrapped, s.current.Version(), nil
}

// Unwrap opens a DEK using the version the row recorded.
//
// A version this set does not hold is a distinct error from a key that does not
// open the ciphertext: the first says the vault was started without a key it
// needs, which an operator fixes by supplying it, and the second says the data
// or the recorded version is wrong, which they cannot.
func (s *Set) Unwrap(subject string, version int, wrapped []byte) ([]byte, error) {
	kek, held := s.byVersion[version]
	if !held {
		return nil, fmt.Errorf(
			"%w: this vault holds %s versions %v, and the row was wrapped under %d",
			ErrKEKVersionMissing, s.label, s.Versions(), version)
	}
	return kek.Unwrap(subject, wrapped)
}

// MarkRetiring records that a version should no longer wrap anything and is
// waiting for the last row to move off it. It can still unwrap: retiring is the
// grace period, not the removal.
func (s *Set) MarkRetiring(version int) error {
	if _, held := s.byVersion[version]; !held {
		return fmt.Errorf("subjectkey: version %d is not in this set", version)
	}
	if version == s.current.Version() {
		return fmt.Errorf(
			"subjectkey: version %d is current; promote a newer key before retiring it", version)
	}
	s.retiring[version] = true
	return nil
}

// Retiring reports whether a version is on its way out.
func (s *Set) Retiring(version int) bool { return s.retiring[version] }

// Mint generates a DEK and seals it under the current version, reporting that
// version so the caller records it beside the ciphertext.
func (s *Set) Mint(subject string) (dek, wrapped []byte, version int, err error) {
	dek, wrapped, err = s.current.Mint(subject)
	if err != nil {
		return nil, nil, 0, err
	}
	return dek, wrapped, s.current.Version(), nil
}

// Version is the current version, for the column that records what wrapped a
// row. Named to read the same way KEK.Version does at its call sites.
func (s *Set) Version() int { return s.current.Version() }

// KEK returns one version's key, or nil. For a caller assembling a larger set
// from an existing one, which is what arriving with a new key looks like.
func (s *Set) KEK(version int) *KEK { return s.byVersion[version] }
