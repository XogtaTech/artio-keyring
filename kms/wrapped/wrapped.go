// Package wrapped stores a key so that only a KMS can open it, whichever KMS
// that is. It is the using side of the line in package kms: it holds the
// stored form, the binding, the refusals, the retries and the audit line, and
// it does not know which provider it was given.
//
// The key is sealed here, with AES-256-GCM, under a data key the provider made
// and only the KMS can open again. What the key is for (its vault, kind and
// version) is the associated data of that seal, so a stored key opens as what
// it was wrapped as and nothing else, with every KMS alike. The same text goes
// to the KMS as additional data where it takes any. That is a second lock and
// nothing rests on it.
package wrapped

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
)

// Prefix starts every stored key:
//
//	artio-wrapped-key-v2.<kind>.<version>.<vault id>.<approver>.<place>.<previous>.<move>.<sealed key>.<sealed data key>
//
// It is one line without spaces or commas and holds no secret. The first three
// fields in the clear only make a refusal readable: what counts is the binding the
// caller expects. The four after them are the pins, which the seal authenticates and
// Open returns.
const Prefix = "artio-wrapped-key-v2"

// Pins say who decides over the KMS a key is wrapped with. They are part of the
// seal, so the key does not open with others beside it.
type Pins struct {
	// Approver is the public key of the approver of this KMS, base64url. A move to
	// another KMS needs their signature.
	Approver string
	// Place is a digest of where that KMS is: its address, the CA it is verified with
	// and the key. The approver signed for it, so settings that name another place do
	// not open the key, not even through a server that passes everything on.
	Place string
	// Previous is that of the KMS the vault came from, and Move the number of the move,
	// or both are empty. They are in the keys, so that a vault cannot forget that it has
	// a KMS it did not retire. The number tells one move from a later one between the
	// same two, so that what retired the first says nothing of the second.
	Previous, Move string
}

func (p Pins) check() error {
	if !IsPin(p.Approver) {
		return errors.New("a key is wrapped for an approver, and none is named")
	}
	if p.Place == "" || strings.ContainsAny(p.Place, ". ,\n") {
		return errors.New("a key is wrapped for a place, and none is named")
	}
	if p.Previous != "" && !IsPin(p.Previous) {
		return errors.New("the approver of the previous KMS is not a public key")
	}
	if (p.Previous == "") != (p.Move == "") || strings.ContainsAny(p.Move, ". ,\n") {
		return errors.New("a previous KMS and the move from it go together")
	}
	return nil
}

// IsPin is whether s is an approver's public key as it is pinned.
func IsPin(s string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == ed25519.PublicKeySize
}

// ErrPins means keys that belong together name different approvers.
var ErrPins = errors.New("the vault's keys do not all name the same approvers")

// ErrPlace means settings that name another KMS, or another way to it, than the key was
// wrapped for.
var ErrPlace = errors.New("the KMS's address, its CA or its key is not the one that the approver of this vault signed for. " +
	"Putting another one here needs their approval, as a move does")

// with are the pins of keys that have p, some of them, and q: the same, but for the
// ones made after the previous KMS was retired, which no longer name it.
func (p Pins) with(q Pins) (Pins, error) {
	p.Place, q.Place = "", "" // each kind of key has its own
	switch {
	case p == (Pins{}) || p == q || p == Pins{Approver: q.Approver}:
		return q, nil
	case q == Pins{Approver: p.Approver}:
		return p, nil
	}
	return Pins{}, ErrPins
}

// Join are the pins of keys in several keepers.
func Join(all ...Pins) (p Pins, err error) {
	for _, q := range all {
		if p, err = p.with(q); err != nil {
			return Pins{}, err
		}
	}
	return p, nil
}

// ErrNotWrapped means the value is not a stored key. The value is never
// echoed: it may be a key in the clear.
var ErrNotWrapped = errors.New("not a wrapped key (" + Prefix + "...)")

// ErrBinding means a stored key is for another vault, kind or version, or is
// damaged, which cannot be told apart once its labels are right.
var ErrBinding = errors.New("wrapped for something else, or damaged")

// Binding is what a stored key is for.
type Binding struct {
	VaultID string // the UUID the vault's database was given when it was made
	Kind    string // which of the vault's keys: lower-case letters and underscores
	Version int
}

var (
	uuidRE = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	kindRE = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)
)

func (b Binding) check() error {
	if !uuidRE.MatchString(b.VaultID) {
		return fmt.Errorf("vault id %q is not a lower-case UUID", b.VaultID)
	}
	if !kindRE.MatchString(b.Kind) {
		return fmt.Errorf("key kind %q is not lower-case letters and underscores", b.Kind)
	}
	if b.Version <= 0 {
		return fmt.Errorf("key version %d is not positive", b.Version)
	}
	return nil
}

// String is the binding as it is authenticated. Every field has a fixed
// alphabet without spaces (check), so no two bindings share a string.
func (b Binding) String() string {
	return fmt.Sprintf("%s vault=%s kind=%s version=%d", Prefix, b.VaultID, b.Kind, b.Version)
}

// bound is the binding with the pins, which is what the seal authenticates.
func (b Binding) bound(p Pins) string {
	return fmt.Sprintf("%s approver=%s place=%s previous=%s move=%s", b, p.Approver, p.Place, p.Previous, p.Move)
}

// StartTimeout bounds everything a start asks of the KMS, tries and waits
// together. The caller applies it, as the deadline of the context it passes.
const StartTimeout = 45 * time.Second

// Try bounds one try of one request, and waits are the pauses before the second
// and later tries: long enough for a KMS to elect a new leader, or a throttle
// to pass, and short enough to be one start and not a crash loop. Variables for
// the tests.
var (
	try   = 15 * time.Second
	waits = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
)

// Keeper wraps and opens keys with one KMS key for each kind.
type Keeper struct {
	Provider kms.Provider
	// Name is what the operator calls the provider, for the log alone.
	Name string
	// Keys are the KMS keys, by kind. They are the operator's configuration and
	// never what a stored key names: otherwise whoever could replace the file
	// could have the vault use a key they know.
	Keys map[string]string
	// Places are where those keys are (Pins.Place), as this keeper's settings say.
	Places map[string]string
	Log    *slog.Logger

	pins Pins // of the keys seen so far
}

// Pins, without a place, are those of the keys this keeper has opened or wrapped, which go together.
func (k *Keeper) Pins() Pins { return k.pins }

func (k *Keeper) same(p Pins) error {
	if err := p.check(); err != nil {
		return err
	}
	joined, err := k.pins.with(p)
	if err != nil {
		return err
	}
	k.pins = joined
	return nil
}

// Wrap seals key for b, with pins and this keeper's place for it, and returns the stored
// form. It refuses other pins than the ones of the keys this keeper has seen.
func (k *Keeper) Wrap(ctx context.Context, b Binding, pins Pins, key []byte) (form string, err error) {
	kmsKey, err := k.kmsKey(b)
	if err != nil {
		return "", err
	}
	pins.Place = k.Places[b.Kind]
	if err := k.same(pins); err != nil {
		return "", err
	}
	start := time.Now()
	var dk kms.DataKey
	defer func() { clear(dk.Key); k.audit("wrap", kmsKey, b, dk.Ref, start, err) }()
	if err = k.ask(ctx, func(ctx context.Context) (err error) {
		dk, err = k.Provider.Create(ctx, kmsKey, b.bound(pins))
		return err
	}); err != nil {
		return "", err
	}
	if dk.Sealed == "" || strings.ContainsAny(dk.Sealed, ", \t\r\n") {
		return "", errors.New("the provider returned an unusable sealed data key")
	}
	aead, err := newAEAD(dk.Key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, key, []byte(b.bound(pins)))
	return strings.Join([]string{Prefix, b.Kind, strconv.Itoa(b.Version), b.VaultID, pins.Approver, pins.Place, pins.Previous, pins.Move,
		base64.RawURLEncoding.EncodeToString(sealed), dk.Sealed}, "."), nil
}

// Open opens a stored key as the one b describes, and with it proves its pins, which
// Pins then returns. The caller clears the result.
func (k *Keeper) Open(ctx context.Context, b Binding, form string) (key []byte, err error) {
	kmsKey, err := k.kmsKey(b)
	if err != nil {
		return nil, err
	}
	start, ref := time.Now(), ""
	defer func() { k.audit("open", kmsKey, b, ref, start, err) }()
	f := strings.SplitN(form, ".", 10)
	if len(f) != 10 || f[0] != Prefix {
		return nil, ErrNotWrapped
	}
	if f[1] != b.Kind || f[2] != strconv.Itoa(b.Version) || f[3] != b.VaultID {
		return nil, fmt.Errorf("%w: it is the %.32s key version %.20s of vault %.40s, and this is the %s key version %d of vault %s",
			ErrBinding, f[1], f[2], f[3], b.Kind, b.Version, b.VaultID)
	}
	pins := Pins{Approver: f[4], Place: f[5], Previous: f[6], Move: f[7]}
	if err := pins.check(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBinding, err)
	}
	// Before anything is asked there.
	if pins.Place != k.Places[b.Kind] {
		return nil, ErrPlace
	}
	sealed, err := base64.RawURLEncoding.DecodeString(f[8])
	if err != nil {
		return nil, fmt.Errorf("%w: its sealed key is not base64url", ErrBinding)
	}
	var dk []byte
	defer func() { clear(dk) }()
	if err = k.ask(ctx, func(ctx context.Context) (err error) {
		dk, ref, err = k.Provider.Open(ctx, kmsKey, f[9], b.bound(pins))
		return err
	}); err != nil {
		return nil, err
	}
	aead, err := newAEAD(dk)
	if err != nil {
		return nil, err
	}
	if len(sealed) > aead.NonceSize() {
		if key, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(b.bound(pins))); err == nil {
			if err := k.same(pins); err != nil {
				clear(key)
				return nil, err
			}
			return key, nil
		}
	}
	return nil, fmt.Errorf("%w: the KMS opened its data key, and that does not open it as the %s key version %d of vault %s",
		ErrBinding, b.Kind, b.Version, b.VaultID)
}

// Said are the pins of a stored key as it has them in the clear. Only Open proves them.
func Said(form string) (Pins, error) {
	f := strings.SplitN(strings.TrimSpace(form), ".", 10)
	if len(f) != 10 || f[0] != Prefix {
		return Pins{}, ErrNotWrapped
	}
	p := Pins{Approver: f[4], Place: f[5], Previous: f[6], Move: f[7]}
	return p, p.check()
}

// Rewrap opens a stored key and wraps it again with a new data key, which the
// KMS makes under the KMS key's current version. Its pins stay as they are.
func (k *Keeper) Rewrap(ctx context.Context, b Binding, form string) (string, error) {
	key, err := k.Open(ctx, b, form)
	if err != nil {
		return "", err
	}
	defer clear(key)
	return k.Wrap(ctx, b, k.pins, key)
}

// Warnings says what is wrong with the KMS key of a kind, if the provider can
// tell and its identity may know.
func (k *Keeper) Warnings(ctx context.Context, kind string) []string {
	i, ok := k.Provider.(kms.Inspector)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return i.Warnings(ctx, k.Keys[kind])
}

// Close gives back what the provider obtained for itself. It is best effort and
// logged: what it could not give back expires on its own.
func (k *Keeper) Close(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := k.Provider.Close(ctx); err != nil {
		k.Log.Warn("the KMS login was not given back; it stays valid until it expires", "kms", k.Name, "error", err.Error())
	}
}

func (k *Keeper) kmsKey(b Binding) (string, error) {
	if err := b.check(); err != nil {
		return "", err
	}
	if key := k.Keys[b.Kind]; key != "" {
		return key, nil
	}
	return "", fmt.Errorf("no KMS key is configured for the %s key", b.Kind)
}

// ask makes a request, and again while the KMS does not answer. A refusal is
// final. The caller's deadline bounds it all.
func (k *Keeper) ask(ctx context.Context, request func(context.Context) error) error {
	for i := 0; ; i++ {
		err := func() error {
			ctx, cancel := context.WithTimeout(ctx, try)
			defer cancel()
			return request(ctx)
		}()
		if err == nil || !errors.Is(err, kms.ErrUnavailable) || i == len(waits) || ctx.Err() != nil {
			return err
		}
		k.Log.Warn("the KMS did not answer; trying again", "kms", k.Name, "error", err.Error(), "wait", waits[i].String())
		select {
		case <-ctx.Done():
			return err
		case <-time.After(waits[i]):
		}
	}
}

// audit is one line for each use of a KMS key, allowed or refused. The request
// id finds the same use in the KMS's own log.
func (k *Keeper) audit(op, key string, b Binding, ref string, start time.Time, err error) {
	args := []any{"op", op, "kms", k.Name, "kms_key", key, "vault_id", b.VaultID, "kind", b.Kind,
		"version", b.Version, "kms_request_id", ref, "ms", time.Since(start).Milliseconds()}
	if err != nil {
		k.Log.Error("key custody", append(args, "outcome", "refused", "error", err.Error())...)
		return
	}
	k.Log.Info("key custody", append(args, "outcome", "ok")...)
}

func newAEAD(dataKey []byte) (cipher.AEAD, error) {
	if len(dataKey) != kms.DataKeyBytes {
		return nil, fmt.Errorf("the provider returned a data key of %d bytes, not %d", len(dataKey), kms.DataKeyBytes)
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
