package set

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// An approver decides whether a vault may leave their KMS, or forget it. They have
// an Ed25519 key whose private half only their identity in that KMS opens, on their
// own machine. The public half is pinned in every key of the vault (wrapped.Pins).

var b64 = base64.RawURLEncoding

// approverKey is what an approver's key is wrapped as. It is of no vault: one
// approver can answer for several.
var approverKey = wrapped.Binding{VaultID: "00000000-0000-0000-0000-000000000000", Kind: "approver", Version: 1}

// ApproverKind is the kind a Keeper needs a KMS key for, to hold an approver's.
const ApproverKind = "approver"

// Each thing an approver signs says first what it is, so that none passes for another.
const (
	proofIs    = "artio-approver-v1"
	approvalIs = "artio-approval-v1"
)

// NewApprover makes an approver's key and wraps it. approver is the public half with
// a signature by the private one, opened through the KMS again to make it: a vault is
// tied only to a key that somebody has been shown to hold.
func NewApprover(ctx context.Context, k *wrapped.Keeper) (keyFile, approver string, err error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	defer clear(key)
	pin := b64.EncodeToString(pub)
	if keyFile, err = k.Wrap(ctx, approverKey, wrapped.Pins{Approver: pin}, key.Seed()); err != nil {
		return "", "", err
	}
	approver, err = ProveApprover(ctx, k, keyFile)
	return keyFile, approver, err
}

// ProveApprover opens an approver's key and signs with it.
func ProveApprover(ctx context.Context, k *wrapped.Keeper, keyFile string) (approver string, err error) {
	err = withApprover(ctx, k, keyFile, func(pin string, key ed25519.PrivateKey) error {
		approver = proofIs + "." + pin + "." + b64.EncodeToString(ed25519.Sign(key, []byte(proofIs+" "+pin)))
		return nil
	})
	return approver, err
}

func withApprover(ctx context.Context, k *wrapped.Keeper, keyFile string, use func(pin string, key ed25519.PrivateKey) error) error {
	seed, err := k.Open(ctx, approverKey, strings.TrimSpace(keyFile))
	if err != nil {
		return fmt.Errorf("the approver's key: %w", err)
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return errors.New("the approver's key is not one")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	pin := b64.EncodeToString(key[ed25519.SeedSize:])
	if pin != k.Pins().Approver {
		return errors.New("the approver's key is not the one it is pinned to")
	}
	return use(pin, key)
}

// PinOf checks what NewApprover or ProveApprover gave and returns the pin.
func PinOf(approver string) (string, error) {
	f := strings.Split(strings.TrimSpace(approver), ".")
	if len(f) == 3 && f[0] == proofIs && wrapped.IsPin(f[1]) && verify(f[1], proofIs+" "+f[1], f[2]) {
		return f[1], nil
	}
	return "", errors.New("the approver is not a public key that its holder has signed for (" + proofIs + "...)")
}

func verify(pin, text, signature string) bool {
	pub, err1 := kms.Decode64(b64, pin)
	sig, err2 := kms.Decode64(b64, signature)
	return err1 == nil && err2 == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, []byte(text), sig)
}

// Fingerprint is a pin as people compare it.
func Fingerprint(pin string) string {
	if len(pin) < 16 {
		return pin
	}
	return strings.Join([]string{pin[:4], pin[4:8], pin[8:12], pin[12:16]}, "-")
}

// What an approval is for.
const (
	Switch = "switch" // the vault moves to another KMS, KMS key or approver
	Retire = "retire" // the previous KMS is given up
)

// Side is one KMS in a statement.
type Side struct {
	KMS string `json:"kms"`
	// Keys are the KMS's keys, for each kind of the vault's.
	Keys     map[string]KMSKey `json:"keys,omitempty"`
	Approver string            `json:"approver"`
	// Digest is of the set a switch leaves, as it is.
	Digest string `json:"digest,omitempty"`
}

// KMSKey is one key of a KMS, and where it is.
type KMSKey struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	CA      string `json:"ca"` // SHA-256 of the CA file
}

// Statement is what an approver signs. It names all there is to a change, and any
// difference from what is then done is a refusal.
type Statement struct {
	Product string `json:"product"`
	Action  string `json:"action"`
	Vault   string `json:"vault"`
	// Move is the number of the move that is given up, for a retirement. The number of
	// a switch is its Random.
	Move string `json:"move,omitempty"`
	// From is the KMS whose approver is asked; To the one the vault is on after it.
	From    Side      `json:"from"`
	To      Side      `json:"to"`
	Keys    []string  `json:"keys,omitempty"`
	Expires time.Time `json:"expires"`
	Random  string    `json:"random"`
}

const product = "artio"

func parse(raw []byte) (Statement, error) {
	var s Statement
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil || d.More() {
		return s, errors.New("not a request for an approval")
	}
	if s.Product != product || (s.Action != Switch && s.Action != Retire) {
		return s, errors.New("not a request for an approval that this program knows")
	}
	return s, nil
}

// same is whether two statements ask for the same, the time and the number apart.
func (s Statement) same(o Statement) bool {
	s.Expires, s.Random, o.Expires, o.Random = time.Time{}, "", time.Time{}, ""
	a, err1 := json.Marshal(s)
	b, err2 := json.Marshal(o)
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// Words is a request as its approver reads it. Everything in it came from the vault
// host or the operator, so a value is shown as text on its own line and nothing else.
func Words(raw []byte) (string, error) {
	s, err := parse(raw)
	if err != nil {
		return "", err
	}
	// A letter of another alphabet can look like one of ours, in a host name too.
	odd := false
	shown := func(v string) string {
		q := strconv.QuoteToASCII(v)
		q = strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`)
		odd = odd || q != v
		return q
	}
	var b strings.Builder
	line := func(name, value string) { fmt.Fprintf(&b, "  %-22s %s\n", name, shown(value)) }
	side := func(title string, o Side) {
		fmt.Fprintf(&b, "\n %s\n", title)
		line("KMS", o.KMS)
		for _, kind := range slices.Sorted(maps.Keys(o.Keys)) {
			k := o.Keys[kind]
			line("key for "+shown(kind), k.Name)
			line("  at", k.Address)
			line("  verified with the CA", k.CA)
		}
		line("its approver", Fingerprint(o.Approver))
	}
	if s.Action == Retire {
		b.WriteString("GIVE UP the KMS you answer for. The vault can then not go back to it.\n\n")
	} else {
		b.WriteString("MOVE the vault from the KMS you answer for to another.\n\n")
	}
	line("vault", s.Vault)
	if len(s.Keys) > 0 {
		line("its keys", strings.Join(s.Keys, ", "))
	}
	line("this is valid until", s.Expires.UTC().Format(time.RFC1123))
	if s.Action == Retire {
		side("the KMS given up", s.From)
		side("the KMS the vault stays on", s.To)
	} else {
		side("from", s.From)
		side("to", s.To)
	}
	if odd {
		return "WARNING: this request has characters that are not plain letters, digits and signs. They are shown as\n" +
			"\\u and a number. A name that should have none may be made to look like another one.\n\n" + b.String(), nil
	}
	return b.String(), nil
}

// Approve signs a request. Show its Words first.
func Approve(ctx context.Context, k *wrapped.Keeper, keyFile string, request []byte) (approval string, err error) {
	s, err := parse(request)
	if err != nil {
		return "", err
	}
	err = withApprover(ctx, k, keyFile, func(pin string, key ed25519.PrivateKey) error {
		if s.From.Approver != pin {
			return fmt.Errorf("this request is for the approver %s, and this key is %s", Fingerprint(s.From.Approver), Fingerprint(pin))
		}
		approval = strings.Join([]string{approvalIs, b64.EncodeToString(request),
			b64.EncodeToString(ed25519.Sign(key, signed(request)))}, ".") + "\n"
		return nil
	})
	return approval, err
}

func signed(request []byte) []byte { return append([]byte(approvalIs+"\n"), request...) }

// approved returns the statement an approval is of, if pin's holder signed it.
func approved(approval, pin string) (Statement, []byte, error) {
	f := strings.Split(strings.TrimSpace(approval), ".")
	if len(f) != 3 || f[0] != approvalIs {
		return Statement{}, nil, errors.New("not an approval (" + approvalIs + "...)")
	}
	request, err := kms.Decode64(b64, f[1])
	if err != nil {
		return Statement{}, nil, errors.New("the approval is damaged")
	}
	if !verify(pin, string(signed(request)), f[2]) {
		return Statement{}, nil, fmt.Errorf("the approval is not signed by the approver this vault's keys name, %s", Fingerprint(pin))
	}
	s, err := parse(request)
	return s, request, err
}
