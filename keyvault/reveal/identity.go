// Package reveal decides whether a workload may see protected values in the
// clear, and records that it did.
//
// It is the vault's half of the reverse path (artio-ingest ADR 0004). An engine
// proves who it is with a short-lived workload identity token, an RS256 JWT
// signed by an issuer the vault trusts (Artio Orchestra's per-run issuer, a
// Kubernetes projected service-account token, a platform's own workload
// identity). The vault verifies it against the issuer's public keys and then
// looks for a grant: a principal, a purpose, a column and class, a lifetime,
// and limits on how much may be revealed. The engine never decides.
//
// The package is the standard library only and holds no key material: public
// keys to verify identity tokens, and the grant table. The same package, with
// the same policy file format, is carried by Artio Custody's gateway, so one
// grant file can serve both vaults; keep the two copies identical.
package reveal

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

// ErrIdentity means the presented token does not establish an identity: it is
// missing, malformed, signed by a key or issuer the vault does not trust,
// addressed to another audience, or outside its lifetime. The reason is
// logged; the caller is told only that it is unauthenticated.
var ErrIdentity = errors.New("reveal: identity token not accepted")

// Identity is what a verified token establishes.
type Identity struct {
	Issuer  string
	Subject string // the principal a grant names
	RunID   string // Orchestra's run_id claim, when present
	Job     string // project/job, when present
	// Purpose is the artio_purpose claim. When set, a request must declare
	// the same purpose: an orchestrator can pin a run to one purpose.
	Purpose string
	// JTI is the token's id, when present.
	JTI     string
	Expires time.Time
}

// Issuer is one trusted token issuer and its public keys.
type Issuer struct {
	Issuer   string `json:"issuer"`
	JWKSFile string `json:"jwks_file"`

	keys map[string]*rsa.PublicKey // by kid
}

// MaxSkew is the clock skew tolerated on exp and nbf.
const MaxSkew = time.Minute

// maxTokenBytes bounds what is parsed. An identity token is a few hundred
// bytes; anything near this is not one.
const maxTokenBytes = 16 << 10

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// loadKeys reads the issuer's JWKS file. Only RSA keys of 2048 bits or more
// are kept; a key with a use other than "sig" is ignored.
func (is *Issuer) loadKeys(dir string) error {
	path := is.JWKSFile
	if path == "" {
		return fmt.Errorf("reveal: issuer %q names no jwks_file", is.Issuer)
	}
	if dir != "" && !strings.HasPrefix(path, "/") {
		path = dir + "/" + path
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the jwks_file named in the operator's reveal policy, relative names resolved against that file's directory
	if err != nil {
		return fmt.Errorf("reveal: issuer %q: %w", is.Issuer, err)
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("reveal: issuer %q: jwks: %w", is.Issuer, err)
	}
	is.keys = map[string]*rsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		n, err := b64(k.N)
		if err != nil {
			return fmt.Errorf("reveal: issuer %q: key %q: modulus: %w", is.Issuer, k.Kid, err)
		}
		e, err := b64(k.E)
		if err != nil || len(e) == 0 || len(e) > 4 {
			return fmt.Errorf("reveal: issuer %q: key %q: bad exponent", is.Issuer, k.Kid)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return fmt.Errorf("reveal: issuer %q: key %q is %d bits; 2048 is the floor",
				is.Issuer, k.Kid, pub.N.BitLen())
		}
		is.keys[k.Kid] = pub
	}
	if len(is.keys) == 0 {
		return fmt.Errorf("reveal: issuer %q: no RS256 signing key in %s", is.Issuer, path)
	}
	return nil
}

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// Verifier checks identity tokens against the trusted issuers.
type Verifier struct {
	audience string
	issuers  map[string]*Issuer
	now      func() time.Time
}

// NewVerifier builds a verifier for tokens addressed to audience.
func NewVerifier(audience string, issuers []*Issuer, now func() time.Time) (*Verifier, error) {
	if audience == "" {
		return nil, errors.New("reveal: an audience is required")
	}
	if now == nil {
		now = time.Now
	}
	v := &Verifier{audience: audience, issuers: map[string]*Issuer{}, now: now}
	for _, is := range issuers {
		if is.Issuer == "" {
			return nil, errors.New("reveal: an issuer with no name")
		}
		if _, dup := v.issuers[is.Issuer]; dup {
			return nil, fmt.Errorf("reveal: issuer %q listed twice", is.Issuer)
		}
		v.issuers[is.Issuer] = is
	}
	if len(v.issuers) == 0 {
		return nil, errors.New("reveal: no trusted issuer")
	}
	return v, nil
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type claims struct {
	Iss     string          `json:"iss"`
	Sub     string          `json:"sub"`
	Aud     json.RawMessage `json:"aud"`
	Exp     *float64        `json:"exp"`
	Nbf     *float64        `json:"nbf"`
	RunID   string          `json:"run_id"`
	Job     string          `json:"job"`
	Project string          `json:"project"`
	Purpose string          `json:"artio_purpose"`
	JTI     string          `json:"jti"`
}

// Verify checks a compact JWS and returns the identity it establishes. The
// detail of a failure is in the returned error (for the log); it always wraps
// ErrIdentity.
func (v *Verifier) Verify(token string) (Identity, error) {
	fail := func(why string) (Identity, error) {
		return Identity{}, fmt.Errorf("%w: %s", ErrIdentity, why)
	}
	if token == "" {
		return fail("no token")
	}
	if len(token) > maxTokenBytes {
		return fail("token too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fail("not a compact JWS")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return fail("header encoding")
	}
	var h header
	if err := json.Unmarshal(hb, &h); err != nil {
		return fail("header")
	}
	// Only RS256. "none" and the HMAC family are the classic substitutions:
	// a verifier that lets the token choose its algorithm lets the token
	// choose whether it is verified.
	if h.Alg != "RS256" {
		return fail("algorithm " + h.Alg + " is not accepted")
	}
	cb, err := b64(parts[1])
	if err != nil {
		return fail("claims encoding")
	}
	var c claims
	if err := json.Unmarshal(cb, &c); err != nil {
		return fail("claims")
	}
	is, ok := v.issuers[c.Iss]
	if !ok {
		return fail("issuer not trusted")
	}
	key, ok := is.keys[h.Kid]
	if !ok {
		return fail("signing key not in the issuer's key set")
	}
	sig, err := b64(parts[2])
	if err != nil {
		return fail("signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return fail("signature")
	}

	// Signature first, then the claims: nothing unauthenticated decides
	// anything.
	if !audienceHas(c.Aud, v.audience) {
		return fail("audience")
	}
	now := v.now()
	if c.Exp == nil {
		return fail("no expiry")
	}
	exp := time.Unix(int64(*c.Exp), 0)
	if now.After(exp.Add(MaxSkew)) {
		return fail("expired")
	}
	if c.Nbf != nil && now.Add(MaxSkew).Before(time.Unix(int64(*c.Nbf), 0)) {
		return fail("not yet valid")
	}
	if c.Sub == "" {
		return fail("no subject")
	}
	job := c.Job
	if c.Project != "" && job != "" && !strings.Contains(job, "/") {
		job = c.Project + "/" + job
	}
	return Identity{
		Issuer: c.Iss, Subject: c.Sub, RunID: c.RunID, Job: job,
		Purpose: c.Purpose, JTI: c.JTI, Expires: exp,
	}, nil
}

func audienceHas(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}
