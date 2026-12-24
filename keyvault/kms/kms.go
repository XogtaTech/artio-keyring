// Package kms keeps a KEK as ciphertext that only a KMS key can open.
//
// The KMS wraps the KEK, not the subject keys: a load opens millions of those,
// so they stay under a KEK in the daemon's memory, and the KMS is called once
// per KEK at start (ADR 0003). What this removes is the KEK at rest. Someone
// with the KEK file and a copy of the table can decrypt nothing without also
// being allowed to call the KMS key, which the KMS decides, logs and can stop.
//
// A wrapped KEK is bound to one vault, one kind (operational or restricted)
// and one version, twice: as the KMS's own additional authenticated data
// (Vault's associated_data, AWS's encryption context), so the KMS refuses a
// ciphertext offered as something else, and inside the plaintext, so it is
// still refused by a KMS that ignores the parameter.
package kms

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	secrets "github.com/xogtatech/artio-ingest/artio-secrets"
)

// The backends New knows.
const (
	VaultTransit = "vault-transit"
	AWSKMS       = "aws-kms"
)

// Prefix starts every wrapped KEK:
//
//	artio-wrapped-kek-v1.<kind>.<version>.<vault id>.<KMS ciphertext>
//
// The fields in the clear only make a refusal readable. What is enforced is
// the binding inside the ciphertext, compared with what the vault expects.
const Prefix = "artio-wrapped-kek-v1"

// ErrNotWrapped means the value is not a wrapped KEK. The value is never
// echoed: it may be a KEK in the clear.
var ErrNotWrapped = errors.New("not a wrapped KEK (" + Prefix + "...)")

// ErrBinding means a wrapped KEK belongs to another vault, kind or version.
var ErrBinding = errors.New("wrapped for something else")

// maxResponse bounds what is read from a KMS.
const maxResponse = 1 << 20

// Timeout bounds each try of a request to a KMS.
const Timeout = 15 * time.Second

// StartTimeout bounds everything a start asks of the KMS, tries and waits
// together. The caller applies it, as the deadline of the context it passes.
const StartTimeout = 45 * time.Second

// retryWaits are the waits before the second and later tries of a request that
// found no KMS to answer it: long enough for a Vault to elect a new leader, or
// a throttle to pass, and short enough to be one start and not a crash loop. A
// variable for the tests.
var retryWaits = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}

// Binding is what a wrapped KEK is for.
type Binding struct {
	// VaultID is vault_state.vault_id: made when the schema was applied, the
	// same on the primary and its standbys.
	VaultID string
	// Kind is the KEK's label, "operational" or "restricted".
	Kind string
	// Version is the KEK version rows record.
	Version int
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func (b Binding) check() error {
	if !uuidRE.MatchString(b.VaultID) {
		return fmt.Errorf("vault id %q is not a lower-case UUID (SELECT vault_id FROM vault_state)", b.VaultID)
	}
	if b.Kind != "operational" && b.Kind != "restricted" {
		return fmt.Errorf("KEK kind %q is not operational or restricted", b.Kind)
	}
	if b.Version <= 0 {
		return fmt.Errorf("KEK version %d is not positive", b.Version)
	}
	return nil
}

// String is the binding as it is authenticated. Every field has a fixed
// alphabet without spaces (check), so no two bindings share a string.
func (b Binding) String() string {
	return fmt.Sprintf("artio-kek/v1 vault=%s kind=%s version=%d", b.VaultID, b.Kind, b.Version)
}

// Backend is a KMS that can encrypt and decrypt a small value under a key it
// does not release. ref names the request in the KMS's own audit log.
type Backend interface {
	checkKey(key string) error
	encrypt(ctx context.Context, key string, b Binding, plaintext []byte) (ciphertext, ref string, err error)
	decrypt(ctx context.Context, key string, b Binding, ciphertext string) (plaintext []byte, ref string, err error)
}

// New returns the backend called name. secret reads a credential: from
// NAME_FILE, by the daemon's own rule.
func New(name string, secret func(name string) (string, error)) (Backend, error) {
	switch name {
	case VaultTransit:
		return newVault(secret)
	case AWSKMS:
		return newAWS(secret)
	}
	return nil, fmt.Errorf("unknown KMS %q; use %s or %s", name, VaultTransit, AWSKMS)
}

// Wrap encrypts kek under the KMS key and returns the wrapped form, one line
// holding no secret.
func Wrap(ctx context.Context, k Backend, key string, b Binding, kek []byte) (wrapped, ref string, err error) {
	if err := b.check(); err != nil {
		return "", "", err
	}
	if err := k.checkKey(key); err != nil {
		return "", "", err
	}
	plain := append([]byte(b.String()+"\n"), kek...)
	defer clear(plain)
	ct, ref, err := k.encrypt(ctx, key, b, plain)
	if err != nil {
		return "", ref, err
	}
	if ct == "" || strings.ContainsAny(ct, ", \t\r\n") {
		return "", ref, errors.New("the KMS returned an unusable ciphertext")
	}
	return strings.Join([]string{Prefix, b.Kind, strconv.Itoa(b.Version), b.VaultID, ct}, "."), ref, nil
}

// Unwrap opens a wrapped KEK as the one b describes. The key is the caller's
// configured one, never one the wrapped form names: otherwise whoever could
// replace the file could have the vault use a KEK they know. The caller clears
// the result.
func Unwrap(ctx context.Context, k Backend, key string, b Binding, wrapped string) (kek []byte, ref string, err error) {
	if err := b.check(); err != nil {
		return nil, "", err
	}
	if err := k.checkKey(key); err != nil {
		return nil, "", err
	}
	f := strings.SplitN(wrapped, ".", 5)
	if len(f) != 5 || f[0] != Prefix || f[4] == "" {
		return nil, "", ErrNotWrapped
	}
	if f[1] != b.Kind || f[2] != strconv.Itoa(b.Version) || f[3] != b.VaultID {
		return nil, "", fmt.Errorf("%w: it is the %.20s KEK version %.20s of vault %.40s, and this is the %s KEK version %d of vault %s",
			ErrBinding, f[1], f[2], f[3], b.Kind, b.Version, b.VaultID)
	}
	plain, ref, err := k.decrypt(ctx, key, b, f[4])
	if err != nil {
		return nil, ref, err
	}
	defer clear(plain)
	raw, ok := bytes.CutPrefix(plain, []byte(b.String()+"\n"))
	if !ok {
		return nil, ref, fmt.Errorf("%w: the KMS opened it, and what it holds is not the %s KEK version %d of vault %s",
			ErrBinding, b.Kind, b.Version, b.VaultID)
	}
	return bytes.Clone(raw), ref, nil
}

// KeyWarnings reports settings of the KMS key that let it leave the KMS or be
// destroyed, as far as this identity may read them. It says nothing when it
// may not, and nothing for AWS, whose keys are never exported.
func KeyWarnings(ctx context.Context, k Backend, key string) []string {
	if v, ok := k.(*vault); ok {
		return v.keyWarnings(ctx, key)
	}
	return nil
}

// Release gives back what the backend obtained for itself to open KEKs: the
// token of a Vault login, which nothing needs afterwards. A credential the
// operator supplied is left alone. The backend may be used again and then logs
// in again.
func Release(ctx context.Context, k Backend) error {
	if v, ok := k.(*vault); ok {
		return v.release(ctx)
	}
	return nil
}

// httpClient is the client for a KMS: https verified against the system's
// roots or caFile, TLS 1.3 unless ARTIO_TLS_MIN=1.2 (the KEK crosses this
// link, and 1.3 is where Go negotiates a hybrid post-quantum exchange), the
// estate's proxy rule, and no redirect to another origin.
func httpClient(caFile string) (*http.Client, error) {
	tr, err := secrets.ProxyTransport()
	if err != nil {
		return nil, err
	}
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	if strings.TrimSpace(os.Getenv("ARTIO_TLS_MIN")) == "1.2" {
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) // #nosec G304 G703 -- the operator's VAULT_CACERT or AWS_CA_BUNDLE
		if err != nil {
			return nil, fmt.Errorf("reading the CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no usable certificate", caFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Timeout: Timeout, Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if err := secrets.SameOrigin(req, via); err != nil {
			return refusal{err}
		}
		return nil
	}}, nil
}

// refusal is a transport error of our own making, the same on every try.
type refusal struct{ error }

// send returns the whole answer, whatever its status. It tries again when no
// KMS answered (retryable) and never when one refused.
func send(c *http.Client, req *http.Request) (body []byte, resp *http.Response, err error) {
	for _, wait := range retryWaits {
		body, resp, err = sendOnce(c, req)
		if !retryable(body, resp, err) {
			return body, resp, err
		}
		why := ""
		if err != nil {
			why = err.Error()
		} else {
			why = resp.Status
		}
		slog.Warn("the KMS did not answer; trying again", "host", req.URL.Host, "why", why, "wait", wait.String())
		select {
		case <-req.Context().Done():
			return body, resp, err
		case <-time.After(wait):
		}
		if req.GetBody != nil {
			if req.Body, err = req.GetBody(); err != nil {
				return nil, nil, err
			}
		}
	}
	return sendOnce(c, req)
}

// retryable is a transport error, a throttle or a 5xx. A certificate that does
// not verify and a redirect elsewhere are refusals of ours. AWS throttles with
// a 400.
func retryable(body []byte, resp *http.Response, err error) bool {
	if err != nil {
		var cert *tls.CertificateVerificationError
		var ours refusal
		return !errors.As(err, &cert) && !errors.As(err, &ours)
	}
	return resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 ||
		resp.StatusCode == http.StatusBadRequest && bytes.Contains(body, []byte("ThrottlingException"))
}

func sendOnce(c *http.Client, req *http.Request) (body []byte, resp *http.Response, err error) {
	resp, err = c.Do(req) // #nosec G704 -- the URL is the operator's configured KMS or the platform's credential endpoint; no request data reaches it
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	return body, resp, err
}
