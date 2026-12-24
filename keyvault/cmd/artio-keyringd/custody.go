package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/xogtatech/artio-keyring/core/secretenv"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/kms"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// custodyFile is the default custody: a KEK file holds the KEK, in hex.
const custodyFile = "file"

// custody opens this vault's KEKs. With no backend they are hex.
type custody struct {
	name    string
	backend kms.Backend
	keys    map[string]string // KEK kind to KMS key
	vaultID string
}

func newCustody(name, key, restrictedKey string) (*custody, error) {
	if name == custodyFile {
		if key != "" || restrictedKey != "" {
			return nil, fmt.Errorf("-kms-key and -kms-key-restricted need -kek-custody %s or %s", kms.VaultTransit, kms.AWSKMS)
		}
		return &custody{name: name}, nil
	}
	backend, err := kms.New(name, func(n string) (string, error) { return secretString(processEnv{}, n) })
	if err != nil {
		return nil, fmt.Errorf("-kek-custody %s: %w", name, err)
	}
	if key != "" && key == restrictedKey {
		warnf("one KMS key wraps both KEKs: whoever may use it can open both, and a read-only vault's identity must be able to use it. " +
			"Give -kms-key-restricted a key of its own")
	}
	return &custody{name: name, backend: backend,
		keys: map[string]string{"operational": key, "restricted": restrictedKey}}, nil
}

func (c *custody) key(kind string) (string, error) {
	if k := c.keys[kind]; k != "" {
		return k, nil
	}
	flag := "-kms-key"
	if kind == "restricted" {
		flag = "-kms-key-restricted"
	}
	return "", fmt.Errorf("-kek-custody %s needs %s for the %s KEK", c.name, flag, kind)
}

// open is a kekOpener. A KEK in the clear is refused under a KMS: accepting
// one would let whoever writes the file choose the vault's KEK.
func (c *custody) open(ctx context.Context, name string, raw []byte, version int, label string) (*subjectkey.KEK, error) {
	if c.backend == nil {
		return parseKEK(name, raw, version, label)
	}
	key, err := c.key(label)
	if err != nil {
		return nil, err
	}
	b := kms.Binding{VaultID: c.vaultID, Kind: label, Version: version}
	start := time.Now()
	kek, ref, err := kms.Unwrap(ctx, c.backend, key, b, string(raw))
	defer secretenv.Clear(kek)
	c.audit("unwrap", key, b, ref, start, err)
	if errors.Is(err, kms.ErrNotWrapped) {
		return nil, fmt.Errorf("%s: %w: wrap the KEK with -wrap-kek", name, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: opening the %s KEK version %d: %w", name, label, version, err)
	}
	k, err := subjectkey.NewKEK(kek, version, label)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return k, nil
}

// wrap reads a hex KEK from in and prints its wrapped form on out.
func (c *custody) wrap(ctx context.Context, b kms.Binding, in io.Reader, out io.Writer) error {
	if c.backend == nil {
		return fmt.Errorf("needs -kek-custody %s or %s", kms.VaultTransit, kms.AWSKMS)
	}
	key, err := c.key(b.Kind)
	if err != nil {
		return err
	}
	defer c.release(ctx)
	raw, err := io.ReadAll(io.LimitReader(in, 4<<10))
	defer secretenv.Clear(raw)
	if err != nil {
		return err
	}
	text := bytes.TrimSpace(raw)
	if _, err := parseKEK("standard input", text, b.Version, b.Kind); err != nil {
		return err
	}
	kek := make([]byte, hex.DecodedLen(len(text)))
	defer secretenv.Clear(kek)
	if _, err := hex.Decode(kek, text); err != nil {
		return err
	}
	start := time.Now()
	wrapped, ref, err := kms.Wrap(ctx, c.backend, key, b, kek)
	c.audit("wrap", key, b, ref, start, err)
	if err != nil {
		return err
	}
	// Afterwards, and never a reason to fail: an identity that may only encrypt
	// cannot read the key's settings, and need not.
	for _, w := range kms.KeyWarnings(ctx, c.backend, key) {
		warnf("KMS key %s: %s", key, w)
	}
	_, err = fmt.Fprintln(out, wrapped)
	return err
}

// release gives the KMS login back once the KEKs are open, or could not be. It
// is best effort: the token also expires on its own.
func (c *custody) release(ctx context.Context) {
	if c.backend == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := kms.Release(ctx, c.backend); err != nil {
		warnf("%v; it stays valid until it expires", err)
	}
}

// reportKEKChecks says what is known of each KEK, by kind and version. A hex
// KEK file may be destroyed on the strength of these lines, so one that could
// not be checked is a warning.
func reportKEKChecks(checks []pgstore.KEKCheck) {
	for _, c := range checks {
		args := []any{"kind", c.Kind, "version", c.Version, "rows_tried", c.Rows, "rows_opened", c.Opened}
		switch {
		case !c.Sampled:
			logger.Warn("kek check: NOT CHECKED, the rows recorded under this version could not be sampled in time; "+
				"keep any other copy of this KEK until a start has checked it", args...)
		case c.Rows == 0:
			logger.Info("kek check: no row is recorded under this version", args...)
		default:
			logger.Info("kek check: opens rows recorded under this version", args...)
		}
	}
}

// audit is one line for each use of a KMS key, allowed or refused. The
// request id finds the same use in the KMS's own log.
func (c *custody) audit(op, key string, b kms.Binding, ref string, start time.Time, err error) {
	args := []any{"op", op, "custody", c.name, "kms_key", key, "vault_id", b.VaultID, "kind", b.Kind,
		"version", b.Version, "kms_request_id", ref, "ms", time.Since(start).Milliseconds()}
	if err != nil {
		logger.Error("kek custody", append(args, "outcome", "refused", "error", err.Error())...)
		return
	}
	logger.Info("kek custody", append(args, "outcome", "ok")...)
}
