package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/xogtatech/artio-keyring/core/secretenv"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
	"github.com/xogtatech/artio-keyring/kms/open"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// custodyFile is the default custody: a KEK file holds the KEK, in hex.
const custodyFile = "file"

// custody opens this vault's KEKs: from hex, or with a KMS when keeper is set.
type custody struct {
	keeper  *wrapped.Keeper
	vaultID string
}

func newCustody(name, key, restrictedKey string) (*custody, error) {
	if name == custodyFile {
		if key != "" || restrictedKey != "" {
			return nil, fmt.Errorf("-kms-key and -kms-key-restricted need a -kek-custody that is a KMS: %s", open.Names())
		}
		return &custody{}, nil
	}
	provider, err := open.New(name, func(n string) (string, error) { return secretString(processEnv{}, n) })
	if err != nil {
		return nil, fmt.Errorf("-kek-custody: %w", err)
	}
	if key != "" && key == restrictedKey {
		warnf("one KMS key wraps both KEKs: whoever may use it can open both, and a read-only vault's identity must be able to use it. " +
			"Give -kms-key-restricted a key of its own")
	}
	return &custody{keeper: &wrapped.Keeper{Provider: provider, Name: name, Log: logger,
		Keys: map[string]string{"operational": key, "restricted": restrictedKey}}}, nil
}

// kmsFlag is the flag that names a KEK's KMS key.
func kmsFlag(kind string) string {
	if kind == "restricted" {
		return "-kms-key-restricted"
	}
	return "-kms-key"
}

func (c *custody) hasKey(kind string) error {
	if kind != "operational" && kind != "restricted" {
		return fmt.Errorf("a KEK is operational or restricted, not %q", kind)
	}
	if c.keeper.Keys[kind] == "" {
		return fmt.Errorf("-kek-custody %s needs %s for the %s KEK", c.keeper.Name, kmsFlag(kind), kind)
	}
	return nil
}

// open is a kekOpener. A KEK in the clear is refused under a KMS: accepting
// one would let whoever writes the file choose the vault's KEK.
func (c *custody) open(ctx context.Context, name string, raw []byte, version int, label string) (*subjectkey.KEK, error) {
	if c.keeper == nil {
		return parseKEK(name, raw, version, label)
	}
	if err := c.hasKey(label); err != nil {
		return nil, err
	}
	kek, err := c.keeper.Open(ctx, wrapped.Binding{VaultID: c.vaultID, Kind: label, Version: version}, string(raw))
	defer secretenv.Clear(kek)
	if errors.Is(err, wrapped.ErrNotWrapped) {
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

// close gives the KMS login back once the KEKs are open, or could not be.
func (c *custody) close(ctx context.Context) {
	if c.keeper != nil {
		c.keeper.Close(ctx)
	}
}

// wrap reads a KEK from in, in hex or, for again, already wrapped, and prints
// it wrapped under the KMS key's current version.
func (c *custody) wrap(ctx context.Context, b wrapped.Binding, again bool, in io.Reader, out io.Writer) error {
	if c.keeper == nil {
		return fmt.Errorf("needs a -kek-custody that is a KMS: %s", open.Names())
	}
	if err := c.hasKey(b.Kind); err != nil {
		return err
	}
	defer c.close(ctx)
	raw, err := io.ReadAll(io.LimitReader(in, secretenv.MaxFileBytes))
	defer secretenv.Clear(raw)
	if err != nil {
		return err
	}
	text := bytes.TrimSpace(raw)
	var form string
	if again {
		form, err = c.keeper.Rewrap(ctx, b, string(text))
	} else {
		if _, err := parseKEK("standard input", text, b.Version, b.Kind); err != nil {
			return err
		}
		kek := make([]byte, hex.DecodedLen(len(text)))
		defer secretenv.Clear(kek)
		if _, err := hex.Decode(kek, text); err != nil {
			return err
		}
		form, err = c.keeper.Wrap(ctx, b, kek)
	}
	if err != nil {
		return err
	}
	// Afterwards, and never a reason to fail: an identity that may only wrap
	// cannot read the key's settings, and need not.
	for _, w := range c.keeper.Warnings(ctx, b.Kind) {
		warnf("KMS key %s: %s", c.keeper.Keys[b.Kind], w)
	}
	_, err = fmt.Fprintln(out, form)
	return err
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
