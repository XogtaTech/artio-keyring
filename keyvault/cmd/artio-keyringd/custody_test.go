package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/keyvault/kms"
)

// The daemon with a KMS is run by deploy/testenv/kms.sh; these are the
// refusals that need none.

func TestFileCustodyRefusesKMSSettings(t *testing.T) {
	if _, err := newCustody(custodyFile, "transit/k", ""); err == nil {
		t.Error("-kms-key was accepted and would have been ignored")
	}
	if _, err := newCustody("hsm", "k", ""); err == nil {
		t.Error("an unknown custody was accepted")
	}
	c, err := newCustody(custodyFile, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.wrap(context.Background(), kms.Binding{}, strings.NewReader(kek1), &bytes.Buffer{}); err == nil {
		t.Error("wrapped with no KMS")
	}
}

func TestFileCustodyRefusesAWrappedKEK(t *testing.T) {
	c := &custody{name: custodyFile}
	_, err := c.open(context.Background(), OperationalKEKEnv, []byte(kms.Prefix+".operational.1.x.y"), 1, "operational")
	if err == nil || !strings.Contains(err.Error(), "-kek-custody") {
		t.Errorf("err = %v, want it to name -kek-custody", err)
	}
}

func TestEachKEKNeedsItsKMSKey(t *testing.T) {
	t.Setenv("VAULT_ADDR", "https://vault.example:8200")
	t.Setenv("VAULT_CACERT", "")
	t.Setenv("VAULT_TOKEN_FILE", secretFile(t, "tok", 0o400))
	c, err := newCustody(kms.VaultTransit, "transit/op", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.open(context.Background(), RestrictedKEKEnv, []byte("x"), 1, "restricted"); err == nil || !strings.Contains(err.Error(), "-kms-key-restricted") {
		t.Errorf("err = %v, want it to name -kms-key-restricted", err)
	}
	// Under a KMS a KEK in the clear is refused, and not echoed.
	c.vaultID = "11111111-2222-3333-4444-555555555555"
	_, err = c.open(context.Background(), OperationalKEKEnv, []byte(kek1), 1, "operational")
	if err == nil || !strings.Contains(err.Error(), "-wrap-kek") || strings.Contains(err.Error(), kek1) {
		t.Errorf("err = %v", err)
	}
}
