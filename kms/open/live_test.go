package open

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
	"github.com/xogtatech/artio-keyring/kms/kmstest/cloudfake"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// TestRealService is `make live-kms`: a KMS as it really is, with a key that is
// there already. It makes and deletes nothing at the service. The two
// identities are the two a vault has, a custodian's that may wrap and the
// vault's own that may open, each a directory as `key-set` takes one; each is also
// the one without the other's right.
func TestRealService(t *testing.T) {
	name := os.Getenv("KMS_LIVE")
	if name == "" {
		t.Skip("KMS_LIVE is not set; see docs/cloud-kms.md")
	}
	key, warnKey := os.Getenv("KMS_LIVE_KEY"), os.Getenv("KMS_LIVE_WARN_KEY")
	if key == "" || warnKey == "" {
		t.Fatal("KMS_LIVE_KEY and KMS_LIVE_WARN_KEY are the names of two keys that exist: one that is sound, and one with something to warn about")
	}
	liveCheck(t, name, key, warnKey, os.Getenv("KMS_LIVE_CUSTODIAN"), os.Getenv("KMS_LIVE_VAULT"))
}

// The live check itself, against the servers of the documentation, so that it
// is known to work on the day it is run.
func TestTheLiveCheck(t *testing.T) {
	kmstest.ClearEnv(t)
	env := func(lines ...string) string {
		return filepath.Dir(cloudfake.File(t, "kms.env", "# an identity\n"+strings.Join(lines, "\n")+"\n"))
	}
	t.Run("gcp-kms", func(t *testing.T) {
		g := cloudfake.NewGoogle(t)
		g.AddKey("sound")
		g.AddKey("soft").Protection = "SOFTWARE"
		g.Allow("custodian@x", "sound", "cloudkms.cryptoKeyVersions.useToEncrypt", "cloudkms.cryptoKeys.get")
		g.Allow("custodian@x", "soft", "cloudkms.cryptoKeys.get")
		g.Allow("vault@x", "sound", "cloudkms.cryptoKeyVersions.useToDecrypt")
		as := func(who string) string {
			return env("GOOGLE_KMS_KEY_RING="+g.Ring, "GOOGLE_KMS_ENDPOINT="+g.URL, "GOOGLE_KMS_CACERT="+g.CAFile,
				"GOOGLE_KMS_ACCESS_TOKEN_FILE="+cloudfake.File(t, "token", g.Token(who)))
		}
		liveCheck(t, "gcp-kms", "sound", "soft", as("custodian@x"), as("vault@x"))
	})
	t.Run("azure-keyvault", func(t *testing.T) {
		a := cloudfake.NewAzure(t)
		a.AddKey("sound", "RSA-HSM")
		a.AddKey("soft", "RSA")
		a.Allow("custodian", "sound", "read", "wrap/action")
		a.Allow("custodian", "soft", "read")
		a.Allow("vault", "sound", "unwrap/action")
		as := func(who string) string {
			return env("AZURE_KMS_VAULT_URL="+a.URL, "AZURE_AUTHORITY_HOST="+a.URL, "AZURE_KMS_CACERT="+a.CAFile, "AZURE_TENANT_ID="+cloudfake.AzureTenant,
				"AZURE_CLIENT_ID="+who, "AZURE_CLIENT_SECRET_FILE="+cloudfake.File(t, "secret", a.Application(who, false)))
		}
		liveCheck(t, "azure-keyvault", "sound", "soft", as("custodian"), as("vault"))
	})
	t.Run("aws-kms", func(t *testing.T) {
		w := cloudfake.NewAWS(t)
		sound, _ := w.AddKey()
		off, k := w.AddKey()
		k.State = "Disabled"
		w.Allow("custodian", sound, "kms:GenerateDataKey", "kms:DescribeKey")
		w.Allow("custodian", off, "kms:DescribeKey")
		w.Allow("vault", sound, "kms:Decrypt")
		as := func(who string) string {
			id, secret := w.User(who)
			return env("AWS_ENDPOINT_URL_KMS="+w.URL, "AWS_CA_BUNDLE="+w.CAFile, "AWS_ACCESS_KEY_ID="+id,
				"AWS_SECRET_ACCESS_KEY_FILE="+cloudfake.File(t, "secret", secret))
		}
		liveCheck(t, "aws-kms", sound, off, as("custodian"), as("vault"))
	})
}

// identity is a KMS identity as a vault's key set has it: a directory with kms.env,
// where a value that starts with @ is a file beside it.
type identity map[string]string

func readIdentity(t *testing.T, dir string) identity {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "kms.env")) // #nosec G304 -- the identity named for the check
	if err != nil {
		t.Fatalf("an identity: %v", err)
	}
	id := identity{}
	for line := range strings.Lines(string(raw)) {
		n, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(n, "#") {
			continue
		}
		if file, ok := strings.CutPrefix(v, "@"); ok {
			v = filepath.Join(dir, filepath.Base(file))
		}
		id[n] = v
	}
	return id
}

func (id identity) Get(name string) string { return id[name] }

func (id identity) Secret(name string) (string, error) {
	if id[name+"_FILE"] == "" {
		return "", nil
	}
	b, err := os.ReadFile(id[name+"_FILE"])
	return strings.TrimSpace(string(b)), err
}

func liveCheck(t *testing.T, name, key, warnKey, custodianDir, vaultDir string) {
	as := func(dir string) kms.Provider {
		t.Helper()
		local := os.Getenv("ARTIO_ALLOW_LOOPBACK_HTTP") // set by the servers of the documentation
		kmstest.ClearEnv(t)
		t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", local)
		p, err := New(name, readIdentity(t, dir))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || errors.Is(err, kms.ErrUnavailable) {
			t.Errorf("%s: err = %v, want a refusal", what, err)
			return
		}
		t.Logf("refused, as it should be: %s: %v", what, err)
	}
	b := wrapped.Binding{VaultID: "3f0f6a0e-1111-4222-8333-444455556666", Kind: "live", Version: 1}
	custodian := as(custodianDir)
	dk, err := custodian.Create(t.Context(), key, b.String())
	if err != nil {
		t.Fatalf("the custodian could not create: %v", err)
	}
	t.Logf("created: %d characters sealed, request %q", len(dk.Sealed), dk.Ref)
	_, _, err = custodian.Open(t.Context(), key, dk.Sealed, b.String())
	refused("the custodian opening", err)
	i, ok := custodian.(kms.Inspector)
	if !ok {
		t.Fatalf("%s gives no warnings", name)
	}
	t.Logf("warnings about %s: %q", key, i.Warnings(t.Context(), key))
	if said := i.Warnings(t.Context(), warnKey); len(said) == 0 {
		t.Errorf("no warning about %s: is there something wrong with it, and may the custodian read it?", warnKey)
	} else {
		t.Logf("warnings about %s: %q", warnKey, said)
	}

	vault := as(vaultDir)
	got, ref, err := vault.Open(t.Context(), key, dk.Sealed, b.String())
	if err != nil || !bytes.Equal(got, dk.Key) {
		t.Fatalf("the vault could not open: %v", err)
	}
	t.Logf("opened, request %q", ref)
	_, err = vault.Create(t.Context(), key, b.String())
	refused("the vault creating", err)
	damaged := slices.Clone([]byte(dk.Sealed))
	if i := len(damaged) - 8; damaged[i] == 'A' {
		damaged[i] = 'B'
	} else {
		damaged[i] = 'A'
	}
	if got, _, err := vault.Open(t.Context(), key, string(damaged), b.String()); bytes.Equal(got, dk.Key) {
		t.Error("a damaged data key opened")
	} else {
		refused("a damaged data key", err)
	}
}
