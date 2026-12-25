package open

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
	"github.com/xogtatech/artio-keyring/kms/kmstest/cloudfake"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// one is a provider made by its name, against a server of the documentation,
// with an identity that may do everything with key.
type one struct {
	kms.Provider
	key     string
	asked   func() []string
	secrets func() []string
	upset   func() // makes the KMS's next answer one to ask for again
}

func clouds(t *testing.T) map[string]one {
	t.Helper()
	kmstest.ClearEnv(t)
	provider := func(name string, secrets map[string]string) kms.Provider {
		p, err := New(name, kmstest.Secrets(secrets))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	out := map[string]one{}

	g := cloudfake.NewGoogle(t)
	g.AddKey("one")
	g.Allow("custodian@x", "one", "cloudkms.cryptoKeyVersions.useToEncrypt", "cloudkms.cryptoKeyVersions.useToDecrypt")
	t.Setenv("GOOGLE_KMS_KEY_RING", g.Ring)
	t.Setenv("GOOGLE_KMS_ENDPOINT", g.URL)
	t.Setenv("GOOGLE_KMS_CACERT", g.CAFile)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", g.ServiceAccountFile("custodian@x"))
	out["gcp-kms"] = one{provider("gcp-kms", nil), "one", g.Requests, g.Secrets, func() { g.Damage = "opened" }}

	for name, kty := range map[string]string{"azure-keyvault": "RSA", "azure-keyvault with an AES key": "oct-HSM"} {
		a := cloudfake.NewAzure(t)
		a.AddKey("one", kty)
		a.Allow("custodian", "one", "read", "wrap/action", "unwrap/action")
		t.Setenv("AZURE_KMS_VAULT_URL", a.URL)
		t.Setenv("AZURE_AUTHORITY_HOST", a.URL)
		t.Setenv("AZURE_KMS_CACERT", a.CAFile)
		t.Setenv("AZURE_TENANT_ID", cloudfake.AzureTenant)
		t.Setenv("AZURE_CLIENT_ID", "custodian")
		out[name] = one{provider("azure-keyvault", map[string]string{"AZURE_CLIENT_SECRET": a.Application("custodian", false)}), "one", a.Requests, a.Secrets, nil}
	}

	w := cloudfake.NewAWS(t)
	arn, _ := w.AddKey()
	w.Allow("custodian", arn, "kms:GenerateDataKey", "kms:Decrypt")
	id, secret := w.User("custodian")
	t.Setenv("AWS_ENDPOINT_URL_KMS", w.URL)
	t.Setenv("AWS_CA_BUNDLE", w.CAFile)
	t.Setenv("AWS_ACCESS_KEY_ID", id)
	out["aws-kms"] = one{provider("aws-kms", map[string]string{"AWS_SECRET_ACCESS_KEY": secret}), arn, w.Requests, w.Secrets, nil}
	return out
}

// A data key that one KMS sealed is refused by every other: here, before the
// KMS is asked, or by a Vault as Vault does.
func TestOneKMSDoesNotOpenAnothers(t *testing.T) {
	all := clouds(t)
	sealed := map[string]string{
		"vault-transit": "vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 60)),
		"ranger-kms":    "one@0:" + strings.Repeat("A", 22) + ":" + strings.Repeat("A", 43),
	}
	for name, p := range all {
		dk, err := p.Create(t.Context(), p.key, "x")
		if err != nil {
			t.Fatal(err)
		}
		sealed[name] = dk.Sealed
	}
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); bytes.Contains(body, []byte(`"ciphertext":"vault:`)) {
			t.Errorf("Vault was given its own form: %s", body)
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.Copy(w, strings.NewReader(`{"errors":["invalid ciphertext: no prefix"]}`))
	}))
	defer vault.Close()
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1")
	t.Setenv("VAULT_ADDR", vault.URL)
	t.Setenv("RANGER_KMS_URL", vault.URL)
	t.Setenv("RANGER_KMS_SIMPLE_USER", "keyring")
	for name, key := range map[string]string{"vault-transit": "transit/one", "ranger-kms": "one"} {
		p, err := New(name, kmstest.Secrets(map[string]string{"VAULT_TOKEN": "tok"}))
		if err != nil {
			t.Fatal(err)
		}
		all[name] = one{Provider: p, key: key}
	}
	for by, p := range all {
		if p.asked != nil {
			p.asked()
		}
		for of, form := range sealed {
			if of == by || strings.HasPrefix(of, "azure") && strings.HasPrefix(by, "azure") {
				continue
			}
			if got, _, err := p.Open(t.Context(), p.key, form, "x"); err == nil || got != nil || errors.Is(err, kms.ErrUnavailable) {
				t.Errorf("%s with a data key of %s: err = %v, want a refusal", by, of, err)
			}
		}
		if p.asked != nil {
			if got := p.asked(); len(got) != 0 {
				t.Errorf("%s was asked about another's: %q", by, got)
			}
		}
	}
}

// spy keeps the data key that was made, to look for it.
type spy struct {
	kms.Provider
	made []byte
}

func (s *spy) Create(ctx context.Context, key, aad string) (kms.DataKey, error) {
	dk, err := s.Provider.Create(ctx, key, aad)
	s.made = bytes.Clone(dk.Key)
	return dk, err
}

// A key goes through each cloud's KMS and comes back; nothing that was altered
// does; and no log line or error holds the key, a token or a credential.
func TestWrappedByEachCloud(t *testing.T) {
	b := wrapped.Binding{VaultID: "3f0f6a0e-1111-4222-8333-444455556666", Kind: "operational", Version: 3}
	secret := []byte("0123456789abcdef0123456789abcdef")
	for name, p := range clouds(t) {
		t.Run(name, func(t *testing.T) {
			var log bytes.Buffer
			at, err := p.Where(p.key)
			if err != nil {
				t.Fatal(err)
			}
			at.Address = base64.RawURLEncoding.EncodeToString([]byte(at.Address)) // a digest, in package set
			spy := &spy{Provider: p.Provider}
			k := &wrapped.Keeper{Provider: spy, Name: name, Keys: map[string]string{b.Kind: p.key}, Places: map[string]string{b.Kind: at.Address},
				Log: slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))}
			said := func(err error) {
				if err != nil {
					log.WriteString(err.Error() + "\n")
				}
			}
			form, err := k.Wrap(t.Context(), b, wrapped.Pins{Approver: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}, secret)
			if err != nil {
				t.Fatal(err)
			}
			if p.upset != nil {
				p.upset() // and the using side asks once more
			}
			if got, err := k.Open(t.Context(), b, form); err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("open: %v", err)
			}
			// Each part altered, and the form cut short at several places.
			for i := strings.LastIndex(form, b.VaultID) + len(b.VaultID) + 1; i < len(form); i += 7 {
				c := byte('A')
				if form[i] == c {
					c = 'B'
				}
				for _, bad := range []string{form[:i] + string(c) + form[i+1:], form[:i]} {
					if got, err := k.Open(t.Context(), b, bad); err == nil || got != nil {
						t.Fatalf("opened after a change at %d of %d", i, len(form))
					} else {
						said(err)
					}
				}
			}
			for _, other := range []wrapped.Binding{{VaultID: b.VaultID, Kind: b.Kind, Version: 4}, {VaultID: "3f0f6a0e-1111-4222-8333-444455556667", Kind: b.Kind, Version: 3}} {
				_, err := k.Open(t.Context(), other, form)
				said(err)
				if !errors.Is(err, wrapped.ErrBinding) {
					t.Errorf("as another key: %v", err)
				}
			}
			// Settings for another place: refused before anything is asked there.
			p.asked()
			k.Places = map[string]string{b.Kind: "elsewhere"}
			_, err = k.Open(t.Context(), b, form)
			said(err)
			if got := p.asked(); !errors.Is(err, wrapped.ErrPlace) || len(got) != 0 {
				t.Errorf("at another place: %v, and it was asked %q", err, got)
			}
			k.Close(t.Context())
			for _, s := range append(p.secrets(), string(secret), string(spy.made)) {
				for _, f := range []string{s, base64.StdEncoding.EncodeToString([]byte(s)), base64.RawURLEncoding.EncodeToString([]byte(s))} {
					if strings.Contains(log.String(), f) {
						t.Errorf("the log or an error holds a secret (%d bytes)", len(s))
					}
				}
			}
			if !strings.Contains(log.String(), `"outcome":"ok"`) || !strings.Contains(log.String(), `"outcome":"refused"`) {
				t.Error("no audit lines")
			}
		})
	}
}
