package vaulttransit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/internal/link"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
)

// newAt is a provider for the Vault at url, with an AppRole login.
func newAt(t *testing.T, url, ca, roleID, secretID string) *Provider {
	t.Helper()
	t.Setenv("VAULT_ADDR", url)
	t.Setenv("VAULT_CACERT", ca)
	t.Setenv("VAULT_ROLE_ID", roleID)
	p, err := New(kmstest.Secrets(map[string]string{"VAULT_SECRET_ID": secretID}))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// call makes one request as p, for a test's setup.
func call(t *testing.T, p *Provider, method, path string, in any) map[string]any {
	t.Helper()
	body, _ := json.Marshal(in)
	req, err := http.NewRequest(method, p.addr+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", p.token)
	raw, resp, err := link.Send(p.client, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode/100 != 2 {
		t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, raw)
	}
	var out struct{ Data map[string]any }
	_ = json.Unmarshal(raw, &out)
	return out.Data
}

// Against a real Vault with AppRole enabled, which `make test-kms` starts.
func TestLiveConformance(t *testing.T) {
	addr, ca := os.Getenv("ARTIO_KEYRING_TEST_VAULT_ADDR"), os.Getenv("ARTIO_KEYRING_TEST_VAULT_CACERT")
	rootToken := os.Getenv("ARTIO_KEYRING_TEST_VAULT_TOKEN")
	if addr == "" {
		t.Skip("ARTIO_KEYRING_TEST_VAULT_ADDR is not set; run `make test-kms`")
	}
	kmstest.ClearEnv(t)
	t.Setenv("VAULT_ADDR", addr)
	t.Setenv("VAULT_CACERT", ca)
	root, err := New(kmstest.Secrets(map[string]string{"VAULT_TOKEN": rootToken}))
	if err != nil {
		t.Fatal(err)
	}
	run := fmt.Sprint(time.Now().UnixNano())
	mount := "transit-" + run
	call(t, root, http.MethodPost, "sys/mounts/"+mount, map[string]string{"type": "transit"})
	key, other := mount+"/one", mount+"/two"
	call(t, root, http.MethodPost, mount+"/keys/one", nil)
	call(t, root, http.MethodPost, mount+"/keys/two", nil)
	call(t, root, http.MethodPost, mount+"/keys/rsa", map[string]string{"type": "rsa-2048"})

	login := func(name string, paths ...string) (p *Provider, secretID string) {
		role, policy := name+"-"+run, ""
		for _, path := range paths {
			policy += fmt.Sprintf("path %q { capabilities = [\"update\"] }\n", mount+"/"+path)
		}
		call(t, root, http.MethodPost, "sys/policies/acl/"+role, map[string]string{"policy": policy})
		call(t, root, http.MethodPost, "auth/approle/role/"+role, map[string]any{"token_policies": []string{role}, "token_ttl": "5m"})
		roleID := call(t, root, http.MethodGet, "auth/approle/role/"+role+"/role-id", nil)["role_id"].(string)
		secretID = call(t, root, http.MethodPost, "auth/approle/role/"+role+"/secret-id", nil)["secret_id"].(string)
		return newAt(t, addr, ca, roleID, secretID), secretID
	}
	both, id1 := login("both", "encrypt/one", "decrypt/one", "encrypt/two", "decrypt/two", "encrypt/rsa")
	denied, id2 := login("denied", "encrypt/nothing")
	creates, id3 := login("creates", "encrypt/one")
	opens, id4 := login("opens", "decrypt/one")

	kmstest.Run(t, kmstest.Fixture{
		Provider: both, Key: key, OtherKey: other, ChecksAAD: true, Denied: denied,
		RollOver: func(t *testing.T) { call(t, root, http.MethodPost, key[:len(mount)]+"/keys/one/rotate", nil) },
		At: func(t *testing.T, url, ca string) kms.Provider {
			return newAt(t, url, ca, "role", id1)
		},
		Secrets: []string{rootToken, id1, id2, id3, id4},
	})

	// Creating and opening are separate rights.
	ctx := context.Background()
	dk, err := creates.Create(ctx, key, "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := creates.Open(ctx, key, dk.Sealed, "x"); err == nil {
		t.Error("an identity that may only encrypt opened a data key")
	}
	if got, ref, err := opens.Open(ctx, key, dk.Sealed, "x"); err != nil || !bytes.Equal(got, dk.Key) || ref == "" {
		t.Errorf("an identity that may only decrypt: ref %q, %v", ref, err)
	}
	if _, err := opens.Create(ctx, key, "x"); err == nil {
		t.Error("an identity that may only decrypt created a data key")
	}
	if _, err := both.Create(ctx, mount+"/rsa", "x"); err == nil {
		t.Error("used a key that cannot authenticate the context")
	}

	// A login's token is dead once it is given back.
	token := opens.token
	if err := opens.Close(ctx); err != nil {
		t.Fatal(err)
	}
	used := &Provider{client: root.client, addr: root.addr, token: token}
	if _, _, err := used.Open(ctx, key, dk.Sealed, "x"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("the token of a login given back: err = %v", err)
	}

	// Keys that could leave Vault, or be deleted, are pointed out to whoever may
	// read their settings; to anyone else it is silence.
	for _, name := range []string{"exportable", "allow_plaintext_backup", "deletion_allowed"} {
		call(t, root, http.MethodPost, mount+"/keys/"+name, nil)
		call(t, root, http.MethodPost, mount+"/keys/"+name+"/config", map[string]any{name: true})
		if got := root.Warnings(ctx, mount+"/"+name); len(got) != 1 || !strings.Contains(got[0], name) {
			t.Errorf("%s: warnings %q", name, got)
		}
	}
	if got := append(root.Warnings(ctx, key), creates.Warnings(ctx, key)...); len(got) != 0 {
		t.Errorf("warnings about a key with Vault's defaults: %q", got)
	}
}

func TestSettings(t *testing.T) {
	kmstest.ClearEnv(t)
	token := kmstest.Secrets(map[string]string{"VAULT_TOKEN": "tok"})
	for _, bad := range []string{"", "http://vault.example:8200", "http://127.0.0.1:8200", "https://user@vault.example"} {
		t.Setenv("VAULT_ADDR", bad)
		if _, err := New(token); err == nil {
			t.Errorf("accepted VAULT_ADDR=%q", bad)
		}
	}
	t.Setenv("VAULT_ADDR", "https://vault.example:8200")
	if _, err := New(kmstest.Secrets(nil)); err == nil {
		t.Error("accepted no credential")
	}
	t.Setenv("VAULT_SKIP_VERIFY", "true")
	if _, err := New(token); err == nil {
		t.Error("accepted VAULT_SKIP_VERIFY")
	}
}

// What Close gives back is a login's token, never one the operator supplied.
func TestClose(t *testing.T) {
	kmstest.ClearEnv(t)
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path+" "+r.Header.Get("X-Vault-Token"))
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			_, _ = io.WriteString(w, `{"auth":{"client_token":"from-login"}}`)
		case "/v1/auth/token/revoke-self":
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = io.WriteString(w, `{"data":{"ciphertext":"vault:v1:eA=="}}`)
		}
	}))
	defer srv.Close()
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1")
	p := newAt(t, srv.URL, "", "role", "secret")
	for range 2 {
		if _, err := p.Create(context.Background(), "transit/k", "x"); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "/v1/auth/approle/login |/v1/transit/encrypt/k from-login|/v1/transit/encrypt/k from-login|/v1/auth/token/revoke-self from-login"
	if got := strings.Join(asked, "|"); got != want {
		t.Errorf("asked %s", got)
	}
	asked = nil
	theirs, err := New(kmstest.Secrets(map[string]string{"VAULT_TOKEN": "operators"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := theirs.Close(context.Background()); err != nil || asked != nil {
		t.Errorf("gave back a token the operator supplied: %v %v", asked, err)
	}
}

// Transit's ciphertext has one spelling, and Vault is asked about no other.
func TestTheSealedFormHasOneSpelling(t *testing.T) {
	kmstest.ClearEnv(t)
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		_, _ = io.Copy(w, strings.NewReader(`{"data":{"plaintext":"`+strings.Repeat("A", 43)+`="}}`))
	}))
	defer srv.Close()
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1")
	t.Setenv("VAULT_ADDR", srv.URL)
	p, err := New(kmstest.Secrets{"VAULT_TOKEN": "tok"})
	if err != nil {
		t.Fatal(err)
	}
	const good = "vault:v1:AQ=="
	if _, _, err := p.Open(context.Background(), "transit/k", good, "x"); err != nil || asked != 1 {
		t.Fatalf("%v, asked %d times", err, asked)
	}
	for _, other := range append(kmstest.Spellings("vault:v1:AQ"), "vault:v1:AR==", "vault:v1:AQ", "vault:v01:AQ==", "vault:v0:AQ==", "vault:v1:AQ==\n", "vault:v1:A\nQ==", "gcp:AQ") {
		if _, _, err := p.Open(context.Background(), "transit/k", other, "x"); err == nil {
			t.Errorf("opened %q", other)
		}
	}
	if asked != 1 {
		t.Errorf("Vault was asked %d times", asked)
	}
}
