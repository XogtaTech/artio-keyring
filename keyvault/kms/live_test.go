package kms

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Against a real Vault Transit and an AWS KMS emulator. `make test-kms` starts
// both; without them these skip.

// admin makes one call to the live Vault as its root, for the test's setup.
func admin(t *testing.T, v *vault, method, path string, in any) map[string]any {
	t.Helper()
	body, _ := json.Marshal(in)
	req, err := http.NewRequest(method, v.addr+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", v.token)
	raw, resp, err := send(v.client, req)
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

func TestLiveVaultTransit(t *testing.T) {
	addr, ca := os.Getenv("ARTIO_KEYRING_TEST_VAULT_ADDR"), os.Getenv("ARTIO_KEYRING_TEST_VAULT_CACERT")
	if addr == "" {
		t.Skip("ARTIO_KEYRING_TEST_VAULT_ADDR is not set; run `make test-kms`")
	}
	clearEnv(t)
	t.Setenv("VAULT_ADDR", addr)
	t.Setenv("VAULT_CACERT", ca)
	ctx := context.Background()
	root, err := newVault(only("VAULT_TOKEN", os.Getenv("ARTIO_KEYRING_TEST_VAULT_TOKEN")))
	if err != nil {
		t.Fatal(err)
	}

	run := fmt.Sprint(time.Now().UnixNano())
	mount := "transit-" + run
	admin(t, root, http.MethodPost, "sys/mounts/"+mount, map[string]string{"type": "transit"})
	op, res := mount+"/operational", mount+"/restricted"
	for _, k := range []string{"operational", "restricted"} {
		admin(t, root, http.MethodPost, mount+"/keys/"+k, map[string]string{"type": "aes256-gcm96"})
	}
	admin(t, root, http.MethodPost, mount+"/keys/rsa", map[string]string{"type": "rsa-2048"})

	// The identities the ADR describes: a custodian who can only wrap, and the
	// daemon of a read-only vault, which can only unwrap the operational KEK.
	admin(t, root, http.MethodPost, "sys/auth/approle-"+run, map[string]string{"type": "approle"})
	login := func(name, path, capability string) *vault {
		policy := name + "-" + run
		admin(t, root, http.MethodPost, "sys/policies/acl/"+policy, map[string]string{
			"policy": fmt.Sprintf("path %q { capabilities = [%q] }", path, capability)})
		role := "auth/approle-" + run + "/role/" + name
		admin(t, root, http.MethodPost, role, map[string]any{"token_policies": []string{policy}, "token_ttl": "5m"})
		v := &vault{client: root.client, addr: root.addr, loginPath: "auth/approle-" + run + "/login",
			login: map[string]string{
				"role_id":   admin(t, root, http.MethodGet, role+"/role-id", nil)["role_id"].(string),
				"secret_id": admin(t, root, http.MethodPost, role+"/secret-id", nil)["secret_id"].(string),
			}}
		return v
	}
	custodian := login("custodian", mount+"/encrypt/operational", "update")
	standby := login("standby", mount+"/decrypt/operational", "update")

	w := wrapped(t, custodian, op, op1)
	if got, ref, err := Unwrap(ctx, standby, op, op1, w); err != nil || !bytes.Equal(got, kek) || ref == "" {
		t.Fatalf("unwrap: ref %q, err %v", ref, err)
	}
	refused := func(what string, k Backend, key string, b Binding, w, want string) {
		t.Helper()
		got, _, err := Unwrap(ctx, k, key, b, w)
		if err == nil || got != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", what, err, want)
		}
	}
	const auth = "message authentication failed"
	for what, as := range map[string]Binding{
		"another vault":   {VaultID: vaultB, Kind: "operational", Version: 1},
		"another kind":    {VaultID: vaultA, Kind: "restricted", Version: 1},
		"another version": {VaultID: vaultA, Kind: "operational", Version: 2},
	} {
		refused(what, standby, op, as, relabel(t, w, as), auth)
	}
	refused("another key", root, res, op1, w, auth)
	refused("the custodian unwrapping", custodian, op, op1, w, "permission denied")
	resB := Binding{VaultID: vaultA, Kind: "restricted", Version: 1}
	refused("a standby unwrapping the restricted KEK", standby, res, resB, wrapped(t, root, res, resB), "permission denied")
	if _, _, err := Wrap(ctx, root, mount+"/rsa", op1, kek); err == nil {
		t.Error("wrapped under a key that cannot authenticate the binding")
	}

	// Keys that could leave Vault, or be deleted, are pointed out to whoever may
	// read their settings; to anyone else it is silence and not a failure.
	for name, settings := range map[string]map[string]any{
		"exportable": {"exportable": true}, "allow_plaintext_backup": {"allow_plaintext_backup": true},
		"deletion_allowed": {"deletion_allowed": true},
	} {
		admin(t, root, http.MethodPost, mount+"/keys/"+name, nil)
		admin(t, root, http.MethodPost, mount+"/keys/"+name+"/config", settings)
		if got := KeyWarnings(ctx, root, mount+"/"+name); len(got) != 1 || !strings.Contains(got[0], name) {
			t.Errorf("%s: warnings %q", name, got)
		}
	}
	if got := append(KeyWarnings(ctx, root, op), KeyWarnings(ctx, custodian, op)...); len(got) != 0 {
		t.Errorf("warnings about a key with Vault's defaults: %q", got)
	}

	// A login's token is dead once it is given back.
	token := custodian.token
	if err := Release(ctx, custodian); err != nil {
		t.Fatal(err)
	}
	used := &vault{client: root.client, addr: root.addr, token: token}
	if _, _, err := Wrap(ctx, used, op, op1, kek); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("the token of a released login: err = %v", err)
	}

	// The KMS key rotates on its own: what is already wrapped still opens.
	admin(t, root, http.MethodPost, mount+"/keys/operational/rotate", nil)
	if got, _, err := Unwrap(ctx, standby, op, op1, w); err != nil || !bytes.Equal(got, kek) {
		t.Errorf("after the KMS key rotated: %v", err)
	}
}

// The emulator checks the operations, the key and the encryption context. It
// does not check signatures: TestSignV4KnownAnswer does.
func TestLiveAWSKMSEmulator(t *testing.T) {
	endpoint := os.Getenv("ARTIO_KEYRING_TEST_AWS_KMS_ENDPOINT")
	if endpoint == "" {
		t.Skip("ARTIO_KEYRING_TEST_AWS_KMS_ENDPOINT is not set; run `make test-kms`")
	}
	clearEnv(t)
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1")
	t.Setenv("AWS_ENDPOINT_URL_KMS", endpoint)
	t.Setenv("AWS_ACCESS_KEY_ID", "emulator")
	k, err := newAWS(only("AWS_SECRET_ACCESS_KEY", "emulator"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	create := func() string {
		var out struct{ KeyMetadata struct{ Arn string } }
		if _, err := k.call(ctx, "CreateKey", arn, map[string]any{}, &out); err != nil {
			t.Fatal(err)
		}
		return out.KeyMetadata.Arn
	}
	key, other := create(), create()
	w := wrapped(t, k, key, op1)
	if got, _, err := Unwrap(ctx, k, key, op1, w); err != nil || !bytes.Equal(got, kek) {
		t.Fatalf("unwrap: %v", err)
	}
	v2 := Binding{VaultID: vaultA, Kind: "operational", Version: 2}
	if _, _, err := Unwrap(ctx, k, key, v2, relabel(t, w, v2)); err == nil || !strings.Contains(err.Error(), "InvalidCiphertext") {
		t.Errorf("another context: err = %v", err)
	}
	if _, _, err := Unwrap(ctx, k, other, op1, w); err == nil {
		t.Error("opened under another key")
	}
}
