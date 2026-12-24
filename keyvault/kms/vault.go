package kms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	secrets "github.com/xogtatech/artio-ingest/artio-secrets"
)

// vault is HashiCorp Vault's Transit engine. It is configured by the
// variables every Artio Vault client reads: VAULT_ADDR, VAULT_CACERT,
// VAULT_NAMESPACE, and one of VAULT_TOKEN, VAULT_ROLE_ID with VAULT_SECRET_ID,
// or VAULT_K8S_ROLE; the token and the secret id come from their _FILE form.
type vault struct {
	client          *http.Client
	addr, namespace string
	token           string
	loginPath       string
	login           map[string]string
}

// serviceAccountToken is where Kubernetes mounts a pod's own token.
const serviceAccountToken = "/var/run/secrets/kubernetes.io/serviceaccount/token" // #nosec G101 -- a path, not a credential

func newVault(secret func(string) (string, error)) (*vault, error) {
	v := &vault{
		addr:      strings.TrimRight(strings.TrimSpace(os.Getenv("VAULT_ADDR")), "/"),
		namespace: os.Getenv("VAULT_NAMESPACE"),
	}
	if v.addr == "" {
		return nil, errors.New("VAULT_ADDR is required")
	}
	if err := secrets.CheckArtioEndpoint("VAULT_ADDR", v.addr); err != nil {
		return nil, err
	}
	if sv := strings.TrimSpace(os.Getenv("VAULT_SKIP_VERIFY")); sv != "" {
		if skip, err := strconv.ParseBool(sv); err != nil || skip {
			return nil, errors.New("VAULT_SKIP_VERIFY is refused: the Vault's certificate and name are " +
				"always verified; set VAULT_CACERT to the CA that signed it")
		}
	}
	var err error
	if v.client, err = httpClient(os.Getenv("VAULT_CACERT")); err != nil {
		return nil, err
	}
	if v.token, err = secret("VAULT_TOKEN"); err != nil {
		return nil, err
	}
	secretID, err := secret("VAULT_SECRET_ID")
	if err != nil {
		return nil, err
	}
	switch roleID, k8s := os.Getenv("VAULT_ROLE_ID"), os.Getenv("VAULT_K8S_ROLE"); {
	case v.token != "":
	case roleID != "" && secretID != "":
		v.loginPath, v.login = "auth/approle/login", map[string]string{"role_id": roleID, "secret_id": secretID}
	case k8s != "":
		jwt, err := os.ReadFile(serviceAccountToken)
		if err != nil {
			return nil, fmt.Errorf("Vault's Kubernetes auth: %w", err)
		}
		v.loginPath, v.login = "auth/kubernetes/login", map[string]string{"role": k8s, "jwt": strings.TrimSpace(string(jwt))}
	default:
		return nil, errors.New("no Vault credential: set VAULT_TOKEN_FILE, VAULT_ROLE_ID with VAULT_SECRET_ID_FILE, or VAULT_K8S_ROLE")
	}
	return v, nil
}

var transitKeyRE = regexp.MustCompile(`^([A-Za-z0-9_-][A-Za-z0-9._-]*/)+[A-Za-z0-9_-][A-Za-z0-9._-]*$`)

func (v *vault) checkKey(key string) error {
	if !transitKeyRE.MatchString(key) {
		return fmt.Errorf("the Vault Transit key %q is not <mount>/<key name>, for example transit/keyring-operational", key)
	}
	return nil
}

func (v *vault) encrypt(ctx context.Context, key string, b Binding, plaintext []byte) (string, string, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	ref, err := v.transit(ctx, "encrypt", key, map[string]any{
		"plaintext": plaintext, "associated_data": []byte(b.String()),
	}, &out)
	return out.Ciphertext, ref, err
}

func (v *vault) decrypt(ctx context.Context, key string, b Binding, ciphertext string) ([]byte, string, error) {
	var out struct {
		Plaintext []byte `json:"plaintext"`
	}
	ref, err := v.transit(ctx, "decrypt", key, map[string]any{
		"ciphertext": ciphertext, "associated_data": []byte(b.String()),
	}, &out)
	return out.Plaintext, ref, err
}

// keyWarnings reads the key's settings. Any failure is silence: the wrap that
// came before it worked, and reading the key is not a permission it needs.
func (v *vault) keyWarnings(ctx context.Context, key string) []string {
	mount, name := splitKey(key)
	var resp struct {
		Data struct {
			Exportable      bool `json:"exportable"`
			PlaintextBackup bool `json:"allow_plaintext_backup"`
			DeletionAllowed bool `json:"deletion_allowed"`
		} `json:"data"`
	}
	if err := v.do(ctx, http.MethodGet, mount+"/keys/"+name, nil, &resp); err != nil {
		return nil
	}
	var out []string
	if resp.Data.Exportable {
		out = append(out, "it is exportable, so it can be read out of Vault, and with it every KEK it wrapped. "+
			"Vault cannot turn that off again: wrap the KEKs under a new key")
	}
	if resp.Data.PlaintextBackup {
		out = append(out, "it has allow_plaintext_backup, so it can be read out of Vault, and with it every KEK it wrapped. "+
			"Vault cannot turn that off again: wrap the KEKs under a new key")
	}
	if resp.Data.DeletionAllowed {
		out = append(out, "it has deletion_allowed, and without it no KEK it wrapped opens again: set deletion_allowed=false")
	}
	return out
}

func splitKey(key string) (mount, name string) {
	i := strings.LastIndex(key, "/")
	return key[:i], key[i+1:]
}

// release revokes the token of a login. One the operator supplied has no login
// path, and is theirs.
func (v *vault) release(ctx context.Context) error {
	if v.loginPath == "" || v.token == "" {
		return nil
	}
	err := v.do(ctx, http.MethodPost, "auth/token/revoke-self", nil, nil)
	v.token = ""
	if err != nil {
		return fmt.Errorf("revoking the token of the Vault login: %w", err)
	}
	return nil
}

// transit makes one Transit call, logging in first when there is no token.
func (v *vault) transit(ctx context.Context, op, key string, in map[string]any, out any) (ref string, err error) {
	if v.token == "" {
		var auth struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			} `json:"auth"`
		}
		if err := v.do(ctx, http.MethodPost, v.loginPath, v.login, &auth); err != nil {
			return "", fmt.Errorf("logging in to Vault: %w", err)
		}
		if auth.Auth.ClientToken == "" {
			return "", errors.New("logging in to Vault: it returned no token")
		}
		v.token = auth.Auth.ClientToken
	}
	mount, name := splitKey(key)
	resp := struct {
		RequestID string `json:"request_id"`
		Data      any    `json:"data"`
	}{Data: out}
	if err := v.do(ctx, http.MethodPost, mount+"/"+op+"/"+name, in, &resp); err != nil {
		return "", fmt.Errorf("Vault Transit %s with %s: %w", op, key, err)
	}
	return resp.RequestID, nil
}

// do makes one request. in is nil for one with no body, and out for one whose
// answer has none.
func (v *vault) do(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
		defer clear(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.addr+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if v.token != "" {
		req.Header.Set("X-Vault-Token", v.token)
	}
	if v.namespace != "" {
		req.Header.Set("X-Vault-Namespace", v.namespace)
	}
	raw, resp, err := send(v.client, req)
	if err != nil {
		return err
	}
	defer clear(raw)
	if resp.StatusCode/100 != 2 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("refused with status %d: %.500s", resp.StatusCode, strings.TrimSpace(strings.Join(e.Errors, "; ")))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("the answer is not the JSON expected")
	}
	return nil
}
