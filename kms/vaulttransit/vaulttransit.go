// Package vaulttransit fetches data keys from HashiCorp Vault's Transit engine.
//
// It is configured by the variables every Artio Vault client reads: VAULT_ADDR,
// VAULT_CACERT, VAULT_NAMESPACE, and one of VAULT_TOKEN, VAULT_ROLE_ID with
// VAULT_SECRET_ID, or VAULT_K8S_ROLE; the token and the secret id come from
// their _FILE form.
package vaulttransit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	secrets "github.com/xogtatech/artio-ingest/artio-secrets"
	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/internal/link"
)

// Provider is a kms.Provider. A key is named <mount>/<key name>.
type Provider struct {
	where           kms.Where
	client          *http.Client
	addr, namespace string
	token           string
	loginPath       string // empty when the operator supplied the token
	login           map[string]string
	secrets         [][]byte // what may never be in an error
}

// serviceAccountToken is where Kubernetes mounts a pod's own token.
const serviceAccountToken = "/var/run/secrets/kubernetes.io/serviceaccount/token" // #nosec G101 -- a path, not a credential

// New reads the settings.
func New(settings kms.Settings) (*Provider, error) {
	secret := settings.Secret
	p := &Provider{
		addr:      strings.TrimRight(strings.TrimSpace(settings.Get("VAULT_ADDR")), "/"),
		namespace: settings.Get("VAULT_NAMESPACE"),
	}
	if p.addr == "" {
		return nil, errors.New("VAULT_ADDR is required")
	}
	if err := secrets.CheckArtioEndpoint("VAULT_ADDR", p.addr); err != nil {
		return nil, err
	}
	if sv := strings.TrimSpace(settings.Get("VAULT_SKIP_VERIFY")); sv != "" {
		if skip, err := strconv.ParseBool(sv); err != nil || skip {
			return nil, errors.New("VAULT_SKIP_VERIFY is refused: the Vault's certificate and name are " +
				"always verified; set VAULT_CACERT to the CA that signed it")
		}
	}
	p.where = kms.Where{Address: strings.TrimSpace(p.addr + " " + p.namespace), CAFile: settings.Get("VAULT_CACERT")}
	var err error
	if p.client, err = link.Client(settings.Get("ARTIO_TLS_MIN"), settings.Get("VAULT_CACERT")); err != nil {
		return nil, err
	}
	if p.token, err = secret("VAULT_TOKEN"); err != nil {
		return nil, err
	}
	secretID, err := secret("VAULT_SECRET_ID")
	if err != nil {
		return nil, err
	}
	switch roleID, k8s := settings.Get("VAULT_ROLE_ID"), settings.Get("VAULT_K8S_ROLE"); {
	case p.token != "":
	case roleID != "" && secretID != "":
		p.loginPath, p.login = "auth/approle/login", map[string]string{"role_id": roleID, "secret_id": secretID}
	case k8s != "":
		jwt, err := os.ReadFile(serviceAccountToken)
		if err != nil {
			return nil, fmt.Errorf("Vault's Kubernetes auth: %w", err)
		}
		p.loginPath, p.login = "auth/kubernetes/login", map[string]string{"role": k8s, "jwt": strings.TrimSpace(string(jwt))}
	default:
		return nil, errors.New("no Vault credential: set VAULT_TOKEN_FILE, VAULT_ROLE_ID with VAULT_SECRET_ID_FILE, or VAULT_K8S_ROLE")
	}
	p.secrets = [][]byte{[]byte(p.token), []byte(p.login["secret_id"]), []byte(p.login["jwt"])}
	return p, nil
}

// Where implements kms.Provider.
func (p *Provider) Where(string) (kms.Where, error) { return p.where, nil }

// Create makes the key here and has Transit encrypt it, rather than use
// Transit's datakey endpoint: that one takes no associated data, and this way
// the identity that creates needs no right but encrypt.
func (p *Provider) Create(ctx context.Context, key, aad string) (kms.DataKey, error) {
	dk := make([]byte, kms.DataKeyBytes)
	if _, err := rand.Read(dk); err != nil {
		return kms.DataKey{}, err
	}
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	ref, err := p.transit(ctx, "encrypt", key, map[string]any{"plaintext": dk, "associated_data": []byte(aad)}, &out, dk)
	if err == nil {
		if err = checkSealed(out.Ciphertext); err != nil {
			err = fmt.Errorf("Vault Transit encrypt: the answer holds no ciphertext: %w", err)
		}
	}
	if err != nil {
		clear(dk)
		return kms.DataKey{}, err
	}
	return kms.DataKey{Key: dk, Sealed: out.Ciphertext, Ref: ref}, nil
}

// sealedRE is a ciphertext of Transit's: vault:v<key version>:<base64>. Versions start at
// 1; Vault opens v0 as v1, which its first releases wrote, and that would be a second
// spelling.
var sealedRE = regexp.MustCompile(`^vault:v[1-9][0-9]*:([^:]+)$`)

func checkSealed(s string) error {
	m := sealedRE.FindStringSubmatch(s)
	if m == nil {
		return errors.New("not a ciphertext of Vault Transit's")
	}
	_, err := kms.Decode64(base64.StdEncoding, m[1])
	return err
}

// Open implements kms.Provider.
func (p *Provider) Open(ctx context.Context, key, sealed, aad string) ([]byte, string, error) {
	if err := checkSealed(sealed); err != nil {
		return nil, "", fmt.Errorf("the sealed data key is damaged: %w", err)
	}
	var out struct {
		Plaintext []byte `json:"plaintext"`
	}
	ref, err := p.transit(ctx, "decrypt", key, map[string]any{"ciphertext": sealed, "associated_data": []byte(aad)}, &out)
	if err == nil {
		err = link.CheckDataKey(out.Plaintext)
	}
	if err != nil {
		clear(out.Plaintext)
		return nil, ref, err
	}
	return out.Plaintext, ref, nil
}

// Close revokes the token of a login. One the operator supplied is theirs.
func (p *Provider) Close(ctx context.Context) error {
	if p.loginPath == "" || p.token == "" {
		return nil
	}
	err := p.do(ctx, http.MethodPost, "auth/token/revoke-self", nil, nil)
	p.token = ""
	if err != nil {
		return fmt.Errorf("revoking the token of the Vault login: %w", err)
	}
	return nil
}

// Warnings reads the key's settings and names the ones that let it leave Vault
// or be destroyed. An identity that may not read them learns nothing.
func (p *Provider) Warnings(ctx context.Context, key string) []string {
	mount, name, err := splitKey(key)
	if err != nil {
		return nil
	}
	var resp struct {
		Data struct {
			Exportable      bool `json:"exportable"`
			PlaintextBackup bool `json:"allow_plaintext_backup"`
			DeletionAllowed bool `json:"deletion_allowed"`
		} `json:"data"`
	}
	if err := p.do(ctx, http.MethodGet, mount+"/keys/"+name, nil, &resp); err != nil {
		return nil
	}
	var out []string
	if resp.Data.Exportable {
		out = append(out, "it is exportable, so it can be read out of Vault, and everything it wrapped opened without Vault. "+
			"Vault cannot turn that off again: wrap under a new key")
	}
	if resp.Data.PlaintextBackup {
		out = append(out, "it has allow_plaintext_backup, so it can be read out of Vault, and everything it wrapped opened without Vault. "+
			"Vault cannot turn that off again: wrap under a new key")
	}
	if resp.Data.DeletionAllowed {
		out = append(out, "it has deletion_allowed, and without it nothing it wrapped opens again: set deletion_allowed=false")
	}
	return out
}

var keyRE = regexp.MustCompile(`^((?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*)/([A-Za-z0-9_-][A-Za-z0-9._-]*)$`)

func splitKey(key string) (mount, name string, err error) {
	m := keyRE.FindStringSubmatch(key)
	if m == nil {
		return "", "", fmt.Errorf("the Vault Transit key %q is not <mount>/<key name>, for example transit/keyring-operational", key)
	}
	return m[1], m[2], nil
}

// transit makes one Transit call, logging in first when there is no token.
func (p *Provider) transit(ctx context.Context, op, key string, in map[string]any, out any, sent ...[]byte) (ref string, err error) {
	mount, name, err := splitKey(key)
	if err != nil {
		return "", err
	}
	if p.token == "" {
		var auth struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			} `json:"auth"`
		}
		if err := p.do(ctx, http.MethodPost, p.loginPath, p.login, &auth); err != nil {
			return "", fmt.Errorf("logging in to Vault: %w", err)
		}
		if auth.Auth.ClientToken == "" {
			return "", errors.New("logging in to Vault: it returned no token")
		}
		p.token = auth.Auth.ClientToken
	}
	resp := struct {
		RequestID string `json:"request_id"`
		Data      any    `json:"data"`
	}{Data: out}
	if err := p.do(ctx, http.MethodPost, mount+"/"+op+"/"+name, in, &resp, sent...); err != nil {
		return "", fmt.Errorf("Vault Transit %s with %s: %w", op, key, err)
	}
	return resp.RequestID, nil
}

// do makes one request. in is nil for one with no body, and out for one whose
// answer has none.
func (p *Provider) do(ctx context.Context, method, path string, in, out any, sent ...[]byte) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
		defer clear(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.addr+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.token != "" {
		req.Header.Set("X-Vault-Token", p.token)
	}
	if p.namespace != "" {
		req.Header.Set("X-Vault-Namespace", p.namespace)
	}
	raw, resp, err := link.Send(p.client, req)
	if err != nil {
		return err
	}
	defer clear(raw)
	if resp.StatusCode/100 != 2 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		return link.Refused(resp.StatusCode, strings.Join(e.Errors, "; "),
			append(append(sent, []byte(p.token)), p.secrets...)...)
	}
	if out == nil {
		return nil
	}
	if json.Unmarshal(raw, out) != nil {
		return errors.New("the answer is not the JSON expected")
	}
	return nil
}
