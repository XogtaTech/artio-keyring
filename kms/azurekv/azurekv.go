// Package azurekv fetches data keys from Azure Key Vault and Managed HSM over
// their REST API, with no SDK: it would bring some fourteen modules for three
// operations.
//
// AZURE_KMS_VAULT_URL names the vault, https://<name>.vault.azure.net, or the
// HSM, https://<name>.managedhsm.azure.net (or their names in Azure Government
// and Azure China), and a key is named by its name there. AZURE_KMS_CACERT is a
// CA to verify it with in place of the system's.
//
// The identity is, in this order: a short-lived access token an operator
// supplies (AZURE_KMS_ACCESS_TOKEN, from its _FILE form); an application, by
// AZURE_TENANT_ID and AZURE_CLIENT_ID, with the token file of workload identity
// (AZURE_FEDERATED_TOKEN_FILE) or a secret (AZURE_CLIENT_SECRET, from its _FILE
// form); or else the managed identity of the machine or the App Service, the
// one AZURE_CLIENT_ID names if it is set.
package azurekv

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/internal/link"
)

// apiVersion is the version of the keys API spoken here.
const apiVersion = "2025-07-01"

// Provider is a kms.Provider. A key is named by its name in the vault. The
// service has versions of it, and opening needs the very one that wrapped, so
// the sealed form says which.
type Provider struct {
	client   *http.Client
	vault    string
	identity identity
	login    link.Bearer
	caFile   string
}

// cloud is one of Azure's clouds: where its vaults are and who logs in to them.
type cloud struct{ domain, authority string }

var clouds = []cloud{
	{"azure.net", "https://login.microsoftonline.com"},
	{"usgovcloudapi.net", "https://login.microsoftonline.us"},
	{"azure.cn", "https://login.partner.microsoftonline.cn"},
}

// vaultHosts are a vault or a managed HSM, by its name, in one of the clouds.
var vaultHosts = regexp.MustCompile(`^[a-z0-9-]+\.(vault|managedhsm)\.(azure\.net|usgovcloudapi\.net|azure\.cn)$`)

// In lower case: the service takes no notice of case in a name, and one key is to have
// one name here.
var keyRE = regexp.MustCompile(`^[a-z0-9-]{1,127}$`)

// New reads the settings, all of them here and once: a provider is not changed by
// its settings after it is made.
func New(settings kms.Settings) (*Provider, error) {
	p := &Provider{vault: strings.TrimSpace(settings.Get("AZURE_KMS_VAULT_URL")), caFile: settings.Get("AZURE_KMS_CACERT")}
	id := identity{
		tenant:         settings.Get("AZURE_TENANT_ID"),
		clientID:       settings.Get("AZURE_CLIENT_ID"),
		tokenFile:      settings.Get("AZURE_FEDERATED_TOKEN_FILE"),
		authority:      strings.TrimRight(settings.Get("AZURE_AUTHORITY_HOST"), "/"),
		endpoint:       settings.Get("IDENTITY_ENDPOINT"),
		endpointHeader: settings.Get("IDENTITY_HEADER"),
		metadata:       metadataServer,
	}
	if p.vault == "" {
		return nil, errors.New("AZURE_KMS_VAULT_URL is required, for example https://my-vault.vault.azure.net")
	}
	if err := link.CheckCloudURL("AZURE_KMS_VAULT_URL", p.vault, vaultHosts,
		"a vault or a managed HSM (<name>.vault.azure.net, <name>.managedhsm.azure.net, or those of Azure Government or China)"); err != nil {
		return nil, err
	}
	var err error
	if p.vault, err = link.Origin("AZURE_KMS_VAULT_URL", p.vault); err != nil {
		return nil, err
	}
	u, err := url.Parse(p.vault)
	if err != nil {
		return nil, err
	}
	// Whom a token is for, and who gives it, follow from where the vault is.
	id.resource = "https://vault.azure.net"
	login := clouds[0].authority
	if m := vaultHosts.FindStringSubmatch(u.Hostname()); m != nil {
		id.resource = "https://" + m[1] + "." + m[2]
		for _, c := range clouds {
			if c.domain == m[2] {
				login = c.authority
			}
		}
	}
	if id.authority == "" {
		id.authority = login
	} else if err := link.CheckCloudURL("AZURE_AUTHORITY_HOST", id.authority, regexp.MustCompile("^"+regexp.QuoteMeta(strings.TrimPrefix(login, "https://"))+"$"),
		"the login host of the vault's cloud, "+login); err != nil {
		return nil, err
	}
	if p.client, err = link.Client(settings.Get("ARTIO_TLS_MIN"), p.caFile); err != nil {
		return nil, err
	}
	id.client = p.client
	if id.supplied, err = settings.Secret("AZURE_KMS_ACCESS_TOKEN"); err != nil {
		return nil, err
	}
	if id.secret, err = settings.Secret("AZURE_CLIENT_SECRET"); err != nil {
		return nil, err
	}
	if err := id.check(); err != nil {
		return nil, err
	}
	p.identity, p.login.Login = id, id.token
	return p, nil
}

// Where implements kms.Provider. A vault's name is its own in all of Azure.
func (p *Provider) Where(key string) (kms.Where, error) {
	if err := p.checkKey(key); err != nil {
		return kms.Where{}, err
	}
	return kms.Where{Address: p.vault, CAFile: p.caFile}, nil
}

func (p *Provider) checkKey(key string) error {
	if !keyRE.MatchString(key) {
		return fmt.Errorf("the Azure key %q is not the name of a key in %s (lower-case letters, digits and -; Azure takes no notice of case, and the version is chosen when a data key is wrapped)", key, p.vault)
	}
	return nil
}

// The two ways of wrapping there are here. Each is the strongest its kind of
// key has in the service, and nothing falls back from it: not to RSA-OAEP (with
// SHA-1), RSA1_5, or a shorter AES key.
const (
	algRSA = "RSA-OAEP-256"
	algAES = "A256KW"
)

func algorithm(kty string) string {
	switch kty {
	case "RSA", "RSA-HSM":
		return algRSA
	case "oct-HSM":
		return algAES
	}
	return ""
}

var b64 = base64.RawURLEncoding

// keyBundle is a key as the service describes it.
type keyBundle struct {
	Key struct {
		KID    string   `json:"kid"`
		Kty    string   `json:"kty"`
		KeyOps []string `json:"key_ops"`
	} `json:"key"`
	Attributes struct {
		Enabled       *bool  `json:"enabled"`
		NotBefore     int64  `json:"nbf"`
		Expires       int64  `json:"exp"`
		RecoveryLevel string `json:"recoveryLevel"`
		Exportable    bool   `json:"exportable"`
	} `json:"attributes"`
}

// operation is the answer to wrapkey and unwrapkey.
type operation struct {
	KID   string `json:"kid"`
	Value string `json:"value"`
}

// Create makes the key here and has the service wrap it. It reads the key
// first, for the version that is current and the kind of key it is, so that what
// is asked for, and stored, is one exact version and one algorithm.
func (p *Provider) Create(ctx context.Context, key, _ string) (kms.DataKey, error) {
	var k keyBundle
	if _, err := p.call(ctx, http.MethodGet, key, "", "", nil, &k); err != nil {
		return kms.DataKey{}, err
	}
	version, ok := versionOf(k.Key.KID, key)
	if !ok {
		return kms.DataKey{}, fmt.Errorf("Azure Key Vault: the answer describes %.200q, which is no version of the key %s", k.Key.KID, key)
	}
	alg := algorithm(k.Key.Kty)
	if alg == "" {
		return kms.DataKey{}, fmt.Errorf("the Azure key %s is of the type %.40q: an RSA key, or an AES key (oct-HSM) of 256 bits, is needed", key, k.Key.Kty)
	}
	dk := make([]byte, kms.DataKeyBytes)
	if _, err := rand.Read(dk); err != nil {
		return kms.DataKey{}, err
	}
	var out operation
	ref, err := p.call(ctx, http.MethodPost, key, version, "wrapkey", map[string]string{"alg": alg, "value": b64.EncodeToString(dk)}, &out, dk)
	if err == nil {
		err = sameVersion(out.KID, key, version)
	}
	wrapped, bad := b64.DecodeString(strings.TrimRight(out.Value, "="))
	if err == nil && (bad != nil || len(wrapped) == 0) {
		err = errors.New("Azure Key Vault wrapkey: the answer holds no wrapped key")
	}
	if err != nil {
		clear(dk)
		return kms.DataKey{}, err
	}
	return kms.DataKey{Key: dk, Sealed: strings.Join([]string{alg, version, b64.EncodeToString(wrapped)}, ":"), Ref: ref}, nil
}

// Open unwraps with the algorithm and the key version the sealed form names,
// of the key it is told and no other. The service takes no additional data with
// these algorithms, so aad is not checked by it.
func (p *Provider) Open(ctx context.Context, key, sealed, _ string) ([]byte, string, error) {
	f := strings.Split(sealed, ":")
	if len(f) != 3 || !versionRE.MatchString(f[1]) || f[2] == "" {
		return nil, "", errors.New("the sealed data key is not one of Azure Key Vault's, or is damaged")
	}
	if f[0] != algRSA && f[0] != algAES {
		return nil, "", fmt.Errorf("the sealed data key names the algorithm %.40q; only %s and %s are used", f[0], algRSA, algAES)
	}
	if _, err := kms.Decode64(b64, f[2]); err != nil {
		return nil, "", fmt.Errorf("the sealed data key is damaged: %w", err)
	}
	var out operation
	ref, err := p.call(ctx, http.MethodPost, key, f[1], "unwrapkey", map[string]string{"alg": f[0], "value": f[2]}, &out)
	if err == nil {
		err = sameVersion(out.KID, key, f[1])
	}
	if err != nil {
		return nil, ref, err
	}
	dk, err := b64.DecodeString(strings.TrimRight(out.Value, "="))
	if err != nil {
		return nil, ref, errors.New("Azure Key Vault unwrapkey: the key in the answer is not base64url")
	}
	if err := link.CheckDataKey(dk); err != nil {
		return nil, ref, err
	}
	return dk, ref, nil
}

// Close implements kms.Provider. An access token cannot be given back; it is
// forgotten.
func (p *Provider) Close(context.Context) error { p.login.Forget(); return nil }

// Warnings reads the key and says what is wrong with it. An identity that may
// not read it learns nothing.
func (p *Provider) Warnings(ctx context.Context, key string) []string {
	var k keyBundle
	if _, err := p.call(ctx, http.MethodGet, key, "", "", nil, &k); err != nil || k.Key.Kty == "" {
		return nil
	}
	if algorithm(k.Key.Kty) == "" {
		return []string{fmt.Sprintf("it is of the type %.40s, which cannot wrap a data key: use an RSA key, or an AES key of 256 bits", k.Key.Kty)}
	}
	var out []string
	a := k.Attributes
	if a.Enabled != nil && !*a.Enabled {
		out = append(out, "it is disabled: it neither wraps nor opens")
	}
	if a.NotBefore > time.Now().Unix() {
		out = append(out, "it is not valid before "+date(a.NotBefore)+" and wraps nothing until then")
	}
	if a.Expires != 0 {
		out = append(out, "it expires at "+date(a.Expires)+" and wraps nothing after that. What it wrapped still opens")
	}
	for _, op := range []string{"wrapKey", "unwrapKey"} {
		if !slices.Contains(k.Key.KeyOps, op) {
			out = append(out, "its permitted operations do not include "+op)
		}
	}
	if k.Key.Kty == "RSA" {
		out = append(out, "it is protected by software and not by an HSM: make an HSM key (RSA-HSM in a Premium vault, or a key in a Managed HSM), and wrap under that")
	}
	if a.Exportable {
		out = append(out, "it is exportable, so it can leave the HSM, and everything it wrapped be opened outside: wrap under a new key")
	}
	if strings.Contains(a.RecoveryLevel, "Purgeable") {
		out = append(out, "it can be deleted for good at once (its recovery level is "+a.RecoveryLevel+"), and without it nothing it wrapped opens again: turn on purge protection")
	}
	return out
}

func date(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

// versionRE is a version, "a system-generated, 32 character string identifier", in
// lower case: the service takes no notice of case, and what is stored has one spelling.
var versionRE = regexp.MustCompile(`^[0-9a-z]{32}$`)

// versionOf is the version in a key identifier, if that is one of key.
// Identifiers are compared without case, as the service does.
func versionOf(kid, key string) (string, bool) {
	u, err := url.Parse(kid)
	if err != nil {
		return "", false
	}
	f := strings.Split(strings.ToLower(strings.Trim(u.Path, "/")), "/")
	if len(f) != 3 || f[0] != "keys" || !strings.EqualFold(f[1], key) || !versionRE.MatchString(f[2]) {
		return "", false
	}
	return f[2], true
}

func sameVersion(kid, key, version string) error {
	if v, ok := versionOf(kid, key); !ok || v != version {
		return fmt.Errorf("Azure Key Vault: it used %.200q, which is not version %s of the key %s", kid, version, key)
	}
	return nil
}

// call makes one request about a key. ref is the request's id, which the
// vault's own log has as its correlation id.
func (p *Provider) call(ctx context.Context, method, key, version, op string, in, out any, sent ...[]byte) (ref string, err error) {
	if err := p.checkKey(key); err != nil {
		return "", err
	}
	var body []byte
	what, path := "Azure Key Vault, reading "+key, "/keys/"+key
	if op != "" {
		what, path = "Azure Key Vault "+op+" with "+key, path+"/"+version+"/"+op
		if body, err = json.Marshal(in); err != nil {
			return "", err
		}
		defer clear(body)
	}
	if ref, err = guid(); err != nil {
		return "", err
	}
	raw, resp, token, err := p.login.Send(ctx, p.client, method, p.vault+path+"?api-version="+apiVersion,
		http.Header{"X-Ms-Client-Request-Id": {ref}, "Accept": {"application/json"}}, body)
	if err != nil {
		return ref, fmt.Errorf("%s: %w", what, err)
	}
	defer clear(raw)
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
				Inner   struct {
					Code string `json:"code"`
				} `json:"innererror"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return ref, fmt.Errorf("%s: %w", what, link.Refused(resp.StatusCode, e.Error.Code+" "+e.Error.Inner.Code+" "+e.Error.Message, append(sent, token)...))
	}
	if json.Unmarshal(raw, out) != nil {
		return ref, fmt.Errorf("%s: the answer is not the JSON expected", what)
	}
	return ref, nil
}

// guid is a random UUID, the form the service takes a request's id in.
func guid() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

var _ kms.Inspector = (*Provider)(nil)
