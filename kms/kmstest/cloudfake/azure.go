package cloudfake

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Azure is a Key Vault, or a Managed HSM, with the services that give tokens
// for it, all at one address: Microsoft Entra ID, a virtual machine's metadata
// service and an App Service's identity endpoint.
type Azure struct {
	server
	// Resource is what a token has to be for: https://vault.azure.net, or
	// https://managedhsm.azure.net for a Managed HSM.
	Resource string

	keys         map[string]*AzureKey
	applications map[string]string // client id, to its secret or its federated token
}

// AzureKey is a key. A test may change it between requests.
type AzureKey struct {
	Kty           string // RSA, RSA-HSM, oct-HSM, EC-HSM
	Ops           []string
	RecoveryLevel string
	Expires       int64
	Exportable    bool
	Versions      []*AzureKeyVersion // the last is the current one
}

// AzureKeyVersion is one version of a key.
type AzureKeyVersion struct {
	ID       string
	Disabled bool

	rsa *rsa.PrivateKey
	aes []byte
}

const (
	// AzureTenant is the tenant every application here is in.
	AzureTenant = "72f988bf-86f1-41af-91ab-2d7cd011db47"
	// AzureManaged is the machine's own identity, and AzureAssigned the client id
	// of another assigned to it.
	AzureManaged  = "system-assigned"
	AzureAssigned = "00001111-aaaa-2222-bbbb-3333cccc4444"
	// AzureIdentityHeader is the App Service's IDENTITY_HEADER.
	AzureIdentityHeader = "853b9a84-5bfa-4b22-a3f3-0b9a43d9ad8a"

	azureAPIVersion = "2025-07-01"
)

// NewAzure starts one that ends with the test.
func NewAzure(t *testing.T) *Azure {
	a := &Azure{Resource: "https://vault.azure.net", keys: map[string]*AzureKey{}, applications: map[string]string{}}
	a.secrets = []string{AzureIdentityHeader}
	a.start(t, a.serve)
	return a
}

// AddKey makes a key of a type with the operations a new key has.
func (a *Azure) AddKey(name, kty string) *AzureKey {
	k := &AzureKey{Kty: kty, Ops: []string{"encrypt", "decrypt", "wrapKey", "unwrapKey"}, RecoveryLevel: "Recoverable"}
	a.mu.Lock()
	a.keys[name] = k
	a.mu.Unlock()
	a.Rotate(name)
	return k
}

// Rotate makes a new version of a key.
func (a *Azure) Rotate(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v := &AzureKeyVersion{ID: random(16)}
	k := a.keys[name]
	if strings.HasPrefix(k.Kty, "RSA") {
		var err error
		if v.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			a.t.Error(err)
		}
	} else {
		v.aes = randomBytes(32)
	}
	k.Versions = append(k.Versions, v)
}

// Application registers one and is its credential: a secret, or a federated
// token when federated.
func (a *Azure) Application(clientID string, federated bool) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	// With characters that a form escapes.
	credential := "A1b~C2+d/" + random(12)
	if federated {
		credential = "eyJhbGciOiJSUzI1NiJ9." + random(20) + ".c2ln"
	}
	a.applications[clientID] = credential
	a.secrets = append(a.secrets, credential)
	return credential
}

// Token is an access token for who, as az account get-access-token prints.
func (a *Azure) Token(who string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.issue(who, a.Resource)
}

func (a *Azure) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/"+AzureTenant+"/oauth2/v2.0/token" && r.Method == http.MethodPost && r.URL.RawQuery == "":
		a.entra(w, r)
	case r.URL.Path == "/metadata/identity/oauth2/token" && r.Method == http.MethodGet:
		// https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-use-vm-token
		if r.Header.Get("Metadata") != "true" {
			reply(w, http.StatusBadRequest, m{"error": "bad_request_102", "error_description": "Required metadata header not specified"})
			return
		}
		a.managed(w, r, "2018-02-01")
	case r.URL.Path == "/msi/token" && r.Method == http.MethodGet:
		// https://learn.microsoft.com/en-us/azure/app-service/overview-managed-identity#rest-endpoint-reference
		if r.Header.Get("X-IDENTITY-HEADER") != AzureIdentityHeader {
			a.violation(w, http.StatusUnauthorized, "the identity endpoint without its header")
			return
		}
		a.managed(w, r, "2019-08-01")
	case strings.HasPrefix(r.URL.Path, "/keys/"):
		a.key(w, r)
	default:
		a.violation(w, http.StatusNotFound, "%s %s", r.Method, r.URL)
	}
}

// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
func (a *Azure) entra(w http.ResponseWriter, r *http.Request) {
	if !a.form(w, r, "grant_type", "client_id", "scope", "client_secret", "client_assertion", "client_assertion_type") {
		return
	}
	f := r.PostForm
	credential := a.applications[f.Get("client_id")]
	given := f.Get("client_secret")
	if f.Has("client_assertion") {
		given = f.Get("client_assertion")
		if f.Has("client_secret") || f.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			a.violation(w, http.StatusBadRequest, "a client assertion of the type %q", f.Get("client_assertion_type"))
			return
		}
	}
	switch {
	case f.Get("grant_type") != "client_credentials":
		a.violation(w, http.StatusBadRequest, "the grant type %q", f.Get("grant_type"))
	case f.Get("scope") != a.Resource+"/.default":
		reply(w, http.StatusBadRequest, m{"error": "invalid_scope", "error_codes": []int{70011},
			"error_description": "AADSTS70011: The provided value for the input parameter 'scope' is not valid. The scope " + f.Get("scope") + " is not valid."})
	case credential == "":
		reply(w, http.StatusBadRequest, m{"error": "unauthorized_client", "error_codes": []int{700016},
			"error_description": "AADSTS700016: Application with identifier '" + f.Get("client_id") + "' was not found in the directory."})
	case credential != given:
		reply(w, http.StatusUnauthorized, m{"error": "invalid_client", "error_codes": []int{7000215},
			"error_description": "AADSTS7000215: Invalid client secret provided."})
	default:
		reply(w, http.StatusOK, m{"token_type": "Bearer", "expires_in": 3599, "access_token": a.issue(f.Get("client_id"), a.Resource)})
	}
}

func (a *Azure) managed(w http.ResponseWriter, r *http.Request, version string) {
	q := r.URL.Query()
	for name := range q {
		if !slices.Contains([]string{"api-version", "resource", "client_id"}, name) {
			a.violation(w, http.StatusBadRequest, "%s to the identity endpoint", name)
			return
		}
	}
	who := AzureManaged
	if q.Has("client_id") {
		who = q.Get("client_id")
	}
	switch {
	case q.Get("api-version") != version:
		a.violation(w, http.StatusBadRequest, "api-version %q", q.Get("api-version"))
	case q.Get("resource") != a.Resource:
		reply(w, http.StatusBadRequest, m{"error": "invalid_resource", "error_description": "AADSTS50001: The application named " + q.Get("resource") + " was not found in the tenant."})
	case who != AzureManaged && who != AzureAssigned:
		reply(w, http.StatusBadRequest, m{"error": "invalid_request", "error_description": "Identity not found"})
	default:
		out := m{"access_token": a.issue(who, a.Resource), "resource": a.Resource, "token_type": "Bearer",
			"expires_on": strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)} // both write numbers as text
		if version == "2018-02-01" {
			out["expires_in"], out["refresh_token"], out["not_before"] = "3599", "", "1506480273"
		}
		reply(w, http.StatusOK, out)
	}
}

// azureError is the form of
// https://learn.microsoft.com/en-us/azure/key-vault/general/authentication-requests-and-responses#handling-error-responses
func azureError(w http.ResponseWriter, status int, code, inner, message string) {
	e := m{"code": code, "message": message}
	if inner != "" {
		e["innererror"] = m{"code": inner}
	}
	reply(w, status, m{"error": e})
}

var guidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// key is https://learn.microsoft.com/en-us/rest/api/keyvault/keys/get-key/get-key,
// .../wrap-key/wrap-key and .../unwrap-key/unwrap-key
func (a *Azure) key(w http.ResponseWriter, r *http.Request) {
	f := strings.Split(strings.TrimPrefix(r.URL.Path, "/keys/"), "/")
	op := ""
	if len(f) == 3 {
		op = f[2]
	}
	right := map[string]string{"GET ": "read", "POST wrapkey": "wrap/action", "POST unwrapkey": "unwrap/action"}[r.Method+" "+op]
	if right == "" || op == "" && len(f) != 1 {
		a.violation(w, http.StatusNotFound, "%s %s", r.Method, r.URL)
		return
	}
	if r.URL.RawQuery != "api-version="+azureAPIVersion {
		a.violation(w, http.StatusBadRequest, "the query %q", r.URL.RawQuery)
		return
	}
	if !guidRE.MatchString(r.Header.Get("X-Ms-Client-Request-Id")) {
		a.violation(w, http.StatusBadRequest, "a request id that is not a GUID")
		return
	}
	who, ok := a.bearer(r, a.Resource)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer authorization="https://login.microsoftonline.com/`+AzureTenant+`", resource="`+a.Resource+`"`)
		azureError(w, http.StatusUnauthorized, "Unauthorized", "", "AKV10022: Invalid audience or an expired token.")
		return
	}
	name := f[0]
	if !a.rights[who+" "+right+" "+name] {
		// https://learn.microsoft.com/en-us/azure/key-vault/general/rest-error-codes#http-403-insufficient-permissions
		azureError(w, http.StatusForbidden, "Forbidden", "ForbiddenByRbac", "Caller is not authorized to perform action on resource. Action: 'Microsoft.KeyVault/vaults/keys/"+right+"'")
		return
	}
	k := a.keys[name]
	var v *AzureKeyVersion
	if k != nil {
		v = k.Versions[len(k.Versions)-1]
		if len(f) == 3 {
			i := slices.IndexFunc(k.Versions, func(v *AzureKeyVersion) bool { return v.ID == f[1] })
			if v = nil; i >= 0 {
				v = k.Versions[i]
			}
		}
	}
	if v == nil {
		azureError(w, http.StatusNotFound, "KeyNotFound", "", "A key with (name/id) "+strings.Join(f, "/")+" was not found in this key vault. If you recently deleted this key you may be able to recover it using the correct recovery command.")
		return
	}
	kid := "https://myvault.vault.azure.net/keys/" + name + "/" + v.ID
	if op == "" {
		at := m{"enabled": !v.Disabled, "created": 1493942451, "updated": 1493942451, "recoveryLevel": k.RecoveryLevel}
		if k.Expires != 0 {
			at["exp"] = k.Expires
		}
		if k.Exportable {
			at["exportable"] = true
		}
		reply(w, http.StatusOK, m{"key": m{"kid": kid, "kty": k.Kty, "key_ops": k.Ops}, "attributes": at, "tags": m{"purpose": "unit test"}})
		return
	}
	var in struct{ Alg, Value string }
	if !a.body(w, r, "application/json", &in) {
		return
	}
	value, err := base64.RawURLEncoding.DecodeString(in.Value)
	if err != nil {
		azureError(w, http.StatusBadRequest, "BadParameter", "", "Property value has invalid value.")
		return
	}
	if v.Disabled {
		azureError(w, http.StatusForbidden, "Forbidden", "KeyDisabled", "Operation "+op+" is not allowed on a disabled key.")
		return
	}
	// "Operations outside the nbf / exp window are automatically disallowed, except
	// for decrypt, release, unwrap, and verify":
	// https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys-details#key-attributes
	if op == "wrapkey" && k.Expires != 0 && k.Expires <= time.Now().Unix() {
		azureError(w, http.StatusForbidden, "Forbidden", "KeyExpired", "Operation wrapKey is not allowed on an expired key.")
		return
	}
	want := map[string]string{"RSA": "RSA-OAEP-256", "RSA-HSM": "RSA-OAEP-256", "oct-HSM": "A256KW"}[k.Kty]
	if in.Alg != want {
		a.violation(w, http.StatusBadRequest, "the algorithm %q with a key of the type %s", in.Alg, k.Kty)
		return
	}
	var out []byte
	switch {
	case v.rsa != nil && op == "wrapkey":
		out, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, &v.rsa.PublicKey, value, nil)
	case v.rsa != nil:
		out, err = rsa.DecryptOAEP(sha256.New(), nil, v.rsa, value, nil)
	case op == "wrapkey":
		out = wrapAES(v.aes, value)
	default:
		out, err = unwrapAES(v.aes, value)
	}
	if err != nil {
		azureError(w, http.StatusBadRequest, "BadParameter", "", "The parameter is incorrect.")
		return
	}
	reply(w, http.StatusOK, m{"kid": kid, "value": base64.RawURLEncoding.EncodeToString(out)})
}
