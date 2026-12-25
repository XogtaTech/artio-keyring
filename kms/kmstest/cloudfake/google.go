package cloudfake

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Google is Cloud KMS with the services that give tokens for it, all at one
// address: the OAuth 2.0 token endpoint, the Security Token Service, the IAM
// Service Account Credentials API and a virtual machine's metadata server.
type Google struct {
	server
	Ring string

	// Damage makes the next answer to an encrypt or decrypt one that was damaged
	// on the way: "plaintext", "aad", "ciphertext" or "opened". "request" damages
	// the next request instead.
	Damage string

	// AnswersWith is the project as answers name it, when not as they are asked.
	AnswersWith string

	keys     map[string]*GoogleKey
	accounts map[string]*rsa.PublicKey
	subjects map[string]string // a federated token, and whose it is
}

// GoogleKey is a CryptoKey. A test may change it between requests.
type GoogleKey struct {
	Purpose, Protection, Algorithm string
	State                          []string // of each version, from 1
	Primary                        int      // 0 for none

	material [][]byte
}

const (
	googleKMSScope   = "https://www.googleapis.com/auth/cloudkms"
	googleCloudScope = "https://www.googleapis.com/auth/cloud-platform"

	// GoogleAttached is the service account of the machine.
	GoogleAttached = "attached@my-project.iam.gserviceaccount.com"
	// GooglePool is the audience of the workload identity pool's provider.
	GooglePool = "//iam.googleapis.com/projects/1234567890123/locations/global/workloadIdentityPools/my-pool/providers/my-provider"
)

// NewGoogle starts one that ends with the test.
func NewGoogle(t *testing.T) *Google {
	g := &Google{Ring: "projects/my-project/locations/europe-west3/keyRings/keyring",
		keys: map[string]*GoogleKey{}, accounts: map[string]*rsa.PublicKey{}, subjects: map[string]string{}}
	g.start(t, g.serve)
	return g
}

// AddKey makes a symmetric key in HSMs.
func (g *Google) AddKey(name string) *GoogleKey {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := &GoogleKey{Purpose: "ENCRYPT_DECRYPT", Protection: "HSM", Algorithm: "GOOGLE_SYMMETRIC_ENCRYPTION"}
	k.rotate()
	g.keys[name] = k
	return k
}

// Rotate makes a new version of a key and makes it the primary.
func (g *Google) Rotate(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.keys[name].rotate()
}

func (k *GoogleKey) rotate() {
	k.material, k.State = append(k.material, randomBytes(32)), append(k.State, "ENABLED")
	k.Primary = len(k.State)
}

// ServiceAccountFile makes a service account and is the path of a key of it, in
// the form Google gives out:
// https://docs.cloud.google.com/iam/docs/keys-create-delete
func (g *Google) ServiceAccountFile(email string) string {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		g.t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		g.t.Fatal(err)
	}
	g.mu.Lock()
	g.accounts[email] = &key.PublicKey
	g.mu.Unlock()
	raw, _ := json.Marshal(m{
		"type": "service_account", "project_id": "my-project", "private_key_id": "370ab79b4513eb9bad7c9bd16a95cb76b5b2a56a",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": email, "client_id": "113475438248934895348",
		"auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": g.URL + "/token",
		"universe_domain": "googleapis.com",
	})
	return File(g.t, "service-account.json", string(raw))
}

// Federate makes a token of another identity provider that this pool takes for
// who, as text or, with jsonField, in that field.
func (g *Google) Federate(who, jsonField string) (path string) {
	subject := foreignJWT()
	g.mu.Lock()
	g.subjects[subject] = who
	g.secrets = append(g.secrets, subject)
	g.mu.Unlock()
	if jsonField != "" {
		raw, _ := json.Marshal(m{jsonField: subject})
		return File(g.t, "subject.json", string(raw))
	}
	return File(g.t, "subject", subject+"\n")
}

// FederationFile is a credential configuration as gcloud iam
// workload-identity-pools create-cred-config writes it:
// https://google.aip.dev/auth/4117. impersonate may be "".
func (g *Google) FederationFile(tokenFile, jsonField, impersonate string) string {
	source := m{"file": tokenFile}
	if jsonField != "" {
		source["format"] = m{"type": "json", "subject_token_field_name": jsonField}
	}
	c := m{"type": "external_account", "universe_domain": "googleapis.com", "audience": GooglePool, // #nosec G101 -- a configuration, with no secret in it
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "token_url": g.URL + "/v1/token", "credential_source": source}
	if impersonate != "" {
		c["service_account_impersonation_url"] = g.URL + "/v1/projects/-/serviceAccounts/" + impersonate + ":generateAccessToken"
	}
	raw, _ := json.Marshal(c)
	return File(g.t, "federation.json", string(raw))
}

// Token is an access token for who, as gcloud auth print-access-token prints.
func (g *Google) Token(who string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.issue(who, googleCloudScope)
}

func (g *Google) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.RawQuery != "":
		g.violation(w, http.StatusBadRequest, "a query, %s", r.URL)
	case r.URL.Path == "/token" && r.Method == http.MethodPost:
		g.serviceAccountToken(w, r)
	case r.URL.Path == "/v1/token" && r.Method == http.MethodPost:
		g.exchange(w, r)
	case strings.HasPrefix(r.URL.Path, "/v1/projects/-/serviceAccounts/") && r.Method == http.MethodPost:
		g.impersonate(w, r)
	case r.URL.Path == "/computeMetadata/v1/instance/service-accounts/default/token" && r.Method == http.MethodGet:
		// https://docs.cloud.google.com/compute/docs/access/authenticate-workloads
		if r.Header.Get("Metadata-Flavor") != "Google" {
			g.violation(w, http.StatusForbidden, "the metadata server without Metadata-Flavor: Google")
			return
		}
		reply(w, http.StatusOK, m{"access_token": g.issue(GoogleAttached, googleCloudScope), "expires_in": 3599, "token_type": "Bearer"})
	case strings.HasPrefix(r.URL.Path, "/v1/"+g.Ring+"/cryptoKeys/"):
		g.kms(w, r, strings.TrimPrefix(r.URL.Path, "/v1/"+g.Ring+"/cryptoKeys/"))
	default:
		g.violation(w, http.StatusNotFound, "%s %s", r.Method, r.URL)
	}
}

// oauthError is an answer of
// https://developers.google.com/identity/protocols/oauth2/service-account#jwt-error-codes
func oauthError(w http.ResponseWriter, code, description string) {
	reply(w, http.StatusBadRequest, m{"error": code, "error_description": description})
}

// https://developers.google.com/identity/protocols/oauth2/service-account#httprest
func (g *Google) serviceAccountToken(w http.ResponseWriter, r *http.Request) {
	if !g.form(w, r, "grant_type", "assertion") {
		return
	}
	if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		oauthError(w, "unsupported_grant_type", "Invalid grant_type: "+r.PostForm.Get("grant_type"))
		return
	}
	assertion := r.PostForm.Get("assertion")
	g.secrets = append(g.secrets, assertion)
	part := strings.Split(assertion, ".")
	var header struct{ Alg, Typ, Kid string }
	var claims struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	if len(part) != 3 || !fromJWT(part[0], &header) || !fromJWT(part[1], &claims) || header.Alg != "RS256" || header.Typ != "JWT" || header.Kid == "" {
		g.violation(w, http.StatusBadRequest, "an assertion that is not a JWT of the documented form")
		return
	}
	now := time.Now().Unix()
	account := g.accounts[claims.Iss]
	sig, _ := base64.RawURLEncoding.DecodeString(part[2])
	sum := sha256.Sum256([]byte(part[0] + "." + part[1]))
	switch {
	case account == nil:
		oauthError(w, "invalid_grant", "Invalid grant: account not found")
	case rsa.VerifyPKCS1v15(account, crypto.SHA256, sum[:], sig) != nil:
		oauthError(w, "invalid_grant", "Invalid JWT Signature.")
	case claims.Aud != g.URL+"/token" || claims.Iat > now+60 || claims.Exp <= now || claims.Exp-claims.Iat > 3600:
		oauthError(w, "invalid_grant", "Invalid JWT: Token must be a short-lived token (60 minutes) and in a reasonable timeframe. Check your 'iat' and 'exp' values and use a clock with skew to account for clock differences between systems.")
	case claims.Scope != googleKMSScope && claims.Scope != googleCloudScope:
		oauthError(w, "invalid_scope", "Invalid OAuth scope or ID token audience provided.")
	default:
		reply(w, http.StatusOK, m{"access_token": g.issue(claims.Iss, claims.Scope), "token_type": "Bearer", "expires_in": 3600})
	}
}

func fromJWT(part string, into any) bool {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	return err == nil && json.Unmarshal(raw, into) == nil
}

// https://docs.cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token, in the
// form encoding of RFC 8693 that https://google.aip.dev/auth/4117 names.
func (g *Google) exchange(w http.ResponseWriter, r *http.Request) {
	if !g.form(w, r, "grant_type", "audience", "scope", "requested_token_type", "subject_token", "subject_token_type") {
		return
	}
	if r.Header.Get("Authorization") != "" {
		g.violation(w, http.StatusBadRequest, "an Authorization header on a token exchange")
		return
	}
	f := r.PostForm
	who, known := g.subjects[f.Get("subject_token")]
	switch {
	case f.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange",
		f.Get("requested_token_type") != "urn:ietf:params:oauth:token-type:access_token",
		f.Get("subject_token_type") != "urn:ietf:params:oauth:token-type:jwt":
		g.violation(w, http.StatusBadRequest, "a token exchange of types %v", f)
	case f.Get("audience") != GooglePool:
		oauthError(w, "invalid_request", "Invalid value for \"audience\". This value should be the full resource name of the Identity Provider.")
	case !known:
		oauthError(w, "invalid_grant", "ID Token issued at 1 is stale to sign-in.")
	case f.Get("scope") != googleCloudScope: // the one scope that page names
		oauthError(w, "invalid_scope", "Invalid OAuth scope.")
	default:
		reply(w, http.StatusOK, m{"access_token": g.issue(who, f.Get("scope")), // #nosec G101 -- a token type's name
			"issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": 3599})
	}
}

// https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken
func (g *Google) impersonate(w http.ResponseWriter, r *http.Request) {
	email, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/v1/projects/-/serviceAccounts/"), ":generateAccessToken")
	var in struct {
		Delegates []string `json:"delegates"`
		Scope     []string `json:"scope"`
		Lifetime  string   `json:"lifetime"`
	}
	if !ok || !g.body(w, r, "application/json", &in) {
		return
	}
	who, ok := g.bearer(r, googleCloudScope)
	switch {
	case !ok:
		googleError(w, http.StatusForbidden, "PERMISSION_DENIED", "Request had insufficient authentication scopes.")
	case !g.rights[who+" iam.serviceAccounts.getAccessToken "+email]:
		googleError(w, http.StatusForbidden, "PERMISSION_DENIED", "Permission 'iam.serviceAccounts.getAccessToken' denied on resource (or it may not exist).")
	case !slices.Equal(in.Scope, []string{googleKMSScope}):
		googleError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Request contains an invalid argument.")
	default:
		reply(w, http.StatusOK, m{"accessToken": g.issue(email, googleKMSScope), "expireTime": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	}
}

// form reads a form that has these fields and no other.
func (s *server) form(w http.ResponseWriter, r *http.Request, fields ...string) bool {
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
		s.violation(w, http.StatusBadRequest, "a token request that is not a form")
		return false
	}
	for f := range r.PostForm {
		if !slices.Contains(fields, f) {
			s.violation(w, http.StatusBadRequest, "the field %s in a token request", f)
			return false
		}
	}
	return true
}

// googleError is https://docs.cloud.google.com/apis/design/errors#http_mapping
func googleError(w http.ResponseWriter, status int, code, message string) {
	reply(w, status, m{"error": m{"code": status, "message": message, "status": code}})
}

func crc32c(b []byte) string {
	return strconv.FormatUint(uint64(crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))), 10)
}

// kms is https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys
// and its methods get, encrypt and decrypt.
func (g *Google) kms(w http.ResponseWriter, r *http.Request, rest string) {
	name, verb, _ := strings.Cut(rest, ":")
	full := g.Ring + "/cryptoKeys/" + name
	right := map[string]string{"GET ": "cloudkms.cryptoKeys.get", "POST encrypt": "cloudkms.cryptoKeyVersions.useToEncrypt",
		"POST decrypt": "cloudkms.cryptoKeyVersions.useToDecrypt"}[r.Method+" "+verb]
	if right == "" || strings.Contains(name, "/") {
		g.violation(w, http.StatusNotFound, "%s %s", r.Method, r.URL)
		return
	}
	who, ok := g.bearer(r, googleKMSScope)
	if !ok {
		who, ok = g.bearer(r, googleCloudScope)
	}
	if !ok {
		googleError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.")
		return
	}
	k := g.keys[name]
	if k == nil || !g.rights[who+" "+right+" "+name] {
		googleError(w, http.StatusForbidden, "PERMISSION_DENIED", fmt.Sprintf("Permission '%s' denied on resource '%s' (or it may not exist).", right, full))
		return
	}
	switch verb {
	case "":
		out := m{"name": full, "purpose": k.Purpose, "createTime": "2014-10-02T15:01:23Z"}
		if k.Primary > 0 {
			v := m{"name": full + "/cryptoKeyVersions/" + strconv.Itoa(k.Primary), "state": k.State[k.Primary-1],
				"protectionLevel": k.Protection, "algorithm": k.Algorithm}
			if v["state"] == "DESTROY_SCHEDULED" {
				v["destroyTime"] = "2014-11-01T15:01:23Z"
			}
			out["primary"] = v
		}
		reply(w, http.StatusOK, out)
	case "encrypt":
		var in struct {
			Plaintext []byte `json:"plaintext"`
			AAD       []byte `json:"additionalAuthenticatedData"`
			CRC       string `json:"plaintextCrc32c"`
			AADCRC    string `json:"additionalAuthenticatedDataCrc32c"`
		}
		if !g.body(w, r, "application/json", &in) || !g.sums(w, "plaintext", in.Plaintext, in.CRC, in.AAD, in.AADCRC) || !k.usable(w, full, k.Primary) {
			return
		}
		nonce := randomBytes(12)
		// The version is in the ciphertext, which is opaque to the caller.
		ct := append([]byte{byte(k.Primary)}, k.aead(k.Primary).Seal(nonce, nonce, in.Plaintext, in.AAD)...) // #nosec G115 -- a handful of versions
		if g.AnswersWith != "" {
			full = "projects/" + g.AnswersWith + full[strings.Index(full, "/locations/"):]
		}
		out := m{"name": full + "/cryptoKeyVersions/" + strconv.Itoa(k.Primary), "ciphertext": ct, "ciphertextCrc32c": crc32c(ct),
			"verifiedPlaintextCrc32c": true, "verifiedAdditionalAuthenticatedDataCrc32c": true, "protectionLevel": k.Protection}
		switch g.Damage {
		case "plaintext":
			delete(out, "verifiedPlaintextCrc32c") // false is left out of the JSON
		case "aad":
			delete(out, "verifiedAdditionalAuthenticatedDataCrc32c")
		case "ciphertext":
			ct[len(ct)-1] ^= 1
		}
		g.Damage = ""
		reply(w, http.StatusOK, out)
	case "decrypt":
		var in struct {
			Ciphertext []byte `json:"ciphertext"`
			AAD        []byte `json:"additionalAuthenticatedData"`
			CRC        string `json:"ciphertextCrc32c"`
			AADCRC     string `json:"additionalAuthenticatedDataCrc32c"`
		}
		if !g.body(w, r, "application/json", &in) || !g.sums(w, "ciphertext", in.Ciphertext, in.CRC, in.AAD, in.AADCRC) {
			return
		}
		ct := in.Ciphertext
		if len(ct) < 13 || ct[0] == 0 || int(ct[0]) > len(k.State) {
			googleError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Decryption failed: the ciphertext is invalid.")
			return
		}
		version := int(ct[0])
		if !k.usable(w, full, version) {
			return
		}
		pt, err := k.aead(version).Open(nil, ct[1:13], ct[13:], in.AAD)
		if err != nil {
			googleError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Decryption failed: verify that 'name' refers to the correct CryptoKey.")
			return
		}
		out := m{"plaintext": pt, "plaintextCrc32c": crc32c(pt), "usedPrimary": version == k.Primary, "protectionLevel": k.Protection}
		if g.Damage == "opened" {
			pt[0] ^= 1
		}
		g.Damage = ""
		reply(w, http.StatusOK, out)
	}
}

// sums checks the checksums of a request:
// https://docs.cloud.google.com/kms/docs/data-integrity-guidelines
func (g *Google) sums(w http.ResponseWriter, field string, data []byte, sum string, aad []byte, aadSum string) bool {
	if g.Damage == "request" {
		g.Damage = ""
		data = append([]byte{0}, data...)
	}
	switch {
	case sum == "" || aadSum == "":
		g.violation(w, http.StatusBadRequest, "a request without its checksums")
	case sum != crc32c(data):
		googleError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "The checksum in field "+field+"_crc32c did not match the data in field "+field+".")
	case aadSum != crc32c(aad):
		googleError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "The checksum in field additional_authenticated_data_crc32c did not match the data in field additional_authenticated_data.")
	default:
		return true
	}
	return false
}

// usable answers for a key of another purpose or a version that is not enabled,
// which https://docs.cloud.google.com/kms/docs/key-states says fails.
func (k *GoogleKey) usable(w http.ResponseWriter, full string, version int) bool {
	switch {
	case k.Purpose != "ENCRYPT_DECRYPT":
		googleError(w, http.StatusBadRequest, "FAILED_PRECONDITION", "Key purpose "+k.Purpose+" is not compatible with this operation.")
	case version == 0:
		googleError(w, http.StatusBadRequest, "FAILED_PRECONDITION", full+" has no primary version.")
	case k.State[version-1] != "ENABLED":
		googleError(w, http.StatusBadRequest, "FAILED_PRECONDITION", fmt.Sprintf("%s/cryptoKeyVersions/%d is not enabled, current state is: %s.", full, version, k.State[version-1]))
	default:
		return true
	}
	return false
}

func (k *GoogleKey) aead(version int) cipher.AEAD {
	block, err := aes.NewCipher(k.material[version-1])
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return a
}
