package gcpkms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/internal/link"
)

const (
	universe = "googleapis.com"

	metadataServer = "http://metadata.google.internal"

	scopeKMS = "https://www.googleapis.com/auth/cloudkms"

	// scopeCloud is asked of the Security Token Service, whose documentation and
	// Google's own libraries name it. What the identity may do is up to IAM.
	scopeCloud = "https://www.googleapis.com/auth/cloud-platform"
)

// The services that make tokens, one for each way of asking. A credential goes to the
// one it is for and nowhere else, whatever its file says.
var (
	oauthHost = regexp.MustCompile(`^oauth2\.googleapis\.com$`)
	stsHost   = regexp.MustCompile(`^sts(\.[a-z0-9-]+\.rep)?\.googleapis\.com$`)
	iamHost   = regexp.MustCompile(`^iamcredentials\.googleapis\.com$`)
)

// identity gets access tokens.
type identity struct {
	client   *http.Client
	metadata string
	supplied string
	file     *credentialFile
	key      *rsa.PrivateKey
	secrets  [][]byte // what may never be in an error
}

// credentialFile is a file of GOOGLE_APPLICATION_CREDENTIALS, of one of the two
// types taken here.
type credentialFile struct {
	Type           string `json:"type"`
	UniverseDomain string `json:"universe_domain"`

	// service_account
	ClientEmail  string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	TokenURI     string `json:"token_uri"`

	// external_account
	Audience         string `json:"audience"`
	SubjectTokenType string `json:"subject_token_type"`
	TokenURL         string `json:"token_url"`
	ImpersonationURL string `json:"service_account_impersonation_url"`
	CredentialSource struct {
		File   string `json:"file"`
		Format struct {
			Type  string `json:"type"`
			Field string `json:"subject_token_field_name"`
		} `json:"format"`
	} `json:"credential_source"`
}

func newIdentity(client *http.Client, supplied, path string, mayNameAFile func(fs.FileInfo) error) (identity, error) {
	id := identity{client: client, metadata: metadataServer, supplied: supplied, secrets: [][]byte{[]byte(supplied)}}
	if supplied != "" || path == "" {
		return id, nil
	}
	const name = "GOOGLE_APPLICATION_CREDENTIALS"
	// Opened once and read once: what is said of the file is said of what is in raw.
	file, err := os.Open(path) // #nosec G304 G703 -- the operator's GOOGLE_APPLICATION_CREDENTIALS
	if err != nil {
		return id, fmt.Errorf("%s: %w", name, err)
	}
	defer func() { _ = file.Close() }()
	fi, err := file.Stat()
	if err != nil {
		return id, fmt.Errorf("%s: %w", name, err)
	}
	raw, err := io.ReadAll(io.LimitReader(file, 1<<20))
	if err != nil {
		return id, fmt.Errorf("%s: %w", name, err)
	}
	defer clear(raw)
	f := &credentialFile{}
	if json.Unmarshal(raw, f) != nil {
		return id, fmt.Errorf("%s: %s is not a credential file", name, path)
	}
	if f.UniverseDomain != "" && f.UniverseDomain != universe {
		return id, fmt.Errorf("%s: %s is for the universe %.80q; only %s is known here", name, path, f.UniverseDomain, universe)
	}
	id.file = f
	switch f.Type {
	case "service_account":
		if perm := fi.Mode().Perm(); !kms.Private(path, fi) {
			return id, fmt.Errorf("%s: %s is mode %04o and holds a private key: make it a file of mode 0400, owned by the service user", name, path, perm)
		}
		block, _ := pem.Decode([]byte(f.PrivateKey))
		f.PrivateKey = ""
		if block == nil || f.ClientEmail == "" {
			return id, fmt.Errorf("%s: %s holds no usable private key and client_email", name, path)
		}
		defer clear(block.Bytes)
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		rsaKey, ok := k.(*rsa.PrivateKey)
		if err != nil || !ok {
			return id, fmt.Errorf("%s: %s holds no PKCS #8 RSA key", name, path)
		}
		id.key = rsaKey
		return id, link.CheckCloudURL(name+"'s token_uri", f.TokenURI, oauthHost, "Google's token endpoint (oauth2.googleapis.com)")
	case "external_account":
		if f.CredentialSource.File == "" {
			return id, fmt.Errorf("%s: %s gets its token from something other than a file, and only a file is taken here (credential_source.file)", name, path)
		}
		if err := mayNameAFile(fi); err != nil {
			return id, fmt.Errorf("%s: %s names the file %s, which would be read: %w", name, path, f.CredentialSource.File, err)
		}
		if t := f.CredentialSource.Format.Type; t != "" && t != "text" && (t != "json" || f.CredentialSource.Format.Field == "") {
			return id, fmt.Errorf("%s: %s: the format of credential_source is neither text nor json with a subject_token_field_name", name, path)
		}
		if f.Audience == "" {
			return id, fmt.Errorf("%s: %s has no audience", name, path)
		}
		if t := strings.TrimPrefix(f.SubjectTokenType, "urn:ietf:params:oauth:token-type:"); t != "jwt" && t != "id_token" {
			return id, fmt.Errorf("%s: %s: subject_token_type is %.80q; a JWT is taken (urn:ietf:params:oauth:token-type:jwt or id_token)", name, path, f.SubjectTokenType)
		}
		if f.ImpersonationURL != "" {
			if err := link.CheckCloudURL(name+"'s service_account_impersonation_url", f.ImpersonationURL, iamHost, "the IAM Credentials API (iamcredentials.googleapis.com)"); err != nil {
				return id, err
			}
		}
		return id, link.CheckCloudURL(name+"'s token_url", f.TokenURL, stsHost, "the Security Token Service (sts.googleapis.com)")
	}
	return id, fmt.Errorf("%s: %s is of the type %.40q; service_account and external_account are taken", name, path, f.Type)
}

func (id identity) token(ctx context.Context) (string, time.Duration, error) {
	switch {
	case id.supplied != "":
		return id.supplied, time.Hour, nil
	case id.file == nil:
		return id.fromMetadata(ctx)
	case id.key != nil:
		return id.fromKey(ctx)
	}
	return id.federated(ctx)
}

// fromMetadata asks for the token of the attached service account.
func (id identity) fromMetadata(ctx context.Context) (string, time.Duration, error) {
	fail := func(err error) (string, time.Duration, error) {
		return "", 0, fmt.Errorf("logging in to Google Cloud: no credential is configured, and the metadata server gave none: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id.metadata+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set("Metadata-Flavor", "Google")
	raw, resp, err := link.Send(id.client, req)
	if err != nil {
		return fail(err)
	}
	defer clear(raw)
	if resp.StatusCode != http.StatusOK {
		return fail(link.Refused(resp.StatusCode, ""))
	}
	token, lasts, err := link.Token(raw)
	if err != nil {
		return fail(err)
	}
	return token, lasts, nil
}

const formType = "application/x-www-form-urlencoded"

// fromKey exchanges an assertion signed with the service account's key.
func (id identity) fromKey(ctx context.Context) (string, time.Duration, error) {
	now := time.Now()
	header, err1 := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": id.file.PrivateKeyID})
	claims, err2 := json.Marshal(map[string]any{"iss": id.file.ClientEmail, "scope": scopeKMS, "aud": id.file.TokenURI,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	if err := errors.Join(err1, err2); err != nil {
		return "", 0, err
	}
	text := b64.EncodeToString(header) + "." + b64.EncodeToString(claims)
	sum := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(rand.Reader, id.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", 0, err
	}
	assertion := text + "." + b64.EncodeToString(sig)
	raw, err := id.ask(ctx, id.file.TokenURI, formType, "", []byte(url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}.Encode()), []byte(assertion))
	if err != nil {
		return "", 0, fmt.Errorf("logging in to Google Cloud as %s: %w", id.file.ClientEmail, err)
	}
	defer clear(raw)
	return link.Token(raw)
}

// federated exchanges the token of another identity provider, read from its file
// each time because whoever writes the file renews it, and then takes on a
// service account if the configuration says so.
func (id identity) federated(ctx context.Context) (string, time.Duration, error) {
	f := id.file
	subject, err := os.ReadFile(f.CredentialSource.File) // #nosec G304 G703 -- named by the operator's credential configuration
	if err != nil {
		return "", 0, fmt.Errorf("the token of workload identity federation: %w", err)
	}
	if f.CredentialSource.Format.Type == "json" {
		var m map[string]any
		_ = json.Unmarshal(subject, &m)
		s, _ := m[f.CredentialSource.Format.Field].(string)
		subject = []byte(s)
	}
	token, err := link.JWT(subject)
	if err != nil {
		return "", 0, fmt.Errorf("the token of workload identity federation, %s: %w", f.CredentialSource.File, err)
	}
	raw, err := id.ask(ctx, f.TokenURL, formType, "", []byte(url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "audience": {f.Audience}, "scope": {scopeCloud},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"subject_token_type":   {f.SubjectTokenType}, "subject_token": {token},
	}.Encode()), []byte(token))
	if err != nil {
		return "", 0, fmt.Errorf("logging in to Google Cloud by workload identity federation: %w", err)
	}
	defer clear(raw)
	token, lasts, err := link.Token(raw)
	if err != nil || f.ImpersonationURL == "" {
		return token, lasts, err
	}
	raw, err = id.ask(ctx, f.ImpersonationURL, "application/json", token, []byte(`{"scope":["`+scopeKMS+`"]}`), []byte(token))
	if err != nil {
		return "", 0, fmt.Errorf("taking on the service account: %w", err)
	}
	defer clear(raw)
	var out struct {
		AccessToken string    `json:"accessToken"`
		ExpireTime  time.Time `json:"expireTime"`
	}
	if json.Unmarshal(raw, &out) != nil || out.AccessToken == "" {
		return "", 0, errors.New("taking on the service account: the answer holds no access token")
	}
	return out.AccessToken, max(time.Until(out.ExpireTime), 0), nil
}

// ask makes one request of an identity service.
func (id identity) ask(ctx context.Context, to, contentType, bearer string, body []byte, sent ...[]byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	raw, resp, err := link.Send(id.client, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return raw, nil
	}
	defer clear(raw)
	// OAuth's own form of an error, or a Google API's.
	var e struct {
		Error       any    `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &e)
	said, ok := e.Error.(string)
	if said += " " + e.Description; !ok {
		said = message(raw)
	}
	return nil, link.Refused(resp.StatusCode, said, sent...)
}

var _ kms.Inspector = (*Provider)(nil)
