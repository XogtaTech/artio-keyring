// Package rangerkms fetches data keys from Ranger KMS, the Hadoop KMS of a
// Cloudera or Apache Hadoop estate, over its REST API.
//
// It is configured by RANGER_KMS_URL (https://host:port/kms), RANGER_KMS_CACERT,
// RANGER_KMS_PRINCIPAL and RANGER_KMS_KEYTAB, the path of an owner-only keytab,
// with the realm in KRB5_CONFIG (/etc/krb5.conf). The identity is Kerberos,
// presented by SPNEGO inside the verified TLS link. RANGER_KMS_SIMPLE_USER, the
// KMS's "simple" mode, only claims a name and proves nothing, so it is accepted
// for a loopback address alone, for tests.
package rangerkms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/krberror"
	"github.com/jcmturner/gokrb5/v8/spnego"

	secrets "github.com/xogtatech/artio-ingest/artio-secrets"
	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/internal/link"
)

// Provider is a kms.Provider. A key is named as Ranger names it.
//
// The KMS authenticates no additional data, and its sealing (AES-CTR) no
// integrity either: a damaged data key opens to a wrong one. The using side's
// own seal is what finds that.
type Provider struct {
	client *http.Client
	where  kms.Where
	base   *url.URL

	simpleUser string

	user, realm string
	keytab      *keytab.Keytab
	krb5        *config.Config
	login       *client.Client // nil until used, and after Close
	leaving     sync.WaitGroup // logins that were not waited for
}

// New reads the settings. There is no credential among them to read as one: a
// keytab is a file already.
func New(settings kms.Settings) (*Provider, error) {
	raw := strings.TrimRight(strings.TrimSpace(settings.Get("RANGER_KMS_URL")), "/")
	if raw == "" {
		return nil, errors.New("RANGER_KMS_URL is required, for example https://kms.example:9494/kms")
	}
	if err := secrets.CheckArtioEndpoint("RANGER_KMS_URL", raw); err != nil {
		return nil, err
	}
	base, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("RANGER_KMS_URL is not a URL")
	}
	p := &Provider{base: base, where: kms.Where{Address: raw, CAFile: settings.Get("RANGER_KMS_CACERT")}, simpleUser: settings.Get("RANGER_KMS_SIMPLE_USER")}
	if p.client, err = link.Client(settings.Get("ARTIO_TLS_MIN"), settings.Get("RANGER_KMS_CACERT")); err != nil {
		return nil, err
	}
	principal, path := settings.Get("RANGER_KMS_PRINCIPAL"), settings.Get("RANGER_KMS_KEYTAB")
	if p.simpleUser != "" {
		if principal != "" || path != "" {
			return nil, errors.New("RANGER_KMS_SIMPLE_USER and a Kerberos principal are one or the other")
		}
		if !link.Loopback(base.Hostname()) {
			return nil, errors.New("RANGER_KMS_SIMPLE_USER is refused: it claims a name without proving it. " +
				"Set RANGER_KMS_PRINCIPAL and RANGER_KMS_KEYTAB (it is accepted for a loopback address only, for tests)")
		}
		return p, nil
	}
	if principal == "" || path == "" {
		return nil, errors.New("RANGER_KMS_PRINCIPAL and RANGER_KMS_KEYTAB are required")
	}
	if p.keytab, err = readKeytab(path); err != nil {
		return nil, err
	}
	conf := settings.Get("KRB5_CONFIG")
	if conf == "" {
		conf = "/etc/krb5.conf"
	}
	if p.krb5, err = config.Load(conf); err != nil {
		return nil, fmt.Errorf("reading %s: %w", conf, err)
	}
	p.user, p.realm = principal, p.krb5.LibDefaults.DefaultRealm
	if user, realm, ok := strings.Cut(principal, "@"); ok {
		p.user, p.realm = user, realm
	}
	return p, nil
}

// Where implements kms.Provider.
func (p *Provider) Where(string) (kms.Where, error) { return p.where, nil }

func readKeytab(path string) (*keytab.Keytab, error) {
	fi, err := os.Stat(path) // #nosec G304 G703 -- the operator's RANGER_KMS_KEYTAB
	if err != nil {
		return nil, fmt.Errorf("RANGER_KMS_KEYTAB: %w", err)
	}
	if perm := fi.Mode().Perm(); !fi.Mode().IsRegular() || perm&0o077 != 0 {
		return nil, fmt.Errorf("RANGER_KMS_KEYTAB: %s is mode %04o; a keytab is the identity itself: make it a file of mode 0400, owned by the service user", path, perm)
	}
	kt, err := keytab.Load(path)
	if err != nil {
		return nil, fmt.Errorf("RANGER_KMS_KEYTAB: %s is not a keytab", path)
	}
	return kt, nil
}

// Ranger's own rule for a key name is close to this one.
var keyRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func checkKey(key string) error {
	if !keyRE.MatchString(key) {
		return fmt.Errorf("the Ranger KMS key %q is not a key name (letters, digits, - and _)", key)
	}
	return nil
}

// keyVersion is a KeyVersion of the KMS's JSON.
type keyVersion struct {
	VersionName string `json:"versionName"`
	Material    string `json:"material"`
}

var b64 = base64.RawURLEncoding

// decode takes base64 as the KMS writes it, URL-safe, padded or not.
func decode(s string) ([]byte, error) {
	return b64.DecodeString(strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(s), "="))
}

// Create has the KMS generate an encrypted key, which is all it generates, and
// then open it: so an identity that creates needs both of the KMS's rights,
// Generate EEK and Decrypt EEK.
func (p *Provider) Create(ctx context.Context, key, aad string) (kms.DataKey, error) {
	if err := checkKey(key); err != nil {
		return kms.DataKey{}, err
	}
	var out []struct {
		VersionName string     `json:"versionName"`
		IV          string     `json:"iv"`
		Encrypted   keyVersion `json:"encryptedKeyVersion"`
	}
	if err := p.do(ctx, http.MethodGet, "/v1/key/"+key+"/_eek", url.Values{"eek_op": {"generate"}, "num_keys": {"1"}}, nil, &out); err != nil {
		return kms.DataKey{}, fmt.Errorf("Ranger KMS, generating a data key with %s: %w", key, err)
	}
	if len(out) != 1 {
		return kms.DataKey{}, errors.New("Ranger KMS: the answer does not hold one encrypted key")
	}
	iv, err1 := decode(out[0].IV)
	material, err2 := decode(out[0].Encrypted.Material)
	if err1 != nil || err2 != nil || len(iv) == 0 || len(material) == 0 {
		return kms.DataKey{}, errors.New("Ranger KMS: the encrypted key in the answer is not usable")
	}
	sealed := strings.Join([]string{out[0].VersionName, b64.EncodeToString(iv), b64.EncodeToString(material)}, ":")
	dk, ref, err := p.Open(ctx, key, sealed, aad)
	if err != nil {
		return kms.DataKey{}, err
	}
	return kms.DataKey{Key: dk, Sealed: sealed, Ref: ref}, nil
}

// Open has the KMS decrypt the data key. sealed names the version of the key it
// was made under, and that has to be a version of key.
func (p *Provider) Open(ctx context.Context, key, sealed, _ string) ([]byte, string, error) {
	if err := checkKey(key); err != nil {
		return nil, "", err
	}
	f := strings.Split(sealed, ":")
	if len(f) != 3 {
		return nil, "", errors.New("the sealed data key is not one of Ranger KMS's")
	}
	version, ok := strings.CutPrefix(f[0], key+"@")
	if n, err := strconv.Atoi(version); !ok || err != nil || strconv.Itoa(n) != version || n < 0 {
		return nil, "", fmt.Errorf("the sealed data key was made with %.80q, which is no version of the key %s", f[0], key)
	}
	for _, part := range f[1:] {
		if _, err := kms.Decode64(b64, part); err != nil {
			return nil, "", fmt.Errorf("the sealed data key is damaged: %w", err)
		}
	}
	var out keyVersion
	err := p.do(ctx, http.MethodPost, "/v1/keyversion/"+f[0]+"/_eek", url.Values{"eek_op": {"decrypt"}},
		map[string]string{"name": key, "iv": f[1], "material": f[2]}, &out)
	if err != nil {
		return nil, "", fmt.Errorf("Ranger KMS, opening a data key with %s: %w", key, err)
	}
	dk, err := decode(out.Material)
	if err != nil {
		return nil, "", errors.New("Ranger KMS: the data key in the answer is not base64")
	}
	if len(dk) == 16 || len(dk) == 24 {
		n := len(dk) * 8
		clear(dk)
		return nil, "", fmt.Errorf("the Ranger KMS key %s is of %d bits, and it makes data keys of its own length: use a 256-bit key", key, n)
	}
	if err := link.CheckDataKey(dk); err != nil {
		return nil, "", err
	}
	// The KMS names no request. Its audit has the principal, the key and the time.
	return dk, "", nil
}

// Close forgets the Kerberos tickets. The KDC keeps nothing to give back.
func (p *Provider) Close(context.Context) error {
	if p.login != nil {
		p.login.Destroy()
		p.login = nil
	}
	return nil
}

// do makes one request. in is nil for a GET.
func (p *Provider) do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	u := *p.base
	u.Path += path
	if p.simpleUser != "" {
		if q == nil {
			q = url.Values{}
		}
		q.Set("user.name", p.simpleUser)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if p.simpleUser == "" {
		if err := p.negotiate(ctx, req); err != nil {
			return err
		}
	}
	raw, resp, err := link.Send(p.client, req)
	if err != nil {
		return err
	}
	defer clear(raw)
	if resp.StatusCode/100 != 2 {
		return refused(resp.StatusCode, raw, req.Header.Get("Authorization"))
	}
	if json.Unmarshal(raw, out) != nil {
		return errors.New("the answer is not the JSON expected")
	}
	return nil
}

// refused reads the KMS's error. It answers a denied Generate EEK with a 500
// that wraps the denial (its generateEncryptedKeys), which is a refusal and not
// an outage.
func refused(status int, raw []byte, authorization string) error {
	var e struct {
		RemoteException struct {
			Message   string `json:"message"`
			Exception string `json:"exception"`
		}
	}
	_ = json.Unmarshal(raw, &e)
	said := e.RemoteException.Exception + " " + e.RemoteException.Message
	if strings.Contains(said, "AccessControlException") || strings.Contains(said, "AuthorizationException") {
		status = http.StatusForbidden
	}
	return link.Refused(status, said, []byte(authorization), []byte(strings.TrimPrefix(authorization, "Negotiate ")))
}

// negotiate puts a Kerberos token for HTTP/<host> on the request, logging in
// first when there is no ticket. The library takes no context, so it is left
// behind when ctx ends: its own timeouts, five seconds for each KDC, end it.
func (p *Provider) negotiate(ctx context.Context, req *http.Request) error {
	if p.login == nil {
		p.login = client.NewWithKeytab(p.user, p.realm, p.keytab, p.krb5, client.DisablePAFXFAST(true))
	}
	login, token := p.login, &http.Request{Header: http.Header{}, URL: req.URL, Host: req.Host}
	done := make(chan error, 1)
	go func() {
		if err := login.AffirmLogin(); err != nil {
			done <- err
			return
		}
		done <- spnego.SetSPNEGOHeader(login, token, "HTTP/"+req.URL.Hostname())
	}()
	select {
	case <-ctx.Done():
		p.login = nil
		p.leaving.Add(1)
		go func() { // it cannot be stopped, so it is destroyed when it returns
			defer p.leaving.Done()
			<-done
			login.Destroy()
		}()
		return kms.Unavailable(fmt.Errorf("Kerberos, as %s@%s: %w", p.user, p.realm, ctx.Err()))
	case err := <-done:
		if err == nil {
			req.Header.Set("Authorization", token.Header.Get("Authorization"))
			return nil
		}
		p.login = nil
		login.Destroy()
		err = fmt.Errorf("Kerberos, as %s@%s: %w", p.user, p.realm, err)
		var k krberror.Krberror
		if errors.As(err, &k) && k.RootCause == krberror.NetworkingError || strings.Contains(err.Error(), "KDC via TCP") ||
			strings.Contains(err.Error(), "communicate with KDC") {
			return kms.Unavailable(err)
		}
		return err
	}
}
