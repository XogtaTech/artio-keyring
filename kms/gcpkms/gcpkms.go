// Package gcpkms fetches data keys from Google Cloud KMS over its REST API.
// Its client library would bring gRPC and some thirty modules for two
// operations.
//
// GOOGLE_KMS_KEY_RING names the key ring, projects/<project>/locations/
// <location>/keyRings/<ring>, and a key is named by its name in that ring.
// GOOGLE_KMS_ENDPOINT names a regional or Private Service Connect endpoint in
// place of https://cloudkms.googleapis.com, and GOOGLE_KMS_CACERT its CA.
//
// The identity is, in this order: a short-lived access token an operator
// supplies (GOOGLE_KMS_ACCESS_TOKEN, from its _FILE form); the file that
// GOOGLE_APPLICATION_CREDENTIALS names, which is a workload identity federation
// configuration with a token file, or a service account's key; or else the
// service account attached to the machine, or bound to the pod by GKE's
// Workload Identity, from the metadata server.
package gcpkms

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/internal/link"
)

// Provider is a kms.Provider. A key is named by its name in the key ring.
type Provider struct {
	client         *http.Client
	endpoint, ring string
	identity       identity
	login          link.Bearer
	caFile         string
}

var (
	// kmsHosts are the service's global name, its regional ones, and a Private Service
	// Connect endpoint's, which its owner chooses after the service's.
	kmsHosts = regexp.MustCompile(`^cloudkms(\.[a-z0-9-]+\.rep|-[a-z0-9-]+\.p)?\.googleapis\.com$`)

	ringRE = regexp.MustCompile(`^projects/[a-z0-9][a-z0-9.:-]*/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]{1,63}$`)
	keyRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)
)

// New reads the settings, all of them here and once: a provider is not changed by
// its settings after it is made.
func New(settings kms.Settings) (*Provider, error) {
	p := &Provider{
		ring:     strings.TrimSpace(settings.Get("GOOGLE_KMS_KEY_RING")),
		endpoint: strings.TrimSpace(settings.Get("GOOGLE_KMS_ENDPOINT")),
	}
	if !ringRE.MatchString(p.ring) {
		return nil, fmt.Errorf("GOOGLE_KMS_KEY_RING is %q and has to be projects/<project>/locations/<location>/keyRings/<ring>", p.ring)
	}
	if p.endpoint == "" {
		p.endpoint = "https://cloudkms.googleapis.com"
	} else if err := link.CheckCloudURL("GOOGLE_KMS_ENDPOINT", p.endpoint, kmsHosts, "an endpoint of Cloud KMS"); err != nil {
		return nil, err
	}
	if number(strings.Split(p.ring, "/")[1]) {
		return nil, errors.New("GOOGLE_KMS_KEY_RING names its project by the number: name it by the id, so that one place has one name")
	}
	p.caFile = settings.Get("GOOGLE_KMS_CACERT")
	var err error
	if p.endpoint, err = link.Origin("GOOGLE_KMS_ENDPOINT", p.endpoint); err != nil {
		return nil, err
	}
	if p.client, err = link.Client(settings.Get("ARTIO_TLS_MIN"), p.caFile); err != nil {
		return nil, err
	}
	token, err := settings.Secret("GOOGLE_KMS_ACCESS_TOKEN")
	if err != nil {
		return nil, err
	}
	may := func(fs.FileInfo) error { return nil }
	if w, ok := settings.(kms.Wary); ok {
		may = w.MayNameAFile
	}
	if p.identity, err = newIdentity(p.client, token, settings.Get("GOOGLE_APPLICATION_CREDENTIALS"), may); err != nil {
		return nil, err
	}
	p.login.Login = p.identity.token
	return p, nil
}

// Where implements kms.Provider: the endpoint with the project, by its id, the
// location and the ring.
func (p *Provider) Where(key string) (kms.Where, error) {
	if err := p.checkKey(key); err != nil {
		return kms.Where{}, err
	}
	return kms.Where{Address: p.endpoint + "/v1/" + p.ring, CAFile: p.caFile}, nil
}

func (p *Provider) checkKey(key string) error {
	if !keyRE.MatchString(key) {
		return fmt.Errorf("the Cloud KMS key %q is not the name of a key in %s (letters, digits, - and _)", key, p.ring)
	}
	return nil
}

// sealedPrefix marks a sealed data key as this provider's. The ciphertext after
// it says for itself which version of the key it needs.
const sealedPrefix = "gcp:"

var b64 = base64.RawURLEncoding

// crc is a CRC32C as the API's JSON carries it, an int64 in a string.
func crc(b []byte) string {
	return strconv.FormatUint(uint64(crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))), 10)
}

// damaged is an answer whose checksum does not match, which Google says to
// discard and to ask for again a limited number of times.
func damaged(what string) error {
	return kms.Unavailable(errors.New("Google Cloud KMS: " + what + " was damaged on the way (its CRC32C does not match)"))
}

// Create makes the key here and has Cloud KMS encrypt it, which is how the
// service wants it: it has no operation that makes a data key.
func (p *Provider) Create(ctx context.Context, key, aad string) (kms.DataKey, error) {
	dk := make([]byte, kms.DataKeyBytes)
	if _, err := rand.Read(dk); err != nil {
		return kms.DataKey{}, err
	}
	var out struct {
		Name         string `json:"name"`
		Ciphertext   []byte `json:"ciphertext"`
		CRC          string `json:"ciphertextCrc32c"`
		PlaintextSum bool   `json:"verifiedPlaintextCrc32c"`
		AADSum       bool   `json:"verifiedAdditionalAuthenticatedDataCrc32c"`
	}
	err := p.call(ctx, http.MethodPost, key, ":encrypt", map[string]any{
		"plaintext": dk, "plaintextCrc32c": crc(dk),
		"additionalAuthenticatedData": []byte(aad), "additionalAuthenticatedDataCrc32c": crc([]byte(aad)),
	}, &out, dk)
	switch {
	case err != nil:
	case len(out.Ciphertext) == 0:
		err = errors.New("Google Cloud KMS encrypt: the answer holds no ciphertext")
	case !p.isVersionOf(out.Name, key):
		err = fmt.Errorf("Google Cloud KMS encrypt: it used %.200q, which is no version of the key %s", out.Name, key)
	case !out.PlaintextSum || !out.AADSum:
		err = damaged("the data key")
	case out.CRC != crc(out.Ciphertext):
		err = damaged("the encrypted data key")
	}
	if err != nil {
		clear(dk)
		return kms.DataKey{}, err
	}
	return kms.DataKey{Key: dk, Sealed: sealedPrefix + b64.EncodeToString(out.Ciphertext)}, nil
}

// number is whether a project is named by its number and not its id.
func number(project string) bool { return strings.Trim(project, "0123456789") == "" }

// isVersionOf is whether name is a version of the key. A project has an id, which it
// is named by here, and a number, and Google's APIs are to answer with the one they
// were asked with (https://google.aip.dev/cloud/2510). If this one gives the number,
// the two cannot be compared, and all the rest of the name still has to be the same.
func (p *Provider) isVersionOf(name, key string) bool {
	project := func(s string) (id, rest string) {
		s, ok := strings.CutPrefix(s, "projects/")
		id, rest, _ = strings.Cut(s, "/")
		if !ok || id == "" {
			return "", ""
		}
		return id, rest
	}
	want, wantRest := project(p.ring + "/cryptoKeys/" + key + "/cryptoKeyVersions/")
	got, gotRest := project(name)
	version, ok := strings.CutPrefix(gotRest, wantRest)
	return ok && got != "" && version != "" && number(version) && (got == want || number(got))
}

// Open implements kms.Provider. The key is named without a version: Cloud KMS
// finds the version in the ciphertext, whether it is still the primary or not.
func (p *Provider) Open(ctx context.Context, key, sealed, aad string) ([]byte, string, error) {
	text, ok := strings.CutPrefix(sealed, sealedPrefix)
	ct, err := kms.Decode64(b64, text)
	if !ok || err != nil || len(ct) == 0 {
		return nil, "", errors.New("the sealed data key is not one of Google Cloud KMS's, or is damaged")
	}
	var out struct {
		Plaintext []byte `json:"plaintext"`
		CRC       string `json:"plaintextCrc32c"`
	}
	err = p.call(ctx, http.MethodPost, key, ":decrypt", map[string]any{
		"ciphertext": ct, "ciphertextCrc32c": crc(ct),
		"additionalAuthenticatedData": []byte(aad), "additionalAuthenticatedDataCrc32c": crc([]byte(aad)),
	}, &out)
	if err == nil {
		err = link.CheckDataKey(out.Plaintext)
	}
	if err == nil && out.CRC != crc(out.Plaintext) {
		err = damaged("the opened data key")
	}
	if err != nil {
		clear(out.Plaintext)
		return nil, "", err
	}
	return out.Plaintext, "", nil // the API names no request; Cloud Audit Logs has the identity, the key and the time
}

// Close implements kms.Provider. An access token cannot be given back; it is
// forgotten.
func (p *Provider) Close(context.Context) error { p.login.Forget(); return nil }

// Warnings reads the key and says what is wrong with it. An identity that may
// not read it (cloudkms.cryptoKeys.get) learns nothing.
func (p *Provider) Warnings(ctx context.Context, key string) []string {
	var k struct {
		Purpose string `json:"purpose"`
		Primary struct {
			State           string `json:"state"`
			ProtectionLevel string `json:"protectionLevel"`
			Algorithm       string `json:"algorithm"`
			DestroyTime     string `json:"destroyTime"`
		} `json:"primary"`
	}
	if p.call(ctx, http.MethodGet, key, "", nil, &k) != nil || k.Purpose == "" {
		return nil
	}
	if k.Purpose != "ENCRYPT_DECRYPT" {
		return []string{fmt.Sprintf("its purpose is %.40s, and only a key made for ENCRYPT_DECRYPT wraps a data key", k.Purpose)}
	}
	var out []string
	switch v := k.Primary; {
	case v.State == "":
		out = append(out, "it has no primary version, so it wraps nothing: make a version primary")
	case v.State == "DESTROY_SCHEDULED":
		out = append(out, fmt.Sprintf("its primary version is scheduled for destruction at %.40s, and what it wrapped never opens again after that: restore the version", v.DestroyTime))
	case v.State != "ENABLED":
		out = append(out, fmt.Sprintf("its primary version is %.40s and not ENABLED: it neither wraps nor opens", v.State))
	}
	if k.Primary.ProtectionLevel == "SOFTWARE" {
		out = append(out, "it is protected by software and not by an HSM: make a key with the protection level HSM, and wrap under that")
	}
	if a := k.Primary.Algorithm; a != "" && a != "GOOGLE_SYMMETRIC_ENCRYPTION" && a != "EXTERNAL_SYMMETRIC_ENCRYPTION" {
		out = append(out, fmt.Sprintf("its algorithm is %.60s, which is not one Cloud KMS documents for this purpose", a))
	}
	return out
}

// call makes one request about a key. verb is ":encrypt", ":decrypt" or "".
func (p *Provider) call(ctx context.Context, method, key, verb string, in, out any, sent ...[]byte) error {
	if err := p.checkKey(key); err != nil {
		return err
	}
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
		defer clear(body)
	}
	what := "Google Cloud KMS " + strings.TrimPrefix(verb+" with ", ":") + key
	raw, resp, token, err := p.login.Send(ctx, p.client, method, p.endpoint+"/v1/"+p.ring+"/cryptoKeys/"+key+verb, nil, body)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer clear(raw)
	if resp.StatusCode != http.StatusOK {
		said := message(raw)
		err := link.Refused(resp.StatusCode, said, append(append(sent, token), p.identity.secrets...)...)
		if resp.StatusCode == http.StatusBadRequest && strings.Contains(said, "checksum in field") {
			err = kms.Unavailable(err) // what was sent arrived damaged; Google says to send it again
		}
		return fmt.Errorf("%s: %w", what, err)
	}
	if json.Unmarshal(raw, out) != nil {
		return fmt.Errorf("%s: the answer is not the JSON expected", what)
	}
	return nil
}

// message is what an error of a Google API says.
func message(raw []byte) string {
	var e struct {
		Error struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	return e.Error.Status + " " + e.Error.Message
}
