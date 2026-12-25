package cloudfake

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// AWS is AWS KMS and, at the same address, the credential endpoints of a
// container and of an ECS task, and an instance's metadata service.
type AWS struct {
	server
	Region string

	// Keep makes the credential endpoint give the same credentials again, as one
	// that caches does.
	Keep bool

	// Instance is what is wrong with the metadata service: "" for nothing,
	// "off", "no role", "busy", or "too far", when the answer to the PUT dies on
	// its way because the hop limit is too low.
	Instance string

	keys        map[string]*AWSKey
	credentials map[string]*awsCredentials
	last        *awsCredentials
}

// AWSKey is a KMS key. A test may change it between requests.
type AWSKey struct {
	State, Usage, Spec, Origin string
	DeletionDate, ValidTo      float64

	id       byte
	material [][]byte // of each rotation
}

type awsCredentials struct{ ID, Secret, Session, who string }

const (
	// AWSTaskRole is the identity of the container.
	AWSTaskRole = "task-role"
	// AWSInstanceRole is the identity of the instance.
	AWSInstanceRole = "instance-role"
	// AWSTaskPath is an ECS task's AWS_CONTAINER_CREDENTIALS_RELATIVE_URI.
	AWSTaskPath = "/v2/credentials/6b7f4a2e"
	// AWSContainerToken is what the container's credential agent wants to see.
	AWSContainerToken = "pod-identity-token"
)

// NewAWS starts one that ends with the test.
func NewAWS(t *testing.T) *AWS {
	a := &AWS{Region: "us-west-2", keys: map[string]*AWSKey{}, credentials: map[string]*awsCredentials{}}
	a.secrets = []string{AWSContainerToken}
	a.start(t, a.serve)
	return a
}

// AddKey makes a symmetric key and is its ARN.
func (a *AWS) AddKey() (arn string, k *AWSKey) {
	h := random(16)
	arn = "arn:aws:kms:" + a.Region + ":111122223333:key/" + strings.Join([]string{h[:8], h[8:12], h[12:16], h[16:20], h[20:]}, "-")
	return arn, a.AddKeyAt(arn)
}

// AddKeyAt makes a symmetric key with this ARN.
func (a *AWS) AddKeyAt(arn string) *AWSKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := &AWSKey{State: "Enabled", Usage: "ENCRYPT_DECRYPT", Spec: "SYMMETRIC_DEFAULT", Origin: "AWS_KMS",
		id: byte(len(a.keys) + 1), material: [][]byte{randomBytes(32)}} // #nosec G115 -- a handful of keys
	a.keys[arn] = k
	return k
}

// Rotate makes new key material for a key.
func (a *AWS) Rotate(arn string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keys[arn].material = append(a.keys[arn].material, randomBytes(32))
}

// Temporary makes temporary credentials of who, as AWS STS gives them.
func (a *AWS) Temporary(who string) (id, secret, session string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.credential("ASIA", who)
	return c.ID, c.Secret, c.Session
}

// User makes one and is its access key.
func (a *AWS) User(who string) (id, secret string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.credential("AKIA", who)
	return c.ID, c.Secret
}

func (a *AWS) credential(prefix, who string) *awsCredentials {
	c := &awsCredentials{ID: prefix + strings.ToUpper(random(8)), Secret: random(10) + "/+" + random(9), who: who}
	if prefix == "ASIA" {
		c.Session = a.issue(who, "aws")
	}
	a.credentials[c.ID], a.secrets = c, append(a.secrets, c.Secret)
	return c
}

func (a *AWS) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/credentials" && r.Method == http.MethodGet:
		// https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html, with the answer of
		// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-security-credentials.html
		if r.Header.Get("Authorization") != AWSContainerToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		a.role(w, AWSTaskRole)
	case r.URL.Path == AWSTaskPath && r.Method == http.MethodGet:
		a.role(w, AWSTaskRole)
	case strings.HasPrefix(r.URL.Path, "/latest/"):
		a.instance(w, r)
	case r.URL.Path == "/" && r.Method == http.MethodPost && r.URL.RawQuery == "":
		a.kms(w, r)
	default:
		a.violation(w, http.StatusNotFound, "%s %s", r.Method, r.URL)
	}
}

// role gives out credentials of a role.
func (a *AWS) role(w http.ResponseWriter, who string) {
	if a.last == nil || !a.Keep {
		a.last = a.credential("ASIA", who)
	}
	c := a.last
	reply(w, http.StatusOK, m{"Code": "Success", "LastUpdated": "2012-04-26T16:39:16Z", "Type": "AWS-HMAC", "AccessKeyId": c.ID,
		"SecretAccessKey": c.Secret, "Token": c.Session, "Expiration": a.tokens[c.Session].until.UTC().Format(time.RFC3339)})
}

// instance is IMDSv2, with IMDSv1 off:
// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html
// and the errors of .../instancedata-data-retrieval.html
func (a *AWS) instance(w http.ResponseWriter, r *http.Request) {
	const roles = "/latest/meta-data/iam/security-credentials/"
	if a.Instance == "off" {
		w.WriteHeader(http.StatusForbidden) // "The request is not allowed or the IMDS is turned off"
		return
	}
	if r.URL.Path == "/latest/api/token" && r.Method == http.MethodPut {
		ttl, err := strconv.Atoi(r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds"))
		if err != nil || ttl < 1 || ttl > 21600 {
			a.violation(w, http.StatusBadRequest, "a session of %q seconds", r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds"))
			return
		}
		switch a.Instance {
		case "too far":
			<-r.Context().Done()
		case "busy":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = io.Copy(w, strings.NewReader(a.issue("session", "imds")))
		}
		return
	}
	session := a.tokens[r.Header.Get("X-aws-ec2-metadata-token")]
	switch {
	case r.Method != http.MethodGet || r.URL.RawQuery != "":
		a.violation(w, http.StatusMethodNotAllowed, "%s %s", r.Method, r.URL)
	case session == nil || session.audience != "imds" || time.Now().After(session.until):
		a.violation(w, http.StatusUnauthorized, "metadata without a session")
	case a.Instance == "no role":
		w.WriteHeader(http.StatusNotFound)
	case r.URL.Path == roles:
		_, _ = io.Copy(w, strings.NewReader(AWSInstanceRole+"\n"))
	case r.URL.Path == roles+AWSInstanceRole:
		a.role(w, AWSInstanceRole)
	default:
		a.violation(w, http.StatusNotFound, "%s", r.URL)
	}
}

// awsError is an error of the JSON 1.1 protocol. The codes and statuses are of
// https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html#API_Decrypt_Errors and
// https://docs.aws.amazon.com/kms/latest/APIReference/CommonErrors.html, but that
// AccessDeniedException is given with a 400, as AWS's JSON services are seen to
// do, where that page has 403.
func awsError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(m{"__type": code, "message": message})
}

var awsAuthRE = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=([A-Z0-9]+)/(\d{8})/([a-z0-9-]+)/kms/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})$`)

// signer checks a request's signature as
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
// has it made, from what arrived.
func (a *AWS) signer(w http.ResponseWriter, r *http.Request, body []byte) (who string, ok bool) {
	auth := awsAuthRE.FindStringSubmatch(r.Header.Get("Authorization"))
	if auth == nil {
		a.violation(w, http.StatusForbidden, "an Authorization header that is not Signature Version 4 for kms")
		return "", false
	}
	id, day, region, names, signature := auth[1], auth[2], auth[3], auth[4], auth[5]
	stamp := r.Header.Get("X-Amz-Date")
	at, err := time.Parse("20060102T150405Z", stamp)
	c := a.credentials[id]
	if c == nil {
		awsError(w, http.StatusForbidden, "UnrecognizedClientException", "The security token included in the request is invalid.")
		return "", false
	}
	var lines string
	for _, n := range strings.Split(names, ";") {
		v := r.Header.Get(n)
		if n == "host" {
			v = r.Host
		}
		lines += n + ":" + strings.TrimSpace(v) + "\n"
	}
	for _, n := range []string{"host", "x-amz-date", "x-amz-target", "x-amz-security-token"} {
		if (n == "host" || r.Header.Get(n) != "") && !strings.Contains(";"+names+";", ";"+n+";") {
			a.violation(w, http.StatusForbidden, "a request whose %s is not signed", n)
			return "", false
		}
	}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	mac := func(key []byte, s string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(s))
		return h.Sum(nil)
	}
	request := r.Method + "\n/\n\n" + lines + "\n" + names + "\n" + sum(body)
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + day + "/" + region + "/kms/aws4_request\n" + sum([]byte(request))
	key := mac(mac(mac(mac([]byte("AWS4"+c.Secret), day), region), "kms"), "aws4_request")
	d := time.Since(at)
	switch {
	case err != nil || region != a.Region || !strings.HasPrefix(stamp, day) || d > 5*time.Minute || d < -5*time.Minute ||
		hex.EncodeToString(mac(key, toSign)) != signature:
		awsError(w, http.StatusBadRequest, "InvalidSignatureException", "The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method. Consult the service documentation for details.")
	case c.Session != r.Header.Get("X-Amz-Security-Token"):
		awsError(w, http.StatusForbidden, "UnrecognizedClientException", "The security token included in the request is invalid.")
	case c.Session != "" && time.Now().After(a.tokens[c.Session].until):
		awsError(w, http.StatusForbidden, "ExpiredTokenException", "The security token included in the request is expired")
	default:
		return c.who, true
	}
	return "", false
}

// kms is https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKey.html,
// API_Decrypt.html and API_DescribeKey.html
func (a *AWS) kms(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("X-Amzn-Requestid", "9e02f41f-1c6f-11e6-af63-"+random(6))
	who, ok := a.signer(w, r, raw)
	if !ok {
		return
	}
	op, _ := strings.CutPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
	if op != "GenerateDataKey" && op != "Decrypt" && op != "DescribeKey" {
		a.violation(w, http.StatusNotFound, "the operation %q", r.Header.Get("X-Amz-Target"))
		return
	}
	var in struct {
		KeyID          string `json:"KeyId"`
		KeySpec        string
		CiphertextBlob []byte
		Context        map[string]string `json:"EncryptionContext"`
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if !a.body(w, r, "application/x-amz-json-1.1", &in) {
		return
	}
	k := a.keys[in.KeyID]
	switch {
	case !a.rights[who+" kms:"+op+" "+in.KeyID]:
		awsError(w, http.StatusBadRequest, "AccessDeniedException", "User: arn:aws:iam::111122223333:user/"+who+" is not authorized to perform: kms:"+op+" on this resource because no identity-based policy allows the kms:"+op+" action")
		return
	case k == nil:
		awsError(w, http.StatusBadRequest, "NotFoundException", "Key '"+in.KeyID+"' does not exist")
		return
	case op == "DescribeKey":
		md := m{"Arn": in.KeyID, "KeyId": in.KeyID, "KeyState": k.State, "Enabled": k.State == "Enabled", "KeyUsage": k.Usage,
			"KeySpec": k.Spec, "Origin": k.Origin, "KeyManager": "CUSTOMER", "MultiRegion": false}
		if k.DeletionDate != 0 {
			md["DeletionDate"] = k.DeletionDate
		}
		if k.ValidTo != 0 {
			md["ValidTo"] = k.ValidTo
		}
		reply(w, http.StatusOK, m{"KeyMetadata": md})
		return
	case k.State == "Disabled":
		awsError(w, http.StatusBadRequest, "DisabledException", in.KeyID+" is disabled.")
		return
	case k.State != "Enabled":
		// https://docs.aws.amazon.com/kms/latest/developerguide/key-state.html
		awsError(w, http.StatusBadRequest, "KMSInvalidStateException", in.KeyID+" is pending deletion.")
		return
	case k.Usage != "ENCRYPT_DECRYPT":
		awsError(w, http.StatusBadRequest, "InvalidKeyUsageException", in.KeyID+" key usage is "+k.Usage+" which is not valid for "+op+".")
		return
	}
	aad, _ := json.Marshal(in.Context) // in order of its keys
	if op == "GenerateDataKey" {
		if in.KeySpec != "AES_256" || in.CiphertextBlob != nil {
			a.violation(w, http.StatusBadRequest, "GenerateDataKey with KeySpec %q", in.KeySpec)
			return
		}
		dk, nonce := randomBytes(32), randomBytes(12)
		n := len(k.material)
		blob := append([]byte{k.id, byte(n)}, k.aead(n).Seal(nonce, nonce, dk, aad)...) // #nosec G115 -- a handful of rotations
		reply(w, http.StatusOK, m{"KeyId": in.KeyID, "Plaintext": dk, "CiphertextBlob": blob, "KeyMaterialId": random(32)})
		return
	}
	blob := in.CiphertextBlob
	if len(blob) < 14 || blob[1] == 0 {
		awsError(w, http.StatusBadRequest, "InvalidCiphertextException", "")
		return
	}
	if blob[0] != k.id {
		awsError(w, http.StatusBadRequest, "IncorrectKeyException", "The key ID in the request does not identify a CMK that can perform this operation.")
		return
	}
	var dk []byte
	if err = io.ErrUnexpectedEOF; int(blob[1]) <= len(k.material) {
		dk, err = k.aead(int(blob[1])).Open(nil, blob[2:14], blob[14:], aad)
	}
	if err != nil {
		awsError(w, http.StatusBadRequest, "InvalidCiphertextException", "")
		return
	}
	reply(w, http.StatusOK, m{"KeyId": in.KeyID, "Plaintext": dk, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT", "KeyMaterialId": random(32)})
}

func (k *AWSKey) aead(n int) cipher.AEAD {
	block, err := aes.NewCipher(k.material[n-1])
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return a
}
