package kms

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	secrets "github.com/xogtatech/artio-ingest/artio-secrets"
)

// aws is AWS KMS over its JSON API, signed here with Signature Version 4
// rather than through the SDK: two operations do not justify its modules.
//
// Credentials are AWS_ACCESS_KEY_ID with AWS_SECRET_ACCESS_KEY (and
// AWS_SESSION_TOKEN) from their _FILE form, or else the container's (ECS, EKS
// Pod Identity) or the instance's role (IMDSv2). AWS_ENDPOINT_URL_KMS names a
// private or FIPS endpoint, AWS_CA_BUNDLE its CA. The region is the key ARN's.
type aws struct {
	client   *http.Client
	endpoint string
	creds    awsCreds
}

type awsCreds struct{ id, secret, session string }

func newAWS(secret func(string) (string, error)) (*aws, error) {
	a := &aws{endpoint: strings.TrimRight(strings.TrimSpace(os.Getenv("AWS_ENDPOINT_URL_KMS")), "/")}
	if a.endpoint != "" {
		if err := secrets.CheckArtioEndpoint("AWS_ENDPOINT_URL_KMS", a.endpoint); err != nil {
			return nil, err
		}
	}
	var err error
	if a.client, err = httpClient(os.Getenv("AWS_CA_BUNDLE")); err != nil {
		return nil, err
	}
	a.creds.id = os.Getenv("AWS_ACCESS_KEY_ID")
	if a.creds.secret, err = secret("AWS_SECRET_ACCESS_KEY"); err != nil {
		return nil, err
	}
	if a.creds.session, err = secret("AWS_SESSION_TOKEN"); err != nil {
		return nil, err
	}
	if (a.creds.id == "") != (a.creds.secret == "") {
		return nil, errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY_FILE go together; set both, or neither to use the task's or instance's role")
	}
	return a, nil
}

// A key ARN and not an alias: an alias can be pointed at another key.
var kmsKeyRE = regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn):kms:([a-z0-9-]+):[0-9]{12}:key/[A-Za-z0-9-]+$`)

func (a *aws) checkKey(key string) error {
	if !kmsKeyRE.MatchString(key) {
		return fmt.Errorf("the AWS KMS key %q is not a key ARN (arn:aws:kms:<region>:<account>:key/<id>; an alias is refused, because it can be pointed at another key)", key)
	}
	return nil
}

// encryptionContext is the binding as CloudTrail logs it and as a key policy
// can condition on it (kms:EncryptionContext:artio-kek-kind and so on).
func encryptionContext(b Binding) map[string]string {
	return map[string]string{
		"artio-keyring-vault": b.VaultID,
		"artio-kek-kind":      b.Kind,
		"artio-kek-version":   strconv.Itoa(b.Version),
	}
}

func (a *aws) encrypt(ctx context.Context, key string, b Binding, plaintext []byte) (string, string, error) {
	var out struct{ CiphertextBlob []byte }
	ref, err := a.call(ctx, "Encrypt", key, map[string]any{
		"KeyId": key, "Plaintext": plaintext, "EncryptionContext": encryptionContext(b),
	}, &out)
	return base64.StdEncoding.EncodeToString(out.CiphertextBlob), ref, err
}

func (a *aws) decrypt(ctx context.Context, key string, b Binding, ciphertext string) ([]byte, string, error) {
	var out struct{ Plaintext []byte }
	ref, err := a.call(ctx, "Decrypt", key, map[string]any{
		"KeyId": key, "CiphertextBlob": ciphertext, "EncryptionContext": encryptionContext(b),
	}, &out)
	return out.Plaintext, ref, err
}

func (a *aws) call(ctx context.Context, op, key string, in, out any) (ref string, err error) {
	creds, err := a.credentials(ctx)
	if err != nil {
		return "", fmt.Errorf("AWS credentials: %w", err)
	}
	m := kmsKeyRE.FindStringSubmatch(key)
	partition, region := m[1], m[2]
	endpoint := a.endpoint
	if endpoint == "" {
		endpoint = "https://kms." + region + ".amazonaws.com"
		if partition == "aws-cn" {
			endpoint += ".cn"
		}
	}
	body, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	defer clear(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService."+op)
	signV4(req, body, creds, region, "kms", time.Now())
	raw, resp, err := send(a.client, req)
	if err != nil {
		return "", fmt.Errorf("AWS KMS %s: %w", op, err)
	}
	defer clear(raw)
	ref = resp.Header.Get("X-Amzn-Requestid")
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Type    string `json:"__type"`
			Message string `json:"message"` // matched without case: KMS sends both spellings
		}
		_ = json.Unmarshal(raw, &e)
		return ref, fmt.Errorf("AWS KMS %s with %s: refused with status %d: %.100s %.500s", op, key, resp.StatusCode, e.Type, e.Message)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return ref, fmt.Errorf("AWS KMS %s: the answer is not the JSON expected", op)
	}
	return ref, nil
}

// credentials returns the configured credentials or the platform's.
func (a *aws) credentials(ctx context.Context) (awsCreds, error) {
	if a.creds.id != "" {
		return a.creds, nil
	}
	if rel := os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); rel != "" {
		return a.roleCredentials(ctx, "http://169.254.170.2"+rel, nil)
	}
	if full := os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"); full != "" {
		// Written by the platform (EKS Pod Identity), not by the operator.
		hdr := http.Header{}
		if f := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); f != "" {
			tok, err := os.ReadFile(f) // #nosec G304 G703 -- the path the platform's credential agent sets
			if err != nil {
				return awsCreds{}, err
			}
			hdr.Set("Authorization", strings.TrimSpace(string(tok)))
		} else if tok := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN"); tok != "" {
			hdr.Set("Authorization", tok)
		}
		return a.roleCredentials(ctx, full, hdr)
	}
	// IMDSv2: a session token, the role's name, its credentials.
	const imds = "http://169.254.169.254/latest/"
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tok, err := a.metadata(ctx, http.MethodPut, imds+"api/token", http.Header{"X-Aws-Ec2-Metadata-Token-Ttl-Seconds": {"60"}})
	if err != nil {
		return awsCreds{}, fmt.Errorf("none configured, and no instance role: %w", err)
	}
	hdr := http.Header{"X-Aws-Ec2-Metadata-Token": {string(tok)}}
	const roles = imds + "meta-data/iam/security-credentials/"
	role, err := a.metadata(ctx, http.MethodGet, roles, hdr)
	if err != nil {
		return awsCreds{}, fmt.Errorf("instance role: %w", err)
	}
	name, _, _ := strings.Cut(string(role), "\n")
	return a.roleCredentials(ctx, roles+url.PathEscape(strings.TrimSpace(name)), hdr)
}

func (a *aws) roleCredentials(ctx context.Context, from string, hdr http.Header) (awsCreds, error) {
	// Plain http only where the platform's agents live, on this host.
	u, err := url.Parse(from)
	if err != nil || (u.Scheme != "https" && !secrets.ProxyAlwaysDirect(u.Hostname())) {
		return awsCreds{}, errors.New("the credential endpoint is plain http and not on this host")
	}
	raw, err := a.metadata(ctx, http.MethodGet, from, hdr)
	if err != nil {
		return awsCreds{}, err
	}
	defer clear(raw)
	var c struct{ AccessKeyId, SecretAccessKey, Token string }
	if err := json.Unmarshal(raw, &c); err != nil || c.AccessKeyId == "" || c.SecretAccessKey == "" {
		return awsCreds{}, errors.New("the credential endpoint returned no key")
	}
	return awsCreds{c.AccessKeyId, c.SecretAccessKey, c.Token}, nil
}

func (a *aws) metadata(ctx context.Context, method, from string, hdr http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, from, nil) // #nosec G704 -- the platform's credential endpoint (checked in roleCredentials) or the fixed instance metadata address
	if err != nil {
		return nil, err
	}
	if hdr != nil {
		req.Header = hdr
	}
	body, resp, err := send(a.client, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", req.URL.Host, resp.StatusCode)
	}
	return body, nil
}

// signV4 signs req, whose path is "/" and which has no query, with AWS
// Signature Version 4.
func signV4(req *http.Request, body []byte, c awsCreds, region, service string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	req.Header.Set("X-Amz-Date", stamp)
	if c.session != "" {
		req.Header.Set("X-Amz-Security-Token", c.session)
	}
	var headers strings.Builder
	var names []string
	for _, h := range []string{"content-type", "host", "x-amz-date", "x-amz-security-token", "x-amz-target"} { // sorted
		v := req.Header.Get(h)
		if h == "host" {
			v = req.URL.Host
		}
		if v != "" {
			names = append(names, h)
			headers.WriteString(h + ":" + v + "\n")
		}
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{req.Method, "/", "", headers.String(), signed, hexSHA256(body)}, "\n")
	scope := strings.Join([]string{stamp[:8], region, service, "aws4_request"}, "/")
	key := []byte("AWS4" + c.secret)
	for _, part := range strings.Split(scope, "/") {
		key = hmacSHA256(key, part)
	}
	sig := hmacSHA256(key, strings.Join([]string{"AWS4-HMAC-SHA256", stamp, scope, hexSHA256([]byte(canonical))}, "\n"))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%x", c.id, scope, signed, sig))
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}
