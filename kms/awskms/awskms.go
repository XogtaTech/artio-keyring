// Package awskms fetches data keys from AWS KMS over its JSON API, signed here
// with Signature Version 4 rather than through the SDK: two operations do not
// justify its modules.
//
// Credentials are AWS_ACCESS_KEY_ID with AWS_SECRET_ACCESS_KEY (and
// AWS_SESSION_TOKEN) from their _FILE form, or else the container's (ECS, EKS
// Pod Identity) or the instance's role (IMDSv2). AWS_ENDPOINT_URL_KMS names a
// private or FIPS endpoint of AWS KMS, AWS_CA_BUNDLE its CA. The region is the key ARN's.
package awskms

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
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/internal/link"
)

// Provider is a kms.Provider. A key is named by its ARN.
type Provider struct {
	caFile   string
	client   *http.Client
	endpoint string
	region   string // the endpoint's, when one is named; "" for a loopback address
	creds    credentials

	// Where the credential agent of an ECS task and the instance's metadata
	// service are: fixed addresses, but in a test.
	task, instance string
	container      container
}

// isAgent is whether ip is where a container's credential agent is: of ECS, or of EKS
// Pod Identity over IPv4 or IPv6.
func isAgent(ip net.IP) bool {
	return slices.ContainsFunc([]string{"169.254.170.2", "169.254.170.23", "fd00:ec2::23"}, func(a string) bool { return ip.Equal(net.ParseIP(a)) })
}

// container is what the platform tells a container about its credential agent.
type container struct{ relative, full, tokenFile, token string }

type credentials struct{ id, secret, session string }

// New reads the settings, all of them here and once: a provider is not changed by
// its settings after it is made.
func New(settings kms.Settings) (*Provider, error) {
	secret := settings.Secret
	p := &Provider{
		endpoint: strings.TrimSpace(settings.Get("AWS_ENDPOINT_URL_KMS")),
		caFile:   settings.Get("AWS_CA_BUNDLE"),
		task:     "http://169.254.170.2", instance: "http://169.254.169.254",
		container: container{
			relative:  settings.Get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"),
			full:      settings.Get("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
			tokenFile: settings.Get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"),
			token:     settings.Get("AWS_CONTAINER_AUTHORIZATION_TOKEN"),
		},
	}
	if p.endpoint != "" {
		err := link.CheckCloudURL("AWS_ENDPOINT_URL_KMS", p.endpoint, endpointRE, "an endpoint of AWS KMS (kms.<region>.amazonaws.com, kms-fips..., "+
			"kms.<region>.api.aws, or a VPC endpoint's own name, vpce-...vpce.amazonaws.com)")
		if err != nil {
			return nil, err
		}
		if p.endpoint, err = link.Origin("AWS_ENDPOINT_URL_KMS", p.endpoint); err != nil {
			return nil, err
		}
		u, err := url.Parse(p.endpoint)
		if err != nil {
			return nil, err
		}
		if m := endpointRE.FindStringSubmatch(u.Hostname()); m != nil {
			p.region = m[1] + m[2]
		}
	}
	var err error
	if p.client, err = link.Client(settings.Get("ARTIO_TLS_MIN"), p.caFile); err != nil {
		return nil, err
	}
	p.creds.id = settings.Get("AWS_ACCESS_KEY_ID")
	if p.creds.secret, err = secret("AWS_SECRET_ACCESS_KEY"); err != nil {
		return nil, err
	}
	if p.creds.session, err = secret("AWS_SESSION_TOKEN"); err != nil {
		return nil, err
	}
	if (p.creds.id == "") != (p.creds.secret == "") {
		return nil, errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY_FILE go together; set both, or neither to use the task's or instance's role")
	}
	if p.container.full != "" {
		if err := link.CheckAgent("AWS_CONTAINER_CREDENTIALS_FULL_URI", p.container.full, isAgent); err != nil {
			return nil, err
		}
	}
	if rel := p.container.relative; rel != "" && !strings.HasPrefix(rel, "/") {
		return nil, errors.New("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI does not start with a slash")
	}
	if p.creds.id == "" && settings.Get("AWS_WEB_IDENTITY_TOKEN_FILE") != "" &&
		p.container.relative == "" && p.container.full == "" {
		return nil, errors.New("AWS_WEB_IDENTITY_TOKEN_FILE (IAM roles for service accounts) is not taken here, " +
			"and the node's role would have been used in its place: use EKS Pod Identity, or AWS_ACCESS_KEY_ID with AWS_SECRET_ACCESS_KEY_FILE")
	}
	return p, nil
}

// endpointRE is the names AWS gives the endpoints of KMS: with their FIPS,
// dual-stack and China forms, https://docs.aws.amazon.com/general/latest/gr/kms.html,
// and of a VPC endpoint, https://docs.aws.amazon.com/kms/latest/developerguide/vpce-connect.html
// (whose example has ec2 where one expects kms). No wider: a customer of AWS can
// have a name of their own under amazonaws.com, as kms.s3.amazonaws.com is the
// bucket of whoever called one kms. The groups are the region, whose shape is
// held here and which has to be the key's own on each use.
var endpointRE = regexp.MustCompile(`^(?:kms(?:-fips)?\.(` + regionShape + `)\.(?:amazonaws\.com(?:\.cn)?|amazonaws\.eu|api\.aws)|` +
	`vpce-[a-z0-9-]+\.(?:kms|kms-fips|ec2)\.(` + regionShape + `)\.vpce\.amazonaws\.(?:com(?:\.cn)?|eu))$`)

const regionShape = `(?:[a-z]{2}|eusc)(?:-[a-z]+)+-[0-9]+` // eu-west-1, us-gov-west-1, eusc-de-east-1

// A key ARN and not an alias: an alias can be pointed at another key.
var keyRE = regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn|aws-eusc):kms:([a-z0-9-]+):[0-9]{12}:key/[a-z0-9-]+$`)

// Where implements kms.Provider. The partition, region and account are in the key's
// ARN and nowhere else. The endpoint is said whether it was configured or not, so that
// writing AWS's own down changes nothing.
func (p *Provider) Where(key string) (kms.Where, error) {
	partition, region, endpoint, err := p.place(key)
	if err != nil {
		return kms.Where{}, err
	}
	return kms.Where{Address: fmt.Sprintf("%s, region %s, account %s, at %s", partition, region, strings.Split(key, ":")[4], endpoint),
		CAFile: p.caFile}, nil
}

// place reads a key's ARN, and holds a configured endpoint to its region.
func (p *Provider) place(key string) (partition, region, endpoint string, err error) {
	m := keyRE.FindStringSubmatch(key)
	if m == nil {
		return "", "", "", fmt.Errorf("the AWS KMS key %q is not a key ARN (arn:aws:kms:<region>:<account>:key/<id>; an alias is refused, because it can be pointed at another key)", key)
	}
	if p.region != "" && p.region != m[2] {
		return "", "", "", fmt.Errorf("the AWS KMS key %s is in %s, and AWS_ENDPOINT_URL_KMS is an endpoint in %s", key, m[2], p.region)
	}
	if endpoint = p.endpoint; endpoint == "" {
		// The domains of the partitions: https://github.com/boto/botocore/blob/develop/botocore/data/partitions.json
		domain := map[string]string{"aws-cn": "amazonaws.com.cn", "aws-eusc": "amazonaws.eu"}[m[1]]
		if domain == "" {
			domain = "amazonaws.com"
		}
		endpoint = "https://kms." + m[2] + "." + domain
	}
	return m[1], m[2], endpoint, nil
}

// contextKey is the one entry of the encryption context, which CloudTrail logs
// and a key policy can condition on.
const contextKey = "artio-context"

// Create implements kms.Provider with GenerateDataKey.
func (p *Provider) Create(ctx context.Context, key, aad string) (kms.DataKey, error) {
	var out struct {
		KeyID                     string `json:"KeyId"`
		Plaintext, CiphertextBlob []byte
	}
	ref, err := p.call(ctx, "GenerateDataKey", key, map[string]any{
		"KeyId": key, "KeySpec": "AES_256", "EncryptionContext": map[string]string{contextKey: aad},
	}, &out)
	if err == nil {
		err = link.CheckDataKey(out.Plaintext)
	}
	if err == nil && len(out.CiphertextBlob) == 0 {
		err = errors.New("AWS KMS GenerateDataKey: the answer holds no ciphertext")
	}
	if err == nil {
		err = sameKey("GenerateDataKey", key, out.KeyID)
	}
	if err != nil {
		clear(out.Plaintext)
		return kms.DataKey{}, err
	}
	return kms.DataKey{Key: out.Plaintext, Sealed: base64.RawURLEncoding.EncodeToString(out.CiphertextBlob), Ref: ref}, nil
}

// Open implements kms.Provider with Decrypt.
func (p *Provider) Open(ctx context.Context, key, sealed, aad string) ([]byte, string, error) {
	ct, err := kms.Decode64(base64.RawURLEncoding, sealed)
	if err != nil {
		return nil, "", fmt.Errorf("the sealed data key is damaged: %w", err)
	}
	var out struct {
		KeyID     string `json:"KeyId"`
		Plaintext []byte
	}
	ref, err := p.call(ctx, "Decrypt", key, map[string]any{
		"KeyId": key, "CiphertextBlob": ct, "EncryptionContext": map[string]string{contextKey: aad},
	}, &out)
	if err == nil {
		err = link.CheckDataKey(out.Plaintext)
	}
	if err == nil {
		err = sameKey("Decrypt", key, out.KeyID)
	}
	if err != nil {
		clear(out.Plaintext)
		return nil, ref, err
	}
	return out.Plaintext, ref, nil
}

// sameKey checks the key that the answer says was used.
func sameKey(op, key, used string) error {
	if used == key {
		return nil
	}
	return fmt.Errorf("AWS KMS %s: it used %.200q and not the key %s", op, used, key)
}

// Warnings reads the key and says what is wrong with it. An identity without
// kms:DescribeKey learns nothing. That a key is in software cannot be: AWS KMS
// keeps them all in HSMs.
func (p *Provider) Warnings(ctx context.Context, key string) []string {
	var out struct {
		KeyMetadata struct {
			KeyState, KeyUsage, KeySpec, Origin string
			DeletionDate, ValidTo               any // seconds since 1970, and text in the documentation's example
		}
	}
	if _, err := p.call(ctx, "DescribeKey", key, map[string]any{"KeyId": key}, &out); err != nil || out.KeyMetadata.KeyState == "" {
		return nil
	}
	k := out.KeyMetadata
	date := func(v any) string {
		if unix, ok := v.(float64); ok {
			return time.Unix(int64(unix), 0).UTC().Format(time.RFC3339)
		}
		return fmt.Sprintf("%.40v", v)
	}
	var said []string
	switch k.KeyState {
	case "Enabled":
	case "PendingDeletion":
		said = append(said, "it is scheduled for deletion at "+date(k.DeletionDate)+", and what it wrapped never opens again after that: cancel the deletion")
	default:
		said = append(said, fmt.Sprintf("its state is %.40s and not Enabled: it neither wraps nor opens", k.KeyState))
	}
	if k.KeyUsage != "ENCRYPT_DECRYPT" || k.KeySpec != "SYMMETRIC_DEFAULT" {
		said = append(said, fmt.Sprintf("it is a %.40s key for %.40s, and only a SYMMETRIC_DEFAULT key for ENCRYPT_DECRYPT makes data keys", k.KeySpec, k.KeyUsage))
	}
	if k.Origin == "EXTERNAL" {
		said = append(said, "its key material was imported, so a copy of it was made outside AWS KMS: whoever has that copy opens what it wrapped without AWS KMS")
	}
	if k.ValidTo != nil {
		said = append(said, "its imported key material expires at "+date(k.ValidTo)+", and what it wrapped does not open after that until the same material is imported again")
	}
	return said
}

// Close implements kms.Provider. There is nothing to give back.
func (p *Provider) Close(context.Context) error { return nil }

func (p *Provider) call(ctx context.Context, op, key string, in, out any) (ref string, err error) {
	_, region, endpoint, err := p.place(key)
	if err != nil {
		return "", err
	}
	creds, err := p.credentials(ctx)
	if err != nil {
		return "", fmt.Errorf("AWS credentials: %w", err)
	}
	body, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService."+op)
	signV4(req, body, creds, region, "kms", time.Now())
	raw, resp, err := link.Send(p.client, req)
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
		err := link.Refused(resp.StatusCode, e.Type+" "+e.Message,
			[]byte(creds.secret), []byte(creds.session), []byte(req.Header.Get("Authorization")))
		if strings.Contains(e.Type, "ThrottlingException") || strings.Contains(e.Type, "KMSInternalException") { // AWS throttles with a 400
			err = kms.Unavailable(err)
		}
		return ref, fmt.Errorf("AWS KMS %s with %s: %w", op, key, err)
	}
	if json.Unmarshal(raw, out) != nil {
		return ref, fmt.Errorf("AWS KMS %s: the answer is not the JSON expected", op)
	}
	return ref, nil
}

// credentials returns the configured credentials or the platform's.
func (p *Provider) credentials(ctx context.Context) (credentials, error) {
	if p.creds.id != "" {
		return p.creds, nil
	}
	if rel := p.container.relative; rel != "" {
		return p.roleCredentials(ctx, p.task+rel, nil)
	}
	if full := p.container.full; full != "" {
		// Written by the platform (EKS Pod Identity), not by the operator.
		hdr := http.Header{}
		if f := p.container.tokenFile; f != "" {
			tok, err := os.ReadFile(f) // #nosec G304 G703 -- the path the platform's credential agent sets
			if err != nil {
				return credentials{}, err
			}
			hdr.Set("Authorization", strings.TrimSpace(string(tok)))
		} else if tok := p.container.token; tok != "" {
			hdr.Set("Authorization", tok)
		}
		return p.roleCredentials(ctx, full, hdr)
	}
	// IMDSv2: a session token, the role's name, its credentials.
	imds := p.instance + "/latest/"
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tok, err := p.metadata(ctx, http.MethodPut, imds+"api/token", http.Header{"X-Aws-Ec2-Metadata-Token-Ttl-Seconds": {"60"}})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%w (in a container on an instance, its metadata hop limit has to be 2 or more)", err)
		}
		return credentials{}, fmt.Errorf("none configured, and no instance role: %w", err)
	}
	hdr := http.Header{"X-Aws-Ec2-Metadata-Token": {string(tok)}}
	roles := imds + "meta-data/iam/security-credentials/"
	role, err := p.metadata(ctx, http.MethodGet, roles, hdr)
	if err != nil {
		return credentials{}, fmt.Errorf("instance role: %w", err)
	}
	name, _, _ := strings.Cut(string(role), "\n")
	return p.roleCredentials(ctx, roles+url.PathEscape(strings.TrimSpace(name)), hdr)
}

func (p *Provider) roleCredentials(ctx context.Context, from string, hdr http.Header) (credentials, error) {
	raw, err := p.metadata(ctx, http.MethodGet, from, hdr)
	if err != nil {
		return credentials{}, err
	}
	defer clear(raw)
	var c struct{ AccessKeyId, SecretAccessKey, Token string }
	if err := json.Unmarshal(raw, &c); err != nil || c.AccessKeyId == "" || c.SecretAccessKey == "" {
		return credentials{}, errors.New("the credential endpoint returned no key")
	}
	return credentials{c.AccessKeyId, c.SecretAccessKey, c.Token}, nil
}

func (p *Provider) metadata(ctx context.Context, method, from string, hdr http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, from, nil) // #nosec G704 -- the platform's credential endpoint (checked in roleCredentials) or the fixed instance metadata address
	if err != nil {
		return nil, err
	}
	if hdr != nil {
		req.Header = hdr
	}
	body, resp, err := link.Send(p.client, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		clear(body)
		return nil, fmt.Errorf("%s: %w", req.URL.Host, link.Refused(resp.StatusCode, ""))
	}
	return body, nil
}

// signV4 signs req, whose path is "/" and which has no query, with AWS
// Signature Version 4.
func signV4(req *http.Request, body []byte, c credentials, region, service string, now time.Time) {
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

var _ kms.Inspector = (*Provider)(nil)
