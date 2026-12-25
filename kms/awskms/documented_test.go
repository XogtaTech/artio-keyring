package awskms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
	"github.com/xogtatech/artio-keyring/kms/kmstest/cloudfake"
)

// Against a server written from AWS's documentation, which checks the
// signature, the operation and the rights of each identity.

func fake(t *testing.T) (a *cloudfake.AWS, one, two string) {
	kmstest.ClearEnv(t)
	a = cloudfake.NewAWS(t)
	one, _ = a.AddKey()
	two, _ = a.AddKey()
	for _, key := range []string{one, two} {
		a.Allow("custodian", key, "kms:GenerateDataKey", "kms:Decrypt")
		a.Allow(cloudfake.AWSTaskRole, key, "kms:GenerateDataKey", "kms:Decrypt")
		a.Allow(cloudfake.AWSInstanceRole, key, "kms:GenerateDataKey", "kms:Decrypt")
	}
	return a, one, two
}

func as(t *testing.T, a *cloudfake.AWS, who string) *Provider {
	t.Helper()
	id, secret := a.User(who)
	t.Setenv("AWS_ENDPOINT_URL_KMS", a.URL)
	t.Setenv("AWS_CA_BUNDLE", a.CAFile)
	t.Setenv("AWS_ACCESS_KEY_ID", id)
	p, err := New(kmstest.Secrets(map[string]string{"AWS_SECRET_ACCESS_KEY": secret}))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConformance(t *testing.T) {
	a, one, two := fake(t)
	denied, custodian := as(t, a, "denied"), as(t, a, "custodian")
	kmstest.Run(t, kmstest.Fixture{
		Provider: custodian, Denied: denied, Key: one, OtherKey: two, ChecksAAD: true,
		RollOver: func(*testing.T) { a.Rotate(one) },
		At:       func(t *testing.T, url, ca string) kms.Provider { return newAt(t, url, ca) },
		Secrets:  append(a.Secrets(), "not-a-real-secret"),
	})
}

// The container's role: its credentials are fetched for each request, so ones
// that ran out are never used twice.
func TestTheRolesCredentialsAreRenewed(t *testing.T) {
	a, one, _ := fake(t)
	t.Setenv("AWS_ENDPOINT_URL_KMS", a.URL)
	t.Setenv("AWS_CA_BUNDLE", a.CAFile)
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", a.URL+"/credentials")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", cloudfake.File(t, "token", cloudfake.AWSContainerToken+"\n"))
	p, err := New(kmstest.Secrets(nil))
	if err != nil {
		t.Fatal(err)
	}
	dk, err := p.Create(t.Context(), one, "x")
	if err != nil {
		t.Fatal(err)
	}
	a.Expire()
	if got, _, err := p.Open(t.Context(), one, dk.Sealed, "x"); err != nil || !bytes.Equal(got, dk.Key) {
		t.Errorf("after the credentials ran out: %v", err)
	}
	// An agent that goes on giving out what has run out is told on.
	a.Keep = true
	a.Expire()
	_, _, err = p.Open(t.Context(), one, dk.Sealed, "x")
	if err == nil || errors.Is(err, kms.ErrUnavailable) || !strings.Contains(err.Error(), "ExpiredTokenException") {
		t.Errorf("err = %v", err)
	}
	for _, s := range a.Secrets() {
		if err != nil && strings.Contains(err.Error(), s) {
			t.Error("the error holds a credential")
		}
	}
}

// Every way of being someone that is taken here, and what is asked for it.
func TestIdentities(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(a *cloudfake.AWS) kmstest.Secrets
		want []string // before each request of the KMS
	}{
		"temporary credentials": {set: func(a *cloudfake.AWS) kmstest.Secrets {
			id, secret, session := a.Temporary("custodian")
			t.Setenv("AWS_ACCESS_KEY_ID", id)
			return kmstest.Secrets{"AWS_SECRET_ACCESS_KEY": secret, "AWS_SESSION_TOKEN": session}
		}},
		"an ECS task": {func(*cloudfake.AWS) kmstest.Secrets {
			t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", cloudfake.AWSTaskPath)
			return nil
		}, []string{"GET " + cloudfake.AWSTaskPath}},
		"an instance": {func(*cloudfake.AWS) kmstest.Secrets { return nil }, []string{"PUT /latest/api/token",
			"GET /latest/meta-data/iam/security-credentials/", "GET /latest/meta-data/iam/security-credentials/" + cloudfake.AWSInstanceRole}},
	} {
		t.Run(name, func(t *testing.T) {
			a, one, _ := fake(t)
			t.Setenv("AWS_ACCESS_KEY_ID", "")
			t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
			p := onInstance(t, a, c.set(a))
			dk, err := p.Create(t.Context(), one, "x")
			if err != nil {
				t.Fatal(err)
			}
			if len(c.want) > 0 {
				a.Expire() // what was given out before is not used again
			}
			if got, _, err := p.Open(t.Context(), one, dk.Sealed, "x"); err != nil || !bytes.Equal(got, dk.Key) {
				t.Fatal(err)
			}
			once := append(c.want, "POST /")
			if got, want := a.Requests(), append(slices.Clone(once), once...); !slices.Equal(got, want) {
				t.Errorf("asked %q\nwant  %q", got, want)
			}
		})
	}
}

// onInstance is a provider on an instance of a.
func onInstance(t *testing.T, a *cloudfake.AWS, secrets kmstest.Secrets) *Provider {
	t.Helper()
	t.Setenv("AWS_ENDPOINT_URL_KMS", a.URL)
	t.Setenv("AWS_CA_BUNDLE", a.CAFile)
	p, err := New(secrets)
	if err != nil {
		t.Fatal(err)
	}
	p.task, p.instance = a.URL, a.URL
	return p
}

// What goes wrong with an instance's metadata, and whether it is worth asking
// again: .../instancedata-data-retrieval.html, "Considerations".
func TestInstanceMetadataErrors(t *testing.T) {
	a, one, _ := fake(t)
	p := onInstance(t, a, nil)
	for _, c := range []struct {
		wrong string
		again bool
		says  string
	}{
		{"off", false, "403"},
		{"no role", false, "404"},
		{"busy", true, "503"},
		{"too far", true, "hop limit"},
	} {
		a.Instance = c.wrong
		a.Requests()
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		_, err := p.Create(ctx, one, "x")
		cancel()
		if err == nil || errors.Is(err, kms.ErrUnavailable) != c.again || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: err = %v, want %q, and to be tried again: %v", c.wrong, err, c.says, c.again)
		}
		if got := a.Requests(); slices.Contains(got, "POST /") {
			t.Errorf("%s: the KMS was asked with no identity: %q", c.wrong, got)
		}
	}
	a.Instance, a.Keep = "", true
	if _, err := p.Create(t.Context(), one, "x"); err != nil {
		t.Fatal(err)
	}
	a.Expire()
	if _, err := p.Create(t.Context(), one, "x"); err == nil || !strings.Contains(err.Error(), "ExpiredTokenException") {
		t.Errorf("a role whose credentials are not renewed: err = %v", err)
	}
}

// Only the names AWS gives the endpoints of KMS.
func TestTheEndpointIsAWSs(t *testing.T) {
	kmstest.ClearEnv(t)
	for _, good := range []string{"https://kms.eu-west-1.amazonaws.com", "https://kms-fips.us-gov-west-1.amazonaws.com/", "https://kms.us-east-2.api.aws",
		"https://kms-fips.us-east-2.api.aws", "https://kms.cn-north-1.amazonaws.com.cn", "https://kms.eusc-de-east-1.amazonaws.eu", "https://kms-fips.eusc-de-east-1.amazonaws.eu",
		"https://vpce-1234abcdf5678c90a-09p7654s-us-east-1a.ec2.us-east-1.vpce.amazonaws.com", "https://vpce-1234-09p7.kms.us-east-1.vpce.amazonaws.com"} {
		t.Setenv("AWS_ENDPOINT_URL_KMS", good)
		if _, err := New(kmstest.Secrets(nil)); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"https://kms.example", "https://kms.eu-west-1.amazonaws.com.evil.example", "https://evil-kms.eu-west-1.amazonaws.com",
		"https://a1b2c3.execute-api.us-east-1.amazonaws.com", "https://kms.s3.us-east-1.amazonaws.com",
		"https://kms.s3.amazonaws.com", "https://kms.s3-us-west-2.amazonaws.com", "https://kms.s3-accelerate.amazonaws.com", "https://kms-fips.s3.amazonaws.com",
		"https://kms.s3.amazonaws.com.cn", "https://kms.amazonaws.com", "https://127.0.0.1:8443", "https://kms.s3.amazonaws.eu", "https://kms.eusc-de-east-1.amazonaws.eu.evil.example", "https://vpce-1234-09p7.kms.s3.vpce.amazonaws.com", "https://kms.eu-west-1.evilapi.aws",
		"https://vpce-1234-09p7.vpce-svc-5678.us-east-1.vpce.amazonaws.com", "http://kms.eu-west-1.amazonaws.com"} {
		t.Setenv("AWS_ENDPOINT_URL_KMS", bad)
		if _, err := New(kmstest.Secrets(nil)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// The endpoint is in the region of the key, whichever key is named, and nothing
// is asked, not even for a credential, when it is not.
func TestTheEndpointIsInTheKeysRegion(t *testing.T) {
	a, _, _ := fake(t)
	for endpoint, region := range map[string]string{"https://kms-fips.us-gov-west-1.amazonaws.com": "us-gov-west-1",
		"https://kms.us-east-2.api.aws": "us-east-2", "https://vpce-1234-09p7.kms.us-east-1.vpce.amazonaws.com": "us-east-1"} {
		t.Setenv("AWS_ENDPOINT_URL_KMS", endpoint)
		p, err := New(kmstest.Secrets(nil))
		if err != nil {
			t.Fatal(err)
		}
		if p.region != region {
			t.Errorf("%s is taken to be in %q", endpoint, p.region)
		}
		p.instance = a.URL
		a.Requests()
		if _, err := p.Where(arn); err == nil {
			t.Error("a place in two regions")
		}
		_, err = p.Create(t.Context(), arn, "x") // in eu-west-1
		_, _, err2 := p.Open(t.Context(), arn, "AAAA", "x")
		for _, err := range []error{err, err2} {
			if err == nil || errors.Is(err, kms.ErrUnavailable) || !strings.Contains(err.Error(), "is in eu-west-1") {
				t.Errorf("%s: err = %v", endpoint, err)
			}
		}
		if got := a.Requests(); len(got) != 0 {
			t.Errorf("asked %q", got)
		}
	}
}

// EKS sets these for a pod with IAM roles for service accounts. The SDKs use
// that role; this provider does not know how, and fell through to the node's.
func TestAnIdentityThatIsNotTakenIsNotReplacedByAnother(t *testing.T) {
	kmstest.ClearEnv(t)
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::111122223333:role/vault")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/eks.amazonaws.com/serviceaccount/token")
	if _, err := New(kmstest.Secrets(nil)); err == nil || !strings.Contains(err.Error(), "Pod Identity") {
		t.Errorf("err = %v", err)
	}
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://169.254.170.23/v1/credentials")
	if _, err := New(kmstest.Secrets(nil)); err != nil {
		t.Errorf("Pod Identity beside it: %v", err)
	}
}

// https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html#API_Decrypt_Errors,
// API_GenerateDataKey.html#API_GenerateDataKey_Errors and CommonErrors.html, with
// https://docs.aws.amazon.com/kms/latest/developerguide/throttling.html
func TestDocumentedErrors(t *testing.T) {
	kmstest.ClearEnv(t)
	e := func(code string, status int, again bool) kmstest.Answer {
		body, _ := json.Marshal(map[string]string{"__type": code, "message": "words"})
		return kmstest.Answer{Name: code, Status: status, Body: string(body), Again: again}
	}
	kmstest.Answers(t, kmstest.Fixture{Key: arn, At: func(t *testing.T, url, ca string) kms.Provider { return newAt(t, url, ca) }}, "AAAA",
		[]kmstest.Answer{
			e("AccessDeniedException", 400, false), // as it is seen
			e("AccessDeniedException", 403, false), // as it is documented
			e("ExpiredTokenException", 403, false),
			e("UnrecognizedClientException", 403, false),
			e("DisabledException", 400, false),
			e("IncorrectKeyException", 400, false),
			e("InvalidCiphertextException", 400, false),
			e("InvalidKeyUsageException", 400, false),
			e("KMSInvalidStateException", 400, false), // among others, pending deletion
			e("NotFoundException", 400, false),
			e("ValidationError", 400, false),
			e("ThrottlingException", 400, true),
			e("RequestTimeoutException", 408, true),
			e("DependencyTimeoutException", 500, true),
			e("KeyUnavailableException", 500, true),
			e("KMSInternalException", 500, true),
			e("InternalFailure", 500, true),
			e("ServiceUnavailable", 503, true),
		})
}

func TestAnAnswerFromAnotherKeyIsRefused(t *testing.T) {
	kmstest.ClearEnv(t)
	for _, used := range []string{strings.Replace(arn, "key/1", "key/2", 1), ""} {
		body, _ := json.Marshal(map[string]any{"KeyId": used, "Plaintext": make([]byte, 32), "CiphertextBlob": []byte("x")})
		kmstest.Answers(t, kmstest.Fixture{Key: arn, At: func(t *testing.T, url, ca string) kms.Provider { return newAt(t, url, ca) }}, "AAAA",
			[]kmstest.Answer{{Name: "used " + used, Status: 200, Body: string(body)}})
	}
}

func TestKeyStates(t *testing.T) {
	a, sound, _ := fake(t)
	key, k := a.AddKey()
	a.Allow("custodian", key, "kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey")
	p := as(t, a, "custodian")
	dk, err := p.Create(t.Context(), key, "x")
	if err != nil {
		t.Fatal(err)
	}
	if got := append(p.Warnings(t.Context(), key), p.Warnings(t.Context(), sound)...); len(got) != 0 { // sound may not be read
		t.Errorf("warnings about a sound key, or one that may not be read: %q", got)
	}
	was := *k
	for _, c := range []struct {
		change func()
		opens  bool
		want   string
	}{
		{func() { k.State = "Disabled" }, false, "Disabled"},
		{func() { k.State, k.DeletionDate = "PendingDeletion", 1478300000 }, false, "scheduled for deletion at 2016-11-04T22:53:20Z"},
		{func() { k.State = "PendingImport" }, false, "PendingImport"},
		{func() { k.Usage, k.Spec = "SIGN_VERIFY", "RSA_2048" }, false, "SIGN_VERIFY"},
		{func() { k.Origin = "EXTERNAL" }, true, "imported"},
		{func() { k.ValidTo = 1478300000 }, true, "expires at 2016-11-04"},
	} {
		c.change()
		if got := p.Warnings(t.Context(), key); len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("warnings %q, want one about %q", got, c.want)
		}
		_, _, err := p.Open(t.Context(), key, dk.Sealed, "x")
		if (err == nil) != c.opens || errors.Is(err, kms.ErrUnavailable) {
			t.Errorf("%s: err = %v; want it to open: %v, and a refusal otherwise", c.want, err, c.opens)
		}
		*k = was
	}
}

// Two providers in one process, made from two environments, stay two: with keys of
// their own, and with the credential agents of two containers.
func TestSettingsAreReadOnce(t *testing.T) {
	for name, set := range map[string]func(*cloudfake.AWS) kmstest.Secrets{
		"access keys": func(a *cloudfake.AWS) kmstest.Secrets {
			id, secret := a.User("custodian")
			t.Setenv("AWS_ACCESS_KEY_ID", id)
			return kmstest.Secrets{"AWS_SECRET_ACCESS_KEY": secret}
		},
		"container credentials": func(a *cloudfake.AWS) kmstest.Secrets {
			t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", a.URL+"/credentials")
			t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", cloudfake.AWSContainerToken)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			type side struct {
				a   *cloudfake.AWS
				p   *Provider
				key string
			}
			var sides []side
			for range 2 {
				a, key, _ := fake(t)
				t.Setenv("AWS_ENDPOINT_URL_KMS", a.URL)
				t.Setenv("AWS_CA_BUNDLE", a.CAFile)
				p, err := New(set(a))
				if err != nil {
					t.Fatal(err)
				}
				sides = append(sides, side{a, p, key})
			}
			kmstest.ClearEnv(t)
			t.Setenv("HOME", t.TempDir())
			for i, s := range sides {
				other := sides[1-i].a
				other.Requests()
				if _, err := s.p.Create(t.Context(), s.key, "x"); err != nil {
					t.Fatal(err)
				}
				if got := other.Requests(); len(got) != 0 {
					t.Errorf("the other KMS was asked %q", got)
				}
			}
		})
	}
}

// The endpoint AWS has for the region is the same place written down or not.
func TestWhereIsOnePlaceHoweverItIsWritten(t *testing.T) {
	kmstest.ClearEnv(t)
	where := func(endpoint string) string {
		t.Helper()
		t.Setenv("AWS_ENDPOINT_URL_KMS", endpoint)
		p, err := New(kmstest.Secrets(nil))
		if err != nil {
			t.Fatal(err)
		}
		w, err := p.Where(arn)
		if err != nil {
			t.Fatal(err)
		}
		return w.Address
	}
	const want = "aws, region eu-west-1, account 111122223333, at https://kms.eu-west-1.amazonaws.com"
	for _, same := range []string{"", "https://kms.eu-west-1.amazonaws.com", "https://KMS.eu-west-1.amazonaws.com:443/"} {
		if got := where(same); got != want {
			t.Errorf("%q: %s", same, got)
		}
	}
	if where("https://kms-fips.eu-west-1.amazonaws.com") == want {
		t.Error("another endpoint is the same place")
	}
}

// Each partition has a domain of its own:
// https://github.com/boto/botocore/blob/develop/botocore/data/partitions.json
func TestPartitions(t *testing.T) {
	kmstest.ClearEnv(t)
	p, err := New(kmstest.Secrets(nil))
	if err != nil {
		t.Fatal(err)
	}
	for key, host := range map[string]string{
		"arn:aws:kms:eu-west-1:111122223333:key/a":            "https://kms.eu-west-1.amazonaws.com",
		"arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/a": "https://kms.us-gov-west-1.amazonaws.com",
		"arn:aws-cn:kms:cn-north-1:111122223333:key/a":        "https://kms.cn-north-1.amazonaws.com.cn",
		"arn:aws-eusc:kms:eusc-de-east-1:111122223333:key/a":  "https://kms.eusc-de-east-1.amazonaws.eu",
	} {
		if w, err := p.Where(key); err != nil || !strings.HasSuffix(w.Address, ", at "+host) {
			t.Errorf("%s: %+v, %v", key, w, err)
		}
	}
}

// The credential agent of a container is on this machine, at an address its platform has.
func TestTheCredentialAgentIsOnThisMachine(t *testing.T) {
	kmstest.ClearEnv(t)
	try := func(name, value string) error {
		kmstest.ClearEnv(t)
		t.Setenv(name, value)
		_, err := New(kmstest.Secrets(nil))
		return err
	}
	const full, relative = "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"
	for _, good := range []string{"http://169.254.170.2/v2/x", "http://169.254.170.23/v1/credentials", "http://[fd00:ec2::23]/v1/credentials", "http://localhost:8080/x", "http://127.0.0.1/x"} {
		if err := try(full, good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"https://agent.example/x", "http://agent.example/x", "http://169.254.169.254/x", "http://10.0.0.1/x", "http://169.254.170.2@agent.example/x", "http://169.254.170.2.agent.example/", "file:///etc/x", "http://somebody@127.0.0.1/x"} {
		if err := try(full, bad); err == nil {
			t.Errorf("%s is taken for this machine", bad)
		}
	}
	for _, bad := range []string{"@agent.example/x", ".agent.example/x", ":80@agent.example/"} {
		if err := try(relative, bad); err == nil {
			t.Errorf("%s is taken for a path", bad)
		}
	}
}
