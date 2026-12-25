package awskms

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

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
			e("AccessDeniedException", 403, false),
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
