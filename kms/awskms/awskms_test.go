package awskms

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
)

const arn = "arn:aws:kms:eu-west-1:111122223333:key/11111111-2222-3333-4444-555555555555"

func newAt(t *testing.T, url, ca string) *Provider {
	t.Helper()
	if strings.Contains(url, "127.0.0.1") {
		t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1") // a KMS on this machine is for tests alone
	}
	t.Setenv("AWS_ENDPOINT_URL_KMS", url)
	t.Setenv("AWS_CA_BUNDLE", ca)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	p, err := New(kmstest.Secrets(map[string]string{"AWS_SECRET_ACCESS_KEY": "not-a-real-secret"}))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Against an emulator, which `make test-kms` starts. It checks the operations,
// the key and the encryption context, not signatures (TestSignV4KnownAnswer) or
// identities.
func TestLiveConformance(t *testing.T) {
	endpoint := os.Getenv("ARTIO_KEYRING_TEST_AWS_KMS_ENDPOINT")
	if endpoint == "" {
		t.Skip("ARTIO_KEYRING_TEST_AWS_KMS_ENDPOINT is not set; run `make test-kms`")
	}
	kmstest.ClearEnv(t)
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1")
	p := newAt(t, endpoint, "")
	create := func() string {
		var out struct{ KeyMetadata struct{ Arn string } }
		if _, err := p.call(context.Background(), "CreateKey", arn, map[string]any{}, &out); err != nil {
			t.Fatal(err)
		}
		return out.KeyMetadata.Arn
	}
	kmstest.Run(t, kmstest.Fixture{
		Provider: p, Key: create(), OtherKey: create(), ChecksAAD: true,
		At:      func(t *testing.T, url, ca string) kms.Provider { return newAt(t, url, ca) },
		Secrets: []string{"not-a-real-secret"},
	})
}

// AWS's published example (its Signature Version 4 test suite, get-vanilla).
func TestSignV4KnownAnswer(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	creds := credentials{id: "AKIDEXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"} // #nosec G101 -- AWS's documented example credential
	signV4(req, nil, creds, "us-east-1", "service", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	const want = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
		"SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestContainerCredentials(t *testing.T) {
	kmstest.ClearEnv(t)
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1")
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet { // the credential agent
			if r.Header.Get("Authorization") != "pod-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"AccessKeyId":"ROLEKEY","SecretAccessKey":"s","Token":"session"}`)
			return
		}
		auth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"ThrottlingException"}`)
	}))
	defer srv.Close()
	t.Setenv("AWS_ENDPOINT_URL_KMS", srv.URL)
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", srv.URL)
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "pod-token")
	p, err := New(kmstest.Secrets(nil))
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Create(context.Background(), arn, "x")
	if !strings.Contains(auth, "Credential=ROLEKEY/") || !strings.Contains(auth, "x-amz-security-token") {
		t.Errorf("signed with %s", auth)
	}
	if !errors.Is(err, kms.ErrUnavailable) {
		t.Errorf("err = %v: AWS throttles with a 400, which is not a refusal", err)
	}
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://credentials.example/")
	if _, err = New(kmstest.Secrets(nil)); err == nil || !strings.Contains(err.Error(), "not on this machine") {
		t.Errorf("err = %v, want a refusal of a credential agent elsewhere", err)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "half")
	if _, err := New(kmstest.Secrets(nil)); err == nil {
		t.Error("accepted a key id with no secret")
	}
}

func TestAnAliasIsRefused(t *testing.T) {
	kmstest.ClearEnv(t)
	p := newAt(t, "", "")
	for _, bad := range []string{strings.Replace(arn, "key/", "alias/", 1), strings.Replace(arn, "eu-west-1", "evil.example/", 1)} {
		if _, err := p.Create(context.Background(), bad, "x"); err == nil || !strings.Contains(err.Error(), "not a key ARN") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
}

// Two regions or accounts are two places, and only the ARN tells.
func TestWhereIsInTheKey(t *testing.T) {
	kmstest.ClearEnv(t)
	p, err := New(kmstest.Secrets(nil))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, arn := range []string{
		"arn:aws:kms:eu-west-1:111122223333:key/a", "arn:aws:kms:eu-west-2:111122223333:key/a",
		"arn:aws:kms:eu-west-1:444455556666:key/a", "arn:aws-us-gov:kms:eu-west-1:111122223333:key/a",
	} {
		w, err := p.Where(arn)
		if err != nil || seen[w.Address] {
			t.Errorf("%s: %+v, %v", arn, w, err)
		}
		seen[w.Address] = true
	}
	if _, err := p.Where("alias/a"); err == nil {
		t.Error("an alias is a place")
	}
}
