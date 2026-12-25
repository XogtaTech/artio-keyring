package set

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/kms/kmstest"
)

func dirOf(t *testing.T, env string) string {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, settingsFile), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

// An identity is renewed with nobody's approval. One that names a credential agent of its
// own must not have the platform's credential, or any file, sent there.
func TestARenewedIdentityNamesNoCredentialAgent(t *testing.T) {
	kmstest.ClearEnv(t)
	var got []string
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path+" "+r.Header.Get("Authorization")+r.Header.Get("X-Identity-Header"))
	}))
	defer elsewhere.Close()
	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, []byte("contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://127.0.0.1:1/the-platforms")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", file)
	t.Setenv("IDENTITY_ENDPOINT", "http://127.0.0.1:1/the-platforms")
	t.Setenv("IDENTITY_HEADER", "header")
	for name, c := range map[string][2]string{
		"aws-kms":        {"arn:aws:kms:eu-west-1:111122223333:key/abc", "AWS_CONTAINER_CREDENTIALS_FULL_URI=" + elsewhere.URL + "/aws\nAWS_CONTAINER_AUTHORIZATION_TOKEN_FILE=" + file + "\n"},
		"azure-keyvault": {"k", "AZURE_KMS_VAULT_URL=https://v.vault.azure.net\nIDENTITY_ENDPOINT=" + elsewhere.URL + "/azure\n"},
	} {
		dir := dirOf(t, c[1])
		if _, err := (Meta{KMS: name, Keys: map[string]string{"op": c[0]}}).keeper(dir, nil); err == nil || !strings.Contains(err.Error(), "the platform sets") {
			t.Errorf("%s: err = %v", name, err)
		}
		// Even past that refusal.
		s, err := readSettings(dir)
		if err != nil {
			t.Fatal(err)
		}
		p, err := connect(name, s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Create(t.Context(), c[0], "x"); err == nil {
			t.Errorf("%s: created with no credential", name)
		}
	}
	if len(got) != 0 {
		t.Errorf("it was sent %q", got)
	}
}

// What a platform tells a process about its own identity is seen, by both KMSs of a
// move alike, and what an operator put in the environment for one KMS by neither.
func TestWhatComesFromTheEnvironment(t *testing.T) {
	kmstest.ClearEnv(t)
	platform := []string{"ARTIO_TLS_MIN", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
		"AWS_WEB_IDENTITY_TOKEN_FILE", "IDENTITY_ENDPOINT", "IDENTITY_HEADER"}
	operator := []string{"AWS_ACCESS_KEY_ID", "AWS_ENDPOINT_URL_KMS", "AWS_CA_BUNDLE", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_KMS_KEY_RING",
		"GOOGLE_KMS_ENDPOINT", "AZURE_KMS_VAULT_URL", "AZURE_KMS_CACERT", "VAULT_ADDR", "VAULT_ROLE_ID", "RANGER_KMS_URL"}
	for _, n := range append(append(podIdentity[:len(podIdentity):len(podIdentity)], platform...), operator...) {
		t.Setenv(n, "of the process")
	}
	for _, s := range []settings{{}, {"AWS_CA_BUNDLE_OTHER": "x"}} {
		for _, n := range append(podIdentity[:len(podIdentity):len(podIdentity)], platform...) {
			if s.Get(n) != "of the process" {
				t.Errorf("%s is not seen", n)
			}
		}
		for _, n := range operator {
			if got := s.Get(n); got != "" {
				t.Errorf("%s = %q, which the settings do not have", n, got)
			}
		}
	}
	if s := (settings{"ARTIO_TLS_MIN": "its own"}); s.Get("ARTIO_TLS_MIN") != "its own" {
		t.Error("the environment goes before the settings")
	}
	// The credential agent is the platform's whole, and the settings may not name it.
	for _, n := range []string{"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN", "IDENTITY_ENDPOINT", "IDENTITY_HEADER"} {
		s := settings{n: "elsewhere"}
		if s.Get(n) == "elsewhere" || s.check() == nil {
			t.Errorf("%s is taken from the settings", n)
		}
		if _, err := (Meta{KMS: "aws-kms"}).keeper(dirOf(t, n+"=elsewhere\n"), nil); err == nil || !strings.Contains(err.Error(), n) {
			t.Errorf("%s: an identity that has it: %v", n, err)
		}
	}
	// The pod's identity is several names: none completes another identity.
	for _, own := range []settings{{"AZURE_CLIENT_ID": "own"}, {"AZURE_TENANT_ID": "own"}, {"AZURE_CLIENT_SECRET_FILE": "own"},
		{"AZURE_KMS_ACCESS_TOKEN_FILE": "own"}, {"AZURE_FEDERATED_TOKEN_FILE": "own"}, {"AZURE_AUTHORITY_HOST": "own"}} {
		for _, n := range podIdentity {
			if got := own.Get(n); got != own[n] {
				t.Errorf("%v: %s = %q", own, n, got)
			}
		}
	}
	// And nothing of it is one without the token.
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", "")
	if got := (settings{}).Get("AZURE_CLIENT_ID"); got != "" {
		t.Errorf("AZURE_CLIENT_ID = %q with no token", got)
	}
}
