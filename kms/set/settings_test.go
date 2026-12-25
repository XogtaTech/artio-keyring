package set

import (
	"testing"

	"github.com/xogtatech/artio-keyring/kms/kmstest"
)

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
	if s := (settings{"IDENTITY_ENDPOINT": "its own"}); s.Get("IDENTITY_ENDPOINT") != "its own" {
		t.Error("the environment goes before the settings")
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
