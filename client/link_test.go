package client

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// The package's tests talk to httptest servers, which are plain http on
// loopback: the development case the opt-in exists for. TestEndpointLinkPolicy
// clears it to check the rule itself.
func TestMain(m *testing.M) {
	_ = os.Setenv(AllowLoopbackHTTPEnv, "1")
	os.Exit(m.Run())
}

func TestEndpointLinkPolicy(t *testing.T) {
	t.Setenv(AllowLoopbackHTTPEnv, "")
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	for _, allow := range []bool{false, true} {
		if _, err := New(Options{Endpoint: "http://keyring.internal:18090", AllowLoopbackHTTP: allow}); !errors.Is(err, ErrPlaintextEndpoint) {
			t.Fatalf("remote http, allow=%v: %v", allow, err)
		}
	}
	if _, err := New(Options{Endpoint: srv.URL}); !errors.Is(err, ErrPlaintextEndpoint) {
		t.Fatalf("loopback http without the opt-in: %v", err)
	}
	if _, err := New(Options{Endpoint: srv.URL, AllowLoopbackHTTP: true}); err != nil {
		t.Fatalf("loopback http with the opt-in: %v", err)
	}
	t.Setenv(AllowLoopbackHTTPEnv, "1")
	if _, err := New(Options{Endpoint: srv.URL}); err != nil {
		t.Fatalf("loopback http with the environment opt-in: %v", err)
	}
	t.Setenv(AllowLoopbackHTTPEnv, "perhaps")
	if _, err := New(Options{Endpoint: srv.URL}); err == nil {
		t.Fatal("a non-boolean opt-in was accepted")
	}
	t.Setenv(AllowLoopbackHTTPEnv, "")
	if _, err := New(Options{Endpoint: "https://keyring.internal:18090"}); err != nil {
		t.Fatalf("https: %v", err)
	}
}

// A caller-supplied client cannot switch verification off: New refuses it,
// whatever the endpoint.
func TestSkipVerifyHTTPClientRefused(t *testing.T) {
	insecure := &http.Transport{
		// nosemgrep: go.lang.security.audit.crypto.missing-ssl-minversion.missing-ssl-minversion,problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- _test.go only: proves skip-verify is refused
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- test proves it is refused
	}
	for _, ep := range []string{"https://keyring.internal:18090", "http://127.0.0.1:18090"} {
		_, err := New(Options{Endpoint: ep, AllowLoopbackHTTP: true, HTTPClient: &http.Client{Transport: insecure}})
		if !errors.Is(err, ErrSkipVerify) {
			t.Fatalf("%s: skip-verify client accepted: %v", ep, err)
		}
	}
	verifying := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	if _, err := New(Options{Endpoint: "https://keyring.internal:18090", HTTPClient: &http.Client{Transport: verifying}}); err != nil {
		t.Fatalf("verifying client refused: %v", err)
	}
	if _, err := New(Options{Endpoint: "https://user:pw@keyring.internal:18090"}); err == nil {
		t.Fatal("credentials in the endpoint URL accepted")
	}
}
