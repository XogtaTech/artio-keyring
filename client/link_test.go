package client

import (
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
