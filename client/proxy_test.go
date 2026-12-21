package client

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/client/internal/netproxy/proxytest"
)

// The client's own transport follows the estate's proxy rule
// (internal/netproxy, tested against the shared vectors there).

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
		"NO_PROXY", "no_proxy", "KUBERNETES_SERVICE_HOST"} {
		t.Setenv(k, "")
	}
}

func TestNewRefusesAMalformedProxyNamingTheVariable(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "http://user:s3cret@proxy.example:notaport")
	_, err := New(Options{Endpoint: "https://keyring.example:8443"})
	if err == nil || !strings.Contains(err.Error(), "HTTPS_PROXY") || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("want a refusal naming HTTPS_PROXY without the value, got %v", err)
	}
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	t.Setenv("NO_PROXY", "keyring.example:notaport")
	if _, err := New(Options{Endpoint: "https://keyring.example:8443"}); err == nil ||
		!strings.Contains(err.Error(), "NO_PROXY") {
		t.Fatalf("want a refusal naming NO_PROXY, got %v", err)
	}
}

func TestTheVaultLinkGoesThroughTheProxyAndLoopbackDoesNot(t *testing.T) {
	clearProxyEnv(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(srv.Close)
	px := proxytest.New(t, srv.Listener.Addr().String())
	t.Setenv("HTTPS_PROXY", px.URL())
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	c, err := New(Options{Endpoint: "https://example.com:" + port, Attempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	// The test server's certificate is not in the system roots, so the call
	// fails inside the tunnel; what matters is that it went through it.
	_, _ = c.Encrypt(context.Background(), []string{"s"}, []string{"v"}, "")
	if got := px.Targets(); len(got) != 1 || got[0] != "example.com:"+port {
		t.Fatalf("proxy saw %v, want one CONNECT to example.com:%s", got, port)
	}

	// The same server by its loopback address is always direct.
	c, err = New(Options{Endpoint: srv.URL, Attempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Encrypt(context.Background(), []string{"s"}, []string{"v"}, "")
	if got := px.Targets(); len(got) != 1 {
		t.Fatalf("a loopback endpoint went through the proxy: %v", got)
	}
}
