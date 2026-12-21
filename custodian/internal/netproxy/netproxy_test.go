package netproxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/custodian/internal/netproxy/proxytest"
)

func resetAnnounce() {
	announceMu.Lock()
	announceDone = false
	announceMu.Unlock()
}

// clearEnv unsets every variable this package reads, for the test.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
		"NO_PROXY", "no_proxy", "KUBERNETES_SERVICE_HOST"} {
		t.Setenv(k, "")
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestProxyForHonoursEnvAndNoProxy(t *testing.T) {
	clearEnv(t)
	t.Setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
	t.Setenv("NO_PROXY", "internal.example, .svc ,10.0.0.0/8,192.0.2.7,api.example:8443")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		dest    string
		proxied bool
	}{
		{"https://vault.example.net:8200", true},
		{"https://internal.example/v1", false},      // exact name
		{"https://a.internal.example/v1", false},    // subdomain
		{"https://notinternal.example/v1", true},    // suffix but not a subdomain
		{"https://vault.ns.svc:8200", false},        // leading-dot entry
		{"https://10.1.2.3:8200", false},            // CIDR
		{"https://192.0.2.7:8200", false},           // IP
		{"https://192.0.2.8:8200", true},            // other IP
		{"https://api.example:8443/x", false},       // name with the listed port
		{"https://api.example/x", true},             // same name, other port
		{"http://vault.example.net:8200/v1", false}, // no HTTP_PROXY set
	}
	for _, tc := range cases {
		got := c.ProxyFor(mustURL(t, tc.dest))
		if (got != nil) != tc.proxied {
			t.Errorf("%s: proxied = %v, want %v", tc.dest, got != nil, tc.proxied)
		}
	}
}

func TestNoProxyStar(t *testing.T) {
	clearEnv(t)
	t.Setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
	t.Setenv("no_proxy", "*")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if p := c.ProxyFor(mustURL(t, "https://vault.example.net")); p != nil {
		t.Fatalf("NO_PROXY=* still proxied: %v", p)
	}
}

func TestAlwaysDirect(t *testing.T) {
	clearEnv(t)
	t.Setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
	t.Setenv("HTTP_PROXY", "http://proxy.corp.example:3128")
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{
		"https://127.0.0.1:8200", "https://127.9.9.9:8200", "https://[::1]:8200", "https://localhost:8200",
		"https://LOCALHOST.:8200", "https://vault.localhost:8200",
		"http://169.254.169.254/latest/meta-data/", "http://[fe80::1]/", "http://[fd00:ec2::254]/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"https://10.96.0.1:443/api", "https://kubernetes.default.svc/api",
		"https://kubernetes.default.svc.cluster.local/api", "https://kubernetes.default/api",
	} {
		if p := c.ProxyFor(mustURL(t, d)); p != nil {
			t.Errorf("%s went to proxy %v; it must always be direct", d, p)
		}
	}
	if !AlwaysDirect("169.254.169.254") || AlwaysDirect("vault.example.net") {
		t.Fatal("AlwaysDirect disagrees with ProxyFor")
	}
}

func TestMalformedProxyRefused(t *testing.T) {
	for _, tc := range []struct{ name, val string }{
		{"HTTPS_PROXY", "http://user:s3cret@proxy:notaport"},
		{"HTTPS_PROXY", "ftp://proxy:21"},
		{"HTTPS_PROXY", "http://proxy:3128/some/path"},
		{"HTTPS_PROXY", "http://:3128"},
		{"https_proxy", "http://proxy:99999"},
		{"HTTP_PROXY", "http://proxy:3128?x=1"},
		{"HTTPS_PROXY", "http://[::1"},
	} {
		t.Run(tc.name+"="+tc.val, func(t *testing.T) {
			clearEnv(t)
			t.Setenv(tc.name, tc.val)
			_, err := Load()
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("error does not name %s: %v", tc.name, err)
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Fatalf("error echoes the password: %v", err)
			}
			if _, err := Func(); err == nil {
				t.Fatal("Func accepted it")
			}
			if _, err := Startup(slog.New(slog.DiscardHandler)); err == nil {
				t.Fatal("Startup accepted it")
			}
		})
	}
}

func TestBareHostPortAccepted(t *testing.T) {
	clearEnv(t)
	t.Setenv("HTTPS_PROXY", "proxy.corp.example:3128")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Redacted(); got != "http://proxy.corp.example:3128" {
		t.Fatalf("Redacted = %q", got)
	}
}

func TestStartupWarnsOnceRedacted(t *testing.T) {
	clearEnv(t)
	resetAnnounce()
	t.Cleanup(resetAnnounce)
	t.Setenv("HTTPS_PROXY", "http://alice:s3cret@proxy.corp.example:3128")
	t.Setenv("NO_PROXY", ".svc")
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	rec, err := Startup(log)
	if err != nil {
		t.Fatal(err)
	}
	if rec != "http://REDACTED@proxy.corp.example:3128" {
		t.Fatalf("recorded proxy = %q", rec)
	}
	if _, err := Startup(log); err != nil {
		t.Fatal(err)
	}
	if _, err := Func(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if n := strings.Count(out, "goes through a proxy"); n != 1 {
		t.Fatalf("warning logged %d times, want once:\n%s", n, out)
	}
	for _, want := range []string{"level=WARN", "REDACTED@proxy.corp.example:3128", "no_proxy=.svc", "chosen by the proxy"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "s3cret") || strings.Contains(out, "alice") {
		t.Fatalf("log carries proxy credentials:\n%s", out)
	}
}

func TestStartupRecordsNoProxy(t *testing.T) {
	clearEnv(t)
	resetAnnounce()
	t.Cleanup(resetAnnounce)
	var buf bytes.Buffer
	rec, err := Startup(slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil || rec != "" {
		t.Fatalf("Startup = %q, %v", rec, err)
	}
	if !strings.Contains(buf.String(), "proxy=<nil>") {
		t.Fatalf("no proxy=null record:\n%s", buf.String())
	}
}

// newDest is a TLS server and a client config that trusts only it.
func newDest(t *testing.T) (*httptest.Server, *tls.Config) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

func TestTransportTunnelsAndVerifiesDestination(t *testing.T) {
	clearEnv(t)
	srv, tlsCfg := newDest(t)
	px := proxytest.New(t, srv.Listener.Addr().String())
	t.Setenv("HTTPS_PROXY", px.URL())
	tr, err := Transport()
	if err != nil {
		t.Fatal(err)
	}
	tr.TLSClientConfig = tlsCfg
	cl := &http.Client{Transport: tr}
	_, port, _ := strings.Cut(srv.Listener.Addr().String(), ":")

	// example.com is in the test server's certificate: tunnelled and verified.
	resp, err := cl.Get("https://example.com:" + port + "/")
	if err != nil {
		t.Fatalf("through the proxy: %v", err)
	}
	_ = resp.Body.Close()
	if got := px.Targets(); len(got) != 1 || got[0] != "example.com:"+port {
		t.Fatalf("proxy saw %v, want one CONNECT to example.com:%s", got, port)
	}

	// A name the certificate does not carry is refused even though the proxy
	// tunnelled it: TLS is verified against the destination, not the proxy.
	_, err = cl.Get("https://wrong.example.net:" + port + "/")
	if err == nil {
		t.Fatal("a destination whose certificate does not match was accepted through the proxy")
	}
	var hn x509.HostnameError
	if !errors.As(err, &hn) {
		t.Fatalf("refused for the wrong reason: %v", err)
	}
	if got := px.Targets(); len(got) != 2 {
		t.Fatalf("proxy saw %v, want the second tunnel too", got)
	}

	// Loopback is direct: the proxy sees nothing more.
	resp, err = cl.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := px.Targets(); len(got) != 2 {
		t.Fatalf("loopback went through the proxy: %v", got)
	}
}
