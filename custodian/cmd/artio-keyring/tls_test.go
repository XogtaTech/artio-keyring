package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// issue makes a certificate signed by parent (itself when nil) and writes it
// and its key as name.crt and name.key.
func issue(t *testing.T, dir, name string, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if parent == nil {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
		parent, signer = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for file, block := range map[string]*pem.Block{name + ".crt": {Type: "CERTIFICATE", Bytes: der}, name + ".key": {Type: "EC PRIVATE KEY", Bytes: kb}} {
		if err := os.WriteFile(filepath.Join(dir, file), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return crt, key
}

// A vault that requires client certificates, as the estate installs it.
func TestReachesAVaultThatRequiresAClientCertificate(t *testing.T) {
	dir := t.TempDir()
	ca, caKey := issue(t, dir, "ca", nil, nil)
	issue(t, dir, "vault", ca, caKey)
	issue(t, dir, "operator", ca, caKey)
	issue(t, dir, "rogue", nil, nil)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"state":"live"}`))
	}))
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "vault.crt"), filepath.Join(dir, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	srv.StartTLS()
	defer srv.Close()

	file := func(n string) string { return filepath.Join(dir, n) }
	for _, tc := range []struct {
		name string
		env  map[string]string
		ok   bool
	}{
		{"its CA and a certificate it signed", map[string]string{CAEnv: file("ca.crt"), ClientCertEnv: file("operator.crt"), ClientKeyEnv: file("operator.key")}, true},
		{"no certificate", map[string]string{CAEnv: file("ca.crt")}, false},
		{"a certificate another CA signed", map[string]string{CAEnv: file("ca.crt"), ClientCertEnv: file("rogue.crt"), ClientKeyEnv: file("rogue.key")}, false},
		{"another CA for the vault", map[string]string{CAEnv: file("rogue.crt"), ClientCertEnv: file("operator.crt"), ClientKeyEnv: file("operator.key")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf, err := vaultTLS(srv.URL, func(k string) string { return tc.env[k] })
			if err != nil {
				t.Fatal(err)
			}
			c := &client{endpoint: srv.URL, token: "t", cap: "c", http: &http.Client{Transport: &http.Transport{TLSClientConfig: conf}}}
			_, code, err := c.do(http.MethodGet, "/v1/subject", nil, true)
			if ok := err == nil && code == http.StatusOK; ok != tc.ok {
				t.Fatalf("reached the vault: %v (status %d, %v), want %v", ok, code, err, tc.ok)
			}
		})
	}
}

func TestVaultTLSRefusesHalfAConfiguration(t *testing.T) {
	for _, tc := range []struct{ endpoint, name, want string }{
		{"https://vault", ClientCertEnv, "go together"},
		{"https://vault", ClientKeyEnv, "go together"},
		{"http://127.0.0.1", CAEnv, "plain http"},
		{"https://vault", CAEnv, "no such file"},
	} {
		_, err := vaultTLS(tc.endpoint, func(k string) string {
			if k == tc.name {
				return "/nonexistent"
			}
			return ""
		})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s with only %s: %v, want %q", tc.endpoint, tc.name, err, tc.want)
		}
	}
	if conf, err := vaultTLS("https://vault", func(string) string { return "" }); conf != nil || err != nil {
		t.Errorf("nothing set: %v, %v, want the defaults", conf, err)
	}
}
