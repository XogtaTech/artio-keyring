package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
)

// How the vault is verified, and what this tool shows it. The names are the
// ones artio-extract reads for the same vault.
const (
	CAEnv         = "ARTIO_KEYRING_CA"
	ClientCertEnv = "ARTIO_KEYRING_CLIENT_CERT"
	ClientKeyEnv  = "ARTIO_KEYRING_CLIENT_KEY" // #nosec G101 -- the name of the variable that names the key's file, not a key
)

// vaultTLS is the TLS configuration for endpoint. With no variable set it is
// the system's roots and no client certificate; a vault started with
// -client-ca, as the estate installer starts it, answers only a caller that
// presents a certificate its CA signed.
func vaultTLS(endpoint string, getenv func(string) string) (*tls.Config, error) {
	ca := strings.TrimSpace(getenv(CAEnv))
	cert := strings.TrimSpace(getenv(ClientCertEnv))
	key := strings.TrimSpace(getenv(ClientKeyEnv))
	if ca == "" && cert == "" && key == "" {
		return nil, nil
	}
	if !strings.HasPrefix(strings.ToLower(endpoint), "https://") {
		return nil, fmt.Errorf("%s is plain http, but %s, %s or %s is set", EndpointEnv, CAEnv, ClientCertEnv, ClientKeyEnv)
	}
	// TLS 1.3, which the vault requires.
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if ca != "" {
		pem, err := os.ReadFile(ca) // #nosec G304 G703 -- the CA file the operator names in ARTIO_KEYRING_CA; only parsed as PEM roots
		if err != nil {
			return nil, fmt.Errorf("%s: %w", CAEnv, err)
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: %s contains no usable certificates", CAEnv, ca)
		}
	}
	if (cert == "") != (key == "") {
		return nil, fmt.Errorf("%s and %s go together", ClientCertEnv, ClientKeyEnv)
	}
	if cert != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}
