// Package link is the HTTPS a provider speaks to its KMS.
package link

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	secrets "github.com/xogtatech/artio-ingest/artio-secrets"
	"github.com/xogtatech/artio-keyring/kms"
)

// MaxAnswer bounds what is read from a KMS; a data key is a few hundred bytes.
const MaxAnswer = 1 << 20

// Client verifies the KMS against the system's roots or caFile, with TLS 1.3
// unless minTLS, the ARTIO_TLS_MIN setting, is 1.2 (a data key crosses this link, and 1.3 is where Go
// negotiates a hybrid post-quantum exchange), follows the estate's proxy rule,
// and refuses a redirect to another origin. The caller's context is its
// timeout.
func Client(minTLS, caFile string) (*http.Client, error) {
	tr, err := secrets.ProxyTransport()
	if err != nil {
		return nil, err
	}
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	if strings.TrimSpace(minTLS) == "1.2" {
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) // #nosec G304 G703 -- the CA file the operator names for the KMS
		if err != nil {
			return nil, fmt.Errorf("reading the CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no usable certificate", caFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if err := secrets.SameOrigin(req, via); err != nil {
			return refusal{err}
		}
		return nil
	}}, nil
}

// refusal is a transport error of our own making, the same on every try.
type refusal struct{ error }

// Send makes one try and returns the whole answer, whatever its status. A
// transport error is marked unavailable, except a certificate that does not
// verify and a redirect elsewhere, which are refusals of ours.
func Send(c *http.Client, req *http.Request) ([]byte, *http.Response, error) {
	resp, err := c.Do(req) // #nosec G704 -- the URL is the operator's configured KMS or the platform's credential endpoint; no request data reaches it
	if err != nil {
		var cert *tls.CertificateVerificationError
		var ours refusal
		if errors.As(err, &cert) || errors.As(err, &ours) {
			return nil, nil, err
		}
		if strings.Contains(err.Error(), "tls: protocol version not supported") {
			return nil, nil, fmt.Errorf("the KMS offers no TLS 1.3: enable it there, or accept TLS 1.2 with ARTIO_TLS_MIN=1.2: %w", err)
		}
		return nil, nil, kms.Unavailable(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer+1))
	if err != nil {
		clear(body)
		return nil, resp, kms.Unavailable(err)
	}
	// A server whose handler ends because the caller has gone still sends an empty 200, and it can
	// arrive just as the time is up. That is no answer.
	if err := req.Context().Err(); err != nil && resp.StatusCode == http.StatusOK && len(body) == 0 {
		return nil, resp, kms.Unavailable(err)
	}
	if len(body) > MaxAnswer {
		clear(body)
		return nil, resp, fmt.Errorf("the answer is over %d bytes", MaxAnswer)
	}
	return body, resp, nil
}

// Origin is an address as one place is always written: https://host[:port], in lower
// case, without the port that https has anyway or a slash at the end. A path is
// refused.
func Origin(name, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", errors.New(name + " is not a URL")
	}
	if strings.Trim(u.Path, "/") != "" {
		return "", errors.New(name + " is an address alone, without a path")
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	if scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	}
	return scheme + "://" + host, nil
}

// Refused is the error for an answer with a status that is not success, with
// what the KMS said. said is the server's text, so anything secret that this
// client sent is taken out of it, in case the server sent it back.
func Refused(status int, said string, sent ...[]byte) error {
	for _, s := range sent {
		if len(s) == 0 {
			continue
		}
		for _, form := range []string{string(s), base64.RawStdEncoding.EncodeToString(s), base64.RawURLEncoding.EncodeToString(s), url.QueryEscape(string(s))} {
			said = strings.ReplaceAll(said, form, "[removed]")
		}
	}
	err := fmt.Errorf("status %d: %.300s", status, strings.Join(strings.Fields(said), " "))
	if status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500 {
		return kms.Unavailable(err)
	}
	return err
}

// Loopback is whether host is this machine by definition: localhost or a
// loopback address. No name is resolved.
func Loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// CheckDataKey refuses a data key that is not one.
func CheckDataKey(k []byte) error {
	if len(k) == kms.DataKeyBytes {
		return nil
	}
	n := len(k)
	clear(k)
	return fmt.Errorf("the KMS returned a data key of %d bytes, not %d", n, kms.DataKeyBytes)
}
