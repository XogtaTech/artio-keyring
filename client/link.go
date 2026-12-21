package client

// The rule for the link to artio-keyringd: https, with the chain and the host
// name verified; plain http only to a loopback address (127.0.0.0/8, ::1 or
// localhost), for development, under Options.AllowLoopbackHTTP or
// ARTIO_ALLOW_LOOPBACK_HTTP=1, and warned about. A copy of core/link, because
// this module has no dependencies; keep the two identical in behaviour.

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// AllowLoopbackHTTPEnv is the environment form of Options.AllowLoopbackHTTP.
const AllowLoopbackHTTPEnv = "ARTIO_ALLOW_LOOPBACK_HTTP"

// ErrPlaintextEndpoint is wrapped by every refusal of an http endpoint.
var ErrPlaintextEndpoint = errors.New("artio-keyring: plaintext endpoint refused")

// LoopbackHTTPAllowed is the flag, or else the environment variable; a value
// of the variable that is not a boolean is refused rather than read as no.
func loopbackHTTPAllowed(flag bool) (bool, error) {
	if flag {
		return true, nil
	}
	v := strings.TrimSpace(os.Getenv(AllowLoopbackHTTPEnv))
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean (use 1 or 0)", AllowLoopbackHTTPEnv, v)
	}
	return b, nil
}

// Check validates an endpoint URL; what names it in the error. It returns
// true for an accepted plaintext loopback endpoint, which the caller warns
// about with Warning.
func checkEndpoint(what, raw string, allowLoopbackHTTP bool) (plaintext bool, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false, fmt.Errorf("%s is not a URL: %w", what, err)
	}
	if u.Hostname() == "" {
		return false, fmt.Errorf("%s %q names no host", what, raw)
	}
	if u.User != nil {
		return false, fmt.Errorf("%s carries credentials in the URL; give them in their files", what)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return false, nil
	case "http":
	default:
		return false, fmt.Errorf("%s scheme %q is not https", what, u.Scheme)
	}
	if !isLoopbackHost(u.Hostname()) {
		return false, fmt.Errorf("%w: %s is http to %s; use https (plain http is accepted only to a "+
			"loopback address, for development, with Options.AllowLoopbackHTTP or %s=1)", ErrPlaintextEndpoint, what, u.Hostname(), AllowLoopbackHTTPEnv)
	}
	if !allowLoopbackHTTP {
		return false, fmt.Errorf("%w: %s is http to the loopback address %s; use https, or set "+
			"Options.AllowLoopbackHTTP (or %s=1) for development", ErrPlaintextEndpoint, what, u.Hostname(), AllowLoopbackHTTPEnv)
	}
	return true, nil
}

// Warning is the warning for an accepted plaintext loopback link.
func linkWarning(what string) string {
	return "PLAINTEXT LINK: " + what + " is plain http to a loopback address, accepted under " +
		AllowLoopbackHTTPEnv + "; development only, never in production"
}

// IsLoopbackHost is true for localhost and a loopback IP literal. Other names
// are not resolved: what a name resolves to can change after the check.
func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ErrSkipVerify is a caller-supplied HTTP client that does not verify the
// vault's certificate.
var ErrSkipVerify = errors.New("artio-keyring: an HTTP client that skips certificate verification is refused")

// checkHTTPClient refuses an Options.HTTPClient whose transport is an
// *http.Transport with InsecureSkipVerify set: the link carries values and
// the authority to open them, so the chain and host name are always verified.
// A transport of another type cannot be inspected and is the caller's
// responsibility.
func checkHTTPClient(hc *http.Client) error {
	if hc == nil {
		return nil
	}
	if tr, ok := hc.Transport.(*http.Transport); ok && tr != nil &&
		tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		return fmt.Errorf("%w: the chain and host name of the artio-keyring endpoint are always verified", ErrSkipVerify)
	}
	return nil
}
