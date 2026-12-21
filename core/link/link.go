// Package link holds the rule for Artio Keyring's own links: the custodian
// CLI's (and every client's) link to artio-keyringd carries subject keys'
// authority and the values they open, so it is https with the chain and the
// host name verified. Plain http is refused, except to a loopback address
// (127.0.0.0/8, ::1 or localhost) for development, and then only under
// -allow-loopback-http or ARTIO_ALLOW_LOOPBACK_HTTP=1, with a warning.
//
// The client module carries its own copy (client/link.go), because it has no
// dependencies; keep the two identical in behaviour. Artio Custody applies the
// same rule (core/tlsconf.CheckLink).
package link

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// AllowLoopbackHTTPEnv is the environment form of -allow-loopback-http.
const AllowLoopbackHTTPEnv = "ARTIO_ALLOW_LOOPBACK_HTTP"

// AllowLoopbackHTTPFlag is the flag name.
const AllowLoopbackHTTPFlag = "allow-loopback-http"

// ErrPlaintext is wrapped by every refusal of an http link.
var ErrPlaintext = errors.New("plaintext link refused")

// LoopbackHTTPAllowed is the flag, or else the environment variable; a value
// of the variable that is not a boolean is refused rather than read as no.
func LoopbackHTTPAllowed(flag bool) (bool, error) {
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
func Check(what, raw string, allowLoopbackHTTP bool) (plaintext bool, err error) {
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
	if !IsLoopbackHost(u.Hostname()) {
		return false, fmt.Errorf("%w: %s is http to %s; use https (plain http is accepted only to a "+
			"loopback address, for development, with -%s)", ErrPlaintext, what, u.Hostname(), AllowLoopbackHTTPFlag)
	}
	if !allowLoopbackHTTP {
		return false, fmt.Errorf("%w: %s is http to the loopback address %s; use https, or set -%s "+
			"(or %s=1) for development", ErrPlaintext, what, u.Hostname(), AllowLoopbackHTTPFlag, AllowLoopbackHTTPEnv)
	}
	return true, nil
}

// Warning is the warning for an accepted plaintext loopback link.
func Warning(what string) string {
	return "PLAINTEXT LINK: " + what + " is plain http to a loopback address, accepted under -" +
		AllowLoopbackHTTPFlag + "; development only, never in production"
}

// IsLoopbackHost is true for localhost and a loopback IP literal. Other names
// are not resolved: what a name resolves to can change after the check.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
