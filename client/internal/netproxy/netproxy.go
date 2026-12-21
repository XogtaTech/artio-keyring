// Package netproxy is the one proxy rule every outbound HTTP(S) client in
// Keyring uses (artio-custody core/netproxy's rule; client and custodian carry
// identical copies).
//
// The rule: HTTPS_PROXY, HTTP_PROXY and NO_PROXY (or their lower-case forms)
// are honoured for every link, Artio's own (artio-keyringd) and
// customer systems alike. TLS is end to end: an https destination is reached
// through an HTTP CONNECT tunnel and its certificate is verified against the
// destination's name with the client's own roots, never the proxy's.
//
// The rule is artio-ingest's docs/PROXY.md, and its test vectors,
// docs/proxy-conformance.json, are copied to testdata/ (ci/check.sh
// fails when the copy differs from artio-ingest's main). In short:
//
//   - https and wss destinations use HTTPS_PROXY, http and ws HTTP_PROXY;
//     HTTP_PROXY never carries an https destination. An empty upper-case
//     spelling falls back to the lower-case one; both set and different is
//     refused, because tools disagree on which wins.
//   - A proxy URL is http, https, socks5 or socks5h; a bare host:port is
//     http; a missing port is the scheme's default.
//   - NO_PROXY entries: * (everything), a name (itself and its subdomains),
//     .name or *.name (subdomains only, as Go reads it), an IP address, a
//     CIDR, and a name or address with :port, the port honoured. A name
//     never matches an IP-literal destination. A malformed entry is refused.
//   - Always direct, whatever the variables say, because they are host-local
//     by definition (a proxy cannot reach them, and a token must not be
//     handed to one on their behalf): loopback (localhost, *.localhost,
//     127.0.0.0/8, ::1), link-local addresses (169.254.0.0/16, fe80::/10,
//     where cloud instance metadata lives) with the metadata names
//     metadata.google.internal, fd00:ec2::254 and fd00:ec2::23, and the
//     in-cluster Kubernetes API (KUBERNETES_SERVICE_HOST, kubernetes.default,
//     kubernetes.default.svc and the names under it). An address counts
//     however it is written: inet_aton's forms (2852039166, 0xa9fea9fe,
//     0251.0376.0251.0376, 169.254.43518) and the NAT64 prefix 64:ff9b::/96.
//
// A variable that is not usable is refused, naming the variable and not
// echoing the value, rather than being ignored at request time. A proxy in
// use is announced once per process with its credentials redacted, and that
// redacted value is what callers record.
package netproxy

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
)

// The variables read, upper case first (the lower-case spelling when the
// upper-case one is unset or empty).
const (
	HTTPSProxyEnv = "HTTPS_PROXY"
	HTTPProxyEnv  = "HTTP_PROXY"
	NoProxyEnv    = "NO_PROXY"
)

// AlwaysDirectSummary names, for log lines and docs, what is never proxied.
const AlwaysDirectSummary = "loopback, link-local and cloud metadata (169.254.0.0/16, fe80::/10, " +
	"metadata.google.internal, fd00:ec2::254, fd00:ec2::23), the in-cluster Kubernetes API"

// Config is the proxy configuration read from the environment.
type Config struct {
	https, http *url.URL
	noProxyRaw  string
	noProxyAll  bool
	noProxy     []proxyMatcher
	k8sHost     string
}

// Proxied reports whether any proxy is configured.
func (c *Config) Proxied() bool { return c.https != nil || c.http != nil }

// NoProxy is the NO_PROXY value as given.
func (c *Config) NoProxy() string { return c.noProxyRaw }

// Redact renders a proxy URL with no credentials in it.
func Redact(u *url.URL) string {
	if u == nil {
		return ""
	}
	return proxyRedact(u)
}

// ProxyFunc is the http.Transport.Proxy for this configuration.
func (c *Config) ProxyFunc() func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		return c.ProxyFor(req.URL), nil
	}
}

// AlwaysDirect reports whether host is one this package never proxies.
func AlwaysDirect(host string) bool {
	return (&Config{k8sHost: proxyNormHost(strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")))}).
		alwaysDirect(proxyNormHost(host))
}

// Load reads the proxy variables. A variable that is set but not usable is an
// error that names it.
func Load() (*Config, error) {
	c := &Config{}
	var err error
	if c.https, err = proxyVar("HTTPS_PROXY"); err != nil {
		return nil, err
	}
	if c.http, err = proxyVar("HTTP_PROXY"); err != nil {
		return nil, err
	}
	name, raw, err := proxyGetenv("NO_PROXY")
	if err != nil {
		return nil, err
	}
	c.noProxyRaw = raw
	if err := c.parseNoProxy(name, raw); err != nil {
		return nil, err
	}
	c.k8sHost = proxyNormHost(strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")))
	return c, nil
}

// Redacted is the proxy as it may be logged and recorded: scheme, host and
// port, with any credentials replaced by "REDACTED". When both an HTTPS and
// an HTTP proxy are set and differ, both are given. Empty when no proxy is
// configured.
func (c *Config) Redacted() string {
	switch {
	case c.https == nil && c.http == nil:
		return ""
	case c.http == nil:
		return proxyRedact(c.https)
	case c.https == nil:
		return proxyRedact(c.http)
	}
	hs, h := proxyRedact(c.https), proxyRedact(c.http)
	if hs == h {
		return hs
	}
	return "https:" + hs + " http:" + h
}

// proxyRedact is a proxy as it is logged and recorded: scheme, host and port
// (the scheme's default written when the URL has none), any credentials
// replaced by REDACTED.
func proxyRedact(u *url.URL) string {
	s := u.Scheme + "://"
	if u.User != nil {
		s += "REDACTED@"
	}
	return s + proxyCanonicalHost(u)
}

// proxyCanonicalHost is host:port with the scheme's default port written.
func proxyCanonicalHost(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = proxyDefaultPorts[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// proxyDefaultPorts are the ports a destination or proxy URL without one
// means.
var proxyDefaultPorts = map[string]string{
	"http": "80", "ws": "80", "https": "443", "wss": "443", "socks5": "1080", "socks5h": "1080",
}

// proxySchemes are the proxy URL schemes this runtime reaches a proxy over:
// Go's transport speaks HTTP CONNECT in clear or over TLS, and SOCKS5.
var proxySchemes = []string{"http", "https", "socks5", "socks5h"}

// ProxyFor is the proxy a request to u goes through, or nil for direct.
func (c *Config) ProxyFor(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	var p *url.URL
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		p = c.https
	case "http", "ws":
		p = c.http
	}
	if p == nil {
		return nil
	}
	host := proxyNormHost(u.Hostname())
	if c.alwaysDirect(host) || c.bypassed(host, proxyPortOf(u)) {
		return nil
	}
	return p
}

var proxyMetadataIPs = []net.IP{net.ParseIP("fd00:ec2::254"), net.ParseIP("fd00:ec2::23")}

func (c *Config) alwaysDirect(host string) bool {
	switch host {
	case "localhost", "metadata.google.internal", "kubernetes.default", "kubernetes.default.svc":
		return true
	}
	if strings.HasSuffix(host, ".localhost") || strings.HasPrefix(host, "kubernetes.default.svc.") {
		return true
	}
	ip := proxyParseIP(host)
	if c.k8sHost != "" {
		if host == c.k8sHost {
			return true
		}
		if k := proxyParseIP(c.k8sHost); k != nil && ip != nil && k.Equal(ip) {
			return true
		}
	}
	if ip == nil {
		// 2852039166, 0xa9fea9fe, 0251.0376.0251.0376, 169.254.43518: not
		// an address to the URL parser, but one to a resolver that reads
		// the host as inet_aton does.
		ip = proxyInetAton(host)
	}
	if ip == nil {
		return false
	}
	if v4 := proxyNAT64(ip); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, m := range proxyMetadataIPs {
		if ip.Equal(m) {
			return true
		}
	}
	return false
}

// proxyNAT64Prefix is the NAT64 well-known prefix, 64:ff9b::/96.
var proxyNAT64Prefix = net.ParseIP("64:ff9b::")

// proxyNAT64 is the IPv4 address an address in 64:ff9b::/96 embeds, or nil.
func proxyNAT64(ip net.IP) net.IP {
	if ip.To4() != nil || len(ip) != net.IPv6len || !ip[:12].Equal(proxyNAT64Prefix[:12]) {
		return nil
	}
	return net.IPv4(ip[12], ip[13], ip[14], ip[15])
}

// proxyInetAton reads host as inet_aton does: one to four parts, each
// decimal, 0x hex or 0-led octal, the last filling the remaining bytes. It
// returns nil for anything else (a name).
func proxyInetAton(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		base, digits := 10, p
		switch {
		case len(p) > 2 && (p[:2] == "0x" || p[:2] == "0X"):
			base, digits = 16, p[2:]
		case len(p) > 1 && p[0] == '0':
			base, digits = 8, p[1:]
		}
		if digits == "" {
			return nil
		}
		v, err := strconv.ParseUint(digits, base, 32)
		if err != nil {
			return nil
		}
		vals[i] = v
	}
	var n uint64
	for i, v := range vals[:len(vals)-1] {
		if v > 0xff {
			return nil
		}
		n |= v << (8 * (3 - i))
	}
	last := vals[len(vals)-1]
	if last >= 1<<(8*(5-len(vals))) {
		return nil
	}
	n |= last
	// Through the dotted text: no narrowing conversion of n.
	return net.ParseIP(fmt.Sprintf("%d.%d.%d.%d", n>>24, n>>16&0xff, n>>8&0xff, n&0xff))
}

func (c *Config) bypassed(host, port string) bool {
	if c.noProxyAll {
		return true
	}
	ip := proxyParseIP(host)
	for _, m := range c.noProxy {
		if m.match(host, port, ip) {
			return true
		}
	}
	return false
}

// proxyMatcher is one NO_PROXY entry: a CIDR, or an IP address, matches
// addresses; a name matches itself and its subdomains, a leading "." (or
// "*.") only its subdomains, as golang.org/x/net/http/httpproxy reads it. A
// name never matches an address. An address or name with :port matches only
// that port.
type proxyMatcher struct {
	ipnet     *net.IPNet
	ip        net.IP
	suffix    string
	matchHost bool
	port      string
}

func (m proxyMatcher) match(host, port string, ip net.IP) bool {
	if m.port != "" && m.port != port {
		return false
	}
	switch {
	case m.ipnet != nil:
		return ip != nil && m.ipnet.Contains(ip)
	case m.ip != nil:
		return ip != nil && m.ip.Equal(ip)
	case ip != nil:
		return false
	}
	return strings.HasSuffix(host, m.suffix) || (m.matchHost && host == m.suffix[1:])
}

func (c *Config) parseNoProxy(name, raw string) error {
	if raw == "" {
		return nil
	}
	entries := strings.Split(raw, ",")
	for i, p := range entries {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if p == "*" {
			c.noProxyAll = true
			continue
		}
		m, reason := parseNoProxyEntry(p)
		if reason != "" {
			return fmt.Errorf("%s entry %d of %d is not usable (%s); an entry is *, a name, .name, *.name, "+
				"an IP address or a CIDR, a name or address optionally with :port; fix or remove it",
				name, i+1, len(entries), reason)
		}
		c.noProxy = append(c.noProxy, m)
	}
	return nil
}

func parseNoProxyEntry(p string) (proxyMatcher, string) {
	if strings.ContainsAny(p, " \t\r\n/@?#") && !proxyIsCIDR(p) {
		if strings.Contains(p, "/") {
			return proxyMatcher{}, "a / that is not a CIDR (an entry is not a URL or a path)"
		}
		return proxyMatcher{}, "white space or a character a host name does not have"
	}
	if strings.Contains(p, "/") {
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return proxyMatcher{}, "not a CIDR"
		}
		return proxyMatcher{ipnet: n}, ""
	}
	if ip := net.ParseIP(p); ip != nil {
		return proxyMatcher{ip: ip}, ""
	}
	host, port := p, ""
	if strings.HasPrefix(p, "[") {
		if h, pt, err := net.SplitHostPort(p); err == nil {
			host, port = h, pt
		} else if strings.HasSuffix(p, "]") {
			host = p[1 : len(p)-1]
		} else {
			return proxyMatcher{}, "an unclosed ["
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return proxyMatcher{}, "brackets around something that is not an IPv6 address"
		}
		if port != "" {
			var reason string
			if port, reason = proxyEntryPort(port); reason != "" {
				return proxyMatcher{}, reason
			}
		}
		return proxyMatcher{ip: ip, port: port}, ""
	}
	if i := strings.LastIndexByte(p, ':'); i >= 0 {
		var reason string
		host = p[:i]
		if port, reason = proxyEntryPort(p[i+1:]); reason != "" {
			return proxyMatcher{}, reason
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return proxyMatcher{ip: ip, port: port}, ""
	}
	host = strings.TrimSuffix(host, ".")
	m := proxyMatcher{port: port, matchHost: true}
	switch {
	case strings.HasPrefix(host, "*."):
		host, m.matchHost = host[2:], false
	case strings.HasPrefix(host, "."):
		host, m.matchHost = host[1:], false
	}
	if reason := proxyNameReason(host); reason != "" {
		return proxyMatcher{}, reason
	}
	m.suffix = "." + host
	return m, ""
}

func proxyIsCIDR(p string) bool {
	_, _, err := net.ParseCIDR(p)
	return err == nil
}

// proxyEntryPort validates a NO_PROXY port and returns it without leading
// zeros, as a destination's port is compared.
func proxyEntryPort(s string) (string, string) {
	if s == "" {
		return "", "an empty port"
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return "", "a port that is not a number"
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return "", "a port outside 1 to 65535"
	}
	return strconv.Itoa(n), ""
}

// proxyNameReason says why name is not a host name NO_PROXY can match, or "".
func proxyNameReason(name string) string {
	if name == "" {
		return "no host"
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "" {
			return "an empty label"
		}
		for _, r := range l {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				if r == '*' {
					return "a * that is not a leading *."
				}
				return "a character a host name does not have"
			}
		}
	}
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" {
		return "a partial IP address (use a CIDR)"
	}
	return ""
}

func proxyVar(upper string) (*url.URL, error) {
	name, raw, err := proxyGetenv(upper)
	if err != nil || raw == "" {
		return nil, err
	}
	u, reason := parseProxyURL(raw)
	if reason != "" {
		return nil, fmt.Errorf("%s is not a usable proxy URL (%s); set it to http://host:port "+
			"(with credentials, http://user:password@host:port) or unset it", name, reason)
	}
	return u, nil
}

func parseProxyURL(raw string) (*url.URL, string) {
	if strings.ContainsAny(raw, " \t\r\n") {
		return nil, "it contains white space"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		if strings.Contains(raw, "://") {
			return nil, "it does not parse as a URL"
		}
		// A bare host:port is http://host:port, as Go and curl read it.
		if u, err = url.Parse("http://" + raw); err != nil {
			return nil, "it does not parse as a URL"
		}
	}
	supported := false
	for _, s := range proxySchemes {
		supported = supported || u.Scheme == s
	}
	if !supported {
		return nil, "scheme " + strconv.Quote(u.Scheme) + " is not one this client reaches a proxy over (" +
			strings.Join(proxySchemes, ", ") + ")"
	}
	if u.Hostname() == "" {
		return nil, "it names no host"
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, "the port is not a number from 1 to 65535"
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return nil, "the port is empty"
	}
	if u.Path != "" && u.Path != "/" {
		return nil, "a proxy URL has no path"
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return nil, "a proxy URL has no query or fragment"
	}
	u.Host = strings.ToLower(u.Host)
	return u, ""
}

// proxyGetenv reads one variable, the upper-case spelling first; an empty
// one is unset. Both spellings set to different values is refused: tools
// disagree on which wins, so neither is guessed.
func proxyGetenv(upper string) (name, value string, err error) {
	lower := strings.ToLower(upper)
	u := strings.TrimSpace(os.Getenv(upper))
	l := strings.TrimSpace(os.Getenv(lower))
	switch {
	case u != "" && l != "" && u != l:
		return upper, "", fmt.Errorf("%s and %s are both set and differ; set one of them, or both to the same value",
			upper, lower)
	case u != "":
		return upper, u, nil
	case l != "":
		return lower, l, nil
	}
	return upper, "", nil
}

func proxyNormHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// proxyParseIP parses an address, with any IPv6 zone (fe80::1%eth0) dropped.
func proxyParseIP(host string) net.IP {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return net.ParseIP(host)
}

func proxyPortOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return strconv.Itoa(n)
		}
		return p
	}
	return proxyDefaultPorts[strings.ToLower(u.Scheme)]
}

// Func is the Proxy every hand-built http.Transport in Keyring sets. It reads
// the environment now, refuses a malformed proxy, and announces a proxy in
// use (once per process) on the default logger if Startup has not already.
func Func() (func(*http.Request) (*url.URL, error), error) {
	c, err := Load()
	if err != nil {
		return nil, err
	}
	announce(slog.Default(), c)
	return c.ProxyFunc(), nil
}

// Transport is http.DefaultTransport's settings with Proxy set to Func.
func Transport() (*http.Transport, error) {
	p, err := Func()
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = p
	return tr, nil
}

// Startup is what each binary calls before it opens any connection: it
// refuses a malformed proxy variable, and logs the proxy configuration once
// for the process — a warning naming the redacted proxy when one is in use,
// and an info line with proxy=null when none is, so the startup log always
// records which it was. It returns the redacted proxy ("" for none).
func Startup(log *slog.Logger) (string, error) {
	c, err := Load()
	if err != nil {
		return "", err
	}
	announce(log, c)
	return c.Redacted(), nil
}

var (
	announceMu   sync.Mutex
	announceDone bool
)

func announce(log *slog.Logger, c *Config) {
	announceMu.Lock()
	defer announceMu.Unlock()
	if announceDone {
		return
	}
	announceDone = true
	if log == nil {
		log = slog.Default()
	}
	if !c.Proxied() {
		log.Info("outbound proxy: none; outbound HTTP(S) connects directly", "proxy", nil)
		return
	}
	log.Warn("outbound HTTP(S) goes through a proxy: the address actually connected to is chosen by the proxy, "+
		"not by Artio. TLS is end to end and verified against each destination, never the proxy",
		"proxy", c.Redacted(),
		"no_proxy", c.NoProxy(),
		"always_direct", AlwaysDirectSummary)
}
