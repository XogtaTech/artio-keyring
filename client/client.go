// Package client talks to a Artio Keyring key vault.
//
// It is its own module so that a pipeline linking against it does not also
// link against the vault's database driver. The thing that encrypts a column
// on a source system should carry the wire contract and nothing else.
package client

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/client/internal/netproxy"
)

// Defaults chosen the way the 50M measurement report chose them: the window is
// the commit granularity of the minting path, because one request is one
// transaction and one transaction is one synchronous replication round trip.
const (
	DefaultWindow = 8192

	// DefaultConcurrency is deliberately small, and deliberately the same as
	// Artio Custody's.
	//
	// A pipeline protecting a table that has both card numbers and erasable
	// PII talks to two vaults at once. If each defaulted to what a single
	// vault used to, adding the second mode would silently double the load a
	// run puts on the source host — which is usually the customer's database
	// server, not infrastructure anyone provisioned for this.
	DefaultConcurrency = 2
	DefaultAttempts    = 5

	// DefaultMaxElapsed bounds a whole batch — every attempt and every wait
	// between them, together.
	//
	// Attempts alone do not bound anything useful. A vault that is gone
	// refuses the connection and five attempts cost the few seconds of
	// backoff; a vault that is *hung* — listening, accepting, never
	// answering — is the commoner failure of an overloaded service, and there
	// each attempt costs the whole 60s request timeout. Five of those is five
	// minutes in which this client holds a caller that has already lost.
	//
	// Ninety seconds, matching the tokenization client beside it in the
	// extract: the two are called from the same stage on the same rows, and a
	// caller reasoning about how long protection can stall should not have to
	// hold two numbers.
	DefaultMaxElapsed = 90 * time.Second

	// MinPerRequest is the least work worth its own round trip. Splitting
	// below this spends more on request overhead than it recovers in overlap.
	MinPerRequest = 1024
)

// ErrErased means a subject's key has been destroyed and no key will be issued
// for it again.
//
// It is not retryable, and callers must not treat it as a transient failure.
// A nightly load that hits this will hit it again tomorrow; the fix is in the
// source, not in the retry budget.
type ErrErased struct {
	Subject  string
	ErasedAt time.Time
	Advice   string
}

func (e *ErrErased) Error() string {
	// Subject remains available to the authorized caller as structured data,
	// but generic error logging must not duplicate that identity into logs.
	return fmt.Sprintf("artio-keyring: a subject was erased at %s", e.ErasedAt.Format(time.RFC3339))
}

// ErrMintingPaused means the vault will not mint new keys because synchronous
// replication is not being enforced.
//
// Retryable, and worth retrying: keys that already exist are still being
// served, so a batch of known subjects succeeds during the same outage.
type ErrMintingPaused struct {
	Detail     string
	RetryAfter time.Duration
}

func (e *ErrMintingPaused) Error() string {
	return "artio-keyring: minting is paused"
}

type Options struct {
	// Endpoint is the vault's base URL: https. Plain http is refused unless
	// it is to a loopback address and AllowLoopbackHTTP (or
	// ARTIO_ALLOW_LOOPBACK_HTTP=1) is set, for development; then it is
	// warned about. The link carries values and the authority to open them.
	Endpoint string

	// AllowLoopbackHTTP accepts an http Endpoint to a loopback address.
	AllowLoopbackHTTP bool

	// Dataset travels with every request so that a later erasure can name
	// which datasets hold this subject's ciphertext, from what the vault
	// observed rather than from what someone reconstructed afterwards.
	Dataset string

	// Auth is the vault's bearer token, sent in the authorization header on
	// every request. The vault requires it on every data endpoint, including
	// the write direction: see keyvault/api.Options.APIToken for why
	// /v1/encrypt is not the harmless half it appears to be.
	//
	// It was sent here and ignored by the server for several releases. A
	// client that set it was not protected; a client that omitted it was not
	// warned. Both now get an answer from the vault.
	Auth string

	// RestrictedCapability authorises the read direction. Decrypting is gated
	// the way Artio Custody gates detokenize, so a client that only protects data
	// needs no capability and a client that reads it back must be given one
	// deliberately.
	RestrictedCapability string

	Window      int
	Concurrency int

	// MinPerRequest is the least work a divided part may carry. Zero means
	// the package MinPerRequest. It is the real ceiling on concurrency:
	// plan() never makes more parts than n/MinPerRequest, so a caller handing
	// over 8192 values gets at most eight requests in flight however high
	// Concurrency is set.
	MinPerRequest int
	Attempts      int
	// MaxElapsed bounds a whole batch. Zero means DefaultMaxElapsed.
	MaxElapsed time.Duration
	// HTTPClient replaces the default client, for mTLS or a private CA. Its
	// redirect policy is replaced: no redirect is followed. One whose
	// *http.Transport sets InsecureSkipVerify is refused.
	HTTPClient *http.Client
}

// Client fetches data encryption keys in batches.
type Client struct {
	endpoint    string
	dataset     string
	auth        string
	capability  string
	window      int
	concurrency int
	// minPerRequest floors a divided part. Zero means MinPerRequest.
	minPerRequest int
	attempts      int
	maxElapsed    time.Duration
	http          *http.Client

	// sem bounds requests in flight across the client, not per call.
	//
	// It was created inside Encrypt, which bounded one call and nothing else.
	// A caller with N concurrent workers therefore ran N x concurrency requests
	// at once: 64 decode workers at -keyring-concurrency 64 put 3,382 requests
	// in flight against a artio-keyringd whose pool holds 600. Every connection ends
	// up inside a transaction, the per-request replication gate can never get
	// one of its own, and the whole extract deadlocks with every goroutine in
	// IO wait. artio-tokstage's client has always had it here, for this reason.
	sem chan struct{}
}

var errRedirect = errors.New("artio-keyring: vault redirects are not permitted")

// New returns a Client.
func New(o Options) (*Client, error) {
	ep := strings.TrimRight(strings.TrimSpace(o.Endpoint), "/")
	if ep == "" {
		return nil, errors.New("artio-keyring: endpoint is required")
	}
	if _, err := url.Parse(ep); err != nil {
		return nil, fmt.Errorf("artio-keyring: endpoint: %w", err)
	}
	allow, err := loopbackHTTPAllowed(o.AllowLoopbackHTTP)
	if err != nil {
		return nil, fmt.Errorf("artio-keyring: %w", err)
	}
	plaintext, err := checkEndpoint("the artio-keyring endpoint", ep, allow)
	if err != nil {
		return nil, err
	}
	if err := checkHTTPClient(o.HTTPClient); err != nil {
		return nil, err
	}
	if plaintext {
		slog.Warn(linkWarning("the artio-keyring endpoint"), "endpoint", ep)
	}
	c := &Client{
		endpoint: ep, dataset: o.Dataset, auth: o.Auth, capability: o.RestrictedCapability,
		window: o.Window, concurrency: o.Concurrency, attempts: o.Attempts,
		minPerRequest: o.MinPerRequest,
		maxElapsed:    o.MaxElapsed,
		http:          o.HTTPClient,
	}
	if c.window <= 0 {
		c.window = DefaultWindow
	}
	if c.concurrency <= 0 {
		c.concurrency = DefaultConcurrency
	}
	c.sem = make(chan struct{}, c.concurrency)
	if c.attempts <= 0 {
		c.attempts = DefaultAttempts
	}
	if c.maxElapsed <= 0 {
		c.maxElapsed = DefaultMaxElapsed
	}
	if c.http == nil {
		// Not a bare http.Client: that uses http.DefaultTransport, which keeps
		// two idle connections per host. With this client's concurrency that
		// means a fresh socket per request and, at volume, an exhausted
		// ephemeral port range. Size the pool to the concurrency it is allowed.
		//
		// Proxies by the estate's rule (internal/netproxy): HTTPS_PROXY and
		// NO_PROXY honoured, the host-local destinations always direct, a
		// malformed variable refused here, a proxy in use logged once with its
		// credentials redacted. A caller's own HTTPClient keeps its own proxy.
		tr, err := netproxy.Transport()
		if err != nil {
			return nil, fmt.Errorf("artio-keyring: %w", err)
		}
		tr.MaxIdleConnsPerHost = c.concurrency
		tr.MaxIdleConns = c.concurrency * 2
		c.http = &http.Client{Timeout: 60 * time.Second, Transport: tr}
	}
	// A 307/308 replays plaintext and a 301/302 can forward credentials.
	// Endpoint changes require configuration, not an upstream Location header.
	// Clone so mTLS transports are preserved without changing a shared client.
	hc := *c.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return errRedirect }
	c.http = &hc
	return c, nil
}

// Keys returns one key per subject, positionally.
//
// Duplicates are collapsed before the wire and expanded after it: a column of
// ten million rows over two million people is eight million requests the vault
// never sees.
func (c *Client) plan(n int) []int {
	if n <= 0 {
		return nil
	}
	parts := (n + c.window - 1) / c.window
	if parts < c.concurrency {
		minPer := c.minPerRequest
		if minPer <= 0 {
			minPer = MinPerRequest
		}
		if want := n / minPer; want > parts {
			parts = want
		}
		if parts > c.concurrency {
			parts = c.concurrency
		}
	}
	if parts < 1 {
		parts = 1
	}
	// Front-loaded, so the last part is never the largest.
	size := (n + parts - 1) / parts
	bounds := []int{}
	for start := 0; start < n; start += size {
		bounds = append(bounds, start)
	}
	return append(bounds, n)
}
