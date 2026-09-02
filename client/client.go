// Package client talks to a Keyring key vault.
//
// It is its own module so that a pipeline linking against it does not also
// link against the vault's database driver. The thing that encrypts a column
// on a source system should carry the wire contract and nothing else.
package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Defaults chosen the way the 50M measurement report chose them: the window is
// the commit granularity of the minting path, because one request is one
// transaction and one transaction is one synchronous replication round trip.
const (
	DefaultWindow = 8192

	// DefaultConcurrency is deliberately small, and deliberately the same as
	// Custody's.
	//
	// A pipeline protecting a table that has both card numbers and erasable
	// PII talks to two vaults at once. If each defaulted to what a single
	// vault used to, adding the second mode would silently double the load a
	// run puts on the source host — which is usually the customer's database
	// server, not infrastructure anyone provisioned for this.
	DefaultConcurrency = 2
	DefaultAttempts    = 5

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
	return fmt.Sprintf("keyring: subject %s was erased at %s",
		e.Subject, e.ErasedAt.Format(time.RFC3339))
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
	return "keyring: minting is paused: " + e.Detail
}

// Key is one subject's data encryption key.
type Key struct {
	ID  string
	DEK []byte
}

// Options configures a Client.
type Options struct {
	// Endpoint is the vault's base URL.
	Endpoint string

	// Dataset travels with every request so that a later erasure can name
	// which datasets hold this subject's ciphertext, from what the vault
	// observed rather than from what someone reconstructed afterwards.
	Dataset string

	Auth        string
	Window      int
	Concurrency int
	Attempts    int
	HTTPClient  *http.Client
}

// Client fetches data encryption keys in batches.
type Client struct {
	endpoint    string
	dataset     string
	auth        string
	window      int
	concurrency int
	attempts    int
	http        *http.Client
}

// New returns a Client.
func New(o Options) (*Client, error) {
	ep := strings.TrimRight(strings.TrimSpace(o.Endpoint), "/")
	if ep == "" {
		return nil, errors.New("keyring: endpoint is required")
	}
	if _, err := url.Parse(ep); err != nil {
		return nil, fmt.Errorf("keyring: endpoint: %w", err)
	}
	c := &Client{
		endpoint: ep, dataset: o.Dataset, auth: o.Auth,
		window: o.Window, concurrency: o.Concurrency, attempts: o.Attempts,
		http: o.HTTPClient,
	}
	if c.window <= 0 {
		c.window = DefaultWindow
	}
	if c.concurrency <= 0 {
		c.concurrency = DefaultConcurrency
	}
	if c.attempts <= 0 {
		c.attempts = DefaultAttempts
	}
	if c.http == nil {
		c.http = &http.Client{Timeout: 60 * time.Second}
	}
	return c, nil
}

// Keys returns one key per subject, positionally.
//
// Duplicates are collapsed before the wire and expanded after it: a column of
// ten million rows over two million people is eight million requests the vault
// never sees.
func (c *Client) Keys(ctx context.Context, subjects []string) ([]Key, error) {
	if len(subjects) == 0 {
		return nil, nil
	}

	unique := make([]string, 0, len(subjects))
	at := make(map[string]int, len(subjects))
	for _, s := range subjects {
		if _, seen := at[s]; !seen {
			at[s] = len(unique)
			unique = append(unique, s)
		}
	}

	got := make([]Key, len(unique))
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	sem := make(chan struct{}, c.concurrency)

	bounds := c.plan(len(unique))
	for b := 0; b+1 < len(bounds); b++ {
		start, end := bounds[b], bounds[b+1]
		wg.Add(1)
		sem <- struct{}{}
		go func(lo, hi int) {
			defer wg.Done()
			defer func() { <-sem }()

			keys, err := c.fetch(ctx, unique[lo:hi])
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			copy(got[lo:hi], keys)
		}(start, end)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}

	out := make([]Key, len(subjects))
	for i, s := range subjects {
		out[i] = got[at[s]]
	}
	return out, nil
}

func (c *Client) fetch(ctx context.Context, subjects []string) ([]Key, error) {
	body, err := json.Marshal(map[string]any{
		"dataset": c.dataset, "subjects": subjects,
	})
	if err != nil {
		return nil, err
	}

	var lastErr error
	for attempt := 1; attempt <= c.attempts; attempt++ {
		if attempt > 1 {
			// Exponential, and it stops at the context rather than at the
			// budget: a caller that has given up is not served by a client
			// that keeps trying.
			delay := time.Duration(1<<uint(attempt-2)) * 250 * time.Millisecond
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}

		keys, retryable, err := c.attempt(ctx, body, len(subjects))
		if err == nil {
			return keys, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
	}
	return nil, fmt.Errorf("keyring: %d attempts: %w", c.attempts, lastErr)
}

func (c *Client) attempt(ctx context.Context, body []byte, want int) (keys []Key, retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.endpoint+"/v1/keys", bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("content-type", "application/json")
	if c.auth != "" {
		req.Header.Set("authorization", c.auth)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("keyring: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusGone:
		var e struct {
			Subject     string `json:"subject"`
			ErasedAt    string `json:"erased_at"`
			Remediation string `json:"remediation"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&e)
		at, _ := time.Parse(time.RFC3339, e.ErasedAt)
		return nil, false, &ErrErased{Subject: e.Subject, ErasedAt: at, Advice: e.Remediation}
	case resp.StatusCode == http.StatusServiceUnavailable:
		var e struct {
			Detail string `json:"detail"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&e)
		d := 30 * time.Second
		if v := resp.Header.Get("retry-after"); v != "" {
			if secs, err := time.ParseDuration(v + "s"); err == nil {
				d = secs
			}
		}
		return nil, true, &ErrMintingPaused{Detail: e.Detail, RetryAfter: d}
	case resp.StatusCode >= 500:
		return nil, true, fmt.Errorf("keyring: vault returned %d", resp.StatusCode)
	default:
		// 4xx other than 410: the request is wrong, and repeating it will not
		// make it right.
		return nil, false, fmt.Errorf("keyring: vault returned %d", resp.StatusCode)
	}

	var out struct {
		Keys   []string `json:"keys"`
		KeyIDs []string `json:"key_ids"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, true, fmt.Errorf("keyring: decoding response: %w", err)
	}
	if len(out.Keys) != want || len(out.KeyIDs) != want {
		// Positional correspondence is the contract. A short response would
		// silently pair rows with other people's keys.
		return nil, false, fmt.Errorf(
			"keyring: asked for %d keys, got %d — the response is not positional",
			want, len(out.Keys))
	}

	keys = make([]Key, want)
	for i := range out.Keys {
		raw, err := base64.StdEncoding.DecodeString(out.Keys[i])
		if err != nil {
			return nil, false, fmt.Errorf("keyring: key %d is not base64: %w", i, err)
		}
		keys[i] = Key{ID: out.KeyIDs[i], DEK: raw}
	}
	return keys, false, nil
}

// plan divides n subjects into requests.
//
// Two rules. The window bounds how much one request may carry. But a caller
// that hands over exactly one window at a time — a single-threaded reader
// handing over 8192 rows — would then make one request at a time and never use
// the configured concurrency at all, however much of it there is.
//
// So when the window alone would produce fewer requests than the concurrency
// allows, divide further, while each part still holds MinPerRequest. This is
// the same rule tokclient reaches for the same reason: on a serial reader every
// round trip sits on the critical path, and the RDW extract spent two hundred
// seconds waiting because it made twelve hundred requests one after another
// with a second connection sitting idle.
func (c *Client) plan(n int) []int {
	if n <= 0 {
		return nil
	}
	parts := (n + c.window - 1) / c.window
	if parts < c.concurrency {
		if want := n / MinPerRequest; want > parts {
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
