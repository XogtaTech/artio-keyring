package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Encrypt seals each value under its subject's key, inside the vault.
//
// This is the path that replaced fetching keys. The data goes to the key rather
// than the key coming to the data, so no DEK ever reaches this process — which
// is the whole reason it exists, since a key in a pipeline's heap outlives the
// request that needed it and lands in any core dump taken meanwhile.
//
// Positional throughout: values[i] is sealed under subjects[i], and the result
// keeps that correspondence.
//
// Unlike Keys, this cannot deduplicate. A key is per subject, so one fetch
// served every row of that subject; a ciphertext is per value, so every row
// must be sealed even when its subject repeats. Deduplicating identical
// (subject, value) pairs would be correct only under determinism "subject",
// where equal values under one key are already equal ciphertext — under "none"
// each occurrence takes a fresh nonce, and collapsing them would make equal
// values visibly equal, which is the property that mode exists to deny.
func (c *Client) Encrypt(ctx context.Context, subjects, values []string, determinism string) ([]string, error) {
	if len(subjects) != len(values) {
		return nil, fmt.Errorf(
			"artio-keyring: %d subjects for %d values; they are positional", len(subjects), len(values))
	}
	if len(values) == 0 {
		return nil, nil
	}

	out := make([]string, len(values))
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	// The client's semaphore, not a fresh one: see Client.sem.
	sem := c.sem
	if sem == nil {
		sem = make(chan struct{}, c.concurrency)
	}

	bounds := c.plan(len(values))
	for b := 0; b+1 < len(bounds); b++ {
		start, end := bounds[b], bounds[b+1]
		wg.Add(1)
		sem <- struct{}{}
		go func(lo, hi int) {
			defer wg.Done()
			defer func() { <-sem }()

			sealed, err := c.sealBatch(ctx, subjects[lo:hi], values[lo:hi], determinism)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			copy(out[lo:hi], sealed)
		}(start, end)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// sealBatch posts one batch, retrying the same way a key fetch does.
func (c *Client) sealBatch(ctx context.Context, subjects, values []string, determinism string) ([]string, error) {
	body, err := json.Marshal(map[string]any{
		"dataset": c.dataset, "subjects": subjects,
		"values": values, "determinism": determinism,
	})
	if err != nil {
		return nil, err
	}

	// The budget covers the attempts as well as the waits between them, so a
	// hung vault costs what this package says it costs rather than the
	// attempts multiplied by a request timeout. A caller's shorter deadline
	// still wins.
	ctx, cancel := context.WithTimeout(ctx, c.maxElapsed)
	defer cancel()

	var lastErr error
	for attempt := 1; attempt <= c.attempts; attempt++ {
		if attempt > 1 {
			delay := time.Duration(1<<uint(attempt-2)) * 250 * time.Millisecond
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}
		sealed, retryable, err := c.sealAttempt(ctx, body, len(values))
		if err == nil {
			return sealed, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
	}
	return nil, fmt.Errorf("artio-keyring: %d attempts: %w", c.attempts, lastErr)
}

func (c *Client) sealAttempt(ctx context.Context, body []byte, want int) ([]string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.endpoint+"/v1/encrypt", bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("content-type", "application/json")
	if c.auth != "" {
		req.Header.Set("authorization", c.auth)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		// A connection that failed may succeed next time.
		if errors.Is(err, errRedirect) {
			return nil, false, errRedirect
		}
		return nil, true, fmt.Errorf("artio-keyring: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		payload, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		var detail struct {
			Error       string `json:"error"`
			Subject     string `json:"subject"`
			ErasedAt    string `json:"erased_at"`
			Remediation string `json:"remediation"`
			Detail      string `json:"detail"`
		}
		_ = json.Unmarshal(payload, &detail)

		switch resp.StatusCode {
		case http.StatusGone:
			// An erased subject is the product working, not the vault
			// failing, and it must reach the caller typed. A nightly load
			// that hits this hits it again tomorrow: the fix is in the
			// source, not in the retry budget.
			at, _ := time.Parse(time.RFC3339, detail.ErasedAt)
			return nil, false, &ErrErased{
				Subject: detail.Subject, ErasedAt: at, Advice: detail.Remediation,
			}
		case http.StatusServiceUnavailable:
			// The replication gate. Retryable, and worth retrying: keys that
			// already exist are still served during the same outage.
			after := 30 * time.Second
			if v := resp.Header.Get("retry-after"); v != "" {
				if n, err := time.ParseDuration(v + "s"); err == nil {
					after = n
				}
			}
			return nil, true, &ErrMintingPaused{Detail: "vault temporarily unavailable", RetryAfter: after}
		}
		// A proxy or backend may echo the plaintext request in its error body.
		// Even the reason phrase is remote-controlled; retain only the status.
		err := fmt.Errorf("artio-keyring: vault returned HTTP %d", resp.StatusCode)
		retryable := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return nil, retryable, err
	}

	var out struct {
		Values []string `json:"values"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, false, fmt.Errorf("artio-keyring: decoding response: %w", err)
	}
	if len(out.Values) != want {
		return nil, false, fmt.Errorf(
			"artio-keyring: vault returned %d values for %d subjects: the answer is "+
				"not positional", len(out.Values), want)
	}
	return out.Values, false, nil
}
