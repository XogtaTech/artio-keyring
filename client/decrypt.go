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

// Decrypt opens each value under its subject's key, inside the vault.
//
// The read direction, and gated: the vault requires a restricted capability
// here where encryption needs none, so a client built without one can protect
// data and cannot read it back. That asymmetry is Artio Custody's — tokenizing is
// ordinary, detokenizing is privileged — and it is the reason the capability is
// a separate option rather than folded into Auth.
//
// Positional, like Encrypt: values[i] is opened under subjects[i].
func (c *Client) Decrypt(ctx context.Context, subjects, values []string) ([]string, error) {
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

			opened, err := c.openBatch(ctx, subjects[lo:hi], values[lo:hi])
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			copy(out[lo:hi], opened)
		}(start, end)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func (c *Client) openBatch(ctx context.Context, subjects, values []string) ([]string, error) {
	body, err := json.Marshal(map[string]any{"subjects": subjects, "values": values})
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
		opened, retryable, err := c.openAttempt(ctx, body, len(values))
		if err == nil {
			return opened, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
	}
	return nil, fmt.Errorf("artio-keyring: %d attempts: %w", c.attempts, lastErr)
}

func (c *Client) openAttempt(ctx context.Context, body []byte, want int) ([]string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.endpoint+"/v1/decrypt", bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("content-type", "application/json")
	if c.auth != "" {
		req.Header.Set("authorization", c.auth)
	}
	if c.capability != "" {
		req.Header.Set("x-restricted-capability", c.capability)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, errRedirect) {
			return nil, false, errRedirect
		}
		return nil, true, fmt.Errorf("artio-keyring: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		payload, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		var detail struct {
			Subject     string `json:"subject"`
			ErasedAt    string `json:"erased_at"`
			Remediation string `json:"remediation"`
		}
		_ = json.Unmarshal(payload, &detail)
		if resp.StatusCode == http.StatusGone {
			at, _ := time.Parse(time.RFC3339, detail.ErasedAt)
			return nil, false, &ErrErased{
				Subject: detail.Subject, ErasedAt: at, Advice: detail.Remediation,
			}
		}
		// 403 is a missing capability and 404 a subject this vault never
		// protected. Neither is helped by asking again.
		retryable := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return nil, retryable, fmt.Errorf("artio-keyring: vault returned HTTP %d", resp.StatusCode)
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
