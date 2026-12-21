package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sealed is a deterministic stand-in so a test can check which subject sealed
// which value.
func sealed(subject, value string) string { return "enc:" + subject + ":" + value }

// vals builds a value per subject, since the two are positional.
func vals(subjects []string) []string {
	out := make([]string, len(subjects))
	for i, s := range subjects {
		out[i] = "v-" + s
	}
	return out
}

func vault(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(Options{Endpoint: srv.URL, Dataset: "d"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func okVault(t *testing.T, seen *atomic.Int64) *Client {
	t.Helper()
	return vault(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Subjects []string `json:"subjects"`
			Values   []string `json:"values"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if seen != nil {
			seen.Add(int64(len(req.Subjects)))
		}
		out := struct {
			Values []string `json:"values"`
		}{}
		for i, s := range req.Subjects {
			v := ""
			if i < len(req.Values) {
				v = req.Values[i]
			}
			out.Values = append(out.Values, sealed(s, v))
		}
		_ = json.NewEncoder(w).Encode(out)
	})
}

// Every value is sent, even when its subject repeats. This is the one place
// the encrypt path is deliberately less efficient than the key path it
// replaced: a key was per subject, so one fetch served every row of that
// subject, but a ciphertext is per value. Collapsing identical (subject, value)
// pairs would be correct only under determinism "subject"; under "none" each
// occurrence takes a fresh nonce, and collapsing them would make equal values
// visibly equal — the property that mode exists to deny.
func TestEncryptSendsEveryValueEvenWhenSubjectsRepeat(t *testing.T) {
	var seen atomic.Int64
	c := okVault(t, &seen)
	subjects := []string{"a:1", "b:2", "a:1", "c:3", "b:2"}

	got, err := c.Encrypt(context.Background(), subjects, vals(subjects), "none")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(subjects) {
		t.Fatalf("got %d values for %d subjects", len(got), len(subjects))
	}
	if seen.Load() != int64(len(subjects)) {
		t.Errorf("vault saw %d subjects, want %d — every value must be sent",
			seen.Load(), len(subjects))
	}
	for i, s := range subjects {
		if got[i] != sealed(s, "v-"+s) {
			t.Errorf("position %d: got %q, want %q", i, got[i], sealed(s, "v-"+s))
		}
	}
}

func TestWindowSplitsLargeBatches(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var req struct {
			Subjects []string `json:"subjects"`
			Values   []string `json:"values"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		out := struct {
			Values []string `json:"values"`
		}{}
		for _, s := range req.Subjects {
			out.Values = append(out.Values, sealed(s, "v-"+s))
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()

	c, err := New(Options{Endpoint: srv.URL, Window: 10, Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	subjects := make([]string, 95)
	for i := range subjects {
		subjects[i] = fmt.Sprintf("s:%d", i)
	}
	got, err := c.Encrypt(context.Background(), subjects, vals(subjects), "none")
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range subjects {
		if got[i] != sealed(s, "v-"+s) {
			t.Fatalf("position %d out of order: %s", i, got[i])
		}
	}
	if n := requests.Load(); n != 10 {
		t.Errorf("made %d requests for 95 subjects at window 10, want 10", n)
	}
}

// A short response would pair rows with other people's keys. It must be an
// error, and it must not be retried into a different wrong answer.
func TestShortResponseIsRefused(t *testing.T) {
	c := vault(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"values": []string{sealed("a:1", "v-a:1")},
		})
	})
	_, err := c.Encrypt(context.Background(), []string{"a:1", "b:2"}, vals([]string{"a:1", "b:2"}), "none")
	if err == nil {
		t.Fatal("a short response was accepted")
	}
	if want := "not positional"; !contains(err.Error(), want) {
		t.Errorf("err = %v, want it to mention %q", err, want)
	}
}

// An erased subject is permanent. Retrying it every night is wasted work and
// an alert nobody can action.
func TestErasedIsNotRetried(t *testing.T) {
	var attempts atomic.Int64
	c := vault(t, func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusGone)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "subject has been erased", "subject": "a:1",
			"erased_at":   time.Now().UTC().Format(time.RFC3339),
			"remediation": "remove this subject from the source",
		})
	})

	_, err := c.Encrypt(context.Background(), []string{"a:1"}, vals([]string{"a:1"}), "none")
	var erased *ErrErased
	if !errors.As(err, &erased) {
		t.Fatalf("err = %v, want ErrErased", err)
	}
	if erased.Subject != "a:1" {
		t.Errorf("subject = %q", erased.Subject)
	}
	if erased.Advice == "" {
		t.Error("the error carries no remediation")
	}
	if n := attempts.Load(); n != 1 {
		t.Errorf("made %d attempts, want 1 — an erasure is not transient", n)
	}
}

// A paused mint is transient and must be retried.
func TestMintingPausedIsRetried(t *testing.T) {
	var attempts atomic.Int64
	c := vault(t, func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) < 3 {
			w.Header().Set("retry-after", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": "minting is paused", "detail": "no standby is connected",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"values": []string{sealed("a:1", "v-a:1")},
		})
	})

	got, err := c.Encrypt(context.Background(), []string{"a:1"}, vals([]string{"a:1"}), "none")
	if err != nil {
		t.Fatalf("gave up on a transient failure: %v", err)
	}
	if got[0] != sealed("a:1", "v-a:1") {
		t.Errorf("value = %q", got[0])
	}
	if n := attempts.Load(); n != 3 {
		t.Errorf("attempts = %d, want 3", n)
	}
}

// A 4xx that is not 410 means the request is wrong; repeating it will not make
// it right.
func TestClientErrorsAreNotRetried(t *testing.T) {
	var attempts atomic.Int64
	c := vault(t, func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	})
	if _, err := c.Encrypt(context.Background(), []string{"a:1"}, vals([]string{"a:1"}), "none"); err == nil {
		t.Fatal("expected an error")
	}
	if n := attempts.Load(); n != 1 {
		t.Errorf("attempts = %d, want 1", n)
	}
}

func TestServerErrorsAreRetriedThenGiveUp(t *testing.T) {
	var attempts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c, err := New(Options{Endpoint: srv.URL, Attempts: 3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Encrypt(context.Background(), []string{"a:1"}, vals([]string{"a:1"}), "none"); err == nil {
		t.Fatal("expected an error")
	}
	if n := attempts.Load(); n != 3 {
		t.Errorf("attempts = %d, want 3", n)
	}
}

// A caller that has given up is not served by a client that keeps trying.
func TestContextCancellationStopsRetries(t *testing.T) {
	c := vault(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Encrypt(ctx, []string{"a:1"}, vals([]string{"a:1"}), "none"); err == nil {
		t.Fatal("expected an error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("kept retrying for %v after the context expired", elapsed)
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("accepted an empty endpoint")
	}
	c, err := New(Options{Endpoint: "https://example.test/"})
	if err != nil {
		t.Fatal(err)
	}
	if c.window != DefaultWindow || c.concurrency != DefaultConcurrency || c.attempts != DefaultAttempts {
		t.Error("defaults were not applied")
	}
	if c.endpoint != "https://example.test" {
		t.Errorf("endpoint = %q, want the trailing slash trimmed", c.endpoint)
	}
}

func TestEmptyInput(t *testing.T) {
	c := okVault(t, nil)
	got, err := c.Encrypt(context.Background(), nil, nil, "none")
	if err != nil || got != nil {
		t.Errorf("got %v, %v", got, err)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		func() bool {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}

// A caller handing over exactly one window must still use its concurrency.
//
// The window bounds how much a request carries; on its own it made a
// single-threaded reader issue one request at a time with the second
// connection idle. The RDW extract spent two hundred seconds waiting for
// twelve hundred sequential round trips because of this.
func TestOneWindowStillOverlaps(t *testing.T) {
	var inFlight, maxSeen atomic.Int64
	var mu sync.Mutex
	c := vault(t, func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		mu.Lock()
		if n > maxSeen.Load() {
			maxSeen.Store(n)
		}
		mu.Unlock()
		time.Sleep(40 * time.Millisecond) // long enough for overlap to show
		defer inFlight.Add(-1)

		var req struct {
			Subjects []string `json:"subjects"`
			Values   []string `json:"values"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		out := struct {
			Values []string `json:"values"`
		}{}
		for _, s := range req.Subjects {
			out.Values = append(out.Values, sealed(s, "v-"+s))
		}
		_ = json.NewEncoder(w).Encode(out)
	})

	// Exactly one window's worth, which is what a batch reader hands over.
	subjects := make([]string, DefaultWindow)
	for i := range subjects {
		subjects[i] = fmt.Sprintf("s:%d", i)
	}
	got, err := c.Encrypt(context.Background(), subjects, vals(subjects), "none")
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range subjects {
		if got[i] != sealed(s, "v-"+s) {
			t.Fatalf("position %d out of order", i)
		}
	}
	if maxSeen.Load() < 2 {
		t.Errorf("peak concurrency was %d with %d configured — one window "+
			"produced one request, so a serial reader never overlaps",
			maxSeen.Load(), DefaultConcurrency)
	}
}

// Splitting must not go below MinPerRequest: past that the round trips cost
// more than the overlap recovers.
func TestPlanRespectsMinPerRequest(t *testing.T) {
	c, err := New(Options{Endpoint: "https://x.test", Concurrency: 8})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 100, 1024, 2048, 8192} {
		bounds := c.plan(n)
		parts := len(bounds) - 1
		if parts < 1 {
			t.Fatalf("plan(%d) produced no parts", n)
		}
		if parts > 1 && n/parts < MinPerRequest/2 {
			t.Errorf("plan(%d) made %d parts of ~%d, below what a round trip is worth",
				n, parts, n/parts)
		}
		// Boundaries must tile the range exactly, or values are lost.
		if bounds[0] != 0 || bounds[len(bounds)-1] != n {
			t.Errorf("plan(%d) = %v, does not cover the range", n, bounds)
		}
	}
}
