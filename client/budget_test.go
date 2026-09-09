package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// How long a hung vault may hold the caller.
//
// This client sits on the same rows as the tokenization client, in the same
// extract stage: one protects card numbers, the other encrypts a person's
// fields under their own key. Both retried a bounded number of times and
// neither bounded the whole. A vault that is *gone* refuses the connection and
// the attempts cost only their backoff; a vault that is *hung* — listening,
// accepting, never answering — costs the full request timeout on every
// attempt, and five of those is five minutes of holding a caller that has
// already lost.
//
// Both are ninety seconds now, and the same ninety, because a caller
// reasoning about how long protection can stall should not have to hold two
// numbers.
func hungVault(t *testing.T) *httptest.Server {
	t.Helper()
	// The handler cannot wait on the request's own context: a client that
	// gives up leaves the connection in its pool, so the server never sees a
	// disconnect. It waits on the test, and the cleanups are ordered so
	// release runs before Close — cleanups are LIFO.
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(s.Close)
	t.Cleanup(func() { close(release) })

	return s
}

func TestSealingIsBoundedWhenTheVaultHangs(t *testing.T) {
	vault := hungVault(t)
	c, err := New(Options{
		Endpoint: vault.URL,
		// Longer than the budget deliberately: without an overall bound this
		// is what each attempt would cost.
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
		MaxElapsed: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, err = c.Encrypt(context.Background(), []string{"customer:1"}, []string{"Ada"}, "")
	took := time.Since(start)

	if err == nil {
		t.Fatal("a vault that never answered returned ciphertext")
	}
	if took > 3*time.Second {
		t.Errorf("a hung vault held the caller for %s against a 300ms budget", took)
	}
}

func TestOpeningIsBoundedWhenTheVaultHangs(t *testing.T) {
	vault := hungVault(t)
	c, err := New(Options{
		Endpoint:   vault.URL,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
		MaxElapsed: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	if _, err := c.Decrypt(context.Background(), []string{"customer:1"}, []string{"kr:1:x"}); err == nil {
		t.Fatal("a vault that never answered returned plaintext")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("a hung vault held the caller for %s against a 300ms budget", took)
	}
}

// The caller's own deadline still wins where it is shorter: the budget is a
// floor under a caller that set none, not a ceiling over one that did.
func TestTheCallersDeadlineStillWins(t *testing.T) {
	vault := hungVault(t)
	c, err := New(Options{
		Endpoint:   vault.URL,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
		MaxElapsed: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	if _, err := c.Encrypt(ctx, []string{"customer:1"}, []string{"Ada"}, ""); err == nil {
		t.Fatal("a cancelled call returned ciphertext")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("a 200ms caller deadline was not honoured: took %s", took)
	}
}
