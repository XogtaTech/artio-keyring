package link

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/kms"
)

type answers func(*http.Request) *http.Response

func (f answers) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

// A server whose handler ends because the caller's time is up sends an empty 200, which can just
// arrive. It did not answer. With a word in it, or another status, or in time, it did.
func TestAnEmptyAnswerWhenTheTimeIsUpIsNone(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		late   bool
		none   bool
	}{
		"empty, and the time is up":   {200, "", true, true},
		"empty, in time":              {200, "", false, false},
		"a word, and the time is up":  {200, "{}", true, false},
		"refused, and the time is up": {403, "", true, false},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		client := &http.Client{Transport: answers(func(r *http.Request) *http.Response {
			if c.late {
				cancel()
			}
			return &http.Response{StatusCode: c.status, Body: io.NopCloser(strings.NewReader(c.body)), Request: r}
		})}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://kms.example", nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, resp, err := Send(client, req)
		cancel()
		if c.none != errors.Is(err, kms.ErrUnavailable) || !c.none && (err != nil || string(raw) != c.body || resp.StatusCode != c.status) {
			t.Errorf("%s: %q, %v", name, raw, err)
		}
	}
}
