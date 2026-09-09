package client

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestVaultRedirectCannotForwardCredentialsOrValues(t *testing.T) {
	for _, custom := range []bool{false, true} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			t.Run(fmt.Sprintf("custom=%v/status=%d", custom, status), func(t *testing.T) {
				var reached atomic.Int64
				sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reached.Add(1)
					fmt.Fprint(w, `{"values":["synthetic-result"]}`)
				}))
				defer sink.Close()
				vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, sink.URL, status)
				}))
				defer vault.Close()
				options := Options{Endpoint: vault.URL, Auth: "Bearer synthetic-secret", RestrictedCapability: "synthetic-capability", Attempts: 1}
				if custom {
					options.HTTPClient = vault.Client()
				}
				c, err := New(options)
				if err != nil {
					t.Fatal(err)
				}
				if custom && options.HTTPClient.CheckRedirect != nil {
					t.Fatal("constructor mutated the caller's shared HTTP client")
				}
				if _, err := c.Encrypt(context.Background(), []string{"synthetic-subject"}, []string{"synthetic-private-value"}, ""); err == nil {
					t.Error("redirect was accepted as an encryption response")
				}
				if _, err := c.Decrypt(context.Background(), []string{"synthetic-subject"}, []string{"kr:1:synthetic"}); err == nil {
					t.Error("redirect was accepted as a decryption response")
				}
				if reached.Load() != 0 {
					t.Fatal("vault redirect reached an unauthorized destination")
				}
			})
		}
	}
}

func TestVaultErrorBodiesDoNotBecomeDiagnostics(t *testing.T) {
	for _, status := range []int{400, 401, 410, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				fmt.Fprint(w, `{"error":"synthetic-private-value","subject":"synthetic-subject","detail":"synthetic-secret"}`)
			}))
			defer server.Close()
			c, err := New(Options{Endpoint: server.URL, Attempts: 1})
			if err != nil {
				t.Fatal(err)
			}
			for _, attempt := range []func(context.Context, []byte, int) ([]string, bool, error){c.sealAttempt, c.openAttempt} {
				_, _, err := attempt(context.Background(), []byte(`{}`), 1)
				if err == nil || strings.Contains(err.Error(), "synthetic") {
					t.Fatal("vault response content reached diagnostics")
				}
			}
		})
	}
}

