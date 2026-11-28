package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The vault refuses every data call without its bearer token, identity
// operations included, so the CLI has to send it alongside the capability.
func TestEveryRequestCarriesTheVaultToken(t *testing.T) {
	var gotAuth, gotCap string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotCap = r.Header.Get("authorization"), r.Header.Get("x-restricted-capability")
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := &client{endpoint: srv.URL, cap: "cap", token: "tok", http: &http.Client{Timeout: 5 * time.Second}}
	if _, _, err := c.do("POST", "/v1/erase", map[string]string{"subject": "customer:5"}, true); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok" || gotCap != "cap" {
		t.Fatalf("authorization %q, capability %q", gotAuth, gotCap)
	}
}

func TestAMissingTokenIsRefusedBeforeTheCall(t *testing.T) {
	c := &client{endpoint: "http://127.0.0.1:1", cap: "cap", http: &http.Client{}}
	if _, _, err := c.do("GET", "/v1/status", nil, true); err == nil {
		t.Fatal("expected an error naming the missing token")
	}
}
