package link

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTokenAnswers(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		`{"access_token":"a","expires_in":3600}`:                                                time.Hour,
		`{"access_token":"a","expires_in":"3599","expires_on":"1506484173"}`:                    3599 * time.Second,
		fmt.Sprintf(`{"access_token":"a","expires_on":"%d"}`, time.Now().Add(time.Hour).Unix()): time.Hour,
		`{"access_token":"a"}`:                           0, // of unknown life: used once
		`{"access_token":"a","expires_in":-5}`:           0,
		`{"access_token":"a","expires_on":"1506484173"}`: 0,
	} {
		token, lasts, err := Token([]byte(raw))
		if err != nil || token != "a" || lasts > want || lasts < want-2*time.Second {
			t.Errorf("%s: %q for %s, %v", raw, token, lasts, err)
		}
	}
	for _, raw := range []string{``, `{}`, `[]`, `{"access_token":7}`, `{"access_token":""}`} {
		if _, _, err := Token([]byte(raw)); err == nil {
			t.Errorf("%s: taken for a token", raw)
		}
	}
}

func TestATokenIsHeldUntilItRunsOut(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	logins, lasts := 0, time.Hour
	b := Bearer{Login: func(context.Context) (string, time.Duration, error) { logins++; return "t", lasts, nil }}
	send := func(want int) {
		t.Helper()
		logins = 0
		if _, _, _, err := b.Send(t.Context(), srv.Client(), http.MethodGet, srv.URL, nil, nil); err != nil || logins != want {
			t.Errorf("%d logins, want %d; %v", logins, want, err)
		}
	}
	send(1)
	send(0)
	b.Forget()
	lasts = 0
	send(1)
	send(1)
	// Refused for good: one new login for a token held before, none for a new one.
	lasts = time.Hour
	send(1)
	status = http.StatusUnauthorized
	send(1)
	send(1)
}

// A form escapes a credential, and a server may send back what it was sent.
func TestWhatWasSentIsTakenOut(t *testing.T) {
	secret := "a~b+c/d=e"
	for _, form := range []string{"a~b+c/d=e", "a~b%2Bc%2Fd%3De", "YX5iK2MvZD1l"} {
		if err := Refused(403, "you sent "+form, []byte(secret)); strings.Contains(err.Error(), form) {
			t.Errorf("%v", err)
		}
	}
}

func TestJWT(t *testing.T) {
	part := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	header, claims := part(`{"alg":"RS256"}`), part(`{"sub":"x"}`)
	good := header + "." + claims + ".c2ln"
	if got, err := JWT([]byte(good + "\n")); err != nil || got != good {
		t.Errorf("%q, %v", got, err)
	}
	for _, bad := range []string{"", header, header + "." + claims, header + "." + claims + ".", header + "." + claims + ".c2ln.more", part("{}") + "." + claims + ".c2ln", header + ".not base64.c2ln"} {
		if _, err := JWT([]byte(bad)); err == nil {
			t.Errorf("%q is taken for a token", bad)
		}
	}
}
