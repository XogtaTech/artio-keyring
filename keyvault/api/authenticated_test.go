package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
)

// The vault requires a token on every data endpoint, and encrypt is one.
//
// /v1/encrypt was open. The reasoning was that it is the write direction:
// nothing comes back but ciphertext, and a DEK never leaves the process. That
// is true and it is not sufficient. With determinism "subject" the ciphertext
// is a pure function of the subject's key and the value, so the endpoint
// answers, for any value a caller names, "would this subject's ciphertext be
// X?" — and the ciphertexts are sitting in the customer's data lake, because
// putting them there is the product. Anyone who can reach this port and read
// the lake can confirm a guess and repeat until a date of birth, a national
// insurance number or a diagnosis code falls out. /v1/decrypt, the endpoint
// everyone remembers to gate, is never touched.
//
// The client had been sending the credential all along, as Options.Auth, in
// the standard authorization header. The server read it on no route. Setting
// it bought a deployment nothing and said so nowhere.

const testToken = "s3cr3t-vault-token"

func configured() *server {
	return &server{token: testToken, m: newVaultMetrics(metrics.NewRegistry())}
}

func ok(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }

func TestAnUnconfiguredVaultRefusesEveryDataEndpoint(t *testing.T) {
	// No store, no token, no capability — the state of a deployment where
	// somebody forgot an environment variable. The refusal must come before
	// anything touches the nil store, which is also why this test needs no
	// database.
	var s server

	rec := httptest.NewRecorder()
	s.authenticated(ok)(rec, httptest.NewRequest(http.MethodPost, "/v1/encrypt", nil))

	if rec.Code != http.StatusForbidden {
		t.Errorf("an unconfigured vault answered %d, want %d; an unset credential "+
			"must not mean 'open'", rec.Code, http.StatusForbidden)
	}
}

func TestTheTokenIsCheckedAndNotMerelyRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
		want   int
	}{
		{"absent", "", http.StatusUnauthorized},
		{"wrong", "nope", http.StatusUnauthorized},
		// A near miss, so the comparison cannot be a prefix or length check.
		{"almost", testToken[:len(testToken)-1], http.StatusUnauthorized},
		{"trailing junk", testToken + "x", http.StatusUnauthorized},
		{"bare", testToken, http.StatusTeapot},
		// The client sends Options.Auth unmodified, so a deployment that set
		// it to "Bearer ..." and one that set it to the raw token must both
		// work: neither was ever told which this server wanted.
		{"bearer", "Bearer " + testToken, http.StatusTeapot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/encrypt", nil)
			if tc.header != "" {
				req.Header.Set("authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			configured().authenticated(ok)(rec, req)

			if rec.Code != tc.want {
				t.Errorf("%s token answered %d, want %d", tc.name, rec.Code, tc.want)
			}
		})
	}
}

// Every /v1 route the mux declares is behind the token — including any added
// after this was written.
//
// The list is read out of the source rather than typed here, which is the
// whole point. A hand-kept list of routes to check is a list that a new
// endpoint is not on, and "we forgot to gate the new one" is the way this
// class of hole is reintroduced every time. Reading the mux back means the
// test's coverage grows with the code, and a route added without
// s.authenticated fails here on the day it is added rather than in somebody
// else's incident.
func TestEveryDeclaredRouteIsBehindTheToken(t *testing.T) {
	src, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatal(err)
	}
	// mux.HandleFunc("POST /v1/encrypt", s.authenticated(...))
	route := regexp.MustCompile(`mux\.HandleFunc\("(\w+) (/v1/[^"]*)",\s*([^\n]+)`)
	found := route.FindAllStringSubmatch(string(src), -1)
	if len(found) < 10 {
		t.Fatalf("found %d /v1 routes in api.go; the pattern has stopped matching "+
			"and this test is no longer checking anything", len(found))
	}

	for _, m := range found {
		method, path, handler := m[1], m[2], m[3]
		t.Run(method+" "+path, func(t *testing.T) {
			// The reveal routes authenticate a workload identity token rather
			// than the shared token (an engine holds no vault secret); they
			// are the only other admissible wiring, and they are held to the
			// same end-to-end check below.
			identified := strings.HasPrefix(handler, "s.identified(")
			if !strings.HasPrefix(handler, "s.authenticated(") && !identified {
				t.Fatalf("%s %s is wired as %s — every data endpoint takes the "+
					"token, and a write endpoint is not exempt", method, path, handler)
			}
			// And the wiring does what its name says, end to end through the
			// real mux: an unauthenticated request is refused.
			o := Options{APIToken: testToken}
			if identified {
				o.Reveal = testRevealPolicy(t)
			}
			rec := httptest.NewRecorder()
			Routes(o).ServeHTTP(
				rec, httptest.NewRequest(method, path, strings.NewReader("{}")))

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s answered %d without a token, want %d",
					method, path, rec.Code, http.StatusUnauthorized)
			}
		})
	}
}

// The health endpoints stay reachable. A probe holds no credential, and a
// vault that fails its liveness check because it is correctly configured is a
// vault that restarts forever.
func TestHealthDoesNotNeedTheToken(t *testing.T) {
	for _, path := range []string{"/healthz", "/livez", "/live"} {
		rec := httptest.NewRecorder()
		Routes(Options{APIToken: testToken}).ServeHTTP(
			rec, httptest.NewRequest(http.MethodGet, path, nil))

		if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
			t.Errorf("%s answered %d; a probe cannot present a credential", path, rec.Code)
		}
	}
}
