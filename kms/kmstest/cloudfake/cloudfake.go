// Package cloudfake is for tests: servers that speak the documented protocols of
// the cloud KMSs, over TLS, on this machine. Each is strict: a path, method,
// version, audience, token type or field that the documentation does not have is
// refused and recorded as a violation, which fails the test.
//
// They are written from the vendors' documentation, named beside each answer.
// Passing against them shows that a provider follows what is written there. It
// does not show that the service does.
package cloudfake

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// server is what the fakes share: tokens, rights and the record of what was
// asked.
type server struct {
	URL, CAFile string

	// Audit, when set before the first request, is told of each one once it is
	// answered: its method and path, the status, and its id where it has one.
	Audit func(request string, status int, id string)

	t  *testing.T
	mu sync.Mutex

	requests []string
	tokens   map[string]*token
	rights   map[string]bool // "<who> <right> <key>"
	secrets  []string
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

type token struct {
	who, audience string
	until         time.Time
}

func (s *server) start(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	// A cloud on this machine: the providers take one for tests alone.
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1")
	s.t, s.tokens, s.rights = t, map[string]*token{}, map[string]bool{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.requests = append(s.requests, r.Method+" "+r.URL.Path)
		answer := &recorder{ResponseWriter: w, status: http.StatusOK}
		h(answer, r)
		if s.Audit != nil {
			s.Audit(s.requests[len(s.requests)-1], answer.status, r.Header.Get("X-Ms-Client-Request-Id")+w.Header().Get("X-Amzn-Requestid"))
		}
	}))
	t.Cleanup(srv.Close)
	s.URL, s.CAFile = srv.URL, File(t, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
}

// File writes a file only its owner can read, for a credential.
func File(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Allow gives who rights on a key, by the names the vendor gives them.
func (s *server) Allow(who, key string, rights ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range rights {
		s.rights[who+" "+r+" "+key] = true
	}
}

// Requests are the method and path of what was asked since the last call.
func (s *server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.requests
	s.requests = nil
	return out
}

// Secrets are the tokens given out and the credentials taken, none of which may
// be in an error or a log.
func (s *server) Secrets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.secrets...)
}

// Expire ends every token now, before the time its holder was told.
func (s *server) Expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		t.until = time.Time{}
	}
}

func (s *server) issue(who, audience string) string {
	id := "token-of-" + who + "-" + random(12)
	s.tokens[id] = &token{who: who, audience: audience, until: time.Now().Add(time.Hour)}
	s.secrets = append(s.secrets, id)
	return id
}

// bearer is who a request's token is of, for this audience.
func (s *server) bearer(r *http.Request, audience string) (who string, ok bool) {
	id, isBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	t := s.tokens[id]
	if !isBearer || t == nil || t.audience != audience || time.Now().After(t.until) {
		return "", false
	}
	return t.who, true
}

// violation is a request that the protocol does not have.
func (s *server) violation(w http.ResponseWriter, status int, format string, args ...any) {
	s.t.Helper()
	s.t.Errorf("not in the protocol: "+format, args...)
	w.WriteHeader(status)
}

// body reads the JSON of a request, which may hold the fields of into and no
// other.
func (s *server) body(w http.ResponseWriter, r *http.Request, contentType string, into any) bool {
	if got := r.Header.Get("Content-Type"); got != contentType {
		s.violation(w, http.StatusUnsupportedMediaType, "Content-Type %q, not %q", got, contentType)
		return false
	}
	raw, err := io.ReadAll(r.Body)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err != nil || d.Decode(into) != nil {
		s.violation(w, http.StatusBadRequest, "a body that is not %T", into)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type m = map[string]any

func random(n int) string { return hex.EncodeToString(randomBytes(n)) }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// foreignJWT looks like a token of another identity provider.
func foreignJWT() string {
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + random(20) + "." + random(20)
}

// wrapAES and unwrapAES are the AES key wrap of RFC 3394.
func wrapAES(kek, key []byte) []byte {
	block, err := aes.NewCipher(kek)
	if err != nil {
		panic(err)
	}
	a, r := bytes.Repeat([]byte{0xa6}, 8), bytes.Clone(key)
	for j := range 6 {
		for i := range len(key) / 8 {
			b := append(bytes.Clone(a), r[8*i:8*i+8]...)
			block.Encrypt(b, b)
			a = b[:8]
			a[7] ^= byte(len(key)/8*j + i + 1) // #nosec G115 -- at most 6*4 here
			copy(r[8*i:], b[8:])
		}
	}
	return append(bytes.Clone(a), r...)
}

func unwrapAES(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped)%8 != 0 || len(wrapped) < 24 {
		return nil, fmt.Errorf("not a wrapped key")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	a, r := bytes.Clone(wrapped[:8]), bytes.Clone(wrapped[8:])
	n := len(r) / 8
	for j := 5; j >= 0; j-- {
		for i := n - 1; i >= 0; i-- {
			a[7] ^= byte(n*j + i + 1) // #nosec G115 -- at most 6*4 here
			b := append(bytes.Clone(a), r[8*i:8*i+8]...)
			block.Decrypt(b, b)
			a = b[:8]
			copy(r[8*i:], b[8:])
		}
	}
	if !bytes.Equal(a, bytes.Repeat([]byte{0xa6}, 8)) {
		return nil, fmt.Errorf("it does not unwrap")
	}
	return r, nil
}
