// Package reqid carries a request identifier across service boundaries.
//
// The gateway authenticates the end caller and audits it correctly. The vault
// service, one hop later, sees only the gateway's own credential — so it
// records `principal=gateway` for a request that `settlement` actually made.
// Neither audit is complete on its own, and an assessor asking "which
// application decrypted this card" needs both logs and a timestamp join.
//
// The alternative is for the gateway to forward the end caller's identity and
// for the vault to trust it. That introduces a real trust relationship into the
// service holding the DEK, and it should be a deliberate decision rather than a
// convenience. A correlation identifier gets the audits joinable without the
// vault having to believe anything: the gateway says who the caller was, the
// vault says what was decrypted, and the id says they are the same request.
//
// The id is not a credential and grants nothing. It is safe to log, safe to
// return to the caller, and useless to forge — forging one only merges two
// unrelated audit lines, which the principal fields would immediately
// contradict.
package reqid

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

// Header is the wire name.
const Header = "X-Request-Id"

// Len is the identifier width in bytes. 16 is wide enough that ids never
// collide across the retention window, which is the only property that matters
// for joining logs.
const Len = 16

type contextKey struct{}

// New returns a fresh identifier.
//
// crypto/rand rather than a counter or a timestamp: an id that encodes when it
// was issued or how many preceded it leaks request volume to anyone who sees
// one, and this value is echoed to callers.
func New() string {
	var b [Len]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand does not fail in practice, and a request that cannot be
		// correlated is still a request that should be served. An empty id is
		// visibly absent in the audit rather than silently wrong.
		return ""
	}
	return hex.EncodeToString(b[:])
}

// FromRequest returns the inbound id, or a new one.
//
// An inbound id is accepted so that a caller can correlate its own logs with
// ours. It is length-checked and hex-checked before use, because it lands in
// log lines: an unvalidated value would let a caller inject newlines or
// arbitrary text into the audit trail.
func FromRequest(r *http.Request) string {
	got := r.Header.Get(Header)
	if isValid(got) {
		return got
	}
	return New()
}

func isValid(s string) bool {
	if len(s) != Len*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// WithContext attaches an id to a context.
func WithContext(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}

// FromContext returns the attached id, or the empty string.
func FromContext(ctx context.Context) string {
	id, _ := ctx.Value(contextKey{}).(string)
	return id
}

// SetHeader stamps an outbound request.
func SetHeader(r *http.Request, id string) {
	if id != "" {
		r.Header.Set(Header, id)
	}
}

// Middleware attaches an id to every request's context and echoes it back.
//
// Echoing matters: a caller that keeps the id from its response can hand it to
// an investigator later, which is the case the whole mechanism exists for.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := FromRequest(r)
		w.Header().Set(Header, id)
		next.ServeHTTP(w, r.WithContext(WithContext(r.Context(), id)))
	})
}
