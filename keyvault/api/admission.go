package api

import (
	"math"
	"net"
	"net/http"
	"sync"
	"time"
)

// limited admits a request under Options.MaxInFlight.
//
// The pool sizing rule used to be the only thing standing between a burst of
// callers and a hung vault: 896 callers against a pool of 600 left every
// connection idle in transaction, each waiting for a second connection for
// the replication gate. The gate now runs on the request's own transaction,
// so the pool cannot deadlock; what remains is that a pool smaller than the
// callers makes them wait in pgxpool with no bound but the caller's patience.
// This is that bound: a request waits for a slot for QueueWait and is then
// refused with a retryable 503, so overload is visible and finite.
func (s *server) limited(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.slots == nil {
			h(w, r)
			return
		}
		select {
		case s.slots <- struct{}{}:
		default:
			t := time.NewTimer(s.queueWait)
			select {
			case s.slots <- struct{}{}:
				t.Stop()
			case <-t.C:
				s.m.refused.With("overloaded").Inc()
				w.Header().Set("retry-after", "1")
				writeErr(w, http.StatusServiceUnavailable,
					"the vault is at its in-flight limit; retry")
				return
			case <-r.Context().Done():
				t.Stop()
				return
			}
		}
		defer func() { <-s.slots }()
		h(w, r)
	}
}

// callerOf names the caller for per-caller limits and the audit line: the
// client certificate's subject under mutual TLS, which is an identity the
// estate issued, and otherwise the remote host, which is all there is.
func callerOf(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return "cert:" + r.TLS.PeerCertificates[0].Subject.String()
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return "addr:" + host
}

// callerLimiter is a token bucket per caller, counted in values rather than
// requests: a request of ten thousand values and ten thousand requests of one
// are the same amount of oracle.
type callerLimiter struct {
	rate  float64
	burst float64

	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// maxCallers bounds the bucket map. Past it, idle buckets are swept; a full
// bucket and a missing one admit the same, so forgetting an idle caller
// changes nothing.
const maxCallers = 10000

func newCallerLimiter(rate float64, burst int) *callerLimiter {
	// An unset burst is one second's worth.
	b := float64(burst)
	if b <= 0 {
		b = math.Max(rate, 1)
	}
	return &callerLimiter{rate: rate, burst: b, buckets: map[string]*bucket{}, now: time.Now}
}

// allow takes n values from caller's bucket, or reports how long until it
// could. A request larger than the burst can never fit and is refused
// outright, with a zero wait, so the caller splits it rather than retrying.
func (l *callerLimiter) allow(caller string, n int) (bool, time.Duration) {
	need := float64(n)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[caller]
	if !ok {
		if len(l.buckets) >= maxCallers {
			l.sweep(now)
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[caller] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if need > l.burst {
		return false, 0
	}
	if b.tokens >= need {
		b.tokens -= need
		return true, 0
	}
	return false, time.Duration((need - b.tokens) / l.rate * float64(time.Second))
}

func (l *callerLimiter) sweep(now time.Time) {
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, k)
		}
	}
}
