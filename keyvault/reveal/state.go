package reveal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"sync"
	"time"
)

// State keeps the counters a grant is charged against: the volume used in the
// grant's current window, the grant's rate bucket, and what each run has
// revealed toward bulk_above. They are what make a ceiling a ceiling, so they
// live in the vault's own Postgres, not in the process: a restart does not
// reset them and two replicas share them rather than each granting the full
// ceiling. Artio Keyring keeps them in its database directly; Artio Custody's
// gateway, which by design holds no database connection, keeps them in
// vaultsvc's database through vaultsvc (POST /v1/reveal/state/charge).
//
// Charge is all or nothing: it charges the window, the rate bucket and the
// run together, each increment checking its ceiling in the same statement, or
// charges nothing and says which ceiling refused.
type State interface {
	Charge(ctx context.Context, c Charge) (Outcome, error)
	// Used is what the grant's current window has revealed.
	Used(ctx context.Context, grant string, window time.Duration, now time.Time) (int64, error)
}

// Charge is one request's charge against a grant.
type Charge struct {
	Grant  string
	Rows   int64
	Max    int64
	Window time.Duration
	// Rate is the grant's rate_per_second; zero charges no rate bucket.
	Rate  float64
	Burst float64
	// Run, when set, is the hashed run key (RunKeyHash) charged toward
	// BulkAbove; the count lasts until RunExpires.
	Run        string
	RunExpires time.Time
	BulkAbove  int64
	Now        time.Time
}

// Outcome is a Charge's answer: Refused is empty when everything was charged,
// else one of RefusedVolume, RefusedRate or RefusedBulk, and nothing was.
type Outcome struct {
	Refused    string
	RetryAfter time.Duration
}

// The ceilings a Charge can be refused by.
const (
	RefusedVolume = "volume"
	RefusedRate   = "rate"
	RefusedBulk   = "bulk"
)

// RunKeyHash is the key a run is counted under in State: a hash of the
// issuer and the run id (or jti, or subject), so the table holds no
// identifier and the key is always a plain text value.
func RunKeyHash(id Identity) string {
	sum := sha256.Sum256([]byte(runKey(id)))
	return hex.EncodeToString(sum[:])
}

// MemoryState is State in one process's memory: what a test, or a single
// process that will never restart mid-window, can use. The services do not:
// a restart would reset it and replicas would multiply it.
type MemoryState struct {
	mu        sync.Mutex
	used      map[string]*window
	buckets   map[string]*bucket
	runs      map[string]*runCount
	lastSweep time.Time
}

type window struct {
	start time.Time
	n     int64
}

type bucket struct {
	tokens float64
	last   time.Time
}

type runCount struct {
	n       int64
	expires time.Time
}

// NewMemoryState returns an empty MemoryState.
func NewMemoryState() *MemoryState {
	return &MemoryState{used: map[string]*window{}, buckets: map[string]*bucket{}, runs: map[string]*runCount{}}
}

// Used implements State.
func (m *MemoryState) Used(_ context.Context, grant string, win time.Duration, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.used[grant]
	if w == nil || now.Sub(w.start) >= win {
		return 0, nil
	}
	return w.n, nil
}

// Charge implements State. Every ceiling is checked before anything is
// charged, so a refusal charges nothing.
func (m *MemoryState) Charge(_ context.Context, c Charge) (Outcome, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := c.Now

	// Volume.
	w := m.used[c.Grant]
	fresh := w == nil || now.Sub(w.start) >= c.Window
	used := int64(0)
	if !fresh {
		used = w.n
	}
	if used+c.Rows > c.Max {
		return Outcome{Refused: RefusedVolume}, nil
	}

	// Rate.
	tokens := c.Burst
	if c.Rate > 0 {
		if b := m.buckets[c.Grant]; b != nil {
			tokens = math.Min(c.Burst, b.tokens+math.Max(0, now.Sub(b.last).Seconds())*c.Rate)
		}
		if tokens < float64(c.Rows) {
			return Outcome{Refused: RefusedRate, RetryAfter: retryAfter(tokens, c)}, nil
		}
	}

	// Run.
	var rc *runCount
	runN := int64(0)
	if c.Run != "" {
		if now.Sub(m.lastSweep) >= time.Minute {
			for k, r := range m.runs {
				if now.After(r.expires) {
					delete(m.runs, k)
				}
			}
			m.lastSweep = now
		}
		rc = m.runs[c.Run]
		if rc != nil && !now.After(rc.expires) {
			runN = rc.n
		} else {
			rc = nil
		}
		if runN+c.Rows > c.BulkAbove {
			return Outcome{Refused: RefusedBulk}, nil
		}
	}

	// Everything allows the request: charge it all.
	if fresh {
		w = &window{start: now}
		m.used[c.Grant] = w
	}
	w.n += c.Rows
	if c.Rate > 0 {
		b := m.buckets[c.Grant]
		if b == nil {
			b = &bucket{}
			m.buckets[c.Grant] = b
		}
		b.tokens = tokens - float64(c.Rows)
		if now.After(b.last) {
			b.last = now
		}
	}
	if c.Run != "" {
		if rc == nil {
			rc = &runCount{}
			m.runs[c.Run] = rc
		}
		rc.n = runN + c.Rows
		if c.RunExpires.After(rc.expires) {
			rc.expires = c.RunExpires
		}
	}
	return Outcome{}, nil
}

// retryAfter is how long until the bucket holds c.Rows tokens.
func retryAfter(tokens float64, c Charge) time.Duration {
	if c.Rate <= 0 || float64(c.Rows) > c.Burst {
		return 0
	}
	return time.Duration((float64(c.Rows) - tokens) / c.Rate * float64(time.Second))
}
