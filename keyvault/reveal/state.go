package reveal

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// State keeps the counters a grant is charged against: what the grant has
// revealed in its window (in all, in the clear, sealed in exports, and what
// failed), the grant's rate bucket, and what each run has revealed toward
// bulk_above. They are what make a ceiling a ceiling, so they live in the
// vault's own Postgres, not in the process: a restart does not reset them
// and two replicas share them rather than each granting the full ceiling.
// Artio Keyring keeps them in its database directly; Artio Custody's
// gateway, which by design holds no database connection, keeps them in
// vaultsvc's database through vaultsvc (POST /v1/reveal/state/charge).
//
// The window slides. It is kept as WindowSlots slots of window/WindowSlots
// each, and a charge counts the current slot and the WindowSlots before it,
// so whatever was charged in the last window (and up to one slot more) is
// counted: there is no boundary at which a fresh window lets a grant take its
// ceiling twice.
//
// The window is kept on the State's own clock, not on a charge's Now: the
// Postgres stores use the database's clock and MemoryState the clock it was
// made with. A charge stamped ahead of that clock (a skewed replica, a
// caller's time) can neither prune slots inside the real window nor land
// where the real window does not count it.
//
// A grant's window only lengthens: the first charge fixes the grant's slot
// length, a charge naming a longer window lengthens it (whether the charge is
// allowed or refused, so a longer window takes effect the first time any
// replica names it), and one naming a shorter window is held to the longer. Every slot that overlaps the window
// is counted, whatever its length, and only slots wholly before it are
// dropped, so a configuration change, or replicas with mixed configuration,
// can lengthen enforcement but never forget a charge. Shortening a grant's
// window takes a new grant id.
//
// Charge is all or nothing: it checks every ceiling and charges them
// together, or charges nothing and says which ceiling refused. Refund gives
// back what a charged request did not reveal.
type State interface {
	Charge(ctx context.Context, c Charge) (Outcome, error)
	// Refund returns values a charge spent and did not reveal, and counts
	// the failed ones toward the grant's failure ceiling.
	Refund(ctx context.Context, r Refund) error
	// Used is what the grant's current window has charged.
	Used(ctx context.Context, grant string, window time.Duration, now time.Time) (int64, error)
}

// WindowSlots is how many slots a grant's window is kept in. A charge counts
// these and the current one.
const WindowSlots = 64

// MaxWindow is the longest window a grant may name: a year and a day. A
// window is kept in microseconds, and one far longer would overflow the
// arithmetic that places its slots; a policy or a request naming a longer
// one is refused with ErrWindowTooLong.
const MaxWindow = 366 * 24 * time.Hour

// ErrWindowTooLong is a window longer than MaxWindow.
var ErrWindowTooLong = fmt.Errorf("reveal state: a window is at most %s", MaxWindow)

// Charge is one request's charge against a grant.
type Charge struct {
	Grant  string
	Rows   int64
	Max    int64
	Window time.Duration
	// Export counts the rows as sealed in an export rather than revealed in
	// the clear.
	Export bool
	// ClearMax is the most the grant may reveal in the clear in its window
	// (the policy's bulk_above). It applies to a charge that is not an
	// export, and must then be positive.
	ClearMax int64
	// ExportApproved is set when the grant names two approvers. Without it
	// the grant's exports together may not exceed ExportMax in its window
	// (the policy's bulk_above), and ExportMax must be positive.
	ExportApproved bool
	ExportMax      int64
	// MaxFailed is how many failed values the grant's window may hold before
	// the grant refuses; it must be positive.
	MaxFailed int64
	// Rate is the grant's rate_per_second; zero charges no rate bucket.
	Rate  float64
	Burst float64
	// Run, when set, is the hashed run key (RunKeyHash) charged toward
	// BulkAbove; the count lasts until RunExpires.
	Run        string
	RunExpires time.Time
	BulkAbove  int64
	Now        time.Time
	// Repeat, when set, names the request (RepeatKey): one that was charged
	// under this name in the last RepeatFor is not charged again. Not for an
	// export.
	Repeat string
}

// RepeatFor is how long a request that was charged is known by its name. A
// client gives up on a batch long before.
const RepeatFor = 10 * time.Minute

// RepeatKey names a request for Charge.Repeat: a hash of the number its client
// gave it and of every value in it, in order, so that the same number with
// other values is another request. The policy adds the grant, the run, the
// purpose, the column and the class.
func RepeatKey(number string, values ...[]string) string {
	h := sha256.New()
	part := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		io.WriteString(h, s) //nolint:errcheck // a hash does not fail
	}
	part(number)
	for _, list := range values {
		part(strconv.Itoa(len(list)))
		for _, v := range list {
			part(v)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// BatchHeader is where a client numbers a request: the same number, of its own
// choosing and at random, each time that it sends the same request again.
const BatchHeader = "X-Reveal-Batch"

// BatchHeaderMessage is what a caller is told of one that is none.
const BatchHeaderMessage = BatchHeader + " is one printable text of up to 128 bytes"

// BatchNumber reads it: empty when there is none, and not ok when it is none.
func BatchNumber(h http.Header) (string, bool) {
	v := h.Values(BatchHeader)
	if len(v) == 0 {
		return "", true
	}
	if len(v) > 1 || !CallerText(v[0], 128) {
		return "", false
	}
	return v[0], true
}

// validRepeat is a name that RepeatKey made, or none.
func validRepeat(s string) bool {
	if s == "" {
		return true
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// Outcome is a Charge's answer: Refused is empty when everything was charged,
// else one of the Refused* ceilings, and nothing was. Slot and SlotLen (in
// microseconds) are the slot the charge was made in, which a Refund names.
type Outcome struct {
	Refused    string
	RetryAfter time.Duration
	Slot       int64
	SlotLen    int64
	// Repeat is set when the request had been charged before under its name,
	// and this charge took nothing but from the rate bucket.
	Repeat bool
}

// Refund gives back Rows of a charge made in Slot, of SlotLen: the window,
// the clear or export count and the run, so a request that revealed nothing
// spends nothing. Failed of them are counted toward the grant's MaxFailed.
// The rate bucket is not refunded: it bounds requests, failed or not.
//
// The refund credits the slot the charge was made in, as the charge's
// Outcome named it, whatever the grant's window is now: a window lengthened
// between the charge and the refund does not forfeit it. It credits nothing
// once that slot has left the window, and never takes a count below zero.
//
// Repeat is the charge's: with the refund its name is forgotten, so the next
// try is charged. If the request has been let through a second time under it,
// that one lives on this charge, and nothing is given back: over-charged,
// never under.
type Refund struct {
	Grant   string
	Window  time.Duration
	Slot    int64
	SlotLen int64
	Rows    int64
	Export  bool
	Run     string
	Failed  int64
	Now     time.Time
	Repeat  string
}

// The ceilings a Charge can be refused by.
const (
	RefusedVolume = "volume"
	RefusedRate   = "rate"
	RefusedBulk   = "bulk"
	// RefusedApproval is an unapproved grant's exports past ExportMax.
	RefusedApproval = "approval"
	// RefusedFailures is a grant whose window holds MaxFailed failed values.
	RefusedFailures = "failures"
)

// ValidCharge is what every State refuses before touching a counter: a
// ceiling of zero is never "no ceiling".
func ValidCharge(c Charge) error {
	switch {
	case c.Grant == "" || c.Rows < 0 || c.Window <= 0 || c.Max <= 0 || c.Now.IsZero():
		return errors.New("reveal state: a charge names a grant, a window, a ceiling, a time and a row count")
	case c.Window > MaxWindow:
		return ErrWindowTooLong
	case c.MaxFailed <= 0:
		return errors.New("reveal state: a charge names its grant's failure ceiling")
	case !c.Export && c.ClearMax <= 0:
		return errors.New("reveal state: a reveal names its grant's bulk_above")
	case c.Export && !c.ExportApproved && c.ExportMax <= 0:
		return errors.New("reveal state: an unapproved export names its grant's bulk_above")
	case !validRepeat(c.Repeat) || (c.Export && c.Repeat != ""):
		return errors.New("reveal state: a repeat is named by RepeatKey, and is no export")
	}
	return nil
}

// ValidRefund is what every State refuses before touching a counter. The
// slot is bounded so that its arithmetic cannot overflow.
func ValidRefund(r Refund) error {
	switch {
	case r.Grant == "" || r.Window <= 0 || r.Rows < 0 || r.Failed < 0 || r.Failed > r.Rows || r.Now.IsZero():
		return errors.New("reveal state: a refund names a grant, a window, a time and its counts")
	case r.Window > MaxWindow:
		return ErrWindowTooLong
	case r.SlotLen <= 0 || r.SlotLen > SlotLength(MaxWindow) || r.Slot < 0 || r.Slot >= math.MaxInt64/r.SlotLen:
		return errors.New("reveal state: a refund names the slot its charge was made in")
	case !validRepeat(r.Repeat):
		return errors.New("reveal state: a repeat is named by RepeatKey")
	}
	return nil
}

// SlotLength is the length of one of a window's slots, in microseconds.
func SlotLength(window time.Duration) int64 {
	return max(1, window.Microseconds()/WindowSlots)
}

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
	clock     func() time.Time
	grants    map[string]*grantSlots
	buckets   map[string]*bucket
	runs      map[string]*runCount
	paid      map[string]*paidRequest
	lastSweep time.Time
}

// paidRequest is a request that was charged: until when it is known, and
// whether it was let through again since.
type paidRequest struct {
	expires  time.Time
	repeated bool
}

// grantSlots is a grant's slots, keyed by their length and index, and the
// longest slot length it has been charged with.
type grantSlots struct {
	slotLen int64
	slots   map[slotKey]*slotCounts
}

type slotKey struct{ len, slot int64 }

type slotCounts struct{ used, clear, exported, failed int64 }

type bucket struct {
	tokens float64
	last   time.Time
}

type runCount struct {
	n       int64
	expires time.Time
}

// NewMemoryState returns an empty MemoryState on the process's clock.
func NewMemoryState() *MemoryState { return NewMemoryStateOn(time.Now) }

// NewMemoryStateOn returns an empty MemoryState whose window is kept on
// clock (a Policy's, or a test's).
func NewMemoryStateOn(clock func() time.Time) *MemoryState {
	if clock == nil {
		clock = time.Now
	}
	return &MemoryState{clock: clock, grants: map[string]*grantSlots{}, buckets: map[string]*bucket{}, runs: map[string]*runCount{}, paid: map[string]*paidRequest{}}
}

// window returns the grant's slots, its slot length (the longest it has
// been charged with, or win's if longer, recorded when record is set), the
// current slot, and the sum of every slot that overlaps the window; slots
// wholly before the window are dropped.
func (m *MemoryState) window(grant string, win time.Duration, now time.Time, record bool) (*grantSlots, slotCounts, int64, int64) {
	sl := SlotLength(win)
	g := m.grants[grant]
	if g == nil {
		g = &grantSlots{slots: map[slotKey]*slotCounts{}}
		if record {
			m.grants[grant] = g
		}
	}
	sl = max(sl, g.slotLen)
	if record {
		g.slotLen = sl
	}
	k := now.UnixMicro() / sl
	start := (k - WindowSlots) * sl
	var sum slotCounts
	for key, c := range g.slots {
		if (key.slot+1)*key.len <= start {
			delete(g.slots, key)
			continue
		}
		sum.used += c.used
		sum.clear += c.clear
		sum.exported += c.exported
		sum.failed += c.failed
	}
	return g, sum, k, sl
}

// Used implements State, on the State's clock: now is not used.
func (m *MemoryState) Used(_ context.Context, grant string, win time.Duration, _ time.Time) (int64, error) {
	if win <= 0 {
		return 0, errors.New("reveal state: no window")
	}
	if win > MaxWindow {
		return 0, ErrWindowTooLong
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, sum, _, _ := m.window(grant, win, m.clock(), false)
	return sum.used, nil
}

// Charge implements State. Every ceiling is checked before anything is
// charged, so a refusal charges nothing (it does record a longer window).
// c.Now is not used: the time is the State's clock.
func (m *MemoryState) Charge(_ context.Context, c Charge) (Outcome, error) {
	if err := ValidCharge(c); err != nil {
		return Outcome{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()

	g, sum, k, sl := m.window(c.Grant, c.Window, now, true)
	var paid *paidRequest
	if c.Repeat != "" {
		for key, p := range m.paid {
			if !now.Before(p.expires) {
				delete(m.paid, key)
			}
		}
		paid = m.paid[c.Repeat]
	}
	if paid != nil {
		if sum.failed >= c.MaxFailed {
			return Outcome{Refused: RefusedFailures}, nil
		}
	} else if refused := windowRefusal(c, sum.used, sum.clear, sum.exported, sum.failed); refused != "" {
		return Outcome{Refused: refused}, nil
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
	if c.Run != "" && paid == nil {
		if now.Sub(m.lastSweep) >= time.Minute {
			for key, r := range m.runs {
				if now.After(r.expires) {
					delete(m.runs, key)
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

	// Everything allows the request: charge it all, or the rate alone when it
	// was charged before.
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
	if paid != nil {
		paid.repeated = true
		return Outcome{Repeat: true}, nil
	}
	if c.Repeat != "" {
		m.paid[c.Repeat] = &paidRequest{expires: now.Add(RepeatFor)}
	}
	s := g.slots[slotKey{sl, k}]
	if s == nil {
		s = &slotCounts{}
		g.slots[slotKey{sl, k}] = s
	}
	s.used += c.Rows
	if c.Export {
		s.exported += c.Rows
	} else {
		s.clear += c.Rows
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
	return Outcome{Slot: k, SlotLen: sl}, nil
}

// Refund implements State, on the State's clock: r.Now is not used. It
// credits the slot the charge was made in (r.Slot of r.SlotLen) while that
// slot overlaps the window, at the grant's window now.
func (m *MemoryState) Refund(_ context.Context, r Refund) error {
	if err := ValidRefund(r); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	g, _, k, sl := m.window(r.Grant, r.Window, m.clock(), true)
	giveBack := true
	if r.Repeat != "" {
		p := m.paid[r.Repeat]
		if giveBack = p != nil && !p.repeated; giveBack {
			delete(m.paid, r.Repeat)
		}
	}
	if s := g.slots[slotKey{r.SlotLen, r.Slot}]; giveBack && s != nil && (r.Slot+1)*r.SlotLen > (k-WindowSlots)*sl {
		s.used = max(0, s.used-r.Rows)
		if r.Export {
			s.exported = max(0, s.exported-r.Rows)
		} else {
			s.clear = max(0, s.clear-r.Rows)
		}
	}
	if r.Failed > 0 {
		s := g.slots[slotKey{sl, k}]
		if s == nil {
			s = &slotCounts{}
			g.slots[slotKey{sl, k}] = s
		}
		s.failed += r.Failed
	}
	if r.Run != "" && giveBack {
		if rc := m.runs[r.Run]; rc != nil {
			rc.n = max(0, rc.n-r.Rows)
		}
	}
	return nil
}

// windowRefusal is the window's ceilings, in the order they are reported:
// a grant locked by failures says so first.
func windowRefusal(c Charge, used, clear, exported, failed int64) string {
	switch {
	case failed >= c.MaxFailed:
		return RefusedFailures
	case used+c.Rows > c.Max:
		return RefusedVolume
	case !c.Export && clear+c.Rows > c.ClearMax:
		return RefusedBulk
	case c.Export && !c.ExportApproved && exported+c.Rows > c.ExportMax:
		return RefusedApproval
	}
	return ""
}

// retryAfter is how long until the bucket holds c.Rows tokens.
func retryAfter(tokens float64, c Charge) time.Duration {
	if c.Rate <= 0 || float64(c.Rows) > c.Burst {
		return 0
	}
	return time.Duration((float64(c.Rows) - tokens) / c.Rate * float64(time.Second))
}
