package revealstate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/keyvault/reveal"
)

// The reveal package's MemoryState and this Store are two implementations
// of one State: every sequence of charges, refunds and reads must answer the
// same on both. Each case below runs on a MemoryState and on a Store over a
// fresh schema, on one test clock, and both must give the case's answers.

// pgState is the reveal package's State over a Store.
type pgState struct{ s *Store }

func (p pgState) Charge(ctx context.Context, c reveal.Charge) (reveal.Outcome, error) {
	o, err := p.s.Charge(ctx, Charge(c))
	return reveal.Outcome(o), err
}

func (p pgState) Refund(ctx context.Context, r reveal.Refund) error {
	return p.s.Refund(ctx, Refund(r))
}

func (p pgState) Used(ctx context.Context, g string, w time.Duration, now time.Time) (int64, error) {
	return p.s.Used(ctx, g, w, now)
}

// agreeOp is one step: the clock moves by advance, then the step charges,
// refunds an earlier charge, or reads what the window has used. want is the
// answer: "ok", a Refused* reason, "used=N" or "error".
type agreeOp struct {
	advance time.Duration
	charge  func(*reveal.Charge)
	refund  int // the index of the charge step whose slot this refunds
	rows    int64
	failed  int64
	window  time.Duration
	used    bool
	want    string
}

// agreeCharge is a charge against grant "g": a ceiling of 100 in a window of
// an hour, everything else out of the way unless a step changes it.
func agreeCharge(rows int64, change func(*reveal.Charge)) func(*reveal.Charge) {
	return func(c *reveal.Charge) {
		*c = reveal.Charge{Grant: "g", Rows: rows, Max: 100, Window: time.Hour, ClearMax: 1000, MaxFailed: 5}
		if change != nil {
			change(c)
		}
	}
}

func withWindow(w time.Duration) func(*reveal.Charge) {
	return func(c *reveal.Charge) { c.Window = w }
}

// agreeStart is where every case's clock starts.
var agreeStart = time.Now().UTC().Truncate(time.Hour)

// slotOf is a window's slot length.
func slotOf(w time.Duration) time.Duration { return w / reveal.WindowSlots }

var agreeCases = []struct {
	name string
	ops  []agreeOp
}{
	{
		// A refused charge naming a longer window lengthens the grant's
		// window, as an allowed one does, so a replica configured with the
		// longer window imposes it even while the grant is at its ceiling.
		name: "a refused charge still lengthens the window",
		ops: []agreeOp{
			{charge: agreeCharge(1, nil), want: "ok"},
			{charge: agreeCharge(100, withWindow(2*time.Hour)), want: reveal.RefusedVolume},
			{advance: time.Hour + 2*slotOf(time.Hour), charge: agreeCharge(100, nil), want: reveal.RefusedVolume},
			{advance: time.Hour + 2*slotOf(2*time.Hour), charge: agreeCharge(100, nil), want: "ok"},
		},
	},
	{
		// The window's ceilings are reported before the run's, by every
		// State: a grant locked by failures says so.
		name: "failures are reported before bulk",
		ops: []agreeOp{
			{charge: agreeCharge(10, nil), want: "ok"},
			{refund: 0, rows: 10, failed: 10, window: time.Hour, want: "ok"},
			{charge: agreeCharge(4, func(c *reveal.Charge) {
				c.Run, c.BulkAbove, c.RunExpires = "run", 3, agreeStart.Add(24*time.Hour)
			}), want: reveal.RefusedFailures},
		},
	},
	{
		// The volume ceiling is reported before the rate's.
		name: "volume is reported before rate",
		ops: []agreeOp{
			{charge: agreeCharge(101, func(c *reveal.Charge) { c.Rate, c.Burst = 1, 10 }), want: reveal.RefusedVolume},
		},
	},
	{
		// A request the run refuses charges nothing, its rate bucket
		// included.
		name: "a run refusal leaves the rate bucket",
		ops: []agreeOp{
			{charge: agreeCharge(4, func(c *reveal.Charge) {
				c.Rate, c.Burst, c.Run, c.BulkAbove, c.RunExpires = 0.001, 10, "run", 5, agreeStart.Add(24*time.Hour)
			}), want: "ok"},
			{charge: agreeCharge(4, func(c *reveal.Charge) {
				c.Rate, c.Burst, c.Run, c.BulkAbove, c.RunExpires = 0.001, 10, "run", 5, agreeStart.Add(24*time.Hour)
			}), want: reveal.RefusedBulk},
			{charge: agreeCharge(6, func(c *reveal.Charge) { c.Rate, c.Burst = 0.001, 10 }), want: "ok"},
			{charge: agreeCharge(1, func(c *reveal.Charge) { c.Rate, c.Burst = 0.001, 10 }), want: reveal.RefusedRate},
		},
	},
	{
		// A refund credits the slot its charge was made in, though the
		// grant's window was lengthened in between.
		name: "a refund survives a lengthened window",
		ops: []agreeOp{
			{charge: agreeCharge(10, nil), want: "ok"},
			{charge: agreeCharge(1, withWindow(2*time.Hour)), want: "ok"},
			{refund: 0, rows: 10, window: time.Hour, want: "ok"},
			{used: true, window: 2 * time.Hour, want: "used=1"},
			{charge: agreeCharge(99, nil), want: "ok"},
			{charge: agreeCharge(1, nil), want: reveal.RefusedVolume},
		},
	},
	{
		// A refund credits nothing once its charge's slot has left the
		// window: what is charged since is not given back.
		name: "a refund of a slot gone from the window credits nothing",
		ops: []agreeOp{
			{charge: agreeCharge(10, nil), want: "ok"},
			{advance: time.Hour + 2*slotOf(time.Hour), charge: agreeCharge(5, nil), want: "ok"},
			{refund: 0, rows: 10, window: time.Hour, want: "ok"},
			{used: true, window: time.Hour, want: "used=5"},
		},
	},
	{
		// A refund never takes a count below zero.
		name: "a refund never credits below zero",
		ops: []agreeOp{
			{charge: agreeCharge(10, nil), want: "ok"},
			{refund: 0, rows: 50, window: time.Hour, want: "ok"},
			{used: true, window: time.Hour, want: "used=0"},
			{charge: agreeCharge(100, nil), want: "ok"},
			{charge: agreeCharge(1, nil), want: reveal.RefusedVolume},
		},
	},
	{
		// A window longer than MaxWindow is refused, not wrapped.
		name: "an overlong window is refused",
		ops: []agreeOp{
			{charge: agreeCharge(1, withWindow(reveal.MaxWindow+time.Microsecond)), want: "error"},
			{used: true, window: reveal.MaxWindow + time.Microsecond, want: "error"},
			{charge: agreeCharge(1, withWindow(reveal.MaxWindow)), want: "ok"},
		},
	},
	{
		// The client did not get the answer and asks again: charged once, in
		// the window and toward the run, and the run may go to its ceiling.
		name: "the same request again is not charged twice",
		ops: []agreeOp{
			{charge: agreeCharge(60, named("a", 70)), want: "ok"},
			{charge: agreeCharge(60, named("a", 70)), want: "repeat"},
			{charge: agreeCharge(60, named("a", 70)), want: "repeat"},
			{used: true, window: time.Hour, want: "used=60"},
			{charge: agreeCharge(10, named("b", 70)), want: "ok"},
			{charge: agreeCharge(1, named("c", 70)), want: reveal.RefusedBulk},
		},
	},
	{
		// Another name is another request.
		name: "another request is charged",
		ops: []agreeOp{
			{charge: agreeCharge(60, named("a", 1000)), want: "ok"},
			{charge: agreeCharge(60, named("b", 1000)), want: reveal.RefusedVolume},
			{charge: agreeCharge(40, named("b", 1000)), want: "ok"},
		},
	},
	{
		// A request that failed was given back, so its next try is charged.
		name: "a refunded request is charged at its next try",
		ops: []agreeOp{
			{charge: agreeCharge(60, named("a", 1000)), want: "ok"},
			{refund: 0, rows: 60, window: time.Hour, want: "ok"},
			{used: true, window: time.Hour, want: "used=0"},
			{charge: agreeCharge(60, named("a", 1000)), want: "ok"},
			{used: true, window: time.Hour, want: "used=60"},
		},
	},
	{
		// The first try is still at work when the second is let through, and
		// fails after it. The second revealed the values on the first one's
		// charge, so that stays; what failed is counted all the same.
		name: "a late refund does not take back what a repeat lives on",
		ops: []agreeOp{
			{charge: agreeCharge(60, named("a", 1000)), want: "ok"},
			{charge: agreeCharge(60, named("a", 1000)), want: "repeat"},
			{refund: 0, rows: 60, failed: 5, window: time.Hour, want: "ok"},
			{used: true, window: time.Hour, want: "used=60"},
			{charge: agreeCharge(1, nil), want: reveal.RefusedFailures},
			{charge: agreeCharge(60, named("a", 1000)), want: reveal.RefusedFailures},
		},
	},
	{
		// It is known for RepeatFor and no longer.
		name: "a request is forgotten after a while",
		ops: []agreeOp{
			{charge: agreeCharge(40, named("a", 1000)), want: "ok"},
			{advance: reveal.RepeatFor - time.Second, charge: agreeCharge(40, named("a", 1000)), want: "repeat"},
			{advance: time.Second, charge: agreeCharge(40, named("a", 1000)), want: "ok"},
			{used: true, window: time.Hour, want: "used=80"},
		},
	},
	{
		// The rate bounds requests, also one that is sent again.
		name: "a repeat takes from the rate",
		ops: []agreeOp{
			{charge: agreeCharge(6, func(c *reveal.Charge) { named("a", 1000)(c); c.Rate, c.Burst = 0.001, 10 }), want: "ok"},
			{charge: agreeCharge(6, func(c *reveal.Charge) { named("a", 1000)(c); c.Rate, c.Burst = 0.001, 10 }), want: reveal.RefusedRate},
		},
	},
	{
		// A name is a hash, and an export has none.
		name: "a repeat that is none is refused",
		ops: []agreeOp{
			{charge: agreeCharge(1, func(c *reveal.Charge) { c.Repeat = "again" }), want: "error"},
			{charge: agreeCharge(1, func(c *reveal.Charge) { named("a", 1000)(c); c.Export, c.ExportApproved = true, true }), want: "error"},
		},
	},
}

// named is the request called name, of a run that may reveal bulk.
func named(name string, bulk int64) func(*reveal.Charge) {
	return func(c *reveal.Charge) {
		sum := sha256.Sum256([]byte(name))
		c.Repeat = hex.EncodeToString(sum[:])
		c.Run, c.BulkAbove, c.RunExpires = "run", bulk, agreeStart.Add(24*time.Hour)
	}
}

// runAgree runs ops on st, whose clock clk is, and returns each step's answer.
func runAgree(t *testing.T, st reveal.State, clk *testClock, ops []agreeOp) []string {
	t.Helper()
	ctx := t.Context()
	got := make([]string, len(ops))
	outs := make([]reveal.Outcome, len(ops))
	names := make([]string, len(ops))
	runs := make([]string, len(ops))
	for i, op := range ops {
		clk.set(clk.now().Add(op.advance))
		now := clk.now()
		switch {
		case op.charge != nil:
			var c reveal.Charge
			op.charge(&c)
			c.Now = now
			out, err := st.Charge(ctx, c)
			outs[i], names[i], runs[i] = out, c.Repeat, c.Run
			if got[i] = answer(out.Refused, err); out.Repeat {
				got[i] = "repeat"
			}
		case op.used:
			n, err := st.Used(ctx, "g", op.window, now)
			if err != nil {
				got[i] = "error"
			} else {
				got[i] = fmt.Sprintf("used=%d", n)
			}
		default:
			of := outs[op.refund]
			err := st.Refund(ctx, reveal.Refund{Grant: "g", Window: op.window, Slot: of.Slot, SlotLen: of.SlotLen,
				Rows: op.rows, Failed: op.failed, Now: now, Run: runs[op.refund], Repeat: names[op.refund]})
			got[i] = answer("", err)
		}
	}
	return got
}

func answer(refused string, err error) string {
	switch {
	case err != nil:
		return "error"
	case refused == "":
		return "ok"
	}
	return refused
}

// PG vs MemoryState: one sequence, the same answers.
func TestStatesAgree(t *testing.T) {
	start := agreeStart
	for _, tc := range agreeCases {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			want := make([]string, len(tc.ops))
			for i, op := range tc.ops {
				want[i] = op.want
			}
			memClock := &testClock{t: start}
			mem := runAgree(t, reveal.NewMemoryStateOn(memClock.now), memClock, tc.ops)

			p := schema(t)()
			defer p.Close()
			s := store(t, p)
			pgClock := on(start, s)
			pg := runAgree(t, pgState{s}, pgClock, tc.ops)

			for i := range tc.ops {
				if mem[i] != pg[i] || mem[i] != want[i] {
					t.Errorf("step %d: memory %s, postgres %s; want %s", i, mem[i], pg[i], want[i])
				}
			}
		})
	}
}

// A window longer than MaxWindow is refused by name.
func TestOverlongWindowIsNamed(t *testing.T) {
	c := Charge{Grant: "g", Rows: 1, Max: 1, Window: MaxWindow + time.Microsecond, ClearMax: 1, MaxFailed: 1, Now: time.Now()}
	if err := ValidCharge(c); !errors.Is(err, ErrWindowTooLong) {
		t.Fatalf("charge: %v; want ErrWindowTooLong", err)
	}
	r := Refund{Grant: "g", Window: MaxWindow + time.Microsecond, Slot: 1, SlotLen: 1, Rows: 1, Now: time.Now()}
	if err := ValidRefund(r); !errors.Is(err, ErrWindowTooLong) {
		t.Fatalf("refund: %v; want ErrWindowTooLong", err)
	}
	if MaxWindow != reveal.MaxWindow || WindowSlots != reveal.WindowSlots {
		t.Fatal("revealstate and reveal disagree on MaxWindow or WindowSlots")
	}
}
