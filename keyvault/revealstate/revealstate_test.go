package revealstate

import (
	"context"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xogtatech/artio-keyring/core/pgschema"
)

// These tests need a real Postgres; they read ARTIO_KEYRING_TEST_DSN, which CI
// sets, and skip without it. Each opens its own pools on one schema, so a
// "replica" is a second Store over a second pool and a "restart" is a Store
// over a new pool after the first is closed.

func testDSN(t *testing.T) string {
	t.Helper()
	d := os.Getenv("ARTIO_KEYRING_TEST_DSN")
	if d == "" {
		d = os.Getenv("TOKENIZATION_TEST_DSN")
	}
	if d == "" {
		t.Skip("ARTIO_KEYRING_TEST_DSN (or TOKENIZATION_TEST_DSN) not set")
	}
	return d
}

// schema makes an empty schema for the test and returns a function opening a
// pool on it.
func schema(t *testing.T) func() *pgxpool.Pool {
	t.Helper()
	dsn := testDSN(t)
	ctx := context.Background()
	name := "rs_" + strings.ToLower(strings.NewReplacer("/", "_", "-", "_").Replace(t.Name()))
	if len(name) > 60 {
		name = name[:60]
	}
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+name+" CASCADE; CREATE SCHEMA "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, err := pgxpool.New(context.Background(), dsn)
		if err == nil {
			_, _ = c.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+name+" CASCADE")
			c.Close()
		}
	})
	open := func() *pgxpool.Pool {
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = name
		p, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := open()
	defer p.Close()
	if _, err := p.Exec(ctx, Schema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	return open
}

func store(t *testing.T, p *pgxpool.Pool) *Store {
	t.Helper()
	s, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func charge(rows int64, now time.Time) Charge {
	return Charge{Grant: "recon", Rows: rows, Max: 1000, Window: time.Hour, Now: now,
		ClearMax: 1_000_000, MaxFailed: 1_000_000}
}

func TestRestartKeepsTheCounts(t *testing.T) {
	open := schema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	p := open()
	s := store(t, p)
	run := charge(200, now)
	run.Run, run.RunExpires, run.BulkAbove = "run-a", now.Add(time.Hour), 300
	if out, err := s.Charge(ctx, run); err != nil || out.Refused != "" {
		t.Fatalf("first charge: %v %v", out, err)
	}
	p.Close() // the process stops

	p2 := open()
	defer p2.Close()
	s2 := store(t, p2)
	if used, err := s2.Used(ctx, "recon", time.Hour, now); err != nil || used != 200 {
		t.Fatalf("after a restart used = %d, %v; want 200", used, err)
	}
	run.Rows = 101
	if out, _ := s2.Charge(ctx, run); out.Refused != RefusedBulk {
		t.Fatalf("after a restart the run's count was reset: %v", out)
	}
	// The window still ends on time: a window and a slot later.
	if used, _ := s2.Used(ctx, "recon", time.Hour, now.Add(time.Hour+2*time.Minute)); used != 0 {
		t.Fatalf("a spent window was carried past its end: %d", used)
	}
}

// Two replicas racing for one ceiling: the total charged never exceeds it,
// and exactly the ceiling's worth is allowed.
func TestTwoInstancesShareOneCeiling(t *testing.T) {
	open := schema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	pa, pb := open(), open()
	defer pa.Close()
	defer pb.Close()
	a, b := store(t, pa), store(t, pb)

	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		s := a
		if i%2 == 1 {
			s = b
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := s.Charge(ctx, charge(50, now))
			if err != nil {
				t.Error(err)
				return
			}
			if out.Refused == "" {
				allowed.Add(50)
			} else if out.Refused != RefusedVolume {
				t.Errorf("refused %q", out.Refused)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 1000 {
		t.Fatalf("allowed %d across two instances, want exactly the ceiling of 1000", allowed.Load())
	}
	for _, s := range []*Store{a, b} {
		if used, _ := s.Used(ctx, "recon", time.Hour, now); used != 1000 {
			t.Fatalf("used %d", used)
		}
	}
}

// bulk_above holds for a run whose requests land on different instances, and
// a refusal by it charges nothing anywhere.
func TestBulkBoundaryHoldsAcrossInstances(t *testing.T) {
	open := schema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	pa, pb := open(), open()
	defer pa.Close()
	defer pb.Close()
	a, b := store(t, pa), store(t, pb)
	c := func(rows int64) Charge {
		ch := charge(rows, now)
		ch.Max, ch.Run, ch.RunExpires, ch.BulkAbove = 10_000, "run-a", now.Add(time.Hour), 150
		return ch
	}
	if out, err := a.Charge(ctx, c(100)); err != nil || out.Refused != "" {
		t.Fatalf("a: %v %v", out, err)
	}
	if out, err := b.Charge(ctx, c(50)); err != nil || out.Refused != "" {
		t.Fatalf("b, to the boundary: %v %v", out, err)
	}
	if out, _ := a.Charge(ctx, c(1)); out.Refused != RefusedBulk {
		t.Fatalf("a, above the boundary: %v", out)
	}
	if out, _ := b.Charge(ctx, c(1)); out.Refused != RefusedBulk {
		t.Fatalf("b, above the boundary: %v", out)
	}
	if used, _ := a.Used(ctx, "recon", time.Hour, now); used != 150 {
		t.Fatalf("a bulk refusal charged the window: used %d", used)
	}
	// Concurrent requests of one run on two instances cannot both cross it.
	other := func(rows int64) Charge {
		ch := c(rows)
		ch.Run = "run-b"
		return ch
	}
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		s := a
		if i%2 == 1 {
			s = b
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, err := s.Charge(ctx, other(10)); err == nil && out.Refused == "" {
				allowed.Add(10)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 150 {
		t.Fatalf("run-b revealed %d across two instances, bulk_above is 150", allowed.Load())
	}
	// Once the run's tokens have expired its count starts again.
	later := c(100)
	later.Now = now.Add(2 * time.Hour)
	later.RunExpires = later.Now.Add(time.Hour)
	if out, err := b.Charge(ctx, later); err != nil || out.Refused != "" {
		t.Fatalf("after the run's tokens expired: %v %v", out, err)
	}
}

func TestRateBucketIsShared(t *testing.T) {
	open := schema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	pa, pb := open(), open()
	defer pa.Close()
	defer pb.Close()
	a, b := store(t, pa), store(t, pb)
	c := func(rows int64, at time.Time) Charge {
		ch := charge(rows, at)
		ch.Max, ch.Rate, ch.Burst = 1_000_000, 10, 20
		return ch
	}
	if out, err := a.Charge(ctx, c(15, now)); err != nil || out.Refused != "" {
		t.Fatalf("a: %v %v", out, err)
	}
	out, err := b.Charge(ctx, c(10, now))
	if err != nil || out.Refused != RefusedRate || out.RetryAfter < 400*time.Millisecond || out.RetryAfter > 600*time.Millisecond {
		t.Fatalf("b drew on a full bucket: %v %v", out, err)
	}
	if used, _ := a.Used(ctx, "recon", time.Hour, now); used != 15 {
		t.Fatalf("a rate refusal charged the window: used %d", used)
	}
	if out, err := b.Charge(ctx, c(10, now.Add(time.Second))); err != nil || out.Refused != "" {
		t.Fatalf("after a refill: %v %v", out, err)
	}
	if out, _ := a.Charge(ctx, c(21, now.Add(time.Hour))); out.Refused != RefusedRate {
		t.Fatalf("above the burst: %v", out)
	}
}

// bulk_above is the grant's, not only the run's: what a grant reveals in the
// clear in its window is held to ClearMax whatever the runs, on every
// instance, and concurrently.
func TestClearCountIsPerGrantAcrossRunsAndInstances(t *testing.T) {
	open := schema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	pa, pb := open(), open()
	defer pa.Close()
	defer pb.Close()
	a, b := store(t, pa), store(t, pb)
	c := func(rows int64, run string) Charge {
		ch := charge(rows, now)
		ch.Max, ch.ClearMax = 1_000_000, 150
		ch.Run, ch.RunExpires, ch.BulkAbove = run, now.Add(time.Hour), 150
		return ch
	}
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		s := a
		if i%2 == 1 {
			s = b
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := s.Charge(ctx, c(10, "run-"+strings.Repeat("x", i+1)))
			if err != nil {
				t.Error(err)
				return
			}
			if out.Refused == "" {
				allowed.Add(10)
			} else if out.Refused != RefusedBulk {
				t.Errorf("refused %q", out.Refused)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 150 {
		t.Fatalf("30 runs revealed %d in the clear across two instances, bulk_above is 150", allowed.Load())
	}
	// Exports are counted apart: an approved grant's export is not held to it.
	exp := charge(500, now)
	exp.Max, exp.Export, exp.ExportApproved = 1_000_000, true, true
	if out, err := a.Charge(ctx, exp); err != nil || out.Refused != "" {
		t.Fatalf("approved export: %v %v", out, err)
	}
}

// An unapproved grant's exports together are held to ExportMax per window.
func TestUnapprovedExportsArePerGrant(t *testing.T) {
	open := schema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := open()
	defer p.Close()
	s := store(t, p)
	exp := func(rows int64) Charge {
		ch := charge(rows, now)
		ch.Max, ch.Export, ch.ExportMax = 1_000_000, true, 100
		return ch
	}
	for i := 0; i < 2; i++ {
		if out, err := s.Charge(ctx, exp(50)); err != nil || out.Refused != "" {
			t.Fatalf("export %d: %v %v", i, out, err)
		}
	}
	if out, _ := s.Charge(ctx, exp(1)); out.Refused != RefusedApproval {
		t.Fatalf("past the threshold in aggregate: %v", out)
	}
}

// The window slides: what was charged just before a boundary still counts
// just after it.
func TestWindowSlides(t *testing.T) {
	open := schema(t)
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	p := open()
	defer p.Close()
	s := store(t, p)
	at := func(rows int64, now time.Time) Charge {
		ch := charge(rows, now)
		ch.Max, ch.Window = 4, 2*time.Minute
		return ch
	}
	if out, _ := s.Charge(ctx, at(1, t0)); out.Refused != "" {
		t.Fatal(out)
	}
	if out, _ := s.Charge(ctx, at(3, t0.Add(2*time.Minute-time.Second))); out.Refused != "" {
		t.Fatal(out)
	}
	if out, _ := s.Charge(ctx, at(4, t0.Add(2*time.Minute+time.Second))); out.Refused != RefusedVolume {
		t.Fatalf("just past the boundary: %v", out)
	}
	// The first value has aged out a window and a slot after it.
	if out, _ := s.Charge(ctx, at(1, t0.Add(2*time.Minute+5*time.Second))); out.Refused != "" {
		t.Fatalf("the first value has aged out: %v", out)
	}
	if out, _ := s.Charge(ctx, at(4, t0.Add(4*time.Minute+10*time.Second))); out.Refused != "" {
		t.Fatalf("a window later: %v", out)
	}
}

// A refund gives back the window, the clear count and the run, and counts
// failures toward MaxFailed, which refuses once reached.
func TestRefundGivesBackAndCountsFailures(t *testing.T) {
	open := schema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := open()
	defer p.Close()
	s := store(t, p)
	c := charge(10, now)
	c.Max, c.ClearMax, c.MaxFailed = 10, 10, 15
	c.Run, c.RunExpires, c.BulkAbove = "run-a", now.Add(time.Hour), 10
	out, err := s.Charge(ctx, c)
	if err != nil || out.Refused != "" {
		t.Fatalf("charge: %v %v", out, err)
	}
	if err := s.Refund(ctx, Refund{Grant: "recon", Window: time.Hour, Slot: out.Slot, Rows: 10,
		Run: "run-a", Failed: 10, Now: now}); err != nil {
		t.Fatal(err)
	}
	if used, _ := s.Used(ctx, "recon", time.Hour, now); used != 0 {
		t.Fatalf("used %d after the refund", used)
	}
	// The window, the clear count and the run are all whole again.
	out, err = s.Charge(ctx, c)
	if err != nil || out.Refused != "" {
		t.Fatalf("after the refund: %v %v", out, err)
	}
	if err := s.Refund(ctx, Refund{Grant: "recon", Window: time.Hour, Slot: out.Slot, Rows: 10,
		Run: "run-a", Failed: 10, Now: now}); err != nil {
		t.Fatal(err)
	}
	// 20 failed, MaxFailed 15: the grant refuses.
	if out, _ := s.Charge(ctx, c); out.Refused != RefusedFailures {
		t.Fatalf("past MaxFailed: %v", out)
	}
	// A vault-side failure refunds without counting.
	c2 := c
	c2.Grant, c2.Run = "other", ""
	out, _ = s.Charge(ctx, c2)
	if err := s.Refund(ctx, Refund{Grant: "other", Window: time.Hour, Slot: out.Slot, Rows: 10, Now: now}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		out, _ := s.Charge(ctx, c2)
		if out.Refused != "" {
			t.Fatalf("uncounted refund %d: %v", i, out)
		}
		_ = s.Refund(ctx, Refund{Grant: "other", Window: time.Hour, Slot: out.Slot, Rows: 10, Now: now})
	}
}

// A ceiling of zero is never "no ceiling": such a charge is an error.
func TestZeroCeilingsAreRefused(t *testing.T) {
	open := schema(t)
	p := open()
	defer p.Close()
	s := store(t, p)
	now := time.Now()
	for name, mut := range map[string]func(*Charge){
		"max":        func(c *Charge) { c.Max = 0 },
		"clear":      func(c *Charge) { c.ClearMax = 0 },
		"failed":     func(c *Charge) { c.MaxFailed = 0 },
		"export max": func(c *Charge) { c.Export, c.ExportMax = true, 0 },
	} {
		c := charge(1, now)
		mut(&c)
		if _, err := s.Charge(context.Background(), c); err == nil {
			t.Errorf("%s: a zero ceiling was charged", name)
		}
	}
}

func TestPingNeedsTheTables(t *testing.T) {
	dsn := testDSN(t)
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "rs_no_such_schema"
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, _ := New(p)
	if err := s.Ping(ctx); err == nil {
		t.Fatal("Ping passed without the tables")
	}
}

// Keyring's schema carries these tables, word for word.
func TestKeyringSchemaCarriesTheTables(t *testing.T) {
	if !strings.Contains(pgschema.SQL, Schema) {
		t.Fatal("core/pgschema/schema.sql does not carry revealstate.Schema")
	}
}

// A refund lands though the request that was charged has been cancelled: a
// caller gone mid-reveal does not leave its grant charged.
func TestRefundLandsAfterTheCallerCancels(t *testing.T) {
	open := schema(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := open()
	defer p.Close()
	s := store(t, p)
	c := charge(10, now)
	c.Max = 10
	c.Run, c.RunExpires, c.BulkAbove = "run-a", now.Add(time.Hour), 10
	ctx, cancel := context.WithCancel(context.Background())
	out, err := s.Charge(ctx, c)
	if err != nil || out.Refused != "" {
		t.Fatalf("charge: %v %v", out, err)
	}
	cancel() // the client goes away mid-reveal
	if err := s.Refund(ctx, Refund{Grant: "recon", Window: time.Hour, Slot: out.Slot, Rows: 10,
		Run: "run-a", Now: now}); err != nil {
		t.Fatalf("refund after the caller cancelled: %v", err)
	}
	if used, err := s.Used(context.Background(), "recon", time.Hour, now); err != nil || used != 0 {
		t.Fatalf("used %d, %v after the refund; the grant stayed charged", used, err)
	}
	if out, err := s.Charge(context.Background(), c); err != nil || out.Refused != "" {
		t.Fatalf("the window and the run are whole again: %v %v", out, err)
	}
}
