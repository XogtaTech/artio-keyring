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
	return Charge{Grant: "recon", Rows: rows, Max: 1000, Window: time.Hour, Now: now}
}

func TestRestartKeepsTheCounts(t *testing.T) {
	open := schema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	p := open()
	s := store(t, p)
	run := Charge{Grant: "recon", Rows: 200, Max: 1000, Window: time.Hour, Now: now,
		Run: "run-a", RunExpires: now.Add(time.Hour), BulkAbove: 300}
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
	// The window still ends on time.
	if used, _ := s2.Used(ctx, "recon", time.Hour, now.Add(time.Hour)); used != 0 {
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
		return Charge{Grant: "recon", Rows: rows, Max: 10_000, Window: time.Hour, Now: now,
			Run: "run-a", RunExpires: now.Add(time.Hour), BulkAbove: 150}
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
		return Charge{Grant: "recon", Rows: rows, Max: 1_000_000, Window: time.Hour, Now: at, Rate: 10, Burst: 20}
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
