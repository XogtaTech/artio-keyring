package pgstore

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
)

// sqlRecorder is a pgx tracer that keeps the text of every statement.
type sqlRecorder struct {
	mu  sync.Mutex
	sql []string
}

func (r *sqlRecorder) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	r.mu.Lock()
	r.sql = append(r.sql, d.SQL)
	r.mu.Unlock()
	return ctx
}
func (r *sqlRecorder) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (r *sqlRecorder) statements() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.sql...)
}

// tracedStore is another process over the same database whose every statement
// is recorded.
func tracedStore(t *testing.T, s *Store) (*Store, *sqlRecorder) {
	t.Helper()
	rec := &sqlRecorder{}
	cfg := s.pool.Config().Copy()
	cfg.ConnConfig.Tracer = rec
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s2, err := New(Options{
		Pool: pool, Operational: s.op, Restricted: s.restricted,
		SkipRepGate: true, SkipRepReason: "single-node test database",
		Metrics: metrics.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return s2, rec
}

// A readiness probe must not scan the estate. Ping is a SELECT 1, coverage is
// read once and then served from the snapshot, and nothing the probes run
// groups or counts the subject table.
func TestReadinessProbesDoNotScanTheSubjectTable(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", subjectsN(5)); err != nil {
		t.Fatal(err)
	}
	p, rec := tracedStore(t, s)

	for i := 0; i < 25; i++ {
		if err := p.Ping(ctx); err != nil {
			t.Fatal(err)
		}
		snap, err := p.CachedCoverage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !snap.Has(1) || snap.Has(2) || len(snap.Versions) != 1 {
			t.Fatalf("coverage = %v", snap.Versions)
		}
	}
	if n := p.CoverageReads(); n != 1 {
		t.Errorf("25 probes read coverage %d times, want once", n)
	}
	for _, q := range rec.statements() {
		l := strings.ToLower(q)
		if strings.Contains(l, "group by") || strings.Contains(l, "count(") {
			t.Errorf("a probe ran a grouping statement: %s", q)
		}
	}
	var pings int
	for _, q := range rec.statements() {
		if strings.TrimSpace(q) == "SELECT 1" {
			pings++
		}
	}
	if pings != 25 {
		t.Errorf("%d SELECT 1 statements, want 25", pings)
	}
}

// With the refresh loop running, probes never read; the loop does, on its
// schedule, and the snapshot follows the table.
func TestBackgroundRefreshKeepsTheSnapshotCurrent(t *testing.T) {
	s, _ := testStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := s.Keys(ctx, "d", subjectsN(4)); err != nil {
		t.Fatal(err)
	}
	s.StartCoverageRefresh(ctx, 40*time.Millisecond, time.Minute)

	deadline := time.Now().Add(5 * time.Second)
	for s.CoverageReads() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.CoverageReads() < 3 {
		t.Fatal("the loop is not refreshing")
	}
	before := s.CoverageReads()
	for i := 0; i < 10; i++ {
		if _, err := s.CachedCoverage(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if grew := s.CoverageReads() - before; grew > 1 {
		t.Errorf("probes triggered %d reads beside the loop", grew)
	}

	// A vault gets its KEKs when it starts, and not while the loop runs.
	cancel()
	for running := true; running; time.Sleep(5 * time.Millisecond) {
		s.coverage.mu.RLock()
		running = s.coverage.running
		s.coverage.mu.RUnlock()
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	grow(t, s, 2)
	s.StartCoverageRefresh(ctx, 40*time.Millisecond, time.Minute)
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 2, 1, nil); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		snap, err := s.CachedCoverage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if snap.Has(1) && snap.Has(2) {
			if got := s.RetirableFrom(snap); len(got) != 0 {
				t.Errorf("retirable = %v mid-rotation", got)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("snapshot never saw the rotation: %v", snap.Versions)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The version scan agrees with the table, including when it is empty and when
// erased rows are the only ones left on a version.
func TestCoverageVersionsMatchTheTable(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if c, err := s.coverageWithin(ctx, time.Minute); err != nil || len(c.Versions) != 0 {
		t.Fatalf("empty table: %v %v", c, err)
	}
	if _, err := s.Keys(ctx, "d", subjectsN(3)); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 2, 1, nil); err != nil {
		t.Fatal(err)
	}
	c, err := s.coverageWithin(ctx, time.Minute)
	v := c.Versions
	if err != nil || !v[1] || !v[2] || len(v) != 2 {
		t.Fatalf("mid-rotation versions = %v %v", v, err)
	}
	full, err := s.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for ver, n := range full.ByVersion {
		if (n > 0) != v[ver] {
			t.Errorf("version %d: table has %d rows, scan says %v", ver, n, v[ver])
		}
	}
}
