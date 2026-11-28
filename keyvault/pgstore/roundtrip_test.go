package pgstore

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/pgschema"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

// countingTracer counts the SQL statements a call actually issues.
//
// Counted rather than timed, because the thing being asserted is a shape and
// not a speed: a per-subject implementation is slow on this laptop and would
// be slow in a different way on other hardware, but it is always O(n).
type countingTracer struct{ n atomic.Int64 }

func (t *countingTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn,
	_ pgx.TraceQueryStartData) context.Context {
	t.n.Add(1)
	return ctx
}
func (t *countingTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// A batch of subjects must cost a bounded number of statements, not one each.
//
// It used to be one INSERT ... RETURNING per key minted plus one
// dataset_sighting insert per subject on every batch. Ten million subjects
// meant twenty million round trips, and a run that should take minutes took
// fifty-two — a number that reads like the price of per-subject keys and is
// the price of a loop.
func TestKeysDoesNotIssueAStatementPerSubject(t *testing.T) {
	dsn := os.Getenv("ARTIO_KEYRING_TEST_DSN")
	if dsn == "" {
		t.Skip("ARTIO_KEYRING_TEST_DSN is not set; run `make test-db` first")
	}
	ctx := context.Background()
	schema := "t_roundtrip"

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"DROP SCHEMA IF EXISTS " + schema + " CASCADE", "CREATE SCHEMA " + schema,
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	admin.Close()

	tracer := &countingTracer{}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		pool.Close()
		a, err := pgxpool.New(context.Background(), dsn)
		if err == nil {
			defer a.Close()
			_, _ = a.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
		}
	}()
	if _, err := pool.Exec(ctx, pgschema.SQL); err != nil {
		t.Fatal(err)
	}

	mk := func(label string) *subjectkey.Set {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		k, err := subjectkey.NewKEK(raw, 1, label)
		if err != nil {
			t.Fatal(err)
		}
		set, err := subjectkey.NewSet(k)
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	s, err := New(Options{
		Pool: pool, Operational: mk("operational"), Restricted: mk("restricted"),
		SkipRepGate: true, SkipRepReason: "single-node test database",
	})
	if err != nil {
		t.Fatal(err)
	}

	const n = 5000
	subjects := make([]string, n)
	for i := range subjects {
		subjects[i] = fmt.Sprintf("customer:%d", i)
	}

	// Cold: every subject is new, so this is the mint path.
	tracer.n.Store(0)
	if _, err := s.Keys(ctx, "d", subjects); err != nil {
		t.Fatal(err)
	}
	cold := tracer.n.Load()

	// Warm: every subject resolves. This path used to issue a sighting insert
	// per subject even though nothing was minted.
	tracer.n.Store(0)
	if _, err := s.Keys(ctx, "d", subjects); err != nil {
		t.Fatal(err)
	}
	warm := tracer.n.Load()

	// Generous: begin, a few reads, the batched writes, commit. What matters
	// is that it does not scale with n.
	const ceiling = 20
	if cold > ceiling {
		t.Errorf("minting %d subjects issued %d statements, want at most %d — "+
			"that is %.1f per subject, which is a loop", n, cold, ceiling, float64(cold)/n)
	}
	if warm > ceiling {
		t.Errorf("resolving %d subjects issued %d statements, want at most %d — "+
			"the warm path is doing per-subject work too", n, warm, ceiling)
	}
	t.Logf("%d subjects: %d statements cold, %d warm", n, cold, warm)
}

var _ = strings.TrimSpace
