package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A mint must never need two pooled connections at once. artio-keyringd hung under
// load when it did: each request held a connection inside its transaction and
// then asked the pool for another to run the replication gate, so once
// concurrent callers passed half the pool every connection belonged to a
// request waiting for a second one (MINT-FINDINGS, 25 Sep, arm 3).
//
// There is no pgxmock in this module and the package does not test against
// mocks (see testStore), so the proof is in two parts:
//
//   - TestReplicationGateUsesOnlyTheGivenQuerier runs everywhere. The gate is
//     handed a recording querier on a Store with no pool at all: if any
//     statement went through s.pool instead it would panic on the nil pool.
//   - TestMintNeedsOneConnection* need ARTIO_KEYRING_TEST_DSN and skip without it.
//     They mint through a pool of exactly one connection, where a second
//     acquire can only ever block, under a deadline.

type fakeRow struct {
	vals []any
	err  error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	return assign(dest, r.vals)
}

func assign(dest, vals []any) error {
	if len(dest) != len(vals) {
		return fmt.Errorf("scan: %d dest for %d values", len(dest), len(vals))
	}
	for i, d := range dest {
		switch p := d.(type) {
		case *string:
			*p = vals[i].(string)
		case *bool:
			*p = vals[i].(bool)
		case *int:
			*p = vals[i].(int)
		case *int32:
			*p = vals[i].(int32)
		case *int64:
			*p = vals[i].(int64)
		case *time.Time:
			*p = vals[i].(time.Time)
		default:
			return fmt.Errorf("scan: unsupported %T", d)
		}
	}
	return nil
}

type fakeRows struct {
	rows [][]any
	i    int
}

func (r *fakeRows) Close()                                       {}
func (r *fakeRows) Err() error                                   { return nil }
func (r *fakeRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *fakeRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *fakeRows) Next() bool                                   { r.i++; return r.i <= len(r.rows) }
func (r *fakeRows) Scan(dest ...any) error                       { return assign(dest, r.rows[r.i-1]) }
func (r *fakeRows) Values() ([]any, error)                       { return r.rows[r.i-1], nil }
func (r *fakeRows) RawValues() [][]byte                          { return nil }
func (r *fakeRows) Conn() *pgx.Conn                              { return nil }
func (r *fakeRows) TypeMap() *pgtype.Map                         { return nil }

// recorder answers the gate's three statements as a primary with one standby.
type recorder struct {
	commit, names string
	standbys      [][]any
	seen          []string
}

func (q *recorder) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	q.seen = append(q.seen, "exec:"+strings.Fields(sql)[0])
	return pgconn.CommandTag{}, nil
}

func (q *recorder) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	q.seen = append(q.seen, "query:pg_stat_replication")
	return &fakeRows{rows: q.standbys}, nil
}

func (q *recorder) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	q.seen = append(q.seen, "queryrow:settings")
	return fakeRow{vals: []any{q.commit, q.names, false, 170000}}
}

// standby is its line of pg_stat_replication, on a primary that has flushed to 100.
func standby(state string, replay int64) []any {
	return []any{"kr-sb", state, int32(7), time.Unix(1, 0), int64(100), replay, int64(100)}
}

func TestReplicationGateUsesOnlyTheGivenQuerier(t *testing.T) {
	ctx := context.Background()
	s := &Store{} // no pool: any use of s.pool panics
	s.standbys.judge([]standbyNow{{name: "kr-sb", conn: connection{pid: 7, since: time.Unix(1, 0)}, flush: 90, replay: 90}}, 90)
	s.standbys.asked(s.standbys.unasked(), 100)

	q := &recorder{commit: "on", names: "kr-sb", standbys: [][]any{standby("sync", 100)}}
	enforcing, err := s.replicationGate(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	if !enforcing {
		t.Error("enforcing = false with a standby in sync")
	}
	want := []string{"queryrow:settings", "query:pg_stat_replication", "exec:UPDATE"}
	if fmt.Sprint(q.seen) != fmt.Sprint(want) {
		t.Errorf("statements on the querier = %v, want %v", q.seen, want)
	}

	// Refused, still without touching the pool, and without engaging the
	// ratchet.
	q = &recorder{commit: "on", names: "kr-sb", standbys: [][]any{standby("async", 100)}}
	if _, err := s.replicationGate(ctx, q); !errors.Is(err, ErrReplicationNotEnforced) {
		t.Errorf("err = %v, want ErrReplicationNotEnforced", err)
	}
	for _, st := range q.seen {
		if strings.HasPrefix(st, "exec:") {
			t.Errorf("ratchet engaged on a refused gate: %v", q.seen)
		}
	}

	// Nobody waits here, with a transaction open: one that has not shown that it follows is
	// a refusal, and another goroutine asks it (which has no pool to ask with, here).
	s = &Store{}
	s.standbys.asking = make(chan struct{})
	q = &recorder{commit: "on", names: "kr-sb", standbys: [][]any{standby("sync", 100)}}
	if _, err := s.replicationGate(ctx, q); !errors.Is(err, ErrReplicationNotEnforced) {
		t.Errorf("err = %v, want ErrReplicationNotEnforced", err)
	}
	if len(q.seen) != 2 {
		t.Errorf("statements on the querier: %v", q.seen)
	}

	// A skip still reads the status (to mark keys honestly), on the querier.
	s.skipReplicationGate, s.skipReason, s.skipUntil = true, "test", time.Now().Add(time.Hour)
	q = &recorder{commit: "local", names: ""}
	enforcing, err = s.replicationGate(ctx, q)
	if err != nil || enforcing {
		t.Errorf("skip: enforcing=%v err=%v, want false, nil", enforcing, err)
	}
	if len(q.seen) == 0 {
		t.Error("skip: status was not read on the querier")
	}
}

// oneConnStore is testStore's store re-pointed at a pool capped at max
// connections, on the same per-test schema.
func oneConnStore(t *testing.T, max int32, skipGate bool) *Store {
	t.Helper()
	base, pool := testStore(t)
	cfg := pool.Config()
	cfg.MaxConns = max
	cfg.MinConns = 0
	small, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(small.Close)
	o := Options{Pool: small, Operational: base.op, Restricted: base.restricted}
	if skipGate {
		o.SkipRepGate, o.SkipRepReason = true, "single-node test database"
	}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// With the gate skipped the mint still reads replication status, which is the
// read that used to go through the pool: on a one-connection pool it blocked
// for ever.
func TestMintNeedsOneConnection(t *testing.T) {
	s := oneConnStore(t, 1, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	got, err := s.Keys(ctx, "d", []string{"a:1", "b:2", "c:3"})
	if err != nil {
		t.Fatalf("mint on a one-connection pool: %v (a deadline here means a second connection was needed)", err)
	}
	for _, k := range got {
		if !k.Minted {
			t.Errorf("%s not minted", k.Subject)
		}
	}
}

// The full gate, unskipped, against a single node: it must refuse, not hang.
func TestMintGateNeedsOneConnection(t *testing.T) {
	s := oneConnStore(t, 1, false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := s.Keys(ctx, "d", []string{"a:1"})
	if !errors.Is(err, ErrReplicationNotEnforced) {
		t.Fatalf("err = %v, want ErrReplicationNotEnforced (a deadline means a second connection was needed)", err)
	}
}

// Many more concurrent callers than connections: every one completes. Under
// the old code this hung as soon as callers exceeded half the pool.
func TestMintManyCallersSmallPool(t *testing.T) {
	const conns, callers = 4, 64
	s := oneConnStore(t, conns, true)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.Keys(ctx, "d", []string{fmt.Sprintf("s:%d:a", i), fmt.Sprintf("s:%d:b", i)})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("%d callers on %d connections: %v", callers, conns, err)
		}
	}
}
