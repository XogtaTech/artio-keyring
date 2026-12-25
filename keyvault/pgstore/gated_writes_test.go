package pgstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The writes a failover must not lose are gated on synchronous replication as
// minting is: durabilityGate says what losing each would mean.
//
// Two groups. The tests against ARTIO_KEYRING_TEST_DSN (a single node, so
// there is never a standby) cover the refusal, the skip and the pool. The
// TestDR* tests need the topology deploy/testenv/up.sh builds, and cover what
// a real standby does. They skip without ARTIO_KEYRING_DR_PRIMARY_DSN;
// `make test-dr` and the CI dr job set it.

// gated is s on the same database and KEKs, with the replication gate on.
func gated(t *testing.T, s *Store, pool *pgxpool.Pool) *Store {
	t.Helper()
	g, err := New(Options{Pool: pool, Operational: s.op, Restricted: s.restricted, Classes: s.classes})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// contents is every row a gated operation can change, so
// "nothing changed" is a comparison and not a list of things to remember.
func contents(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var out strings.Builder
	for _, table := range []string{
		"subject", "retained_copy", "erasure_event", "purge_event", "rotation_event", "vault_state",
		"identity_link", "investigation_event", "dataset_sighting",
	} {
		var rows string
		if err := pool.QueryRow(context.Background(),
			`SELECT coalesce(string_agg(x::text, E'\n' ORDER BY x::text), '') FROM `+table+` x`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "%s:\n%s\n", table, rows)
	}
	return out.String()
}

// gatedWrites is every gated operation, each with something to do: seed gives
// customer:1 a key on version 1 and an expired retained copy.
var gatedWrites = []struct {
	name string
	run  func(context.Context, *Store) error
}{
	{"erase", func(ctx context.Context, s *Store) error {
		att, err := s.Shred(ctx, "customer:1", "DSR-1")
		if err != nil && att != nil {
			return errors.New("an attestation came back with the error")
		}
		return err
	}},
	{"purge", func(ctx context.Context, s *Store) error {
		_, err := s.Purge(ctx, "", "scheduled sweep", false)
		return err
	}},
	{"purge early", func(ctx context.Context, s *Store) error {
		_, err := s.Purge(ctx, "customer:1", "hold vacated", true)
		return err
	}},
	{"rotate", func(ctx context.Context, s *Store) error {
		_, err := s.Rotate(ctx, 1, approved(1, 2), 10, 0, nil)
		return err
	}},
	{"link", func(ctx context.Context, s *Store) error {
		_, err := s.Link(ctx, "customer:1", "MC:1", "MDM", "M-1")
		return err
	}},
	{"hold", func(ctx context.Context, s *Store) error {
		_, err := s.KeysWithRetention(ctx, "d", "brief", []string{"customer:1"})
		return err
	}},
	{"investigate", func(ctx context.Context, s *Store) error {
		inv, err := s.Investigate(ctx, "customer:1", "FIU", "SAR-1")
		if err != nil && inv != nil {
			return errors.New("a key came back with the error")
		}
		return err
	}},
}

func seed(t *testing.T, s *Store, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	s.classes = Classes{"brief": 1}
	if _, err := s.KeysWithRetention(ctx, "d", "brief", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE retained_copy SET expires_at = now() - interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)
}

func TestGatedWritesAreRefusedWithoutAStandby(t *testing.T) {
	for _, op := range gatedWrites {
		t.Run(op.name, func(t *testing.T) {
			s, pool := testStore(t)
			ctx := context.Background()
			seed(t, s, pool)
			g := gated(t, s, pool)
			if err := g.LoadIndex(ctx); err != nil {
				t.Fatal(err)
			}
			before := contents(t, pool)

			if err := op.run(ctx, g); !errors.Is(err, ErrReplicationNotEnforced) {
				t.Fatalf("err = %v, want ErrReplicationNotEnforced", err)
			}
			if after := contents(t, pool); after != before {
				t.Errorf("the refusal changed the vault\nbefore:\n%s\nafter:\n%s", before, after)
			}
			// Nor in memory: an index that tombstoned the subject would refuse
			// the key of someone who was never erased.
			if _, err := g.Keys(ctx, "d", []string{"customer:1"}); err != nil {
				t.Errorf("the subject no longer resolves after a refused %s: %v", op.name, err)
			}
			// The same request succeeds once the gate allows it.
			if err := op.run(ctx, s); err != nil {
				t.Errorf("retry: %v", err)
			}
		})
	}
}

// What has nothing to destroy keeps its own answer rather than reporting a
// replication outage that is not what is wrong.
func TestRefusalsThatWriteNothingAreNotGated(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	s.classes = Classes{"aml": 2555}
	if _, err := s.KeysWithRetention(ctx, "d", "aml", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	g := gated(t, s, pool)

	if _, err := g.Shred(ctx, "nobody:1", "DSR"); err == nil || !strings.Contains(err.Error(), "unknown subject") {
		t.Errorf("unknown subject: %v", err)
	}
	if _, err := g.Purge(ctx, "customer:1", "sweep", false); !errors.Is(err, ErrHoldLive) {
		t.Errorf("live hold: %v, want ErrHoldLive", err)
	}
	if _, err := g.Investigate(ctx, "nobody:1", "FIU", "SAR-1"); !errors.Is(err, ErrNoRetainedCopy) {
		t.Errorf("no retained copy: %v, want ErrNoRetainedCopy", err)
	}
	if got, err := g.Purge(ctx, "", "sweep", false); err != nil || len(got) != 0 {
		t.Errorf("a sweep with nothing due: %v, %v", got, err)
	}
}

// The override is the mint's: the same skip, the same window, the same error
// when it lapses. An attestation made under it says so.
func TestErasureFollowsTheSameSkip(t *testing.T) {
	base, pool := testStore(t)
	ctx := context.Background()
	s := gated(t, base, pool)
	if err := s.AuthoriseSkip(ctx, "single-node laptop", AcknowledgementPhrase, 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "d", []string{"a:1", "b:2"}); err != nil {
		t.Fatal(err)
	}
	att, err := s.Shred(ctx, "a:1", "DSR-1")
	if err != nil {
		t.Fatalf("erasing inside the window: %v", err)
	}
	if att.ConfirmedOnStandby {
		t.Error("the attestation claims a standby confirmed it; there is none")
	}

	time.Sleep(350 * time.Millisecond)
	before := contents(t, pool)
	if _, err := s.Shred(ctx, "b:2", "DSR-2"); !errors.Is(err, ErrSkipExpired) {
		t.Errorf("err = %v, want ErrSkipExpired", err)
	}
	if after := contents(t, pool); after != before {
		t.Error("an erasure refused after the window changed the vault")
	}
}

// The gate runs on the transaction that does the destroying. A second pooled
// connection would never come here: the pool has one.
func TestGatedWritesNeedOneConnection(t *testing.T) {
	for _, mode := range []string{"skipped", "gated"} {
		for _, op := range gatedWrites {
			t.Run(op.name+"/"+mode, func(t *testing.T) {
				s := oneConnStore(t, 1, true)
				seed(t, s, s.pool)
				var want error
				if mode == "gated" {
					s, want = gated(t, s, s.pool), ErrReplicationNotEnforced
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := op.run(ctx, s); !errors.Is(err, want) {
					t.Fatalf("err = %v, want %v (a deadline here means a second connection was needed)", err, want)
				}
			})
		}
	}
}

// manyWrites runs many more erasures, mints, links, holds and investigations
// than the pool has connections, some on the same subject, and requires every
// one to finish.
func manyWrites(t *testing.T, s *Store) {
	t.Helper()
	const callers = 48
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for i := 0; i < callers/2; i++ {
		if _, err := s.Keys(ctx, "d", []string{fmt.Sprintf("s:%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	s.classes = Classes{"brief": 1}
	if _, err := s.KeysWithRetention(ctx, "d", "brief", []string{"held:1"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, callers*5)
	for i := 0; i < callers; i++ {
		wg.Add(5)
		go func() {
			defer wg.Done()
			_, err := s.Link(ctx, fmt.Sprintf("alias:%d", i), fmt.Sprintf("MC:%d", i), "MDM", "M-1")
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := s.KeysWithRetention(ctx, "d", "brief", []string{"held:1"})
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := s.Investigate(ctx, "held:1", "FIU", "SAR-1")
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := s.Shred(ctx, fmt.Sprintf("s:%d", i%(callers/2)), "DSR")
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := s.Keys(ctx, "d", []string{fmt.Sprintf("new:%d", i)})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent gated writes: %v", err)
		}
	}
}

func TestGatedWritesManyCallersSmallPool(t *testing.T) {
	manyWrites(t, oneConnStore(t, 4, true))
}

// drStore is a gated store on a primary with a standby in sync, and the
// function that changes the primary's settings and waits for the change.
func drStore(t *testing.T) (*Store, *pgxpool.Pool, func(names string)) {
	t.Helper()
	dsn := os.Getenv("ARTIO_KEYRING_DR_PRIMARY_DSN")
	if dsn == "" {
		t.Skip("ARTIO_KEYRING_DR_PRIMARY_DSN is not set; run `make dr-up test-dr`")
	}
	t.Setenv("ARTIO_KEYRING_TEST_DSN", dsn)
	base, pool := testStore(t)
	s := gated(t, base, pool)
	standbyNames := func(names string) {
		t.Helper()
		ctx := context.Background()
		if _, err := pool.Exec(ctx, "ALTER SYSTEM SET synchronous_standby_names = '"+names+"'"); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "SELECT pg_reload_conf()"); err != nil {
			t.Fatal(err)
		}
		waitForDR(t, "synchronous_standby_names="+names, func() bool {
			st, err := s.ReplicationStatus(ctx)
			return err == nil && st.SynchronousStandbyNames == names &&
				st.Enforcing() == (names == "standby1")
		})
	}
	t.Cleanup(func() {
		if !strings.HasPrefix(t.Name(), "TestAPrimaryFromAnOlderImage") { // which leaves no pair to wait for
			standbyNames("standby1")
		}
	})
	standbyNames("standby1")
	return s, pool, standbyNames
}

func waitForDR(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// With a standby in sync every operation goes through, and an erasure's
// tombstone is on the standby.
func TestDRGatedWritesWithASynchronousStandby(t *testing.T) {
	for _, op := range gatedWrites {
		t.Run(op.name, func(t *testing.T) {
			s, pool, _ := drStore(t)
			seed(t, s, pool)
			if err := op.run(context.Background(), s); err != nil {
				t.Fatal(err)
			}
		})
	}

	t.Run("the standby has the erasure", func(t *testing.T) {
		s, pool, _ := drStore(t)
		ctx := context.Background()
		seed(t, s, pool)
		att, err := s.Shred(ctx, "customer:1", "DSR-1")
		if err != nil {
			t.Fatal(err)
		}
		if !att.ConfirmedOnStandby {
			t.Error("the attestation does not record the standby's confirmation")
		}
		cfg, err := pgxpool.ParseConfig(os.Getenv("ARTIO_KEYRING_DR_STANDBY_DSN"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = pool.Config().ConnConfig.RuntimeParams["search_path"]
		standby, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer standby.Close()
		waitForDR(t, "the standby to replay the erasure", func() bool {
			var gone bool
			err := standby.QueryRow(ctx, `SELECT dek_ct IS NULL AND shredded_at IS NOT NULL
				FROM subject WHERE subject_id = 'customer:1'`).Scan(&gone)
			return err == nil && gone
		})
	})
}

// A standby that is connected but asynchronous confirms nothing, so nothing is
// destroyed until it is synchronous again.
func TestDRGatedWritesAreRefusedWithAnAsyncStandby(t *testing.T) {
	for _, op := range gatedWrites {
		t.Run(op.name, func(t *testing.T) {
			s, pool, standbyNames := drStore(t)
			// Were the gate missing, the commit would wait for ever for the
			// standby that is not there.
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			seed(t, s, pool)
			// Named, but not this standby: commits would wait for one that is
			// not there, and the one that is there is async.
			for _, names := range []string{"", "another"} {
				standbyNames("standby1")
				before := contents(t, pool)
				standbyNames(names)
				if err := op.run(ctx, s); !errors.Is(err, ErrReplicationNotEnforced) {
					t.Fatalf("names=%q: err = %v, want ErrReplicationNotEnforced", names, err)
				}
				if after := contents(t, pool); after != before {
					t.Errorf("names=%q: the refusal changed the vault", names)
				}
			}
			standbyNames("standby1")
			if err := op.run(ctx, s); err != nil {
				t.Errorf("retry with the standby in sync: %v", err)
			}
		})
	}
}

// A standby in sync does not help a session whose commits do not wait for it.
func TestDRSessionCannotLowerSynchronousCommit(t *testing.T) {
	s, pool, _ := drStore(t)
	ctx := context.Background()
	seed(t, s, pool)
	for _, level := range []string{"off", "local", "remote_write"} {
		cfg := pool.Config()
		cfg.ConnConfig.RuntimeParams["synchronous_commit"] = level
		weak, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		w := gated(t, s, weak)
		before := contents(t, pool)
		for _, op := range gatedWrites {
			if err := op.run(ctx, w); !errors.Is(err, ErrReplicationNotEnforced) {
				t.Errorf("%s with synchronous_commit=%s: err = %v, want ErrReplicationNotEnforced", op.name, level, err)
			}
		}
		if after := contents(t, pool); after != before {
			t.Errorf("synchronous_commit=%s: a refusal changed the vault", level)
		}
		weak.Close()
	}
}

// The standby goes away and comes back.
func TestDREraseStopsWithTheStandbyAndResumesWithIt(t *testing.T) {
	container := os.Getenv("ARTIO_KEYRING_DR_STANDBY_CONTAINER")
	if container == "" {
		t.Skip("ARTIO_KEYRING_DR_STANDBY_CONTAINER is not set")
	}
	s, pool, _ := drStore(t)
	ctx := context.Background()
	seed(t, s, pool)
	docker := func(verb string) {
		t.Helper()
		if out, err := exec.Command("docker", verb, container).CombinedOutput(); err != nil {
			t.Fatalf("docker %s: %v: %s", verb, err, out)
		}
	}
	before := contents(t, pool)

	docker("stop")
	t.Cleanup(func() { docker("start") })
	waitForDR(t, "the primary to notice", func() bool {
		st, err := s.ReplicationStatus(ctx)
		return err == nil && len(st.SyncStandbys) == 0
	})
	if _, err := s.Shred(ctx, "customer:1", "DSR-1"); !errors.Is(err, ErrReplicationNotEnforced) {
		t.Fatalf("err = %v, want ErrReplicationNotEnforced", err)
	}
	if after := contents(t, pool); after != before {
		t.Error("the refusal changed the vault")
	}

	docker("start")
	waitForDR(t, "the standby to be in sync again", func() bool {
		st, err := s.ReplicationStatus(ctx)
		return err == nil && st.Enforcing()
	})
	if _, err := s.Shred(ctx, "customer:1", "DSR-1"); err != nil {
		t.Errorf("retry: %v", err)
	}
}

// The gate unskipped, so the first mints also race to engage the ratchet.
func TestDRGatedWritesManyCallersSmallPool(t *testing.T) {
	s, pool, _ := drStore(t)
	cfg := pool.Config()
	cfg.MaxConns, cfg.MinConns = 4, 0
	small, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	manyWrites(t, gated(t, s, small))
}

// statusReads counts reads of the replication status.
type statusReads struct{ n atomic.Int64 }

func (c *statusReads) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, "pg_stat_replication") {
		c.n.Add(1)
	}
	return ctx
}
func (c *statusReads) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// The load path checks once per transaction, whatever the batch writes, and
// not at all for known subjects with no retention class: also when a subject
// is linked, because recording an alias restates a link already committed.
func TestTheLoadPathChecksReplicationAtMostOnce(t *testing.T) {
	base, pool := testStore(t)
	ctx := context.Background()
	reads := &statusReads{}
	cfg := pool.Config()
	cfg.ConnConfig.Tracer = reads
	traced, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer traced.Close()
	s, err := New(Options{Pool: traced, Operational: base.op, Restricted: base.restricted,
		Classes: Classes{"brief": 1}, SkipRepGate: true, SkipRepReason: "single-node test database"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Link(ctx, "a:1", "MC:1", "MDM", "M-1"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, class string
		subjects    []string
		want        int64
	}{
		{"mint", "", []string{"a:1", "b:1"}, 1},
		{"known, one of them linked", "", []string{"a:1", "b:1"}, 0},
		{"hold on known subjects", "brief", []string{"a:1", "b:1"}, 1},
		{"mint and hold together", "brief", []string{"b:1", "c:1"}, 1},
	} {
		reads.n.Store(0)
		if _, err := s.KeysWithRetention(ctx, "d", tc.class, tc.subjects); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := reads.n.Load(); got != tc.want {
			t.Errorf("%s: read the replication status %d times, want %d", tc.name, got, tc.want)
		}
	}
}

// A load of known subjects stops without a standby only when it names a
// retention class.
func TestAKnownSubjectResolvesWithoutAStandby(t *testing.T) {
	base, pool := testStore(t)
	ctx := context.Background()
	base.classes = Classes{"brief": 1}
	if _, err := base.Link(ctx, "a:1", "MC:1", "MDM", "M-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := base.Keys(ctx, "d", []string{"a:1"}); err != nil {
		t.Fatal(err)
	}
	g := gated(t, base, pool)
	if _, err := g.Keys(ctx, "another dataset", []string{"a:1"}); err != nil {
		t.Errorf("a known, linked subject was refused: %v", err)
	}
	if _, err := g.KeysWithRetention(ctx, "d", "brief", []string{"a:1"}); !errors.Is(err, ErrReplicationNotEnforced) {
		t.Errorf("hold: err = %v, want ErrReplicationNotEnforced", err)
	}
}

// Under a skip whose status read fails, nothing is recorded as replicated: the
// key is marked, and the attestation and the record of a read say no standby
// confirmed them. The view shadows pg_stat_replication with one the query
// cannot run on, so a real statement fails inside the transaction, which must
// still commit.
func TestAnUnreadableStatusIsNeverConfirmed(t *testing.T) {
	base, pool := testStore(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `CREATE VIEW pg_stat_replication AS SELECT 1 AS nothing_useful`); err != nil {
		t.Fatal(err)
	}
	cfg := pool.Config()
	cfg.ConnConfig.RuntimeParams["search_path"] += ", pg_catalog"
	blind, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer blind.Close()
	s, err := New(Options{Pool: blind, Operational: base.op, Restricted: base.restricted,
		Classes: Classes{"brief": 1}, SkipRepGate: true, SkipRepReason: "single-node test database"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReplicationStatus(ctx); err == nil {
		t.Fatal("the status is readable; this test proves nothing")
	}

	if _, err := s.KeysWithRetention(ctx, "d", "brief", []string{"a:1"}); err != nil {
		t.Fatal(err)
	}
	var marked bool
	if err := pool.QueryRow(ctx,
		`SELECT minted_unreplicated FROM subject WHERE subject_id = 'a:1'`).Scan(&marked); err != nil {
		t.Fatal(err)
	}
	if !marked {
		t.Error("a key minted with the replication status unknown is not marked unreplicated")
	}
	inv, err := s.Investigate(ctx, "a:1", "FIU", "SAR-1")
	if err != nil {
		t.Fatal(err)
	}
	if inv.ConfirmedOnStandby {
		t.Error("the record of a read claims a standby confirmed it; the status was unknown")
	}
	att, err := s.Shred(ctx, "a:1", "DSR-1")
	if err != nil {
		t.Fatal(err)
	}
	if att.ConfirmedOnStandby {
		t.Error("the attestation claims a standby confirmed it; the status was unknown")
	}
}
