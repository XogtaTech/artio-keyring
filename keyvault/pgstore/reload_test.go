package pgstore

import (
	"context"
	"errors"
	"io"
	"log"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// during runs change at the end of a reload of s, after its scan and before
// anyone sees the result, and returns once the reload has finished.
func during(t *testing.T, s *Store, change func()) {
	t.Helper()
	beforePublish = change
	t.Cleanup(func() { beforePublish = nil })
	if err := s.ReloadIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	beforePublish = nil
}

func keyOf(t *testing.T, s *Store, subject string) Key {
	t.Helper()
	k, err := s.Keys(context.Background(), "d", []string{subject})
	if err != nil {
		t.Fatal(err)
	}
	return k[0]
}

func refusedAsErased(t *testing.T, s *Store, subject string) {
	t.Helper()
	k, err := s.Keys(context.Background(), "d", []string{subject})
	var gone *ErrShredded
	if !errors.As(err, &gone) {
		t.Errorf("%s was erased during the reload and is given a key: %v, %v", subject, len(k), err)
	}
}

// A failover reloads the index while requests are served. What they change in
// that time must hold in the index they get.
func TestReloadKeepsAnErasure(t *testing.T) {
	a, _ := twoStores(t)
	ctx := context.Background()
	keyOf(t, a, "customer:1")
	during(t, a, func() {
		if _, err := a.Shred(ctx, "customer:1", "test"); err != nil {
			t.Error(err)
		}
	})
	refusedAsErased(t, a, "customer:1")
}

func TestReloadKeepsALink(t *testing.T) {
	a, _ := twoStores(t)
	ctx := context.Background()
	own, master := keyOf(t, a, "customer:1"), keyOf(t, a, "customer:master")
	during(t, a, func() {
		if _, err := a.Link(ctx, "customer:1", "customer:master", "MDM", "r"); err != nil {
			t.Error(err)
		}
	})
	if got := keyOf(t, a, "customer:1"); got.KeyID != master.KeyID {
		t.Errorf("linked during the reload, and new data is under %s: its own key %s, not its master's %s",
			got.KeyID, own.KeyID, master.KeyID)
	}
}

func TestReloadKeepsAMint(t *testing.T) {
	a, _ := twoStores(t)
	var minted Key
	during(t, a, func() { minted = keyOf(t, a, "customer:1") })
	if got := keyOf(t, a, "customer:1"); got.KeyID != minted.KeyID || got.Minted || !slices.Equal(got.DEK, minted.DEK) {
		t.Errorf("minted during the reload as %s, and is now %s", minted.KeyID, got.KeyID)
	}
}

// The same from another vault process, which reaches this one as a notification.
func TestReloadKeepsWhatIsHeard(t *testing.T) {
	a, b := twoStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, s := range []string{"customer:1", "customer:2", "customer:master"} {
		keyOf(t, a, s)
	}
	master := keyOf(t, a, "customer:master")
	if err := b.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	go func() { _ = b.Listen(ctx, log.New(io.Discard, "", 0)) }()
	time.Sleep(500 * time.Millisecond)
	during(t, b, func() {
		if _, err := a.Shred(ctx, "customer:1", "test"); err != nil {
			t.Error(err)
		}
		if _, err := a.Link(ctx, "customer:2", "customer:master", "MDM", "r"); err != nil {
			t.Error(err)
		}
		time.Sleep(500 * time.Millisecond)
	})
	refusedAsErased(t, b, "customer:1")
	if got := keyOf(t, b, "customer:2"); got.KeyID != master.KeyID {
		t.Error("a link another process made during the reload is not followed")
	}
}

// The listener's connection is held, not returned to the pool, so moving the
// pool does not move it: left alone it waits on the server that was left.
func TestReloadListensOnANewConnection(t *testing.T) {
	a, b := twoStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := a.pool.Query(ctx, `SELECT pid FROM pg_stat_activity WHERE query LIKE 'LISTEN %'`)
	if err != nil {
		t.Fatal(err)
	}
	others, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = a.Listen(ctx, log.New(io.Discard, "", 0)) }()
	listening := func(pid int) (pids []int) {
		rows, err := a.pool.Query(ctx, `SELECT pid FROM pg_stat_activity WHERE query LIKE 'LISTEN %' AND $1 IN (0, pid)`, pid)
		if err != nil {
			t.Fatal(err)
		}
		if pids, err = pgx.CollectRows(rows, pgx.RowTo[int]); err != nil {
			t.Fatal(err)
		}
		return pids
	}
	var pid int
	waitFor(t, "the listener", func() bool {
		for _, p := range listening(0) {
			if !slices.Contains(others, p) {
				pid = p
			}
		}
		return pid != 0
	})
	a.pool.Reset()
	if err := a.ReloadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the listener to leave the connection it had", func() bool { return len(listening(pid)) == 0 })
	// And it hears on the new one.
	keyOf(t, b, "customer:1")
	keyOf(t, a, "customer:1")
	if _, err := b.Shred(ctx, "customer:1", "test"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "an erasure to be heard", func() bool {
		_, _, _, gone := a.index.Lookup("customer:1")
		return gone
	})
}

// A link made while this process was not listening: a dropped connection, or a
// read-only vault, which never hears one.
func TestSweepAppliesLinks(t *testing.T) {
	a, b := twoStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	keyOf(t, a, "customer:1")
	master := keyOf(t, a, "customer:master")
	if err := b.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Link(ctx, "customer:1", "customer:master", "MDM", "r"); err != nil {
		t.Fatal(err)
	}
	go func() { _ = b.Listen(ctx, log.New(io.Discard, "", 0)) }()
	waitFor(t, "b to follow the link", func() bool { return keyOf(t, b, "customer:1").KeyID == master.KeyID })
}

// endListeners ends the backends that listen, as a server that restarts or a
// connection that breaks does, and returns how many there were.
func endListeners(t *testing.T, s *Store, others []int) int {
	t.Helper()
	rows, err := s.pool.Query(context.Background(),
		`SELECT pg_terminate_backend(pid)::int FROM pg_stat_activity WHERE query LIKE 'LISTEN %' AND NOT pid = ANY($1)`, others)
	if err != nil {
		t.Fatal(err)
	}
	ended, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		t.Fatal(err)
	}
	return len(ended)
}

func listeners(t *testing.T, s *Store) []int {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), `SELECT pid FROM pg_stat_activity WHERE query LIKE 'LISTEN %'`)
	if err != nil {
		t.Fatal(err)
	}
	pids, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		t.Fatal(err)
	}
	return pids
}

// A listener whose connection breaks listens again, more than once, and hears
// what comes after. One that ended would leave this process handing out the keys
// of people another process erased.
func TestListenSurvivesItsConnection(t *testing.T) {
	a, b := twoStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, s := range []string{"customer:0", "customer:1", "customer:2"} {
		keyOf(t, a, s)
	}
	if err := b.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	others := listeners(t, a)
	ended := make(chan error, 1)
	go func() { ended <- b.Listen(ctx, log.New(io.Discard, "", 0)) }()
	for _, s := range []string{"customer:0", "customer:1", "customer:2"} {
		if s != "customer:0" {
			waitFor(t, "a listener to end", func() bool { return endListeners(t, a, others) > 0 })
			time.Sleep(200 * time.Millisecond) // it is gone; the next has to come by itself
		}
		waitForLonger(t, "a listener", func() bool {
			select {
			case err := <-ended:
				t.Fatalf("Listen returned %v, and nothing asked it to stop", err)
			default:
			}
			return len(listeners(t, a)) > len(others)
		})
		if _, err := a.Shred(ctx, s, "test"); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the erasure of "+s, func() bool {
			_, _, _, gone := b.index.Lookup(s)
			return gone
		})
	}
	cancel()
	if err := <-ended; err != nil {
		t.Errorf("stopped: %v", err)
	}
}

func waitForLonger(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 100 {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// The sweep is all a read-only vault has, and it goes on after its round ended:
// a failover ends one on purpose.
func TestSweepSurvivesAFailover(t *testing.T) {
	a, b := twoStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.role, b.restricted, b.propagationSLA = RoleReadOnly, nil, 24*200*time.Millisecond
	for _, s := range []string{"customer:1", "customer:2"} {
		keyOf(t, a, s)
	}
	if err := b.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	go func() { _ = b.Listen(ctx, log.New(io.Discard, "", 0)) }()
	erased := func(s string) {
		t.Helper()
		if _, err := a.Shred(ctx, s, "test"); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the sweep to find "+s, func() bool {
			_, _, _, gone := b.index.Lookup(s)
			return gone
		})
	}
	time.Sleep(300 * time.Millisecond)
	erased("customer:1")
	b.pool.Reset()
	if err := b.ReloadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.pool.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND backend_type = 'client backend' AND query LIKE '%linked_at%'`); err != nil {
		t.Fatal(err)
	}
	erased("customer:2")
}
