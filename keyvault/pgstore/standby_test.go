package pgstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAStandbyCountsOnceItHasFollowed(t *testing.T) {
	at := time.Now()
	conn := func(pid int32) connection { return connection{pid: pid, since: at} }
	type step struct {
		what                  string
		pid                   int32
		flush, replay, wal    int64
		counts, ahead, unprov bool
	}
	for name, steps := range map[string][]step{
		"one that keeps up": {
			{"just connected, with some to replay", 1, 100, 90, 100, false, false, true},
			{"moments later, while the primary went on", 1, 150, 100, 200, true, false, false},
			{"and then it may lag", 1, 150, 100, 9000, true, false, false},
			{"connected again", 2, 9000, 8000, 9000, false, false, true},
		},
		"one of a primary from an older image": {
			{"it has flushed further than that primary has written", 1, 500, 500, 100, false, true, false},
			{"which writes past it, and it has applied nothing", 1, 600, 500, 600, false, true, false},
			{"it connects again: positions look right", 2, 700, 500, 700, false, false, true},
			{"and stays where it was", 2, 900, 500, 900, false, false, true},
			{"again", 3, 1000, 500, 1000, false, false, true},
		},
		"a process id used again": {
			{"proved", 1, 100, 100, 100, true, false, false},
		},
	} {
		var p standbyProofs
		for _, s := range steps {
			c, a, u := p.judge([]standbyNow{{name: "standby1", conn: conn(s.pid), flush: s.flush, replay: s.replay}}, s.wal)
			if (len(c) == 1) != s.counts || (len(a) == 1) != s.ahead || (len(u) == 1) != s.unprov {
				t.Errorf("%s: %s: counts %v, ahead %v, unproved %v", name, s.what, c, a, u)
			}
		}
		if name == "a process id used again" {
			c, _, u := p.judge([]standbyNow{{conn: connection{pid: 1, since: at.Add(time.Minute)}, flush: 50, replay: 10}}, 100)
			if len(c) != 0 || len(u) != 1 {
				t.Errorf("%s: another connection inherited the proof", name)
			}
		}
	}
	st := ReplicationStatus{SynchronousCommit: "on", SynchronousStandbyNames: "standby1", SyncStandbys: []string{"b"}, AheadStandbys: []string{"a"}}
	if st.Enforcing() || !strings.Contains(st.Explain(), "older image") {
		t.Errorf("one of two that would confirm anything: enforcing %v, %s", st.Enforcing(), st.Explain())
	}
	st = ReplicationStatus{SynchronousCommit: "on", SynchronousStandbyNames: "standby1", UnprovedStandbys: []string{"a"}}
	if st.Enforcing() || !strings.Contains(st.Explain(), "paused") {
		t.Errorf("enforcing %v, %s", st.Enforcing(), st.Explain())
	}
}

// load is mints from many callers until stop, which returns what they were refused with.
func load(ctx context.Context, s *Store, callers int) (done *atomic.Int64, stop func() []error) {
	ctx, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var refused []error
	var wg sync.WaitGroup
	done = &atomic.Int64{}
	for c := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ctx.Err() == nil; i++ {
				_, err := s.Keys(ctx, "d", []string{fmt.Sprintf("busy:%d:%d", c, i), fmt.Sprintf("busy2:%d:%d", c, i)})
				if err == nil {
					done.Add(1)
				} else if ctx.Err() == nil {
					mu.Lock()
					refused = append(refused, err)
					mu.Unlock()
				}
			}
		}()
	}
	return done, func() []error { cancel(); wg.Wait(); return refused }
}

func TestDRABusyPairIsNeverRefused(t *testing.T) {
	s, _, _ := drStore(t)
	ctx := context.Background()
	start := time.Now()
	if _, err := s.Keys(ctx, "d", []string{"first"}); err != nil {
		t.Fatal(err)
	}
	t.Logf("the first mint took %v", time.Since(start).Round(time.Millisecond))
	done, stop := load(ctx, s, 16)
	time.Sleep(8 * time.Second)
	refused := stop()
	t.Logf("%d mints of two keys", done.Load())
	if len(refused) > 0 || done.Load() == 0 {
		t.Errorf("%d refused, first %v", len(refused), refused[:min(1, len(refused))])
	}
}

// first is how long until a mint goes through again.
func first(t *testing.T, s *Store, what string) {
	t.Helper()
	start := time.Now()
	why := ""
	var synced time.Duration // when PostgreSQL first called it synchronous, which was enough before
	for i := 0; ; i++ {
		var sync bool
		if synced == 0 && s.pool.QueryRow(context.Background(),
			`SELECT EXISTS (SELECT FROM pg_stat_replication WHERE sync_state = 'sync')`).Scan(&sync) == nil && sync {
			synced = time.Since(start)
		}
		_, err := s.Keys(context.Background(), "d", []string{fmt.Sprintf("%s:%d", what, i)})
		if err == nil {
			t.Logf("%s: the first mint went through after %v, with %d refused before it; PostgreSQL had it in sync after %v", what,
				time.Since(start).Round(time.Millisecond), i, synced.Round(time.Millisecond))
			if late := time.Since(start) - synced; late > 3*time.Second {
				t.Errorf("%s: %v longer than PostgreSQL needed", what, late)
			}
			return
		}
		if err.Error() != why {
			why = err.Error()
			t.Logf("%s: at %v: %v", what, time.Since(start).Round(time.Millisecond), why)
		}
		if !errors.Is(err, ErrReplicationNotEnforced) || time.Since(start) > 60*time.Second {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDRAStandbyThatConnectsAgain(t *testing.T) {
	s, pool, _ := drStore(t)
	ctx := context.Background()
	done, stop := load(ctx, s, 16)
	time.Sleep(2 * time.Second)
	if _, err := pool.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_replication`); err != nil {
		t.Fatal(err)
	}
	was := done.Load()
	start := time.Now()
	waitForDR(t, "mints under load", func() bool { return done.Load() > was+50 })
	t.Logf("under load, fifty mints after the standby's connection was cut took %v", time.Since(start).Round(10*time.Millisecond))
	time.Sleep(time.Second)
	for _, err := range stop() {
		if !errors.Is(err, ErrReplicationNotEnforced) {
			t.Errorf("refused with %v", err)
		}
	}
	first(t, s, "after the load")
}

// A standby that has much to replay when it connects, or whose replay is paused, does not
// count until it has caught up once.
func TestDRAStandbyThatIsFarBehind(t *testing.T) {
	s, pool, _ := drStore(t)
	ctx := context.Background()
	standby := os.Getenv("ARTIO_KEYRING_DR_STANDBY_CONTAINER")
	if standby == "" {
		t.Skip("ARTIO_KEYRING_DR_STANDBY_CONTAINER is not set")
	}
	ask := func(sql string) {
		t.Helper()
		if out, err := exec.Command("docker", "exec", standby, "psql", "-U", "postgres", "-qAtc", sql).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", sql, err, out)
		}
	}
	seed(t, s, pool)
	first(t, s, "in order")
	ask("SELECT pg_wal_replay_pause()")
	t.Cleanup(func() { ask("SELECT pg_wal_replay_resume()") })
	if _, err := pool.Exec(ctx, `CREATE TABLE filler AS SELECT g, md5(g::text) FROM generate_series(1, 200000) g`); err != nil {
		t.Fatal(err)
	}
	// One that has followed goes on counting: what it confirms it has on disk.
	first(t, s, "paused, on the same connection")
	// A daemon that starts now has seen nothing of it.
	g := gated(t, s, pool)
	if err := g.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	before := contents(t, pool)
	for _, op := range gatedWrites {
		if err := op.run(ctx, g); !errors.Is(err, ErrReplicationNotEnforced) || !strings.Contains(err.Error(), "paused") {
			t.Errorf("%s: err = %v, want a refusal that says why", op.name, err)
		}
	}
	if contents(t, pool) != before {
		t.Error("a refusal changed the vault")
	}
	ask("SELECT pg_wal_replay_resume()")
	first(t, g, "once it replays")
}

// Either side restarts, the standby with much to fetch and replay when it is back.
func TestDRARestartOfEitherSide(t *testing.T) {
	primary, standby := os.Getenv("ARTIO_KEYRING_DR_PRIMARY_CONTAINER"), os.Getenv("ARTIO_KEYRING_DR_STANDBY_CONTAINER")
	if primary == "" || standby == "" {
		t.Skip("the containers of the pair are not named")
	}
	s, pool, standbyNames := drStore(t)
	ctx := context.Background()
	docker := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("docker %v: %v: %s", args, err, out)
		}
	}
	docker("restart", primary)
	waitForDR(t, "the primary", func() bool { return pool.Ping(ctx) == nil })
	first(t, s, "the primary restarted")

	docker("stop", standby)
	t.Cleanup(func() { docker("start", standby) })
	standbyNames("")
	if _, err := pool.Exec(ctx, `CREATE TABLE much AS SELECT g, md5(g::text) FROM generate_series(1, 2000000) g`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `ALTER SYSTEM SET synchronous_standby_names = 'standby1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `SELECT pg_reload_conf()`); err != nil {
		t.Fatal(err)
	}
	docker("start", standby)
	first(t, s, "the standby back, far behind")
}

// By itself (`make test-older-image`), because the pair is not one afterwards: the primary's host is brought back from
// an image taken before the standby had its newest rows.
func TestAPrimaryFromAnOlderImageMintsNothing(t *testing.T) {
	primary := os.Getenv("ARTIO_KEYRING_DR_PRIMARY_CONTAINER")
	if primary == "" {
		t.Skip("ARTIO_KEYRING_DR_PRIMARY_CONTAINER is not set")
	}
	s, pool, _ := drStore(t)
	ctx := context.Background()
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	up := func() {
		t.Helper()
		docker("start", primary)
		waitForDR(t, "the primary", func() bool { return pool.Ping(ctx) == nil })
	}
	seed(t, s, pool)
	if _, err := s.Keys(ctx, "d", []string{"before the image"}); err != nil {
		t.Fatal(err)
	}
	// The standby asks for WAL from the start of its segment. The rows that follow stay
	// in this one, or that primary would refuse it until it has written that far.
	if _, err := pool.Exec(ctx, `SELECT pg_switch_wal()`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE older (g text)`); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(t.TempDir(), "image")
	docker("stop", primary)
	docker("cp", "-a", primary+":/var/lib/postgresql/data", image)
	up()
	waitForDR(t, "the standby", func() bool { st, err := s.ReplicationStatus(ctx); return err == nil && st.Enforcing() })
	if _, err := pool.Exec(ctx, `CREATE TABLE newer AS SELECT g, md5(g::text) FROM generate_series(1, 2000) g`); err != nil {
		t.Fatal(err)
	}
	docker("stop", primary)
	img := docker("inspect", "-f", "{{.Config.Image}}", primary)
	docker("run", "--rm", "--volumes-from", primary, img, "sh", "-c", "rm -rf /var/lib/postgresql/data/*")
	docker("cp", "-a", image+"/.", primary+":/var/lib/postgresql/data")
	docker("run", "--rm", "--volumes-from", primary, img, "sh", "-c", "chown -R postgres /var/lib/postgresql/data && chmod 0700 /var/lib/postgresql/data")
	// It connects again every five seconds, for a moment. More often, so that the test sees
	// it also when that primary has written past it. PostgreSQL ends such a connection as
	// soon as the standby cannot replay, mostly before it is in sync.
	standby := os.Getenv("ARTIO_KEYRING_DR_STANDBY_CONTAINER")
	docker("exec", standby, "psql", "-U", "postgres", "-qc", "ALTER SYSTEM SET wal_retrieve_retry_interval = '50ms'")
	docker("exec", standby, "psql", "-U", "postgres", "-qc", "SELECT pg_reload_conf()")
	up()
	// What is cleaned up after the test would wait for this standby for ever.
	t.Cleanup(func() {
		docker("exec", primary, "psql", "-U", "postgres", "-qc", "ALTER SYSTEM SET synchronous_standby_names = ''")
		docker("exec", primary, "psql", "-U", "postgres", "-qc", "SELECT pg_reload_conf()")
	})

	// The daemon started again with its host. Nothing is confirmed to anybody, whatever
	// this primary goes on to write.
	g := gated(t, s, pool)
	if err := g.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	before := contents(t, pool)
	stop := make(chan struct{})
	var busy sync.WaitGroup
	busy.Add(1)
	go func() { // its own writes take it past the standby
		defer busy.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			_, err = tx.Exec(ctx, `SET LOCAL synchronous_commit = local`)
			if err == nil {
				_, err = tx.Exec(ctx, `INSERT INTO older SELECT md5(g::text) FROM generate_series(1, 20) g`)
			}
			if err := errors.Join(err, tx.Commit(ctx)); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	// PostgreSQL has it in sync for moments only, so many look, and each tries a write when
	// it has seen one.
	var mu sync.Mutex
	said := map[string]bool{}
	var ahead, unproved atomic.Int64
	var watch sync.WaitGroup
	end := time.Now().Add(40 * time.Second)
	for w := range 12 {
		watch.Add(1)
		go func() {
			defer watch.Done()
			for i := w; time.Now().Before(end); i++ {
				st, err := g.ReplicationStatus(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				if st.Enforcing() {
					t.Error("a standby of another history counts")
					return
				}
				ahead.Add(int64(len(st.AheadStandbys)))
				unproved.Add(int64(len(st.UnprovedStandbys)))
				if len(st.AheadStandbys)+len(st.UnprovedStandbys) == 0 {
					continue
				}
				op := gatedWrites[i%len(gatedWrites)]
				if op.name == "rotate" {
					continue // finding its rows locked by another, it only records that it ran
				}
				if err := op.run(ctx, g); !errors.Is(err, ErrReplicationNotEnforced) {
					t.Errorf("%s on a primary from an older image: %v", op.name, err)
					return
				} else {
					mu.Lock()
					said[strings.SplitN(err.Error(), "[", 2)[0]] = true
					mu.Unlock()
				}
			}
		}()
	}
	where := func() string {
		var at string
		_ = pool.QueryRow(ctx, `SELECT pg_current_wal_flush_lsn()`).Scan(&at)
		return at + ", standby " + docker("exec", standby, "psql", "-U", "postgres", "-qAtc", "SELECT pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()")
	}
	t.Log("at first: primary ", where())
	watch.Wait()
	close(stop)
	busy.Wait()
	t.Log("at last: primary ", where())
	if contents(t, pool) != before {
		t.Error("a write went through")
	}
	t.Logf("PostgreSQL had its standby in sync, ahead %d times, and with positions that look right %d times", ahead.Load(), unproved.Load())
	if ahead.Load() == 0 {
		t.Error("it was never in sync, so nothing was tested")
	}
	for why := range said {
		t.Log(why)
	}
}
