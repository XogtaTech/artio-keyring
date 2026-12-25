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
)

func TestAStandbyCountsOnceItHasFollowed(t *testing.T) {
	at := time.Now()
	conn := func(pid int32) connection { return connection{pid: pid, since: at} }
	type step struct {
		what               string
		pid                int32
		flush, replay, wal int64
		message            int64 // written after this look, and where it ends
		want               string
	}
	for name, steps := range map[string][]step{
		"one that keeps up": {
			{"just connected, with some to replay", 1, 100, 90, 100, 120, "unproved"},
			{"it has replayed what was there before", 1, 120, 100, 120, 0, "unproved"},
			{"and what was written since", 1, 150, 120, 200, 0, "counts"},
			{"and then it may lag", 1, 150, 120, 9000, 0, "counts"},
			{"connected again", 2, 9000, 9000, 9000, 9040, "unproved"},
			{"and follows", 2, 9040, 9040, 9040, 0, "counts"},
		},
		"one of a primary from an older image": {
			{"it has flushed further than that primary has written", 1, 500, 500, 100, 0, "ahead"},
			{"which writes past it, and it has applied nothing", 1, 600, 500, 600, 0, "ahead"},
			{"it connects again: positions look right", 2, 700, 500, 700, 740, "unproved"},
			{"and it stays where it was", 2, 900, 500, 900, 0, "unproved"},
			{"again", 3, 1000, 500, 1000, 1040, "unproved"},
		},
		"one of another history that ends at the same place": {
			{"nothing tells them apart", 1, 500, 500, 500, 540, "unproved"},
			{"until something is written", 1, 540, 500, 540, 0, "unproved"},
		},
	} {
		var p standbyProofs
		for _, s := range steps {
			c, a, u := p.judge([]standbyNow{{name: "standby1", conn: conn(s.pid), flush: s.flush, replay: s.replay}}, s.wal)
			got := map[string]int{"counts": len(c), "ahead": len(a), "unproved": len(u)}
			if got[s.want] != 1 || len(c)+len(a)+len(u) != 1 {
				t.Errorf("%s: %s: %v, want %s", name, s.what, got, s.want)
			}
			if s.message != 0 {
				p.asked(p.unasked(), s.message)
			}
		}
	}
	var p standbyProofs
	p.judge([]standbyNow{{conn: conn(1), flush: 100, replay: 100}}, 100)
	p.asked(p.unasked(), 110)
	if c, _, _ := p.judge([]standbyNow{{conn: conn(1), flush: 110, replay: 110}}, 110); len(c) != 1 {
		t.Fatal("not proved")
	}
	if c, _, _ := p.judge([]standbyNow{{conn: connection{pid: 1, since: at.Add(time.Minute)}, flush: 120, replay: 120}}, 120); len(c) != 0 {
		t.Error("another connection with that process id inherited the proof")
	}
	// One that connects while the message is written has not been asked by it.
	p = standbyProofs{}
	p.judge([]standbyNow{{conn: conn(1), flush: 100, replay: 100}}, 100)
	proofs := p.unasked()
	p.judge([]standbyNow{{conn: conn(1), flush: 100, replay: 100}, {conn: conn(2), flush: 110, replay: 110}}, 110)
	p.asked(proofs, 110)
	if c, _, u := p.judge([]standbyNow{{conn: conn(1), flush: 110, replay: 110}, {conn: conn(2), flush: 110, replay: 110}}, 110); len(c) != 1 || len(u) != 1 {
		t.Errorf("counts %v, unproved %v: it counts for a message written before it connected", c, u)
	}
	base := ReplicationStatus{SynchronousCommit: "on", SynchronousStandbyNames: "ANY 1 (a, b)", SyncStandbys: []string{"b"}}
	for want, st := range map[string]ReplicationStatus{
		"older image": {AheadStandbys: []string{"a"}}, "paused": {UnprovedStandbys: []string{"a"}},
	} {
		st.SynchronousCommit, st.SynchronousStandbyNames, st.SyncStandbys = base.SynchronousCommit, base.SynchronousStandbyNames, base.SyncStandbys
		if st.Enforcing() || !strings.Contains(st.Explain(), want) {
			t.Errorf("one of two that confirms anything: enforcing %v, %s", st.Enforcing(), st.Explain())
		}
	}
	if !base.Enforcing() {
		t.Error("two that follow are not enforced")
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
	// While it is so, many who would mint do not hold up those who only read.
	h := gated(t, s, pool)
	if err := h.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := time.Now()
	for i := range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.Keys(ctx, "d", []string{fmt.Sprintf("nobody:%d", i)}); !errors.Is(err, ErrReplicationNotEnforced) {
				t.Errorf("err = %v", err)
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	known := time.Now()
	if _, err := h.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Error(err)
	}
	if took := time.Since(known); took > 500*time.Millisecond {
		t.Errorf("somebody known waited %v beside 60 who are not", took)
	}
	wg.Wait()
	if took := time.Since(start); took > 2*standbyWait {
		t.Errorf("60 refusals took %v; they wait once, together", took)
	}
	start = time.Now()
	for range 20 {
		if _, err := h.Keys(ctx, "d", []string{"nobody"}); !errors.Is(err, ErrReplicationNotEnforced) {
			t.Errorf("err = %v", err)
		}
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("20 more refusals took %v; after the first wait they are refused at once", took)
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
