package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The primary's host is brought back from an image taken before the standby had its newest
// rows, in each state in which PostgreSQL has that standby in sync and confirms every
// commit. By itself (`make test-older-image`), and each on a pair of its own, because it is
// none afterwards.
func TestAPrimaryFromAnOlderImageMintsNothing(t *testing.T) {
	for name, run := range map[string]func(*olderImage){
		// The standby is further than that primary.
		"ahead": func(o *olderImage) {
			o.newer(200)
			o.back()
			o.refuses("ahead of this primary")
		},
		// That primary has written past it. A standby notices that it cannot replay, and ends
		// the connection, unless its replay is paused.
		"past": func(o *olderImage) {
			o.newer(200)
			o.back()
			waitForDR(o.t, "the standby to connect", func() bool {
				var n int
				err := o.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_replication WHERE sync_state = 'sync'`).Scan(&n)
				return err == nil && n == 1
			})
			o.standby("SELECT pg_wal_replay_pause()")
			o.primary(`CREATE TABLE more AS SELECT g, md5(g::text) FROM generate_series(1, 20000) g`)
			o.refuses("not yet applied")
		},
		// Both end at the end of the same segment, and nothing tells them apart.
		"equal": func(o *olderImage) {
			o.newer(200)
			o.primary(`SELECT pg_switch_wal()`)
			time.Sleep(time.Second)
			o.back()
			o.primary(`CREATE TABLE more AS SELECT g, md5(g::text) FROM generate_series(1, 100) g`)
			o.primary(`SELECT pg_switch_wal()`)
			o.refuses("") // the first thing written ends that connection
		},
	} {
		t.Run(name, func(t *testing.T) { run(takeImage(t)) })
	}
}

type olderImage struct {
	t                *testing.T
	s                *Store
	pool             *pgxpool.Pool
	image            []byte // the primary's data directory, as a tar
	container, other string // the primary and the standby
}

const (
	pgHome = "/var/lib/postgresql"
	pgData = pgHome + "/data"
)

func (o *olderImage) docker(in []byte, args ...string) []byte {
	o.t.Helper()
	cmd := exec.Command("docker", args...)
	cmd.Stdin = bytes.NewReader(in)
	var said bytes.Buffer
	cmd.Stderr = &said
	out, err := cmd.Output()
	if err != nil {
		o.t.Fatalf("docker %v: %v: %s", args, err, said.String())
	}
	return out
}

func (o *olderImage) up() {
	o.t.Helper()
	o.docker(nil, "start", o.container)
	waitForDR(o.t, "the primary", func() bool { return o.pool.Ping(context.Background()) == nil })
}

func (o *olderImage) standby(sql string) {
	o.t.Helper()
	o.docker(nil, "exec", o.other, "psql", "-U", "postgres", "-qAtc", sql)
}

// primary runs a statement there that waits for no standby.
func (o *olderImage) primary(sql string) {
	o.t.Helper()
	ctx := context.Background()
	err := pgx.BeginFunc(ctx, o.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = local`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, sql)
		return err
	})
	if err != nil {
		o.t.Fatal(err)
	}
}

func takeImage(t *testing.T) *olderImage {
	t.Helper()
	o := &olderImage{t: t, container: os.Getenv("ARTIO_KEYRING_DR_PRIMARY_CONTAINER"), other: os.Getenv("ARTIO_KEYRING_DR_STANDBY_CONTAINER")}
	if o.container == "" || o.other == "" {
		t.Skip("the containers of the pair are not named; run `make test-older-image`")
	}
	o.s, o.pool, _ = drStore(t)
	seed(t, o.s, o.pool)
	// The standby asks for WAL from the start of its segment. What follows stays in one, or
	// that primary would refuse it until it has written that far.
	o.primary(`SELECT pg_switch_wal()`)
	o.docker(nil, "stop", o.container)
	o.image = o.docker(nil, "cp", o.container+":"+pgData, "-")
	o.up()
	first(t, o.s, "after the image")
	return o
}

// newer is people that only the pair has, and not the image.
func (o *olderImage) newer(n int) {
	o.t.Helper()
	who := make([]string, n)
	for i := range who {
		who[i] = fmt.Sprintf("newer:%d", i)
	}
	if _, err := o.s.Keys(context.Background(), "d", who); err != nil {
		o.t.Fatal(err)
	}
}

// back is a new host from the image in the primary's place: its name, its address and its
// port. The old one stays as it is, stopped.
func (o *olderImage) back() {
	o.t.Helper()
	ask := func(format string) string {
		return strings.TrimSpace(string(o.docker(nil, "inspect", "-f", format, o.container)))
	}
	img := ask("{{.Config.Image}}")
	network := ask("{{range $name, $n := .NetworkSettings.Networks}}{{$name}}{{end}}")
	port := ask(`{{range (index .HostConfig.PortBindings "5432/tcp")}}{{.HostIp}}:{{.HostPort}}{{end}}`)
	was, restored := o.container, o.container+"-from-image"
	o.docker(nil, "kill", was)
	o.docker(nil, "network", "disconnect", network, was)
	o.docker(nil, "create", "--name", restored, "--network", network, "--network-alias", was,
		"-e", "POSTGRES_PASSWORD=dev", "-p", port+":5432", img,
		"-c", "wal_level=replica", "-c", "max_wal_senders=8", "-c", "hot_standby=on", "-c", "synchronous_commit=on")
	o.t.Cleanup(func() { o.docker(nil, "rm", "-f", "-v", restored) })
	o.docker(o.image, "cp", "-a", "-", restored+":"+pgHome)
	o.container = restored
	o.standby("ALTER SYSTEM SET wal_retrieve_retry_interval = '50ms'")
	o.standby("SELECT pg_reload_conf()")
	o.up()
	// What is cleaned up after the test would wait for this standby for ever.
	o.t.Cleanup(func() {
		o.docker(nil, "exec", restored, "psql", "-U", "postgres", "-qc", "ALTER SYSTEM SET synchronous_standby_names = ''")
		o.docker(nil, "exec", restored, "psql", "-U", "postgres", "-qc", "SELECT pg_reload_conf()")
	})
}

// refuses is a daemon that starts there, at a moment when PostgreSQL has the standby in
// sync: every gated write is refused, for that reason, and no row changes.
func (o *olderImage) refuses(why string) {
	t, ctx := o.t, context.Background()
	t.Helper()
	before := contents(t, o.pool)
	g := gated(t, o.s, o.pool)
	if err := g.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	synced := func() (n int, at string) {
		if err := o.pool.QueryRow(ctx, `
			SELECT count(*), coalesce(min(flush_lsn::text || ' flushed, ' || replay_lsn::text || ' replayed'), '')
			         || '; the primary is at ' || pg_current_wal_flush_lsn()
			  FROM pg_stat_replication WHERE sync_state = 'sync'`).Scan(&n, &at); err != nil {
			t.Fatal(err)
		}
		return n, at
	}
	said, tried := map[string]int{}, 0
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		n, at := synced()
		if n == 0 {
			continue
		}
		if tried == 0 {
			t.Logf("PostgreSQL has it in sync: %s", at)
		}
		tried++
		for _, op := range gatedWrites {
			err := op.run(ctx, g)
			if !errors.Is(err, ErrReplicationNotEnforced) {
				t.Fatalf("%s: %v", op.name, err)
			}
			said[err.Error()]++
		}
	}
	if tried == 0 {
		t.Fatal("PostgreSQL never had it in sync, so nothing was tested")
	}
	found := false
	for msg, n := range said {
		found = found || strings.Contains(msg, why)
		t.Logf("%d refused: %s", n, msg)
	}
	if !found {
		t.Errorf("none of them says %q", why)
	}
	if contents(t, o.pool) != before {
		t.Error("a write went through")
	}
}
