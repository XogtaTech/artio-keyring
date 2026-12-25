package remains

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Where copies are, beside the primary's own files: on every standby's host, and in the index
// file of every daemon that has one. A place that a run has once seen has to answer in each run
// after it. One that is away has on its disk what it had.

// answering is what the program on a standby's host calls itself at the primary, before the
// name of its slot.
const answering = "artio-keyringd clean "

// gather finds out which standbys there are, waits for the programs on their hosts, and asks
// every server for its own name.
func (r *run) gather(ctx context.Context) error {
	own, err := r.enter(ctx, "the primary on timeline "+r.timeline)
	if err != nil {
		return err
	}
	if r.standbys, err = r.present(ctx); err != nil {
		return err
	}
	deadline := time.Now().Add(r.Others)
	for _, name := range r.standbys {
		for {
			err := r.atWork(ctx, name)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				return err
			}
			if err := pause(ctx, time.Second); err != nil {
				return err
			}
		}
	}
	there, err := r.everywhere(ctx, "hello", nil, func() error { return nil })
	if err != nil {
		return err
	}
	r.servers = []string{own}
	for i, a := range there {
		if len(a.Feeds) > 0 {
			return pending("standby %s has standbys of its own, which cannot be asked from here: %s", r.standbys[i], some(a.Feeds))
		}
		if a.Server == "" || slices.Contains(r.servers, a.Server) {
			return pending("standby %s has the name of another server, %q, as after an image of its whole disk: delete %s in its data directory, and it makes one of its own", r.standbys[i], a.Server, serverName)
		}
		r.servers = append(r.servers, a.Server)
		if err := r.seen(ctx, "server", a.Server, "the standby of slot "+r.standbys[i]+" on timeline "+r.timeline); err != nil {
			return err
		}
	}
	slices.Sort(r.servers)
	missing, err := r.silent(ctx, "server", r.servers)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return pending("a server that was here before is away, and its disk may still have what was erased: %s. If that is destroyed, or was made anew: artio-keyringd clean -forget server:<name> -by <who>", some(missing))
	}
	return nil
}

// enter writes down that this server has a copy.
func (r *run) enter(ctx context.Context, about string) (name string, err error) {
	if name, err = OwnName(filepath.Join(r.DataDir, serverName)); err != nil {
		return "", err
	}
	return name, r.seen(ctx, "server", name, about)
}

// silent is the places of a kind that have been seen and are not among those that answered.
func (r *run) silent(ctx context.Context, kind string, answered []string) (missing []string, err error) {
	err = r.db.QueryRow(ctx, `
		SELECT coalesce(array_agg(format('%s (%s, last seen %s%s)', name, about, last_seen::timestamptz(0),
		                  CASE WHEN system_id <> $3 AND kind = 'server' THEN ', of the database that this one was restored from' END) ORDER BY last_seen), '{}')
		  FROM clean_place WHERE kind = $1 AND name <> ALL ($2)`, kind, answered, r.system).Scan(&missing)
	return missing, err
}

// present is the slots of the standbys that there are now, sorted. It is pending when one of
// them is not there with its slot in use, when something takes the log without a slot, or when
// a standby is behind a slot of which an operator said otherwise; and when no commit waits for
// any of them.
func (r *run) present(ctx context.Context) ([]string, error) {
	var there, away, slotless, unlike []string
	var synchronous bool
	if err := r.db.QueryRow(ctx, `
		WITH w AS (SELECT name, confirmed FROM clean_word WHERE what = 'elsewhere' AND withdrawn_at IS NULL AND system_id = $1),
		     s AS (SELECT slot_name::text AS name, p.pid IS NOT NULL AND p.state = 'streaming' AS there, p.sync_state IN ('sync', 'quorum') AS sync, p.replay_lsn IS NOT NULL AS replays
		             FROM pg_replication_slots s LEFT JOIN pg_stat_replication p ON p.pid = s.active_pid
		            WHERE slot_type = 'physical' AND NOT s.temporary)
		SELECT coalesce((SELECT array_agg(name ORDER BY name) FROM s WHERE there AND name NOT IN (SELECT name FROM w)), '{}'),
		       coalesce((SELECT array_agg(name ORDER BY name) FROM s WHERE NOT there AND name NOT IN (SELECT name FROM w)), '{}'),
		       coalesce((SELECT array_agg(format('%s from %s', application_name, coalesce(host(client_addr), 'this host'))) FROM pg_stat_replication p
		                  WHERE NOT EXISTS (SELECT 1 FROM pg_replication_slots s WHERE s.active_pid = p.pid AND NOT s.temporary)), '{}'),
		       coalesce((SELECT array_agg(name ORDER BY name) FROM s JOIN w USING (name) WHERE replays AND NOT confirmed), '{}'),
		       coalesce((SELECT bool_or(sync AND there) FROM s), false)`, r.system).Scan(&there, &away, &slotless, &unlike, &synchronous); err != nil {
		return nil, fmt.Errorf("remains: looking for the standbys: %w", err)
	}
	switch {
	case len(away) > 0:
		return nil, pending("a standby is away, and its disk still has what was erased: slot %s is not in use", some(away))
	case len(unlike) > 0:
		return nil, pending("an operator said that this slot feeds an archive, and a standby is behind it now: %s. Take it back: artio-keyringd clean -withdraw <slot> -by <who>", some(unlike))
	case len(slotless) > 0:
		return nil, pending("something takes a copy of the log or of the files without a replication slot of its own, and cannot be asked: %s", some(slotless))
	case !synchronous:
		return nil, pending("no standby is in sync with its slot in use, and the evidence has to wait for one")
	}
	return there, nil
}

// allThere is that the standbys are the ones that the run began with.
func (r *run) allThere(ctx context.Context) error {
	now, err := r.present(ctx)
	if err != nil {
		return err
	}
	if !slices.Equal(now, r.standbys) {
		return pending("the standbys changed during the run: %s, and now %s", some(r.standbys), some(now))
	}
	return nil
}

// atWork is that the program on a standby's host is connected, to answer. It stays so from its
// beginning to its end, so there is no waiting for one that has gone.
func (r *run) atWork(ctx context.Context, name string) error {
	var there bool
	if err := r.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity a JOIN pg_replication_slots s ON s.slot_name = $2
		  JOIN pg_stat_replication p ON p.pid = s.active_pid
		 WHERE a.application_name = left($1 || $2, 63) AND a.client_addr IS NOT DISTINCT FROM p.client_addr)`, answering, name).Scan(&there); err != nil {
		return err
	}
	if !there {
		return pending("artio-keyringd clean is not at work on the host of standby %s, which has to look for itself", name)
	}
	return nil
}

func (r *run) seen(ctx context.Context, kind, name, about string) error {
	return Seen(ctx, r.db, kind, name, about)
}

// Seen writes down that a place has a copy, or may have.
func Seen(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, kind, name, about string) error {
	_, err := db.Exec(ctx, `
		INSERT INTO clean_place AS p (kind, name, about, system_id) SELECT $1, $2, $3, system_identifier::text FROM pg_control_system()
		ON CONFLICT (kind, name) DO UPDATE SET last_seen = now(), system_id = EXCLUDED.system_id, about = coalesce(nullif(EXCLUDED.about, ''), p.about)`, kind, name, about)
	if err != nil {
		return fmt.Errorf("remains: writing down which places have a copy: %w", err)
	}
	return nil
}

// Indexes is what the daemons that keep an index file say of it.
type Indexes struct {
	Clean []string `json:"clean,omitempty"`
	Not   []string `json:"not,omitempty"`
}

// The daemon's side of this is in pgstore, as a daemon that serves a standby can write nothing
// there: it has a session with a name of its own, and takes a lock with the run's number when
// its file is clean.
const (
	// IndexKeeper begins the name of that session, before the name of the file.
	IndexKeeper = "artio-keyringd index "
	// IndexCleanLock is the first of the lock's two numbers, and the run the second.
	IndexCleanLock = 0x41524b49
	// IndexBuildLock is held by whoever builds an index file.
	IndexBuildLock = 0x41524b42
)

// indexFiles waits for the daemons that are connected to this side's database, for two minutes.
// A session's name and such a lock are for anybody to take: so only a login that may read the
// keys can speak for a file, and with two of one name both have to say it.
func (s *side) indexFiles(ctx context.Context, run int64) (x Indexes, err error) {
	for i := 0; ; i++ {
		if err := s.db.QueryRow(ctx, `
			WITH k AS (SELECT substr(a.application_name, length($1) + 1) AS name,
			                  EXISTS (SELECT 1 FROM pg_locks l WHERE l.pid = a.pid AND l.locktype = 'advisory' AND l.granted AND l.classid::bigint = $2 AND l.objid::bigint = $3 AND l.objsubid = 2) AS clean
			             FROM pg_stat_activity a WHERE a.datname = current_database() AND starts_with(a.application_name, $1)
			              AND has_table_privilege(a.usesysid, 'subject', 'SELECT')),
			     n AS (SELECT name, bool_and(clean) AS clean FROM k GROUP BY name)
			SELECT coalesce(array_agg(name) FILTER (WHERE clean), '{}'), coalesce(array_agg(name) FILTER (WHERE NOT clean), '{}') FROM n`,
			IndexKeeper, int64(IndexCleanLock), run).Scan(&x.Clean, &x.Not); err != nil {
			return x, fmt.Errorf("remains: asking the daemons about their index files: %w", err)
		}
		if len(x.Not) == 0 || i == 120 {
			return x, nil
		}
		if err := pause(ctx, time.Second); err != nil {
			return x, err
		}
	}
}
