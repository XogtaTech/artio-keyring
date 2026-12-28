package remains

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Where copies are, beside the primary's own files: on the standby's host, and in the index
// file of every daemon that has one. A place that a run has once seen has to answer in each run
// after it. One that is away has on its disk what it had.

// answering is what the program on the standby's host calls itself at the primary.
const answering = "artio-keyringd clean, the standby's"

// gather finds the standby, waits for the program on its host, and asks both servers for their
// own names.
func (r *run) gather(ctx context.Context) error {
	own, err := OwnName(filepath.Join(r.DataDir, serverName))
	if err != nil {
		return err
	}
	if err := r.seen(ctx, "server", own, "the primary on timeline "+r.timeline); err != nil {
		return err
	}
	if r.standby, err = r.present(ctx); err != nil {
		return err
	}
	for deadline := time.Now().Add(r.Others); ; {
		if err = r.atWork(ctx); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return err
		}
		if err := pause(ctx, time.Second); err != nil {
			return err
		}
	}
	there, err := r.both(ctx, "hello", nil, func() error { return nil })
	if err != nil {
		return err
	}
	if !there.Looks {
		return pending("artio-keyringd on the host of the standby is of an earlier release, which does not know the second look at the rows. Bring both hosts to the same release: the next run gives the evidence")
	}
	if len(there.Feeds) > 0 {
		return pending("the standby has standbys of its own, which cannot be asked from here: %s", some(there.Feeds))
	}
	if there.Server == own {
		return pending("the standby has the primary's name, %s, as after an image of its whole disk: delete %s in its data directory, and it makes one of its own", own, serverName)
	}
	if err := r.seen(ctx, "server", there.Server, "the standby of slot "+r.standby+" on timeline "+r.timeline); err != nil {
		return err
	}
	r.own, r.other = own, there.Server
	r.servers = []string{own, there.Server}
	slices.Sort(r.servers)
	missing, err := r.silent(ctx, "server", r.servers)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return pending("a server that was here before is away, and its disk may still have what was erased: %s. If it is being repaired or taken back, wait: it answers then. Only if it is lost for good, or was made anew with nothing left of its old directory: artio-keyringd clean -forget server:<name> -by <who>", some(missing))
	}
	return nil
}

// silent is the places of a kind that have been seen and are not among those that answered.
func (r *run) silent(ctx context.Context, kind string, answered []string) (missing []string, err error) {
	err = r.db.QueryRow(ctx, `
		SELECT coalesce(array_agg(format('%s (%s, last seen %s%s)', name, about, last_seen::timestamptz(0),
		                  CASE WHEN system_id <> $3 AND kind = 'server' THEN ', of the database that this one was restored from' END) ORDER BY last_seen), '{}')
		  FROM clean_place WHERE kind = $1 AND name <> ALL ($2)`, kind, answered, r.system).Scan(&missing)
	return missing, err
}

// present is the slot of the standby. It is pending when there is none in sync, or more than one,
// and while anything else takes the log: that is a copy too, and nobody could ask it.
func (r *run) present(ctx context.Context) (string, error) {
	var there, away, others, slotless, second, copies []string
	var synchronous bool
	if err := r.super.QueryRow(ctx, `
		WITH s AS (SELECT slot_name::text AS name, CASE WHEN slot_type <> 'physical' OR p.pid IS NOT NULL AND p.replay_lsn IS NULL THEN 'other'
		                                                WHEN p.state = 'streaming' THEN 'there' ELSE 'away' END AS what, p.sync_state IN ('sync', 'quorum') AS sync
		             FROM pg_replication_slots s LEFT JOIN pg_stat_replication p ON p.pid = s.active_pid WHERE NOT s.temporary)
		SELECT coalesce((SELECT array_agg(name ORDER BY name) FROM s WHERE what = 'there'), '{}'), coalesce((SELECT array_agg(name ORDER BY name) FROM s WHERE what = 'away'), '{}'),
		       coalesce((SELECT array_agg(name ORDER BY name) FROM s WHERE what = 'other'), '{}'),
		       coalesce((SELECT array_agg(format('%s from %s', application_name, coalesce(host(client_addr), 'this host'))) FROM pg_stat_replication p
		                  WHERE NOT EXISTS (SELECT 1 FROM pg_replication_slots s WHERE s.active_pid = p.pid AND NOT s.temporary)), '{}'),
		       coalesce((SELECT array_agg(name ORDER BY name) FROM s WHERE what = 'there' AND NOT sync), '{}'),
		       coalesce((SELECT bool_or(sync) FROM s WHERE what = 'there'), false),
		       coalesce((SELECT array_agg(DISTINCT format('%s from %s since %s UTC', application_name, coalesce(host(client_addr), 'this host'), to_char(backend_start AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI')))
		                   FROM pg_stat_replication WHERE state = 'backup' OR application_name = 'pg_basebackup'), '{}')`).Scan(&there, &away, &others, &slotless, &second, &synchronous, &copies); err != nil {
		return "", fmt.Errorf("remains: looking for the standby: %w", err)
	}
	switch {
	case len(copies) > 0: // with a slot that is the new standby's
		return "", pending("the primary is being copied: %s. When a standby is being made, there is nothing to do, and the next run looks again. If this is something else, it is a copy that still has what was erased, and nobody asks it", some(copies))
	case len(others) > 0:
		return "", pending("a replication slot belongs to no standby that is at work, and what the log brings there still has what was erased: %s. It can be that of a standby that is just being made, or is awaited: then leave it, as that one needs it, and the next run looks again. pg_stat_replication says who uses it, pg_replication_slots what it keeps back. Only one that nobody needs has to go", some(others))
	case len(there)+len(away) > 1:
		// It has a copy for all that, and is asked for until somebody says what became of it.
		for _, slot := range second {
			if err := r.seen(ctx, "server", "slot-"+slot, "a second standby"); err != nil {
				return "", err
			}
		}
		return "", pending("this release looks after one standby, and here are %d replication slots: %s", len(there)+len(away), some(append(there, away...)))
	case len(away) > 0:
		return "", pending("the standby is away, and its disk still has what was erased: slot %s is not in use", away[0])
	case len(slotless) > 0:
		return "", pending("something takes a copy of the log or of the files without a replication slot of its own, and cannot be asked: %s", some(slotless))
	case !synchronous:
		return "", pending("no standby is in sync with its slot in use, and the evidence has to wait for one")
	}
	return there[0], nil
}

// stillThere is that the standby is the one that the run began with.
func (r *run) stillThere(ctx context.Context) error {
	now, err := r.present(ctx)
	if err == nil && now != r.standby {
		return pending("the standby changed during the run: slot %s, and now %s", r.standby, now)
	}
	return err
}

// atWork is that the program on the standby's host is connected, to answer. It stays so from
// its beginning to its end, so there is no waiting for one that has gone.
func (r *run) atWork(ctx context.Context) error {
	var there bool
	look := func() (behind string, err error) {
		if err := r.super.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity a JOIN pg_replication_slots s ON s.slot_name = $2
			  JOIN pg_stat_replication p ON p.pid = s.active_pid
			 WHERE a.application_name = $1 AND a.client_addr IS NOT DISTINCT FROM p.client_addr)`, answering, r.standby).Scan(&there); err != nil {
			return "", err
		}
		return r.behind(ctx)
	}
	behind, err := look()
	if err != nil {
		return err
	}
	if there {
		return r.replays(behind)
	}
	// It ends too when its answer does not come back with the log. Beside steady work a standby is always a little behind, so
	// only one that stands still is a sign of that.
	if behind != "" {
		if err := pause(ctx, time.Second); err != nil {
			return err
		}
		still, err := look()
		if err != nil || there {
			return err
		}
		if still == behind {
			return pending("artio-keyringd clean is not at work on the host of the standby, which has to look for itself. It was not started there, or it gave up because the standby does not replay its log: somebody who reads there can keep it from that (pg_stat_activity on that host, max_standby_streaming_delay)")
		}
	}
	return pending("artio-keyringd clean is not at work on the host of the standby, which has to look for itself")
}

// behind is how far the standby has replayed, if there is more on its disk.
func (r *run) behind(ctx context.Context) (at string, err error) {
	err = r.super.QueryRow(ctx, `SELECT coalesce((SELECT p.replay_lsn::text FROM pg_stat_replication p JOIN pg_replication_slots s ON s.active_pid = p.pid AND s.slot_name = $1
		 WHERE p.replay_lsn < p.flush_lsn), '')`, r.standby).Scan(&at)
	return at, err
}

// replays is that the standby gets on with its log. The questions come with that, so a side whose replay stands still sees none
// and waits, and without an end here both would, for as long as somebody reads there.
func (r *run) replays(behind string) error {
	if behind == "" || behind != r.stands {
		r.stands, r.since = behind, time.Now()
		return nil
	}
	limit := lookWait
	if leftOut("long wait") {
		limit = 5 * time.Second
	}
	if time.Since(r.since) < limit {
		return nil
	}
	return pending("the standby has not gone on with its log for %s, and so does not see what it is asked. Somebody who reads there can keep it from that (pg_stat_activity on that host, max_standby_streaming_delay), or its replay is paused", limit)
}

func (r *run) seen(ctx context.Context, kind, name, about string) error {
	return Seen(ctx, r.db, kind, name, about)
}

// Known is whether that is written down already, just so. For a daemon that says it at each start: a commit that says
// nothing new is one too many on a primary that lost its place, as that one is then ahead of the new one.
func Known(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, kind, name, about string) (known bool, err error) {
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM clean_place WHERE kind = $1 AND name = $2 AND about = $3 AND system_id = (SELECT system_identifier::text FROM pg_control_system()))`,
		kind, name, about).Scan(&known); err != nil {
		return false, fmt.Errorf("remains: reading which places have a copy: %w", err)
	}
	return known, nil
}

// Where is what is written down of a place, and whether anything is.
func Where(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, kind, name string) (about string, err error) {
	if err := db.QueryRow(ctx, `SELECT coalesce((SELECT about FROM clean_place WHERE kind = $1 AND name = $2), '')`, kind, name).Scan(&about); err != nil {
		return "", fmt.Errorf("remains: reading which places have a copy: %w", err)
	}
	return about, nil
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
	// Apart is the names that daemons with more than one address answer to.
	Apart []string `json:"apart,omitempty"`
	// Noted is what a note on that side's host is of, and is clean.
	Noted []Note `json:"noted,omitempty"`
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
// keys can speak for a file, and with two of one name both have to say it. From two hosts it is a copy of the whole disk,
// name and all, and then neither can.
func (s *side) indexFiles(ctx context.Context, run int64) (x Indexes, err error) {
	for i := 0; ; i++ {
		if err := s.super.QueryRow(ctx, `
			WITH k AS (SELECT substr(a.application_name, length($1) + 1) AS name, coalesce(host(a.client_addr), '') AS addr,
			                  EXISTS (SELECT 1 FROM pg_locks l WHERE l.pid = a.pid AND l.locktype = 'advisory' AND l.granted AND l.classid::bigint = $2 AND l.objid::bigint = $3 AND l.objsubid = 2) AS clean
			             FROM pg_stat_activity a WHERE a.datname = current_database() AND starts_with(a.application_name, $1)
			              AND has_table_privilege(a.usesysid, $4, 'SELECT')),
			     n AS (SELECT name, bool_and(clean) AND count(DISTINCT addr) = 1 AS clean, count(DISTINCT addr) > 1 AS apart,
			                  string_agg(DISTINCT coalesce(nullif(addr, ''), 'the socket'), ' and ') AS addrs FROM k GROUP BY name)
			SELECT coalesce(array_agg(name) FILTER (WHERE clean), '{}'), coalesce(array_agg(name) FILTER (WHERE NOT clean), '{}'),
			       coalesce(array_agg(format('%s (%s)', name, addrs)) FILTER (WHERE apart), '{}') FROM n`,
			IndexKeeper, int64(IndexCleanLock), run, s.table("subject")).Scan(&x.Clean, &x.Not, &x.Apart); err != nil {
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
