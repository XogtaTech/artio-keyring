package remains

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// Where copies are, beside the primary's own files: on every standby's host, and in the index
// file of every daemon that has one. A place that a run has once seen has to answer in each run
// after it. One that is away has on its disk what it had.

// answering is what the program on a standby's host calls itself at the primary, before the
// name of its slot.
const answering = "artio-keyringd clean "

// gather finds out which standbys there are, and waits for the programs on their hosts.
func (r *run) gather(ctx context.Context) error {
	var err error
	if r.standbys, err = r.present(ctx); err != nil {
		return err
	}
	for _, name := range r.standbys {
		if err := r.seen(ctx, "standby", name); err != nil {
			return err
		}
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
	for i, a := range there {
		if len(a.Feeds) > 0 {
			return pending("standby %s has standbys of its own, which cannot be asked from here: %s", r.standbys[i], some(a.Feeds))
		}
	}
	return nil
}

// present is the slots of the standbys that there are now, sorted. It is pending when one of
// them, or any that a run has seen before, is not there with its slot in use, or when
// something takes the log without a slot; and when no commit waits for any of them.
func (r *run) present(ctx context.Context) ([]string, error) {
	var there, away, slotless, unknown []string
	var synchronous bool
	if err := r.db.QueryRow(ctx, `
		WITH s AS (SELECT slot_name::text AS name, p.pid IS NOT NULL AND p.state = 'streaming' AS there, p.sync_state IN ('sync', 'quorum') AS sync
		             FROM pg_replication_slots s LEFT JOIN pg_stat_replication p ON p.pid = s.active_pid
		            WHERE slot_type = 'physical' AND slot_name <> ALL ($1::text[]) AND NOT s.temporary)
		SELECT coalesce((SELECT array_agg(name ORDER BY name) FROM s WHERE there), '{}'),
		       coalesce((SELECT array_agg(name ORDER BY name) FROM s WHERE NOT there), '{}'),
		       coalesce((SELECT array_agg(format('%s from %s', application_name, coalesce(host(client_addr), 'this host'))) FROM pg_stat_replication p
		                  WHERE NOT EXISTS (SELECT 1 FROM pg_replication_slots s WHERE s.active_pid = p.pid AND NOT s.temporary)), '{}'),
		       coalesce((SELECT array_agg(name ORDER BY name) FROM clean_place c WHERE kind = 'standby' AND NOT EXISTS (SELECT 1 FROM s WHERE s.name = c.name)), '{}'),
		       coalesce((SELECT bool_or(sync AND there) FROM s), false)`, append([]string{}, r.Elsewhere...)).Scan(&there, &away, &slotless, &unknown, &synchronous); err != nil {
		return nil, fmt.Errorf("remains: looking for the standbys: %w", err)
	}
	switch {
	case len(away) > 0:
		return nil, pending("a standby is away, and its disk still has what was erased: slot %s is not in use", some(away))
	case len(unknown) > 0:
		return nil, pending("a standby that was there before has no slot any more, and its disk may still have what was erased: %s. If that is destroyed: artio-keyringd clean -forget standby:<name>", some(unknown))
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

func (r *run) seen(ctx context.Context, kind, name string) error {
	_, err := r.db.Exec(ctx, `INSERT INTO clean_place (kind, name) VALUES ($1, $2) ON CONFLICT (kind, name) DO UPDATE SET last_seen = now()`, kind, name)
	return err
}

// Forget is an operator's word that a place is no more: a standby whose disk was destroyed, or
// an index file that was deleted.
func Forget(ctx context.Context, local, kind, name string) error {
	return withDB(ctx, local, func(s *side) error {
		tag, err := s.db.Exec(ctx, `DELETE FROM clean_place WHERE kind = $1 AND name = $2`, kind, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("remains: no %s of the name %s has been seen", kind, name)
		}
		return nil
	})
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
