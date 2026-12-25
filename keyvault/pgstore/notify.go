package pgstore

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Channels the vault talks to itself on.
//
// Two, not one, because the two events need different handling: an erasure is
// a refusal that must never be lost, and a merge is a cache invalidation that
// merely has to happen eventually.
const (
	ShredChannel = "artio_keyring_shred"
	LinkChannel  = "artio_keyring_link"
)

// notify announces a change to every other vault process.
//
// Sent through pg_notify inside the same transaction as the change, so it is
// delivered only if the change commits. A notification for a rolled-back
// erasure would tell every other process to refuse keys to somebody who was
// never erased, and nothing would ever put that right.
//
// The payload is the canonical identifier alone rather than the group. A group
// has no bounded size and NOTIFY has an 8000-byte payload limit, so sending
// members would work until the day it silently did not; the listener re-reads
// the group instead.
func notify(ctx context.Context, tx pgx.Tx, channel, canonical string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_notify($1, $2)`, channel, canonical); err != nil {
		return fmt.Errorf("pgstore: notifying %s: %w", channel, err)
	}
	return nil
}

// listener is the state of the one Listen a process runs. Its connection is held
// and not the pool's to replace, so when the pool moves to another server the
// listener has to be told, or it goes on waiting on the one that was left.
type listener struct {
	mu      sync.Mutex
	running bool
	end     context.CancelFunc
	waiting []chan struct{}
}

// round starts one connection's worth of listening.
func (l *listener) round(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.running, l.end = true, cancel
	return ctx, cancel
}

// attached says this round's connection listens, unless the round has ended.
func (l *listener) attached(ctx context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ctx.Err() == nil {
		l.release()
	}
}

func (l *listener) stopped() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.running = false
	l.release()
}

func (l *listener) release() {
	for _, w := range l.waiting {
		close(w)
	}
	l.waiting = nil
}

// restart has a running listener leave its connection, and returns once it
// listens on another.
func (l *listener) restart(ctx context.Context) error {
	l.mu.Lock()
	if !l.running {
		l.mu.Unlock()
		return nil
	}
	w := make(chan struct{})
	l.waiting = append(l.waiting, w)
	l.end()
	l.mu.Unlock()
	select {
	case <-w:
		return nil
	case <-ctx.Done():
	case <-time.After(listenTimeout):
	}
	return errors.New("pgstore: not listening for other processes' erasures on the database yet")
}

// listenTimeout covers a few tries: a promoted server refuses its first
// connections.
const listenTimeout = 30 * time.Second

// Listen keeps this process's index in step with erasures and merges made by
// other vault processes.
//
// It blocks until ctx is cancelled, reconnecting when the connection drops.
//
// A missed erasure is the failure that matters. The database upsert already
// backstops a wrong "this subject is new" verdict, so a stale index cannot mint
// a duplicate key — but a stale "this subject is live" would hand out a key for
// someone another process has erased and attested to erasing. So every
// reconnection re-syncs from the database rather than resuming: a listener that
// was not listening cannot know what it missed.
func (s *Store) Listen(ctx context.Context, logger *log.Logger) error {
	if logger == nil {
		logger = log.Default()
	}
	defer s.listener.stopped()
	go s.sweep(ctx, logger)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		// Of its own, so that a restart ends this round and not the listener.
		round, end := s.listener.round(ctx)
		// From where the index is known to be current, which is the moment it
		// was loaded — not the moment this listener started. A process can
		// serve from its index for a while before anything listens for it, and
		// an erasure in that gap is exactly what must not be missed.
		caughtUp, err := s.listenOnce(round, logger, s.index.SyncedTo())
		restarted := round.Err() != nil
		end()
		if !caughtUp.IsZero() {
			s.index.AdvanceSync(caughtUp)
		}
		if restarted {
			continue
		}
		if err != nil {
			logger.Printf("listener: %v; reconnecting in 2s", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
			}
		}
	}
}

// sweep asks the database for changes no notification brought, for as long as the
// listener runs and whether or not it has a connection.
//
// It is what makes the propagation SLA a guarantee rather than a hope.
// Notifications make an erasure land in milliseconds, but a promise that depends
// on them is only as good as the transport: a notification dropped by a proxy, a
// listener wedged on a half-open socket, a payload that never arrives for a reason
// nobody diagnoses for a week. The sweep asks the database directly, so the
// promise holds even when nothing is delivered at all.
//
// A quarter of the SLA on a primary, so three consecutive sweeps can fail and the
// commitment still stands.
//
// On a read-only vault it is far shorter, because there the sweep is not a safety
// net — it is the entire mechanism. Notifications cannot cross streaming
// replication, so a decrypting region learns about an erasure only when it next
// looks. Sweeping at a twenty-fourth of the SLA keeps that under an hour by
// default, which matters because the window is the time a cloud vault goes on
// decrypting data its estate has attested to destroying.
func (s *Store) sweep(ctx context.Context, logger *log.Logger) {
	interval := s.propagationSLA / 4
	if s.role == RoleReadOnly {
		interval = s.propagationSLA / 24
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			at, n, err := s.resync(ctx, s.index.SyncedTo())
			if err != nil {
				logger.Printf("listener: periodic sweep: %v", err)
				continue
			}
			s.index.AdvanceSync(at)
			if n > 0 {
				logger.Printf("listener: periodic sweep applied %d erasure(s) "+
					"no notification arrived for", n)
			}
		}
	}
}

func (s *Store) listenOnce(ctx context.Context, logger *log.Logger, since time.Time) (time.Time, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("acquiring a connection: %w", err)
	}
	defer conn.Release()

	// A standby never receives these. LISTEN/NOTIFY is not carried across
	// streaming replication, so a process attached to a replica would wait for
	// a notification that cannot arrive, and would look healthy doing it.
	//
	// What does cross is the data: shredded_at is an ordinary column and
	// replicates like any other. So a read-only vault learns about erasures
	// from the sweep, and only from the sweep — which is the case the
	// propagation SLA was written for.
	listening := s.role != RoleReadOnly
	if listening {
		for _, ch := range []string{ShredChannel, LinkChannel} {
			if _, err := conn.Exec(ctx, "LISTEN "+ch); err != nil {
				return time.Time{}, fmt.Errorf("LISTEN %s: %w", ch, err)
			}
		}
	} else {
		logger.Printf("listener: read-only vault — notifications are not replicated "+
			"to a standby, so erasures arrive through the periodic sweep alone, "+
			"every %s", (s.propagationSLA / 24).Round(time.Minute))
	}
	s.listener.attached(ctx)

	// Catch up before serving from the index again. This covers the window
	// between whatever this process last saw and now — on first entry that is
	// nothing, and after a dropped connection it is everything missed.
	caughtUp, n, err := s.resync(ctx, since)
	s.index.AdvanceSync(caughtUp)
	if err != nil {
		return time.Time{}, fmt.Errorf("catching up on erasures: %w", err)
	}
	if n > 0 {
		logger.Printf("listener: caught up on %d erasure(s) missed while disconnected", n)
	}

	if !listening {
		// Nothing to wait for. The sweep is the whole mechanism here; hold the connection until the context ends.
		<-ctx.Done()
		return caughtUp, nil
	}

	for {
		note, err := conn.Conn().WaitForNotification(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return caughtUp, nil
			}
			return caughtUp, fmt.Errorf("waiting for a notification: %w", err)
		}
		switch note.Channel {
		case ShredChannel:
			ids, at, err := s.groupErasure(ctx, note.Payload)
			if err != nil {
				// Refusing to guess: leaving the entries live would serve keys
				// for an erased person, so drop them and let the next lookup
				// go to the database, which is always right.
				logger.Printf("listener: reading erased group %q: %v; falling through to the database",
					note.Payload, err)
				s.index.Forget([]string{note.Payload})
				continue
			}
			s.index.NoteErased(ids, at)
			if at.After(caughtUp) {
				caughtUp = at
			}
		case LinkChannel:
			ids, err := s.groupMembers(ctx, note.Payload)
			if err != nil {
				logger.Printf("listener: reading merged group %q: %v", note.Payload, err)
				ids = []string{note.Payload}
			}
			s.index.Forget(ids)
		}
	}
}

// resyncOverlap is how far before the last change it knows of a resync looks.
// A change is recorded with the time its transaction began, so one can appear
// that is older than another already seen.
const resyncOverlap = 10 * time.Minute

// resync applies what was changed since a point in time: tombstones for
// everything erased, and for every linked group a fresh read. It reports the
// time of the last erasure, and how many this index did not know.
func (s *Store) resync(ctx context.Context, since time.Time) (time.Time, int, error) {
	linked, err := s.pool.Query(ctx, linkedSinceSQL, since.Add(-resyncOverlap))
	if err != nil {
		return time.Time{}, 0, err
	}
	members, err := pgx.CollectRows(linked, pgx.RowTo[string])
	if err != nil {
		return time.Time{}, 0, err
	}
	if len(members) > 0 {
		s.index.Forget(members)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT subject_id, shredded_at FROM subject
		 WHERE shredded_at IS NOT NULL AND shredded_at > $1`, since.Add(-resyncOverlap))
	if err != nil {
		return time.Time{}, 0, err
	}
	defer rows.Close()

	latest := since
	var ids []string
	var ats []time.Time
	for rows.Next() {
		var id string
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return time.Time{}, 0, err
		}
		ids = append(ids, id)
		ats = append(ats, at)
		if at.After(latest) {
			latest = at
		}
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, 0, err
	}
	missed := 0
	for i, id := range ids {
		if _, _, _, gone := s.index.Lookup(id); !gone {
			missed++
			s.index.NoteErased([]string{id}, ats[i])
		}
	}
	return latest, missed, nil
}

// groupErasure returns every identifier in an erased group, and when.
func (s *Store) groupErasure(ctx context.Context, canonical string) ([]string, time.Time, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT subject_id, shredded_at FROM subject
		 WHERE canonical_id = $1 AND shredded_at IS NOT NULL`, canonical)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()

	var ids []string
	var at time.Time
	for rows.Next() {
		var id string
		var t time.Time
		if err := rows.Scan(&id, &t); err != nil {
			return nil, time.Time{}, err
		}
		ids = append(ids, id)
		if t.After(at) {
			at = t
		}
	}
	if err := rows.Err(); err != nil {
		return nil, time.Time{}, err
	}
	if len(ids) == 0 {
		return nil, time.Time{}, fmt.Errorf("no erased members for %s", canonical)
	}
	return ids, at, nil
}

// groupMembers returns every identifier resolving to a canonical.
func (s *Store) groupMembers(ctx context.Context, canonical string) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT subject_id FROM subject WHERE canonical_id = $1`, canonical)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
