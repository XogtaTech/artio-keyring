package pgstore

import (
	"context"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A synchronous standby is worth waiting for only if it has this database's history.
//
// PostgreSQL does not look. It compares positions: a commit is confirmed once the
// standby says it has flushed that far. A primary whose host was brought back from an
// older image is behind its standby, which has flushed further already, so every commit
// there is confirmed at once by a standby that will never replay it. Keys minted then are
// on neither side that survives a failover. Two things tell such a pair from a real one:
//
//   - The standby has flushed further than the primary has written. In a real pair it
//     cannot have, as it is sent only what the primary has flushed.
//   - Once that primary has written past it, positions look right. The standby still
//     cannot apply what it is sent: its replay stands still, and it connects again every
//     few seconds. A real one replays up to any position within moments.
//
// At one and the same position neither shows. So a standby counts only after progress on
// this connection: this vault writes a message to the log after it has seen the standby
// connect, and the standby has replayed that message. It is remembered by its connection.
//
// The message also gets a quiet primary going. What it has flushed can end inside a record,
// which no standby can apply until the rest is flushed, and a standby with nothing new says
// how far it is only every ten seconds.
//
// One goroutine asks, on a connection of its own, and the writes that need the answer wait
// for that one, before they open a transaction. After standbyWait they are refused at once
// until it has come.

// standbyNow is one line of pg_stat_replication, with positions as numbers.
type standbyNow struct {
	name, state   string
	conn          connection
	flush, replay int64
}

// connection is a walsender: the process, and when it started, as a process id is used
// again.
type connection struct {
	pid   int32
	since time.Time
}

// standbyProof is what a connection has to do, or has done.
type standbyProof struct {
	target int64 // where the message ends that it has to replay; 0 until there is one
	proved bool
	ahead  bool // it was ahead once, and is of another history for as long as it is connected
}

type standbyProofs struct {
	mu     sync.Mutex
	seen   map[connection]*standbyProof
	looked bool          // judge has run
	open   bool          // a standby has yet to prove itself
	gaveUp bool          // and did not within standbyWait
	asking chan struct{} // closed when the goroutine that asks has ended; nil when none runs
}

// judge says which synchronous standbys count. primary is the primary's flushed position,
// read after theirs.
func (p *standbyProofs) judge(now []standbyNow, primary int64) (counts, ahead, unproved []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := map[connection]*standbyProof{}
	for _, s := range now {
		proof := p.seen[s.conn]
		if proof == nil {
			proof = &standbyProof{}
			p.gaveUp = false
		}
		seen[s.conn] = proof
		switch {
		case proof.ahead || s.flush > primary || s.replay > primary:
			proof.ahead = true
			ahead = append(ahead, s.name)
		case proof.proved || proof.target != 0 && s.replay >= proof.target:
			proof.proved = true
			counts = append(counts, s.name)
		default:
			unproved = append(unproved, s.name)
		}
	}
	p.seen = seen // a connection that is gone is forgotten
	p.looked, p.open = true, len(unproved) > 0
	return counts, ahead, unproved
}

// unasked is the standbys that have no message to replay yet. It is taken before one is
// written: what connects after that gets another, or it could count for a message it was
// sent before it connected.
func (p *standbyProofs) unasked() (out []*standbyProof) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, proof := range p.seen {
		if proof.target == 0 {
			out = append(out, proof)
		}
	}
	return out
}

// asked sets where the message ends that these have to replay.
func (p *standbyProofs) asked(proofs []*standbyProof, end int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, proof := range proofs {
		proof.target = end
	}
}

// standbyWait is how long a write waits for a standby that has just connected to show that
// it follows. One that keeps up needs moments; a caller that is refused tries again.
const standbyWait = 2 * time.Second

// askStandbys starts the goroutine that asks, unless one runs, and returns what to wait
// for: nil when the answer is there, or is not coming.
func (s *Store) askStandbys() <-chan struct{} {
	p := &s.standbys
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.looked && !p.open {
		return nil
	}
	if p.asking == nil {
		done := make(chan struct{})
		p.asking = done
		go func() {
			s.proveStandbys()
			p.mu.Lock()
			p.gaveUp, p.asking = p.open || !p.looked, nil
			p.mu.Unlock()
			close(done)
		}()
	}
	if p.gaveUp {
		return nil
	}
	return p.asking
}

// awaitStandbys waits, once for all writes that need it, until the standbys have shown
// whether they follow. It is called with no transaction open and no row locked.
func (s *Store) awaitStandbys(ctx context.Context) {
	if done := s.askStandbys(); done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
}

// proveStandbys writes the message and looks until it is replayed. What it cannot read or
// write leaves the standbys unproved, and the gate says so.
func (s *Store) proveStandbys() {
	ctx, cancel := context.WithTimeout(context.Background(), standbyWait)
	defer cancel()
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return
	}
	defer conn.Release()
	for {
		r, err := replicationStatus(ctx, conn, &s.standbys)
		if err != nil || len(r.UnprovedStandbys) == 0 || len(r.AheadStandbys) > 0 {
			return
		}
		if proofs := s.standbys.unasked(); len(proofs) > 0 {
			end, err := writeMessage(ctx, conn, r.version)
			if err != nil {
				return
			}
			s.standbys.asked(proofs, end)
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			return
		}
	}
}

// writeMessage puts an empty message in the log, in no table, flushes it, and returns where
// it ends. PostgreSQL 16 flushes one only with a commit, which does not wait for a standby.
func writeMessage(ctx context.Context, conn *pgxpool.Conn, version int) (end int64, err error) {
	if version >= 170000 {
		err = conn.QueryRow(ctx, `SELECT (pg_logical_emit_message(false, 'artio-keyring', '', true) - '0/0')::bigint`).Scan(&end)
		return end, err
	}
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = local`); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT (pg_logical_emit_message(true, 'artio-keyring', '') - '0/0')::bigint`).Scan(&end)
	})
	return end, err
}
