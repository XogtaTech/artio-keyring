package pgstore

import (
	"fmt"
	"sync"
	"time"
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
// So a standby counts once it has replayed up to a position of the primary that was read
// after it connected. That is remembered by its connection.
//
// On a quiet primary that needs a push. What it has flushed can end inside a record, which
// no standby can apply until the rest is flushed, and a standby with nothing new says how
// far it is only every ten seconds. So the write that waits puts an empty message in the
// log and flushes it. PostgreSQL 16 cannot flush one without a commit: there the first
// write after a restart of the primary can be refused for up to 15 seconds.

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
	target int64 // the primary's position when it was first seen
	proved bool
	ahead  bool // it was ahead once, and is of another history for as long as it is connected
}

type standbyProofs struct {
	mu     sync.Mutex
	seen   map[connection]*standbyProof
	pushed time.Time
}

// push says whether it is time to put a message in the log. Many writes can wait at once.
func (p *standbyProofs) push() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.pushed) < 100*time.Millisecond {
		return false
	}
	p.pushed = time.Now()
	return true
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
			proof = &standbyProof{target: primary}
		}
		seen[s.conn] = proof
		switch {
		case proof.ahead || s.flush > primary || s.replay > primary:
			proof.ahead = true
			ahead = append(ahead, s.name)
		case proof.proved || s.replay >= proof.target:
			proof.proved = true
			counts = append(counts, s.name)
		default:
			unproved = append(unproved, fmt.Sprintf("%s (%d bytes to go)", s.name, proof.target-s.replay))
		}
	}
	p.seen = seen // a connection that is gone is forgotten
	return counts, ahead, unproved
}
