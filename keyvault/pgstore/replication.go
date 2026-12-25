package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// querier is what both *pgxpool.Pool and pgx.Tx offer. The replication gate
// takes one so that the mint path can run it on the transaction it already
// holds: a request that holds one pooled connection must never wait for a
// second, or enough concurrent requests deadlock the pool (see
// KeysWithRetention).
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ErrReplicationNotEnforced means the database is not configured to block
// commits on a standby, so nothing may be minted, destroyed,
// linked, held or investigated. Retryable: it clears when a standby is in sync
// again, and the refused call changed nothing.
var ErrReplicationNotEnforced = errors.New("pgstore: synchronous replication is not being enforced")

// ReplicationStatus describes what the primary is actually doing.
type ReplicationStatus struct {
	SynchronousCommit       string
	SynchronousStandbyNames string
	SyncStandbys            []string
	AsyncStandbys           []string
	// AheadStandbys are synchronous and of another history, and UnprovedStandbys have
	// not yet shown that they are not (standby.go). Neither counts.
	AheadStandbys, UnprovedStandbys []string
	InRecovery                      bool

	version int // server_version_num
}

// Enforcing reports whether a commit will actually wait for a standby.
//
// remote_write is deliberately absent from the accepted set, and this is where
// Artio Keyring departs from Artio Custody's implementation. remote_write guarantees only
// that the standby's operating system has the WAL in its buffers; a standby OS
// crash loses it. The 50M measurement report reached the same conclusion about
// the token path and recorded it as an open finding — "on is the correct
// floor" — and a key is worse than a token here, because a DEK that does not
// survive a failover takes a subject's whole dataset with it.
func (r ReplicationStatus) Enforcing() bool {
	if r.InRecovery || r.SynchronousStandbyNames == "" {
		return false
	}
	switch r.SynchronousCommit {
	case "remote_apply", "on":
		return len(r.SyncStandbys) > 0 && len(r.AheadStandbys) == 0
	default:
		return false
	}
}

// Explain describes why replication is or is not being enforced, for an
// operator reading a startup failure at 3am.
func (r ReplicationStatus) Explain() string {
	switch {
	case r.InRecovery:
		return "this server is in recovery; it is a standby, and keys are minted only at the primary"
	case r.SynchronousStandbyNames == "":
		return "synchronous_standby_names is empty, so no commit waits for a standby"
	case r.SynchronousCommit == "remote_write":
		return `synchronous_commit is "remote_write", which guarantees only that the ` +
			`standby's OS buffers hold the WAL; a standby OS crash loses it. "on" is the floor`
	case r.SynchronousCommit == "local" || r.SynchronousCommit == "off":
		return fmt.Sprintf("synchronous_commit is %q, which acknowledges on the primary's "+
			"own flush and never waits for DR", r.SynchronousCommit)
	case len(r.AheadStandbys) > 0:
		return fmt.Sprintf("standby %v is ahead of this primary, so it has rows that this one lacks, and would confirm "+
			"commits that it never applies. This primary's host may have been brought back from an older image. "+
			"Do not mint here: the newer rows are on the standby", r.AheadStandbys)
	case len(r.SyncStandbys) == 0 && len(r.UnprovedStandbys) > 0:
		return fmt.Sprintf("standby %v is connected and has not yet applied what this primary had written when it connected. "+
			"It counts once it has. If it never does, its replay is paused, or it is of another history than this primary", r.UnprovedStandbys)
	case len(r.SyncStandbys) == 0 && len(r.AsyncStandbys) > 0:
		return fmt.Sprintf("standbys %v are connected but none is in sync state; "+
			"synchronous_standby_names is %q — check the application_name each standby reports",
			r.AsyncStandbys, r.SynchronousStandbyNames)
	case len(r.SyncStandbys) == 0:
		return "no standby is connected; minting and every write that must survive a failover stop until one returns, " +
			"though resolving keys that already exist remains safe"
	default:
		return fmt.Sprintf("synchronous_commit=%s with standbys %v in sync",
			r.SynchronousCommit, r.SyncStandbys)
	}
}

// replicationStatus reads the primary's current replication state on q, which
// is a pool for a standalone check and the mint's own transaction on the mint
// path. proofs are what the standbys have shown so far.
func replicationStatus(ctx context.Context, q querier, proofs *standbyProofs) (ReplicationStatus, error) {
	var r ReplicationStatus

	err := q.QueryRow(ctx, `
		SELECT current_setting('synchronous_commit', true),
		       current_setting('synchronous_standby_names', true),
		       pg_is_in_recovery(), current_setting('server_version_num')::int`).
		Scan(&r.SynchronousCommit, &r.SynchronousStandbyNames, &r.InRecovery, &r.version)
	if err != nil {
		return r, fmt.Errorf("pgstore: reading replication settings: %w", err)
	}
	r.SynchronousStandbyNames = strings.TrimSpace(r.SynchronousStandbyNames)

	if r.InRecovery {
		return r, nil
	}

	// The standbys' positions first and the primary's after them, or one that keeps up
	// would seem to be ahead: the rows are read before a result is computed from them.
	rows, err := q.Query(ctx,
		`SELECT coalesce(application_name, ''), coalesce(sync_state, 'unknown'),
		        pid, coalesce(backend_start, 'epoch'),
		        coalesce(flush_lsn - '0/0', 0)::bigint, coalesce(replay_lsn - '0/0', 0)::bigint,
		        (pg_current_wal_flush_lsn() - '0/0')::bigint
		   FROM pg_stat_replication`)
	if err != nil {
		return r, fmt.Errorf("pgstore: reading pg_stat_replication: %w", err)
	}
	defer rows.Close()

	var synced []standbyNow
	var primary int64
	for rows.Next() {
		var s standbyNow
		if err := rows.Scan(&s.name, &s.state, &s.conn.pid, &s.conn.since, &s.flush, &s.replay, &primary); err != nil {
			return r, fmt.Errorf("pgstore: scanning pg_stat_replication: %w", err)
		}
		switch s.state {
		case "sync", "quorum":
			synced = append(synced, s)
		default:
			r.AsyncStandbys = append(r.AsyncStandbys, s.name)
		}
	}
	if err := rows.Err(); err != nil {
		return r, err
	}
	r.SyncStandbys, r.AheadStandbys, r.UnprovedStandbys = proofs.judge(synced, primary)
	return r, nil
}

// standbyWait is how long a write waits for a standby that has just connected to show
// that it follows. One that keeps up needs moments; a caller that is refused tries again.
const standbyWait = 2 * time.Second

// settledStatus is replicationStatus, asked again for a while when all that is missing is
// that proof.
func (s *Store) settledStatus(ctx context.Context, q querier) (ReplicationStatus, error) {
	for deadline := time.Now().Add(standbyWait); ; {
		r, err := replicationStatus(ctx, q, &s.standbys)
		if err != nil || r.Enforcing() || len(r.UnprovedStandbys) == 0 || len(r.AheadStandbys) > 0 || time.Now().After(deadline) {
			return r, err
		}
		if r.version >= 170000 && s.standbys.push() {
			// In no table and of no transaction, so a refusal after it has changed nothing.
			if _, err := q.Exec(ctx, `SELECT pg_logical_emit_message(false, 'artio-keyring', '', true)`); err != nil {
				return r, fmt.Errorf("pgstore: asking the standby how far it is: %w", err)
			}
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			return r, ctx.Err()
		}
	}
}

// ReplicationStatus reads the primary's current replication state.
func (s *Store) ReplicationStatus(ctx context.Context) (ReplicationStatus, error) {
	return replicationStatus(ctx, s.pool, &s.standbys)
}

// RequireSynchronousReplication fails unless a commit would actually wait for a
// standby.
//
// A hard gate in the minting path, not a dashboard alert. When the standby
// drops, the correct behaviour is to stop minting: every key minted in that
// window is one that may not survive a failover, and a DEK that does not
// survive takes every row encrypted under it with it — unreadable, and not
// recoverable by backfill, because the key existed nowhere else.
//
// Resolving keys that already exist stays safe: it releases nothing new. That
// is the degradation this design offers, and it is why the gate lives on the
// mint path rather than on the connection.
func (s *Store) RequireSynchronousReplication(ctx context.Context) error {
	_, err := s.replicationGate(ctx, s.pool)
	return err
}

// replicationGate is RequireSynchronousReplication run on q, additionally
// reporting whether commits are actually being enforced, which decides how the
// keys a batch mints are marked.
//
// Every statement goes to q and nothing here touches s.pool. On the mint path q
// is the request's open transaction, so a request holds exactly one connection
// from Begin to Commit. It used to run the gate and a second status read
// through the pool while the transaction stayed open, which needed a second
// connection per request: once concurrent callers exceeded half the pool,
// every connection was held by a request waiting for another, and artio-keyringd
// hung with every backend "idle in transaction" (MINT-FINDINGS, 25 Sep, arm 3).
//
// With an authorised skip in force the gate passes, but the status is still
// read, so a key minted during a skip while a standby happens to be in sync is
// not marked unreplicated. If it cannot be read, the key is marked.
func (s *Store) replicationGate(ctx context.Context, q querier) (enforcing bool, err error) {
	enforcing, skipping, err := s.checkReplication(ctx, q)
	if err != nil || skipping {
		return enforcing, err
	}
	// The gate has passed, so this vault has now minted with a standby in
	// sync. Engage the ratchet: it may never be skipped here again. On the
	// mint path this commits with the keys it describes, or not at all.
	if err := noteReplicationEnforced(ctx, q); err != nil {
		return false, err
	}
	return true, nil
}

// checkReplication is the decision the mint gate and durabilityGate share. It
// writes nothing. It returns an error when q's commit would not wait for a
// synchronous standby, unless an authorised skip is in force. Under a skip an
// unreadable status is reported as not enforcing: what could not be read is
// never recorded or attested as replicated. The settings are read in q's own session, so a synchronous_commit lowered by the
// DSN, the role or the database is seen: it is the value q's commit will use.
func (s *Store) checkReplication(ctx context.Context, q querier) (enforcing, skipping bool, err error) {
	skipping, err = s.skipActive()
	if err != nil {
		return false, false, err
	}
	if skipping {
		status, err := s.statusTolerant(ctx, q)
		if err != nil {
			return false, true, nil
		}
		return status.Enforcing(), true, nil
	}
	status, err := s.settledStatus(ctx, q)
	if err != nil {
		return false, false, err
	}
	if !status.Enforcing() {
		return false, false, fmt.Errorf("%w: %s", ErrReplicationNotEnforced, status.Explain())
	}
	return true, false, nil
}

// durabilityGate refuses a write that must survive a failover once it has been
// reported done, unless its commit will wait for a synchronous standby. Losing
// the primary promotes a standby that never heard of the write. For an erasure,
// a purge or a rotation batch, a key called destroyed is readable again or a
// live one is not. For a link, a later erasure misses a key and attests anyway;
// for a retention hold, the key is not kept as long as it must be; for an
// investigation, a key was read and no record says so.
//
// It takes the transaction rather than a querier, because it must run on the
// one that does the writing (see replicationGate on the pool deadlock). The
// callers run it after their row locks, which can wait on other requests. It
// does not engage the ratchet: that records that this vault has minted under
// replication, and writing it here would take a lock on vault_state after
// locks on subject, the opposite order to a mint.
//
// confirmed is false only under an authorised skip, when no standby is in sync
// or that could not be read.
func (s *Store) durabilityGate(ctx context.Context, tx pgx.Tx) (confirmed bool, err error) {
	confirmed, _, err = s.checkReplication(ctx, tx)
	return confirmed, err
}

// statusTolerant reads the status where a failure is tolerated. On a
// transaction a failed statement aborts it, so the read goes inside a
// savepoint (still the same connection) and a failure rolls back only that.
func (s *Store) statusTolerant(ctx context.Context, q querier) (ReplicationStatus, error) {
	tx, ok := q.(pgx.Tx)
	if !ok {
		return s.settledStatus(ctx, q)
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return ReplicationStatus{}, err
	}
	status, err := s.settledStatus(ctx, sp)
	if err != nil {
		_ = sp.Rollback(ctx)
		return status, err
	}
	return status, sp.Commit(ctx)
}
