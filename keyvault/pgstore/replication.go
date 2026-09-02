package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrReplicationNotEnforced means the database is not configured to block
// commits on a standby, so minting must not proceed.
var ErrReplicationNotEnforced = errors.New("pgstore: synchronous replication is not being enforced")

// ReplicationStatus describes what the primary is actually doing.
type ReplicationStatus struct {
	SynchronousCommit       string
	SynchronousStandbyNames string
	SyncStandbys            []string
	AsyncStandbys           []string
	InRecovery              bool
}

// Enforcing reports whether a commit will actually wait for a standby.
//
// remote_write is deliberately absent from the accepted set, and this is where
// Keyring departs from Custody's implementation. remote_write guarantees only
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
		return len(r.SyncStandbys) > 0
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
	case len(r.SyncStandbys) == 0 && len(r.AsyncStandbys) > 0:
		return fmt.Sprintf("standbys %v are connected but none is in sync state; "+
			"synchronous_standby_names is %q — check the application_name each standby reports",
			r.AsyncStandbys, r.SynchronousStandbyNames)
	case len(r.SyncStandbys) == 0:
		return "no standby is connected; minting must stop until one returns, " +
			"though resolving keys that already exist remains safe"
	default:
		return fmt.Sprintf("synchronous_commit=%s with standbys %v in sync",
			r.SynchronousCommit, r.SyncStandbys)
	}
}

// ReplicationStatus reads the primary's current replication state.
func replicationStatus(ctx context.Context, pool *pgxpool.Pool) (ReplicationStatus, error) {
	var r ReplicationStatus

	err := pool.QueryRow(ctx, `
		SELECT current_setting('synchronous_commit', true),
		       current_setting('synchronous_standby_names', true),
		       pg_is_in_recovery()`).
		Scan(&r.SynchronousCommit, &r.SynchronousStandbyNames, &r.InRecovery)
	if err != nil {
		return r, fmt.Errorf("pgstore: reading replication settings: %w", err)
	}
	r.SynchronousStandbyNames = strings.TrimSpace(r.SynchronousStandbyNames)

	if r.InRecovery {
		return r, nil
	}

	rows, err := pool.Query(ctx,
		`SELECT application_name, sync_state FROM pg_stat_replication`)
	if err != nil {
		return r, fmt.Errorf("pgstore: reading pg_stat_replication: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var name, state string
		if err := rows.Scan(&name, &state); err != nil {
			return r, fmt.Errorf("pgstore: scanning pg_stat_replication: %w", err)
		}
		switch state {
		case "sync", "quorum":
			r.SyncStandbys = append(r.SyncStandbys, name)
		default:
			r.AsyncStandbys = append(r.AsyncStandbys, name)
		}
	}
	return r, rows.Err()
}

// ReplicationStatus reads the primary's current replication state.
func (s *Store) ReplicationStatus(ctx context.Context) (ReplicationStatus, error) {
	return replicationStatus(ctx, s.pool)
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
	skipping, err := s.skipActive()
	if err != nil {
		return err
	}
	if skipping {
		return nil
	}
	status, err := s.ReplicationStatus(ctx)
	if err != nil {
		return err
	}
	if !status.Enforcing() {
		return fmt.Errorf("%w: %s", ErrReplicationNotEnforced, status.Explain())
	}
	// The gate has passed, so this vault has now minted with a standby in
	// sync. Engage the ratchet: it may never be skipped here again.
	if err := s.NoteReplicationEnforced(ctx); err != nil {
		return err
	}
	return nil
}
