package pgstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrReadOnly means this vault cannot perform the operation because it is
// serving from a standby.
//
// Not a failure to route around. A read-only vault exists so that a region can
// decrypt without holding the authority to create or destroy keys, and the
// operations it refuses are refused on purpose.
var ErrReadOnly = errors.New("pgstore: this vault is read-only")

// Role describes what a vault process is allowed to do.
//
// The split follows the work rather than the deployment. Encryption happens at
// ingestion: it mints, which is a write, needs the primary, and is gated on
// synchronous replication. Decryption only ever resolves a key that already
// exists — a read, and reads are what a standby is for.
//
// So a decrypting region does not need a vault that can mint. It needs one that
// can look keys up and cannot issue them, which is a materially smaller thing
// to expose: a compromise of a read-only vault yields the keys it holds and no
// power to create more or to destroy any.
type Role int

const (
	// RolePrimary can mint, erase, link and retain.
	RolePrimary Role = iota

	// RoleReadOnly can resolve keys that already exist, and nothing else.
	RoleReadOnly
)

func (r Role) String() string {
	if r == RoleReadOnly {
		return "read-only"
	}
	return "primary"
}

// ProbeRole asks the database behind pool whether it is a standby.
//
// Asked rather than configured, because a flag saying "primary" against a
// standby would fail every write at run time with a Postgres error nobody can
// action, and a flag saying "read-only" against a primary would silently
// refuse erasures the estate believes it has performed. It is asked before the
// store is built, because the answer decides whether the process loads the
// restricted KEK at all.
func ProbeRole(ctx context.Context, pool *pgxpool.Pool) (Role, error) {
	status, err := replicationStatus(ctx, pool, &standbyProofs{})
	if err != nil {
		return RolePrimary, err
	}
	if status.InRecovery {
		return RoleReadOnly, nil
	}
	return RolePrimary, nil
}

// DetectRole asks the database whether this process is talking to a standby
// and records the answer. Meant for startup, before requests are served.
//
// A store built as a primary that finds a standby becomes read-only and drops
// the restricted KEK. A store built read-only that finds a primary stays
// read-only and says so: it has no restricted KEK, so it cannot serve as a
// primary, and the remedy is a restart that loads one.
func (s *Store) DetectRole(ctx context.Context) (Role, error) {
	status, err := s.ReplicationStatus(ctx)
	if err != nil {
		return s.role, err
	}
	if status.InRecovery {
		s.role = RoleReadOnly
		s.restricted = nil
		return RoleReadOnly, nil
	}
	if s.restricted == nil {
		s.role = RoleReadOnly
		return RoleReadOnly, fmt.Errorf("%w: the database is a primary, but this vault was "+
			"started read-only without the restricted KEK; restart it to serve as a primary",
			ErrReadOnly)
	}
	s.role = RolePrimary
	return RolePrimary, nil
}

// Role reports what this vault may do.
func (s *Store) Role() Role { return s.role }

// refuseWrite returns an error naming the operation and where to take it.
func (s *Store) refuseWrite(op string) error {
	if s.role != RoleReadOnly {
		return nil
	}
	return fmt.Errorf("%w: %s must be done at the primary. This vault serves a "+
		"standby and can resolve existing keys only", ErrReadOnly, op)
}

// needRestricted refuses op unless this vault may use the restricted KEK: it
// must be a primary and hold the key. A read-only vault never holds it, so
// every path to it ends here with ErrReadOnly rather than at a nil key.
func (s *Store) needRestricted(op string) error {
	if err := s.refuseWrite(op); err != nil {
		return err
	}
	if s.restricted == nil {
		return fmt.Errorf("%w: %s needs the restricted KEK, which this vault does not "+
			"hold; it must be done at the primary", ErrReadOnly, op)
	}
	return nil
}

// HoldsRestrictedKEK reports whether this process holds the restricted KEK.
// A read-only vault never does.
func (s *Store) HoldsRestrictedKEK() bool { return s.restricted != nil }

// NotifyReachesThisVault reports whether erasures arrive here as notifications.
//
// They do not on a standby: LISTEN/NOTIFY is not carried across streaming
// replication, so a process attached to a replica will never be told about an
// erasure however long it waits. What does cross is the data — shredded_at is
// an ordinary column and replicates like any other — so the periodic sweep sees
// erasures correctly and is the only mechanism that works here.
//
// This is the case the propagation SLA was written for. A read-only vault meets
// it through the sweep alone, with nothing delivered.
func (s *Store) NotifyReachesThisVault() bool { return s.role != RoleReadOnly }
