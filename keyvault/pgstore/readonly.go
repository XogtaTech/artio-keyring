package pgstore

import (
	"context"
	"errors"
	"fmt"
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

// DetectRole asks the database whether this process is talking to a standby.
//
// Asked rather than configured, because a flag saying "primary" against a
// standby would fail every write at run time with a Postgres error nobody can
// action, and a flag saying "read-only" against a primary would silently
// refuse erasures the estate believes it has performed.
func (s *Store) DetectRole(ctx context.Context) (Role, error) {
	status, err := s.ReplicationStatus(ctx)
	if err != nil {
		return RolePrimary, err
	}
	if status.InRecovery {
		s.role = RoleReadOnly
		return RoleReadOnly, nil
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
