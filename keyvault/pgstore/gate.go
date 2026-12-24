package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrGateRefused means the replication gate may not be skipped on this vault.
var ErrGateRefused = errors.New("pgstore: the replication gate cannot be skipped here")

// ErrSkipExpired means a time-boxed skip has run out.
var ErrSkipExpired = errors.New("pgstore: the replication-gate skip has expired")

// AcknowledgementPhrase is what an operator must type, in full, to mint keys
// without a synchronous standby.
//
// Not a boolean, and not a short word. The sentence has to be assembled
// deliberately, and it names the consequence rather than the setting, so that
// nobody can copy it from a runbook without having read what it says.
const AcknowledgementPhrase = "i accept that keys minted now may not survive a failover"

// GateState describes how this vault treats the replication gate.
type GateState struct {
	// HasEverEnforced is the ratchet. Once a key has been minted while a
	// standby was in sync, the skip is refused for ever after.
	HasEverEnforced bool
	FirstEnforcedAt time.Time

	// SkipUntil is when a time-boxed skip lapses. Zero means no skip.
	SkipUntil time.Time
	SkipWhy   string
}

// gateState reads the vault's ratchet.
func (s *Store) gateState(ctx context.Context) (bool, time.Time, error) {
	var enforced bool
	var at *time.Time
	err := s.pool.QueryRow(ctx,
		`SELECT has_ever_enforced, first_enforced_at FROM vault_state`).Scan(&enforced, &at)
	if err != nil {
		return false, time.Time{}, fmt.Errorf("pgstore: reading vault state: %w", err)
	}
	if at == nil {
		return enforced, time.Time{}, nil
	}
	return enforced, *at, nil
}

// NoteReplicationEnforced records that this vault has run with a synchronous
// standby in sync.
//
// Called at startup and whenever the gate passes. It is the moment the ratchet
// engages: from here on the vault will refuse to mint unreplicated, whatever
// flag is passed, because the estate now contains keys that would survive a
// failover and mixing in keys that would not is indistinguishable downstream.
func (s *Store) NoteReplicationEnforced(ctx context.Context) error {
	return noteReplicationEnforced(ctx, s.pool)
}

// noteReplicationEnforced engages the ratchet on q. Once has_ever_enforced is
// true the WHERE clause matches nothing, so later calls take no row lock.
func noteReplicationEnforced(ctx context.Context, q querier) error {
	_, err := q.Exec(ctx, `
		UPDATE vault_state
		   SET has_ever_enforced = true,
		       first_enforced_at = COALESCE(first_enforced_at, now())
		 WHERE NOT has_ever_enforced`)
	if err != nil {
		return fmt.Errorf("pgstore: recording enforcement: %w", err)
	}
	return nil
}

// GateState reports how this vault treats the replication gate.
func (s *Store) GateState(ctx context.Context) (GateState, error) {
	enforced, at, err := s.gateState(ctx)
	if err != nil {
		return GateState{}, err
	}
	return GateState{
		HasEverEnforced: enforced, FirstEnforcedAt: at,
		SkipUntil: s.skipUntil, SkipWhy: s.skipReason,
	}, nil
}

// AuthoriseSkip decides whether this vault may mint without a standby.
//
// Three things must all hold, and each rules out a different way the gate gets
// left off by accident:
//
//   - a reason, so the why ends up in a log rather than in someone's memory;
//   - the acknowledgement phrase in the environment, so the consequence has to
//     be typed out rather than inherited from a copied command line;
//   - the ratchet unset, so a vault that has ever done this properly can never
//     be talked into doing it improperly.
//
// And it is time-boxed, because the failure mode this guards against is not
// someone deciding to run without DR — it is someone deciding to run without DR
// for an afternoon, and then going home.
func (s *Store) AuthoriseSkip(ctx context.Context, reason, acknowledgement string, forDuration time.Duration) error {
	if reason == "" {
		return fmt.Errorf("%w: a reason is required", ErrGateRefused)
	}
	if acknowledgement != AcknowledgementPhrase {
		return fmt.Errorf(
			"%w: set %s to exactly:\n\n    %s\n\nMinting without a synchronous standby "+
				"produces keys that may not survive a failover. Every row encrypted "+
				"under such a key becomes unreadable, and cannot be recovered by "+
				"backfill, because the key existed nowhere else",
			ErrGateRefused, AckEnv, AcknowledgementPhrase)
	}
	if forDuration <= 0 {
		return fmt.Errorf("%w: the skip must be time-boxed", ErrGateRefused)
	}
	if forDuration > MaxSkipDuration {
		return fmt.Errorf("%w: %s is longer than the %s maximum; a standby that has "+
			"been gone that long is an outage, not a maintenance window",
			ErrGateRefused, forDuration, MaxSkipDuration)
	}

	enforced, at, err := s.gateState(ctx)
	if err != nil {
		return err
	}
	if enforced {
		return fmt.Errorf(
			"%w: this vault has minted under synchronous replication since %s.\n"+
				"The estate already holds keys that would survive a failover; minting "+
				"keys now that would not, mixed in with those, is indistinguishable to "+
				"everything downstream.\nRestore the standby instead",
			ErrGateRefused, at.Format(time.RFC3339))
	}

	s.skipReplicationGate = true
	s.skipReason = reason
	s.skipUntil = time.Now().Add(forDuration)
	return nil
}

// MaxSkipDuration bounds a time-boxed skip.
const MaxSkipDuration = 12 * time.Hour

// AckEnv names the variable carrying the acknowledgement phrase.
const AckEnv = "ARTIO_KEYRING_ACCEPT_UNREPLICATED_KEYS"

// skipActive reports whether an authorised, unexpired skip is in force.
func (s *Store) skipActive() (bool, error) {
	if !s.skipReplicationGate {
		return false, nil
	}
	if !s.skipUntil.IsZero() && time.Now().After(s.skipUntil) {
		return false, fmt.Errorf("%w: it lapsed at %s; minting and the other gated writes are paused until a "+
			"standby returns, or until the skip is deliberately renewed",
			ErrSkipExpired, s.skipUntil.Format(time.RFC3339))
	}
	return true, nil
}
