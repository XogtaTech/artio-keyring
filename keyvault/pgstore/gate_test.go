package pgstore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A fresh vault may be told to skip, but only with all three of a reason, the
// acknowledgement phrase, and a bounded window.
func TestAuthoriseSkipDemandsAllThree(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name  string
		why   string
		ack   string
		dur   time.Duration
		wants string
	}{
		{"no reason", "", AcknowledgementPhrase, time.Hour, "reason is required"},
		{"no acknowledgement", "laptop", "", time.Hour, AckEnv},
		{"wrong acknowledgement", "laptop", "yes", time.Hour, AckEnv},
		{"nearly right", "laptop", AcknowledgementPhrase + ".", time.Hour, AckEnv},
		{"unbounded", "laptop", AcknowledgementPhrase, 0, "time-boxed"},
		{"too long", "laptop", AcknowledgementPhrase, 48 * time.Hour, "maximum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := s.AuthoriseSkip(ctx, tc.why, tc.ack, tc.dur)
			if !errors.Is(err, ErrGateRefused) {
				t.Fatalf("err = %v, want ErrGateRefused", err)
			}
			if !strings.Contains(err.Error(), tc.wants) {
				t.Errorf("err = %v, want it to mention %q", err, tc.wants)
			}
		})
	}

	if err := s.AuthoriseSkip(ctx, "single-node laptop", AcknowledgementPhrase, time.Hour); err != nil {
		t.Fatalf("a complete request was refused: %v", err)
	}
}

// The ratchet. Once this vault has minted with a standby in sync, no flag can
// talk it into minting without one — because the estate then holds keys that
// would survive a failover, and mixing in keys that would not is
// indistinguishable to everything downstream.
func TestRatchetRefusesSkipAfterEnforcement(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	// Stand in for a run that passed the gate.
	if err := s.NoteReplicationEnforced(ctx); err != nil {
		t.Fatal(err)
	}

	err := s.AuthoriseSkip(ctx, "the standby is down", AcknowledgementPhrase, time.Hour)
	if !errors.Is(err, ErrGateRefused) {
		t.Fatalf("err = %v, want ErrGateRefused", err)
	}
	for _, want := range []string{"has minted under synchronous replication", "Restore the standby"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to mention %q", err, want)
		}
	}
}

// The ratchet cannot be cleared, whatever the service does.
func TestRatchetCannotBeCleared(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	if err := s.NoteReplicationEnforced(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := pool.Exec(ctx, `UPDATE vault_state SET has_ever_enforced = false`)
	if err == nil {
		t.Fatal("the database allowed the ratchet to be released")
	}
	if !strings.Contains(err.Error(), "cannot be un-said") {
		t.Errorf("unexpected error: %v", err)
	}
}

// NoteReplicationEnforced is idempotent and keeps the first date, which is the
// one an auditor cares about.
func TestRatchetKeepsTheFirstDate(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if err := s.NoteReplicationEnforced(ctx); err != nil {
		t.Fatal(err)
	}
	first, err := s.GateState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !first.HasEverEnforced || first.FirstEnforcedAt.IsZero() {
		t.Fatalf("gate state = %+v", first)
	}

	time.Sleep(10 * time.Millisecond)
	if err := s.NoteReplicationEnforced(ctx); err != nil {
		t.Fatal(err)
	}
	again, err := s.GateState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !again.FirstEnforcedAt.Equal(first.FirstEnforcedAt) {
		t.Errorf("the first-enforced date moved: %s then %s",
			first.FirstEnforcedAt, again.FirstEnforcedAt)
	}
}

// The window closes on its own. The failure mode being guarded against is not
// deciding to run without DR — it is doing so for an afternoon and going home.
func TestSkipExpires(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if err := s.AuthoriseSkip(ctx, "brief maintenance", AcknowledgementPhrase, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "d", []string{"a:1"}); err != nil {
		t.Fatalf("minting inside the window failed: %v", err)
	}

	time.Sleep(80 * time.Millisecond)

	_, err := s.Keys(ctx, "d", []string{"b:2"})
	if !errors.Is(err, ErrSkipExpired) {
		t.Errorf("err = %v, want ErrSkipExpired", err)
	}
	// A key that already exists is still served: the degradation is unchanged
	// by the window closing.
	if _, err := s.Keys(ctx, "d", []string{"a:1"}); err != nil {
		t.Errorf("a known subject was refused after the window closed: %v", err)
	}
}

// A key minted without a standby is marked, so the fact travels with the key
// rather than living in a log that was rotated away.
func TestUnreplicatedKeysAreMarked(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()

	if err := s.AuthoriseSkip(ctx, "single-node laptop", AcknowledgementPhrase, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "d", []string{"a:1"}); err != nil {
		t.Fatal(err)
	}

	var marked bool
	if err := pool.QueryRow(ctx,
		`SELECT minted_unreplicated FROM subject WHERE subject_id = 'a:1'`).Scan(&marked); err != nil {
		t.Fatal(err)
	}
	if !marked {
		t.Error("a key minted without a standby is not marked as such")
	}
}
