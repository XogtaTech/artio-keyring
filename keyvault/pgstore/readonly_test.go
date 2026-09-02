package pgstore

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A read-only vault resolves keys that exist and refuses everything that
// creates or destroys one.
//
// The split follows the work rather than the deployment: encryption mints,
// which is a write and belongs at the primary; decryption only resolves, which
// is what a standby is for. A decrypting region therefore needs a materially
// smaller thing exposed to it — a compromise yields the keys it holds and no
// power to issue more or destroy any.
func TestReadOnlyVaultResolvesButCannotMint(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	// Minted while this store is still a primary.
	first, err := s.Keys(ctx, "d", []string{"customer:1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}

	s.role = RoleReadOnly

	// A key that exists resolves.
	got, err := s.Keys(ctx, "d", []string{"customer:1"})
	if err != nil {
		t.Fatalf("a read-only vault refused a key it holds: %v", err)
	}
	if string(got[0].DEK) != string(first[0].DEK) {
		t.Error("resolved a different key")
	}

	// One that does not is refused rather than minted.
	_, err = s.Keys(ctx, "d", []string{"customer:never-seen"})
	if !errors.Is(err, ErrReadOnly) {
		t.Fatalf("err = %v, want ErrReadOnly — a read-only vault minted a key", err)
	}
	// And it says which subjects, because that is what an operator needs.
	if !strings.Contains(err.Error(), "customer:never-seen") {
		t.Errorf("the refusal does not name the missing subject: %v", err)
	}
}

// Erasure, linking and purging are authority a decrypting region should not
// have. Each refusal names where the operation belongs.
func TestReadOnlyVaultRefusesAuthority(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if _, err := s.Keys(ctx, "d", []string{"customer:2"}); err != nil {
		t.Fatal(err)
	}
	s.role = RoleReadOnly

	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"erase", func() error { _, err := s.Shred(ctx, "customer:2", "DSR"); return err }},
		{"link", func() error {
			_, err := s.Link(ctx, "customer:2", "MC:1", "MDM", "M-1")
			return err
		}},
		{"purge", func() error { _, err := s.Purge(ctx, "customer:2", "sweep", false); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if !errors.Is(err, ErrReadOnly) {
				t.Fatalf("err = %v, want ErrReadOnly", err)
			}
			if !strings.Contains(err.Error(), "primary") {
				t.Errorf("the refusal does not say where to take it: %v", err)
			}
		})
	}
}

// Notifications are not replicated to a standby, so a read-only vault must not
// depend on them. It says so rather than waiting for something that cannot
// arrive.
func TestReadOnlyVaultDoesNotRelyOnNotifications(t *testing.T) {
	s, _ := testStore(t)
	if !s.NotifyReachesThisVault() {
		t.Error("a primary should receive notifications")
	}
	s.role = RoleReadOnly
	if s.NotifyReachesThisVault() {
		t.Error("a read-only vault claims notifications reach it; they are not " +
			"carried across streaming replication and never will")
	}
}

// The role is asked of the database, not configured. A flag would be wrong in
// both directions: "primary" against a standby fails every write at run time,
// and "read-only" against a primary silently refuses erasures the estate
// believes it performed.
func TestRoleIsDetectedNotConfigured(t *testing.T) {
	s, _ := testStore(t)
	role, err := s.DetectRole(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if role != RolePrimary {
		t.Errorf("role = %s against a primary, want primary", role)
	}
	if s.Role() != RolePrimary {
		t.Error("the detected role was not retained")
	}
}
