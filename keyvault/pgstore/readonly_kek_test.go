package pgstore

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

func kekSet(t *testing.T, label string) *subjectkey.Set {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	k, err := subjectkey.NewKEK(raw, 1, label)
	if err != nil {
		t.Fatal(err)
	}
	set, err := subjectkey.NewSet(k)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// lazyPool is a pool that never connects: pgxpool dials on first use, and the
// tests using it must be refused before any use.
func lazyPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// A read-only vault does not hold the restricted KEK: it resolves, and
// retention and investigation are the primary's. Handing it one is refused.
func TestReadOnlyStoreRefusesTheRestrictedKEK(t *testing.T) {
	_, err := New(Options{
		Pool: lazyPool(t), Operational: kekSet(t, "operational"),
		Restricted: kekSet(t, "restricted"), ReadOnly: true,
	})
	if err == nil || !strings.Contains(err.Error(), "restricted KEK") {
		t.Fatalf("err = %v, want a refusal naming the restricted KEK", err)
	}
}

func TestPrimaryStoreStillNeedsBothKEKs(t *testing.T) {
	_, err := New(Options{Pool: lazyPool(t), Operational: kekSet(t, "operational")})
	if err == nil {
		t.Fatal("a primary store was built without the restricted KEK")
	}
}

func readOnlyStore(t *testing.T, pool *pgxpool.Pool, op *subjectkey.Set) *Store {
	t.Helper()
	s, err := New(Options{Pool: pool, Operational: op, ReadOnly: true, Classes: Classes{"aml": 2555}})
	if err != nil {
		t.Fatal(err)
	}
	if s.Role() != RoleReadOnly {
		t.Fatalf("role = %s, want read-only", s.Role())
	}
	if s.HoldsRestrictedKEK() {
		t.Fatal("a read-only store holds the restricted KEK")
	}
	return s
}

// Every path that would use the restricted KEK ends in ErrReadOnly on a
// read-only vault, before the database is asked anything.
func TestReadOnlyStoreNeverReachesTheRestrictedKEK(t *testing.T) {
	s := readOnlyStore(t, lazyPool(t), kekSet(t, "operational"))
	_, err := s.Investigate(context.Background(), "customer:1", "FIU", "SAR-1")
	if !errors.Is(err, ErrReadOnly) {
		t.Fatalf("investigate: err = %v, want ErrReadOnly", err)
	}
	if !strings.Contains(err.Error(), "primary") {
		t.Errorf("the refusal does not say where to take it: %v", err)
	}
	if err := s.applyHold(context.Background(), nil, "customer:1", "customer:1", "aml", 10); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("applyHold: err = %v, want ErrReadOnly", err)
	}
}

// Against a real database: a read-only store without the restricted KEK
// resolves what the primary minted, refuses a retention class cleanly, and,
// finding the database is in fact a primary, stays read-only.
func TestReadOnlyStoreWithoutRestrictedKEKAgainstTheDatabase(t *testing.T) {
	primary, pool := testStore(t)
	ctx := context.Background()
	minted, err := primary.Keys(ctx, "d", []string{"customer:1"})
	if err != nil {
		t.Fatal(err)
	}

	ro := readOnlyStore(t, pool, primary.op)
	if err := ro.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := ro.Keys(ctx, "d", []string{"customer:1"})
	if err != nil {
		t.Fatalf("a read-only vault refused a key it holds: %v", err)
	}
	if string(got[0].DEK) != string(minted[0].DEK) {
		t.Error("resolved a different key")
	}

	if _, err := ro.KeysWithRetention(ctx, "d", "aml", []string{"customer:1"}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("retention on a read-only vault: err = %v, want ErrReadOnly", err)
	}
	if _, err := ro.Investigate(ctx, "customer:1", "FIU", "SAR-1"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("investigate on a read-only vault: err = %v, want ErrReadOnly", err)
	}

	role, err := ro.DetectRole(ctx)
	if !errors.Is(err, ErrReadOnly) || role != RoleReadOnly || ro.Role() != RoleReadOnly {
		t.Fatalf("DetectRole on a primary database without the restricted KEK: role %s, err %v; "+
			"want read-only and ErrReadOnly", role, err)
	}

	if role, err := ProbeRole(ctx, pool); err != nil || role != RolePrimary {
		t.Fatalf("ProbeRole = %s, %v; want primary", role, err)
	}
}
