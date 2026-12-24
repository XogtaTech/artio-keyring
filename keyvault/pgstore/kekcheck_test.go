package pgstore

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

func randomSet(t *testing.T, label string) *subjectkey.Set {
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

// A KMS opens whatever was wrapped with it, so the rows are what say whether
// it was the right KEK.
func TestCheckKEKsFindsTheWrongKEK(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if err := s.CheckKEKs(ctx); err != nil {
		t.Fatalf("an empty vault: %v", err)
	}
	if _, err := s.Keys(ctx, "d", []string{"customer:1", "customer:2"}); err != nil {
		t.Fatal(err)
	}
	// A copy sealed for another name of the same person, as a link leaves one.
	dek := make([]byte, subjectkey.DEKBytes)
	ct, _, err := s.restricted.Wrap("customer:2", dek)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE subject SET canonical_id = 'customer:2' WHERE subject_id = 'customer:1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO retained_copy (subject_id, dek_ct, dek_version, class, expires_at)
		VALUES ('customer:1', $1, 1, 'aml', $2)`, ct, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckKEKs(ctx); err != nil {
		t.Fatalf("the right KEKs: %v", err)
	}

	op, restricted := s.op, s.restricted
	s.op = randomSet(t, "operational")
	if err := s.CheckKEKs(ctx); err == nil || !strings.Contains(err.Error(), "operational KEK version 1") {
		t.Errorf("wrong operational KEK: err = %v", err)
	}
	s.op, s.restricted = op, randomSet(t, "restricted")
	if err := s.CheckKEKs(ctx); err == nil || !strings.Contains(err.Error(), "restricted KEK version 1") {
		t.Errorf("wrong restricted KEK: err = %v", err)
	}
	s.restricted = restricted

	// One damaged row does not condemn a KEK.
	if _, err := pool.Exec(ctx, `UPDATE subject SET dek_ct = '\x00' WHERE subject_id = 'customer:1'`); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckKEKs(ctx); err != nil {
		t.Errorf("one damaged row: %v", err)
	}
}
