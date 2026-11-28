package pgstore

import (
	"context"
	"testing"
)

// When a prior KEK may go, and why it matters that it does.
//
// An erasure nulls a subject's wrapped key. A database can be restored, and a
// restore old enough puts that row back — but what comes back is ciphertext,
// and it opens only if the KEK that sealed it is still loadable. So how long
// an erasure survives a restore is decided by how long a prior KEK stays in
// ARTIO_KEYRING_KEK_PRIOR, and nothing was saying when one could go. They
// accumulated, and every one kept was time in which an erasure could be
// undone by restoring a backup from before it.
//
// A version covering no live rows is one the estate has finished with. The
// only thing it can still open is a copy of the database from before the
// rotation that emptied it.
func TestAKEKIsRetirableOnceNothingLiveNeedsIt(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subjects := []string{"customer:1", "customer:2", "customer:3"}
	if _, err := s.Keys(ctx, "d", subjects); err != nil {
		t.Fatal(err)
	}

	// Version 1 is current and holds every row: nothing is retirable, and
	// saying otherwise would have an operator drop the key the estate is
	// actually using.
	retirable, err := s.RetirableKEKVersions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(retirable) != 0 {
		t.Fatalf("retirable = %v while every row is on version 1", retirable)
	}

	grow(t, s, 2)

	// Mid-rotation: version 2 is current, version 1 still covers rows. The
	// prior key is exactly what ARTIO_KEYRING_KEK_PRIOR is for and must not be
	// reported as finished with.
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 2, 1, nil); err != nil {
		t.Fatal(err)
	}
	if retirable, err = s.RetirableKEKVersions(ctx); err != nil {
		t.Fatal(err)
	}
	if len(retirable) != 0 {
		t.Fatalf("retirable = %v with rows still on version 1; a rotation in flight needs its "+
			"predecessor", retirable)
	}

	// Finished: nothing live is under version 1 any longer.
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 2, 0, nil); err != nil {
		t.Fatal(err)
	}
	if retirable, err = s.RetirableKEKVersions(ctx); err != nil {
		t.Fatal(err)
	}
	if len(retirable) != 1 || retirable[0] != 1 {
		t.Fatalf("retirable = %v after the rotation completed, want [1]", retirable)
	}

	// And the current version is never retirable, whatever the coverage says.
	for _, v := range retirable {
		if v == s.CurrentKEKVersion() {
			t.Errorf("the current KEK version %d was reported retirable", v)
		}
	}
}

// A vault holding nothing yet must not report the key it is using as finished
// with.
//
// This is the case the current-version guard is actually for, and coverage
// alone does not cover it: an empty estate has no rows under any version, so
// every version it holds — including the one it is sealing new keys with —
// looks unused. An operator acting on that would drop the live key.
func TestTheCurrentKEKIsNeverRetirableEvenWithNothingUnderIt(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	coverage, err := s.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Total != 0 {
		t.Fatalf("the fixture holds %d rows; this test needs an empty vault", coverage.Total)
	}

	retirable, err := s.RetirableKEKVersions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range retirable {
		if v == s.CurrentKEKVersion() {
			t.Fatalf("an empty vault reported its current KEK version %d as retirable; "+
				"acting on that drops the key it is sealing new subjects with", v)
		}
	}
}
