package pgstore

import (
	"context"
	"sync"
	"testing"
)

// Rotation under interruption and contention.
//
// The states are already well covered: rotate_test.go proves a rotation is
// resumable, that a second run moves nothing, and — the one that matters most —
// that an erased subject is never re-wrapped, because a maintenance job that
// quietly undid an erasure would be the worst bug this product could have.
//
// What was not covered is what happens when two of them run, when a batch dies
// part way, and what the audit trail says about work whose record never landed.
// Those are the states a restart actually finds.

// Two rotations of one version divide the work rather than doing it twice.
//
// The UPDATE's own `dek_version = from` guard is what makes that true: a row
// already moved by the other worker no longer matches, so it cannot be counted
// twice. Re-wrapping a row twice would be harmless; counting it twice is not,
// because Rewrapped feeds the progress an operator reads to decide the old key
// can be retired.
//
// SKIP LOCKED is not what this proves, and the comment here said it was until
// removing it left the test passing. Without it the second worker blocks on
// the first rather than stepping past, and the totals come out the same — it
// buys liveness, not correctness, and a test of that would be a test of timing.
func TestTwoRotationsDivideTheWorkRatherThanRepeatIt(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	subjects := make([]string, 40)
	for i := range subjects {
		subjects[i] = "sub:" + string(rune('a'+i%26)) + string(rune('0'+i/26))
	}
	if _, err := s.Keys(ctx, "d", subjects); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)

	var wg sync.WaitGroup
	moved := make([]int, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			progress, err := s.Rotate(ctx, 1, approved(1, 2), 5, 0, nil)
			moved[n], errs[n] = progress.Rewrapped, err
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("rotation %d: %v", i, err)
		}
	}
	if total := moved[0] + moved[1]; total != len(subjects) {
		t.Errorf("the two rotations moved %d rows between them (%d and %d), want %d exactly once",
			total, moved[0], moved[1], len(subjects))
	}
	coverage, err := s.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.ByVersion[1] != 0 {
		t.Errorf("%d rows are still on version 1", coverage.ByVersion[1])
	}
	if coverage.ByVersion[2] != len(subjects) {
		t.Errorf("version 2 holds %d rows, want %d", coverage.ByVersion[2], len(subjects))
	}
}

// A batch that dies part way leaves nothing behind.
//
// The ciphertext and the version move in one statement inside one transaction,
// so there is no state where a row carries a new envelope under an old version
// number — which would read fine until the old key was retired and then not at
// all. A cancelled context is the cheapest way to kill a batch mid-flight.
func TestACancelledBatchLeavesNoHalfRotatedRow(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subjects := []string{"c:1", "c:2", "c:3", "c:4"}
	if _, err := s.Keys(ctx, "d", subjects); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)

	dead, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := s.rotateBatch(dead, 1, 4, ""); err == nil {
		t.Fatal("a batch on a cancelled context must fail")
	}

	// Nothing moved, and every subject still opens.
	coverage, err := s.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.ByVersion[1] != len(subjects) {
		t.Fatalf("after a failed batch %d rows are on v1, want all %d",
			coverage.ByVersion[1], len(subjects))
	}
	if _, err := s.Resolve(ctx, subjects, nil); err != nil {
		t.Fatalf("a subject stopped resolving after a failed batch: %v", err)
	}

	// And the rotation still completes afterwards.
	progress, err := s.Rotate(ctx, 1, approved(1, 2), 10, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if progress.Rewrapped != len(subjects) {
		t.Errorf("the resumed rotation moved %d, want %d", progress.Rewrapped, len(subjects))
	}
}

// Coverage is the completion signal, and it must not count what erasure
// removed.
//
// An operator retires the old key when nothing records it. If a shredded row
// still counted towards the old version the count would never reach zero and
// the key could never be retired; if it counted towards the new one the number
// would claim a key had been re-wrapped that deliberately was not.
//
// What enforces it is worth being exact about, because the query names two
// things and only one is load-bearing here: erasure sets dek_ct to NULL
// (lifecycle.go), so `dek_ct IS NOT NULL` already excludes the row and
// removing `shredded_at IS NULL` leaves this test passing. The second clause
// states the same intent a second way rather than adding a second guarantee.
// This asserts the outcome, which holds whichever clause is doing the work.
func TestCoverageCountsNeitherVersionForAnErasedSubject(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"gone:1", "stays:1", "stays:2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "gone:1", "DSR-coverage-test"); err != nil {
		t.Fatal(err)
	}

	before, err := s.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before.Total != 2 {
		t.Fatalf("coverage counts %d subjects, want the 2 that still hold a key", before.Total)
	}

	grow(t, s, 2)
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 10, 0, nil); err != nil {
		t.Fatal(err)
	}
	after, err := s.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.ByVersion[1] != 0 {
		t.Errorf("%d rows remain on v1; the old key could never be retired", after.ByVersion[1])
	}
	if after.ByVersion[2] != 2 || after.Total != 2 {
		t.Errorf("after the rotation coverage is %+v, want two rows on v2 and no trace of the erased one", after)
	}
}
