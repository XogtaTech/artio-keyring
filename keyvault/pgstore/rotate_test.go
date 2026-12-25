package pgstore

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/xogtatech/artio-keyring/core/rotation"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

// approved is the authorization a properly reviewed rotation carries. The
// vault name is empty because the test store does not set one, and it must
// match whatever the store believes it is.
func approved(from, to int) rotation.Authorization {
	const head = "9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"
	return rotation.Authorization{
		Request:    rotation.Request{From: from, To: to},
		Repository: "xogtatech/keyring-ops", PullRequest: 41,
		Requester: "alice", Merged: true, MergeCommit: head,
		Approvals: []rotation.Approval{
			{Reviewer: "bob", Commit: head},
			{Reviewer: "carol", Commit: head},
		},
	}
}

// grow adds a new current version to a store's operational set, as arriving
// with a new key would.
func grow(t *testing.T, s *Store, version int) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	next, err := subjectkey.NewKEK(raw, version, "operational")
	if err != nil {
		t.Fatal(err)
	}
	grown, err := subjectkey.NewSet(append(currentKEKs(s), next)...)
	if err != nil {
		t.Fatal(err)
	}
	s.op = grown
}

func currentKEKs(s *Store) []*subjectkey.KEK {
	var out []*subjectkey.KEK
	for _, version := range s.op.Versions() {
		out = append(out, s.op.KEK(version))
	}
	return out
}

// A rotation moves every row to the current version, and the DEKs it protects
// are unchanged: a re-wrap gives the same key a new envelope, it does not give
// the subject a new key. If it did, every value already encrypted would become
// unreadable — the opposite of what a rotation is for.
func TestRotationRewrapsWithoutChangingTheKeys(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subjects := []string{"customer:1", "customer:2", "customer:3"}
	if _, err := s.Keys(ctx, "d", subjects); err != nil {
		t.Fatal(err)
	}
	before, err := s.Resolve(ctx, subjects, nil)
	if err != nil {
		t.Fatal(err)
	}
	was := map[string]string{}
	for _, key := range before {
		was[key.Subject] = string(key.DEK)
	}
	Zero(before)

	grow(t, s, 2)
	progress, err := s.Rotate(ctx, 1, approved(1, 2), 2, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if progress.Rewrapped != len(subjects) {
		t.Errorf("re-wrapped %d, want %d", progress.Rewrapped, len(subjects))
	}
	if progress.Remaining != 0 {
		t.Errorf("%d rows left on version 1", progress.Remaining)
	}

	coverage, err := s.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.ByVersion[1] != 0 || coverage.ByVersion[2] != len(subjects) {
		t.Errorf("coverage = %v, want everything on version 2", coverage.ByVersion)
	}

	after, err := s.Resolve(ctx, subjects, nil)
	if err != nil {
		t.Fatalf("subjects stopped resolving after the rotation: %v", err)
	}
	defer Zero(after)
	for _, key := range after {
		if string(key.DEK) != was[key.Subject] {
			t.Errorf("%s came back with a different DEK; a re-wrap must not change the key",
				key.Subject)
		}
	}
}

// It is resumable because it is defined by the data: a row is done when it
// records the current version, so a second pass finds nothing and a partial
// first pass loses nothing.
func TestRotationIsResumableAndIdempotent(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	subjects := []string{"a:1", "a:2", "a:3", "a:4", "a:5"}
	if _, err := s.Keys(ctx, "d", subjects); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)

	// One batch only, as an interrupted run would manage.
	moved, _, _, err := s.rotateBatch(ctx, 1, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if moved != 2 {
		t.Fatalf("first batch moved %d, want 2", moved)
	}
	coverage, _ := s.Coverage(ctx)
	if coverage.ByVersion[1] != 3 {
		t.Errorf("after one batch %d rows remain on v1, want 3", coverage.ByVersion[1])
	}

	// Resuming finishes it, and running again does nothing.
	first, err := s.Rotate(ctx, 1, approved(1, 2), 10, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.Rewrapped != 3 {
		t.Errorf("resume moved %d, want the remaining 3", first.Rewrapped)
	}
	second, err := s.Rotate(ctx, 1, approved(1, 2), 10, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if second.Rewrapped != 0 {
		t.Errorf("a second rotation moved %d rows; there was nothing to move", second.Rewrapped)
	}
}

// An erased subject holds no key, and a rotation must not resurrect one or
// count it. Erasure is the product; a maintenance job that undid it would be
// the worst possible bug.
func TestRotationLeavesErasedSubjectsAlone(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"gone:1", "stays:1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, "gone:1", "DSR-rotation-test"); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)
	progress, err := s.Rotate(ctx, 1, approved(1, 2), 10, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if progress.Rewrapped != 1 {
		t.Errorf("re-wrapped %d rows, want only the live one", progress.Rewrapped)
	}
	if _, err := s.Resolve(ctx, []string{"gone:1"}, nil); err == nil {
		t.Error("an erased subject resolved after a rotation")
	}
}

// Rotating to the version that is already current is refused rather than
// silently doing nothing, because the caller has said something they did not
// mean and a job reporting success would hide it.
func TestRotatingToTheCurrentVersionIsRefused(t *testing.T) {
	s, _ := testStore(t)
	if _, err := s.Rotate(context.Background(), s.op.Version(), approved(1, 1), 10, 0, nil); err == nil {
		t.Fatal("rotating a version onto itself was accepted")
	}
}

// The gate is on the operation, not on the caller's good manners: a rotation
// with no valid authorization moves nothing, and the vault says why.
func TestARotationWithoutApprovalMovesNothing(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)

	unapproved := approved(1, 2)
	unapproved.Approvals = nil
	if _, err := s.Rotate(ctx, 1, unapproved, 10, 0, nil); err == nil {
		t.Fatal("a rotation with no approvals ran")
	}
	coverage, _ := s.Coverage(ctx)
	if coverage.ByVersion[1] != 1 {
		t.Errorf("an unapproved rotation moved rows: %v", coverage.ByVersion)
	}
}

// The authorization is checked against what is actually about to happen, not
// against what the document says about itself. Approval to move 1 to 2 must not
// permit moving 1 to 3.
func TestAnApprovalForAnotherVersionDoesNotPermitThisOne(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 3) // current becomes 3

	// A document approving 1 to 2, presented for a vault whose current is 3.
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 10, 0, nil); err == nil {
		t.Fatal("an approval to reach version 2 authorised reaching version 3")
	}
	coverage, _ := s.Coverage(ctx)
	if coverage.ByVersion[1] != 1 {
		t.Errorf("rows moved under an authorization for a different target: %v", coverage.ByVersion)
	}
}

// A reviewer who approved an earlier commit does not count, which is what stops
// a reviewed rotation request becoming an unreviewed one with a push.
func TestAStaleApprovalDoesNotAuthoriseARotation(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)

	stale := approved(1, 2)
	stale.Approvals[1].Commit = "0000000000000000000000000000000000000000"
	if _, err := s.Rotate(ctx, 1, stale, 10, 0, nil); err == nil {
		t.Fatal("an approval of an earlier commit authorised the rotation")
	}
}

// A rotation records that it happened, with what authorised it. The pull
// request holds the approval immutably; this is the other half — that the
// vault acted on one, and when.
func TestARotationIsRecordedWithItsAuthorization(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1", "customer:2"}); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)
	if _, err := s.Rotate(ctx, 1, approved(1, 2), 10, 0, nil); err != nil {
		t.Fatal(err)
	}

	var from, to, rewrapped, remaining, pr int
	var repository, commit, requester string
	var approvers []string
	err := pool.QueryRow(ctx, `
		SELECT from_version, to_version, rewrapped, remaining,
		       repository, pull_request, merge_commit, requester, approvers
		  FROM rotation_event ORDER BY id DESC LIMIT 1`).
		Scan(&from, &to, &rewrapped, &remaining, &repository, &pr, &commit,
			&requester, &approvers)
	if err != nil {
		t.Fatalf("no rotation was recorded: %v", err)
	}
	if from != 1 || to != 2 {
		t.Errorf("recorded %d to %d, want 1 to 2", from, to)
	}
	if rewrapped != 2 || remaining != 0 {
		t.Errorf("recorded %d re-wrapped and %d remaining, want 2 and 0", rewrapped, remaining)
	}
	if repository != "xogtatech/keyring-ops" || pr != 41 {
		t.Errorf("recorded %s#%d, want the approving pull request", repository, pr)
	}
	if requester != "alice" || len(approvers) != 2 {
		t.Errorf("recorded requester %q with %d approvers, want alice and 2",
			requester, len(approvers))
	}
	if commit == "" {
		t.Error("the record does not name the commit that merged")
	}
}

// A refused rotation writes no record, because nothing happened. An audit
// trail that logged attempts as events would make a rejected approval
// indistinguishable from an accepted one at a glance.
func TestARefusedRotationIsNotRecordedAsOne(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)
	refused := approved(1, 2)
	refused.Approvals = nil
	if _, err := s.Rotate(ctx, 1, refused, 10, 0, nil); err == nil {
		t.Fatal("an unapproved rotation ran")
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM rotation_event`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("a refused rotation wrote %d event(s); nothing happened", n)
	}
}
