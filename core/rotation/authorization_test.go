package rotation

import (
	"strings"
	"testing"
	"time"
)

const merged = "9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"

func auth(approvals ...Approval) Authorization {
	return Authorization{
		Request:    Request{Vault: "keyring-prod", From: 1, To: 2},
		Repository: "xogtatech/keyring-ops", PullRequest: 41,
		Requester: "alice", Merged: true, MergeCommit: merged,
		Approvals: approvals,
	}
}

func approval(reviewer, commit string) Approval {
	return Approval{Reviewer: reviewer, Commit: commit, At: time.Now().UTC()}
}

func want() Request { return Request{Vault: "keyring-prod", From: 1, To: 2} }

func TestTwoDistinctReviewersAuthoriseIt(t *testing.T) {
	err := DefaultPolicy().Verify(auth(
		approval("bob", merged), approval("carol", merged),
	), want())
	if err != nil {
		t.Fatalf("a properly approved rotation was refused: %v", err)
	}
}

// The check that stops a reviewed change becoming an unreviewed one: an
// approval names the commit the reviewer saw, and if that is not the commit
// that merged, they approved something else.
func TestAnApprovalOfAnEarlierCommitDoesNotCount(t *testing.T) {
	err := DefaultPolicy().Verify(auth(
		approval("bob", merged), approval("carol", "0000000000000000000000000000000000000000"),
	), want())
	if err == nil {
		t.Fatal("an approval of a commit other than the merged one was counted")
	}
	if !strings.Contains(err.Error(), "carol") {
		t.Errorf("the message does not name who approved the earlier commit: %v", err)
	}
}

// An operation one person can both propose and approve is one person's
// operation.
func TestTheRequesterCannotApproveTheirOwnRotation(t *testing.T) {
	err := DefaultPolicy().Verify(auth(
		approval("alice", merged), approval("bob", merged),
	), want())
	if err == nil {
		t.Fatal("the requester's own approval was counted towards the requirement")
	}
	// And it is permitted where an operator has deliberately said so.
	relaxed := Policy{Approvals: 2, AllowSelfApproval: true}
	if err := relaxed.Verify(auth(
		approval("alice", merged), approval("bob", merged),
	), want()); err != nil {
		t.Errorf("self-approval was refused where the policy allows it: %v", err)
	}
}

func TestOneReviewerApprovingTwiceIsStillOneReviewer(t *testing.T) {
	err := DefaultPolicy().Verify(auth(
		approval("bob", merged), approval("BOB", merged), approval("bob", merged),
	), want())
	if err == nil {
		t.Fatal("one reviewer approving repeatedly satisfied a two-reviewer policy")
	}
}

func TestAnUnmergedPullRequestAuthorisesNothing(t *testing.T) {
	a := auth(approval("bob", merged), approval("carol", merged))
	a.Merged = false
	if err := DefaultPolicy().Verify(a, want()); err == nil {
		t.Fatal("an open pull request authorised a rotation")
	}
}

// The authorization has to be for the rotation actually being attempted.
// Otherwise an approval to move 1 to 2 would permit moving 2 to 3.
func TestAnAuthorizationForAnotherRotationIsRefused(t *testing.T) {
	approved := auth(approval("bob", merged), approval("carol", merged))
	for _, attempted := range []Request{
		{Vault: "keyring-prod", From: 2, To: 3},
		{Vault: "keyring-prod", From: 1, To: 3},
		{Vault: "keyring-dr", From: 1, To: 2},
	} {
		if err := DefaultPolicy().Verify(approved, attempted); err == nil {
			t.Errorf("an authorization for %s permitted %s", approved.Request, attempted)
		}
	}
}

func TestAPolicyRequiringNoApprovalsIsRefused(t *testing.T) {
	if err := (Policy{}).Verify(auth(approval("bob", merged)), want()); err == nil {
		t.Fatal("a policy requiring no approvals was accepted")
	}
}

// The message has to say what to fix, because it is read by someone trying to
// get a rotation to run.
func TestTheRefusalSaysWhatIsMissing(t *testing.T) {
	err := DefaultPolicy().Verify(auth(approval("bob", merged)), want())
	if err == nil {
		t.Fatal("one approval satisfied a two-approval policy")
	}
	for _, fragment := range []string{"1 approval", "2 are required", "keyring-ops", "41"} {
		if !strings.Contains(err.Error(), fragment) {
			t.Errorf("the message omits %q: %v", fragment, err)
		}
	}
}
