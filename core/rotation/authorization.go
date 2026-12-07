// Package rotation decides whether a key rotation is permitted to run.
//
// Rotating a KEK re-wraps every key in the estate. It is not destructive — the
// DEKs are unchanged and the old key is retained through a grace period — but
// it is the operation with the widest blast radius the vault has, and the one
// an attacker would most like to trigger. So it is authorised rather than
// merely permitted: somebody proposes it, other people approve it, and the
// vault checks that before it moves a row.
//
// # Why a pull request is the right place for this
//
// The approval machinery already exists and is better than one built here.
// Branch protection enforces a minimum number of reviewers, CODEOWNERS decides
// who they may be, the review is recorded against a specific commit, and the
// whole exchange is retained and immutable. An approval workflow built into
// this product would reimplement all of that and be trusted less.
//
// What this package does is check the result. It takes the facts about a
// merged pull request and answers one question: may this rotation run.
package rotation

import (
	"fmt"
	"strings"
	"time"
)

// Request is the rotation somebody is trying to run.
type Request struct {
	Vault string
	From  int
	To    int
}

func (r Request) String() string {
	return fmt.Sprintf("%s: version %d to %d", r.Vault, r.From, r.To)
}

// Approval is one reviewer's approval, recorded against the commit they saw.
type Approval struct {
	Reviewer string
	Commit   string
	At       time.Time
}

// Authorization is what a merged pull request says.
//
// It arrives as a JSON document: the artio-keyring CLI reads it from the file
// named by -authorization and sends it in the rotate request, and the vault
// checks it against a Policy (Verify). Nothing here fetches it from the forge
// or verifies that the forge produced it; Verify checks what the document
// says, not where it came from.
type Authorization struct {
	Request     Request
	Repository  string
	PullRequest int
	Requester   string
	Merged      bool
	MergeCommit string
	Approvals   []Approval
}

// Policy is what has to be true before a rotation runs.
type Policy struct {
	// Approvals is how many distinct reviewers must approve.
	Approvals int

	// AllowSelfApproval permits the requester's own approval to count. It
	// defaults to false and there is no good reason to set it: an operation
	// one person can both propose and approve is one person's operation.
	AllowSelfApproval bool

	// AllowStaleApprovals counts approvals recorded against a commit other
	// than the one that merged. Also defaults to false, and for a sharper
	// reason — see Verify.
	AllowStaleApprovals bool
}

// DefaultPolicy is two reviewers, neither of them the requester, both having
// approved the commit that merged.
func DefaultPolicy() Policy { return Policy{Approvals: 2} }

// Verify reports whether this authorization permits this request.
//
// The checks are ordered so the message names the first thing wrong rather than
// the last, because an operator reading it at three in the morning is trying to
// find out what to fix.
func (p Policy) Verify(auth Authorization, want Request) error {
	if p.Approvals < 1 {
		return fmt.Errorf("rotation: a policy requiring no approvals authorises nothing")
	}
	if auth.Request != want {
		return fmt.Errorf(
			"rotation: this authorization is for %s, and the rotation attempted is %s",
			auth.Request, want)
	}
	if want.From == want.To {
		return fmt.Errorf("rotation: %s is already current", want)
	}
	if !auth.Merged {
		return fmt.Errorf(
			"rotation: %s#%d has not merged; an open pull request authorises nothing",
			auth.Repository, auth.PullRequest)
	}
	if strings.TrimSpace(auth.MergeCommit) == "" {
		return fmt.Errorf("rotation: %s#%d reports no merge commit",
			auth.Repository, auth.PullRequest)
	}

	seen := map[string]bool{}
	counted := 0
	var stale []string
	for _, approval := range auth.Approvals {
		reviewer := strings.TrimSpace(approval.Reviewer)
		if reviewer == "" {
			continue
		}
		if !p.AllowSelfApproval && strings.EqualFold(reviewer, auth.Requester) {
			// Not an error on its own: the requester may approve alongside
			// others, it just does not count towards the requirement.
			continue
		}
		if seen[strings.ToLower(reviewer)] {
			continue
		}
		// An approval names the commit the reviewer was looking at. If that is
		// not the commit that merged, they approved something else — which is
		// how a reviewed change becomes an unreviewed one with a push.
		if !p.AllowStaleApprovals && !strings.EqualFold(approval.Commit, auth.MergeCommit) {
			stale = append(stale, reviewer)
			continue
		}
		seen[strings.ToLower(reviewer)] = true
		counted++
	}

	if counted < p.Approvals {
		message := fmt.Sprintf(
			"rotation: %s#%d has %d approval(s) that count, and %d are required",
			auth.Repository, auth.PullRequest, counted, p.Approvals)
		if len(stale) > 0 {
			message += fmt.Sprintf(
				"; %s approved an earlier commit than the one that merged",
				strings.Join(stale, ", "))
		}
		return fmt.Errorf("%s", message)
	}
	return nil
}
