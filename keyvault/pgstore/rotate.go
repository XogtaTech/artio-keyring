package pgstore

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/xogtatech/artio-keyring/core/rotation"
)

// Coverage is how many key-holding rows sit under each KEK version.
//
// The number a rotation is finished by: when nothing records the old version,
// the key for it can be retired, and not before.
type Coverage struct {
	ByVersion map[int]int
	Total     int
}

// Coverage counts the live keys under each version.
func (s *Store) Coverage(ctx context.Context) (Coverage, error) {
	out := Coverage{ByVersion: map[int]int{}}
	rows, err := s.pool.Query(ctx, `
		SELECT COALESCE(dek_version, 0), count(*)
		  FROM subject
		 WHERE dek_ct IS NOT NULL AND shredded_at IS NULL
		 GROUP BY 1`)
	if err != nil {
		return out, fmt.Errorf("pgstore: counting coverage: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var version, n int
		if err := rows.Scan(&version, &n); err != nil {
			return out, fmt.Errorf("pgstore: scanning coverage: %w", err)
		}
		out.ByVersion[version] = n
		out.Total += n
	}
	return out, rows.Err()
}

// RotationProgress is what one pass moved.
type RotationProgress struct {
	From      int
	To        int
	Rewrapped int
	Remaining int
	Started   time.Time
	Elapsed   time.Duration
}

// Rotate re-wraps keys from one KEK version to the current one.
//
// The work is a loop of small transactions rather than one large one. A single
// transaction over ten million rows would hold locks for the length of the
// rotation and roll back all of it on any failure, which turns a resumable job
// into an all-or-nothing one.
//
// It is resumable because it is defined by the data rather than by a cursor: a
// row is done when it records the current version, so re-running picks up
// whatever is left. Nothing needs to remember where it stopped.
//
// # Why this is safe while the vault serves
//
// A row's ciphertext and its version move in one statement, so a reader either
// sees the old pair or the new one and never a mix. A reader that took the old
// pair before the rotation committed still opens it, because the old key is
// still held — which is what the grace period is for, and why retiring a key
// is a separate act from rotating off it.
//
// Rows already under the target version are not touched. Re-wrapping a row that
// is already current would be work with no effect, and would make the progress
// count meaningless.
// max bounds one call. Zero means run to completion, which is right for a
// custodian looping and wrong for anything holding a connection open: a
// rotation of ten million keys takes far longer than any sensible HTTP
// timeout, and the caller that started it cannot report progress while it
// waits. A bounded call returns what it moved and what is left, and the caller
// decides whether to go again.
func (s *Store) Rotate(
	ctx context.Context, from int, auth rotation.Authorization,
	batch, max int, report func(RotationProgress),
) (RotationProgress, error) {
	started := time.Now()
	progress := RotationProgress{From: from, To: s.op.Version(), Started: started}

	if err := s.refuseWrite("rotating keys"); err != nil {
		return progress, err
	}
	if from == s.op.Version() {
		return progress, fmt.Errorf(
			"pgstore: version %d is already current; there is nothing to rotate to", from)
	}

	// What is actually about to happen, assembled from this vault rather than
	// from the document asking for it. An authorization that described itself
	// would authorise whatever it liked.
	attempting := rotation.Request{Vault: s.vaultName, From: from, To: s.op.Version()}
	if err := s.rotationPolicy.Verify(auth, attempting); err != nil {
		return progress, err
	}
	if batch <= 0 {
		batch = 1000
	}

	for {
		moved, err := s.rotateBatch(ctx, from, batch)
		if err != nil {
			return progress, err
		}
		progress.Rewrapped += moved
		progress.Elapsed = time.Since(started)
		if report != nil {
			report(progress)
		}
		if moved < batch {
			break
		}
		if max > 0 && progress.Rewrapped >= max {
			break
		}
		if err := ctx.Err(); err != nil {
			return progress, err
		}
	}

	coverage, err := s.Coverage(ctx)
	if err != nil {
		return progress, err
	}
	progress.Remaining = coverage.ByVersion[from]
	progress.Elapsed = time.Since(started)

	// Recorded after the work, with what authorised it. The pull request holds
	// the approval and holds it immutably; this is the other half — that the
	// vault acted on one, and when. An estate that can show a rotation was
	// approved but not that it happened has the wrong half of the pair.
	if err := s.recordRotation(ctx, progress, auth); err != nil {
		return progress, err
	}
	return progress, nil
}

// recordRotation writes the audit row for one call.
func (s *Store) recordRotation(
	ctx context.Context, progress RotationProgress, auth rotation.Authorization,
) error {
	approvers := make([]string, 0, len(auth.Approvals))
	for _, approval := range auth.Approvals {
		approvers = append(approvers, approval.Reviewer)
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO rotation_event
			(from_version, to_version, rewrapped, remaining,
			 repository, pull_request, merge_commit, requester, approvers)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		progress.From, progress.To, progress.Rewrapped, progress.Remaining,
		auth.Repository, auth.PullRequest, auth.MergeCommit, auth.Requester, approvers)
	if err != nil {
		return fmt.Errorf("pgstore: recording the rotation: %w", err)
	}
	return nil
}

// rotateBatch moves one batch and reports how many it moved.
func (s *Store) rotateBatch(ctx context.Context, from, batch int) (int, error) {
	s.awaitStandbys(ctx)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("pgstore: begin rotation batch: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// SKIP LOCKED so a rotation and a live mint do not wait on each other, and
	// so two rotations of the same version divide the work instead of
	// colliding on it.
	rows, err := tx.Query(ctx, `
		SELECT subject_id, dek_ct FROM subject
		 WHERE dek_version = $1 AND dek_ct IS NOT NULL AND shredded_at IS NULL
		 ORDER BY subject_id
		 LIMIT $2
		   FOR UPDATE SKIP LOCKED`, from, batch)
	if err != nil {
		return 0, fmt.Errorf("pgstore: selecting rows to rotate: %w", err)
	}
	var ids []string
	var olds [][]byte
	for rows.Next() {
		var id string
		var ct []byte
		if err := rows.Scan(&id, &ct); err != nil {
			rows.Close()
			return 0, fmt.Errorf("pgstore: scanning row to rotate: %w", err)
		}
		ids = append(ids, id)
		olds = append(olds, ct)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}

	// A finished rotation is what allows the old KEK to be destroyed. A
	// re-wrap lost to a failover after that would leave rows only the old KEK
	// opens, so each batch must reach the standby as a mint must.
	if _, err := s.durabilityGate(ctx, tx); err != nil {
		return 0, err
	}

	news := make([][]byte, len(ids))
	for i, id := range ids {
		dek, err := s.op.Unwrap(id, from, olds[i])
		if err != nil {
			return 0, fmt.Errorf("pgstore: opening %s under version %d: %w", id, from, err)
		}
		wrapped, _, err := s.op.Wrap(id, dek)
		zeroBytes(dek)
		if err != nil {
			return 0, fmt.Errorf("pgstore: re-wrapping %s: %w", id, err)
		}
		news[i] = wrapped
	}

	// The ciphertext and the version move together. A row updated with one and
	// not the other reads fine until the old key is retired, and then does not
	// read at all.
	//
	// key_id is left alone: it names the key an attestation refers to, and a
	// re-wrap gives the same DEK a new envelope rather than giving the subject
	// a new key.
	if _, err := tx.Exec(ctx, `
		UPDATE subject AS s
		   SET dek_ct = u.ct, dek_version = $3
		  FROM unnest($1::text[], $2::bytea[]) AS u(sid, ct)
		 WHERE s.subject_id = u.sid AND s.dek_version = $4`,
		ids, news, s.op.Version(), from); err != nil {
		return 0, fmt.Errorf("pgstore: writing re-wrapped keys: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("pgstore: committing rotation batch: %w", err)
	}
	// Held keys follow the rows. Without this a rotation would leave this
	// process serving the old envelope until its KEK version was retired, and
	// then failing on it.
	s.index.RewrapKeys(ids, news, s.op.Version())
	return len(ids), nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// CurrentKEKVersion is the version everything new is wrapped under.
func (s *Store) CurrentKEKVersion() int { return s.op.Version() }

// UnwrappableVersions is every version this vault can still open, oldest
// first. A version with keys still under it and no entry here is a version
// whose key is missing, which is the state an operator most needs to see.
func (s *Store) UnwrappableVersions() []int { return s.op.Versions() }

// RetirableKEKVersions names the prior KEK versions this vault still holds
// that nothing live is sealed under any more.
//
// Why it matters, and why it is about erasure rather than tidiness. An erasure
// nulls a subject's wrapped key in the database. A database can be restored,
// and a restore old enough puts that row back — but what comes back is
// ciphertext, and it opens only if the KEK that sealed it is still loadable.
// So how long an erasure survives a restore is decided by how long a prior KEK
// stays in ARTIO_KEYRING_KEK_PRIOR, and nothing was saying when one could go.
//
// A version covering no live rows is one the estate has finished with: every
// subject still holding a key has been rotated past it, and the only thing it
// can still open is a copy of the database from before those rotations. Keeping
// it is keeping the ability to undo erasures.
//
// The current version is never retirable, and neither is one still covering
// rows — a rotation that has not finished needs its predecessor, which is what
// ARTIO_KEYRING_KEK_PRIOR is for.
func (s *Store) RetirableKEKVersions(ctx context.Context) ([]int, error) {
	coverage, err := s.Coverage(ctx)
	if err != nil {
		return nil, err
	}
	current := s.CurrentKEKVersion()
	var out []int
	for _, version := range s.UnwrappableVersions() {
		if version == current {
			continue
		}
		if coverage.ByVersion[version] == 0 {
			out = append(out, version)
		}
	}
	sort.Ints(out)

	return out, nil
}
