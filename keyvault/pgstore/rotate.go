package pgstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/xogtatech/artio-keyring/core/rotation"
)

// The two kinds of KEK. Each wraps rows of its own and rotates by itself: the operational
// one the subjects' keys, the restricted one the copies retained past an erasure. Their
// versions have nothing to do with each other.
const (
	KindOperational = "operational"
	KindRestricted  = "restricted"
)

// Coverage is how many key-holding rows of one kind sit under each KEK version.
//
// The number a rotation is finished by: when nothing records the old version,
// the key for it can be retired, and not before.
type Coverage struct {
	ByVersion map[int]int
	Total     int
}

// Coverage counts the live keys under each version of the operational KEK.
func (s *Store) Coverage(ctx context.Context) (Coverage, error) {
	return s.CoverageOf(ctx, KindOperational)
}

// CoverageOf counts the rows under each version of one kind of KEK. The copies of erased
// people count: such a copy is the only thing left that has their key.
func (s *Store) CoverageOf(ctx context.Context, kind string) (Coverage, error) {
	out := Coverage{ByVersion: map[int]int{}}
	q := `
		SELECT COALESCE(dek_version, 0), count(*)
		  FROM subject
		 WHERE dek_ct IS NOT NULL AND shredded_at IS NULL
		 GROUP BY 1`
	if kind == KindRestricted {
		q = `SELECT dek_version, count(*) FROM retained_copy GROUP BY 1`
	}
	rows, err := s.pool.Query(ctx, q)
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

// ErrKEKNotHeld means that a rotation was asked for off a KEK that this vault was not given.
var ErrKEKNotHeld = errors.New("pgstore: this vault does not hold that KEK")

// RotationProgress is what one pass moved.
type RotationProgress struct {
	Kind      string
	From      int
	To        int
	Rewrapped int
	Remaining int
	// Unopened is how many rows this call left because they do not open: damaged,
	// or under another KEK of the same number. They are among those that remain. UnopenedOf
	// is whose the first few are.
	Unopened   int
	UnopenedOf []string
	// Last is the row that a call ended at, at its max, with more behind it: where the next one
	// begins. It names a subject, so it is not for a caller of the vault. Empty at the end.
	Last    string
	Started time.Time
	Elapsed time.Duration
}

// MaxRowsPerCall is how many rows one call of a rotation looks at, for every caller of the vault.
// What a call records says by it whether it saw every row (leftBehind).
const MaxRowsPerCall = 20_000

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
// max bounds how many rows one call looks at, those that do not open included:
// a call that counted what it moved would not end among damaged ones. Zero
// means run to completion, which is right for a custodian looping and wrong
// for anything holding a connection open: a rotation of ten million keys takes
// far longer than any sensible HTTP timeout, and the caller that started it
// cannot report progress while it waits. A bounded call returns what it moved
// and what is left, and the caller decides whether to go again.
//
// It moves the subjects' keys. RotateKind says which.
func (s *Store) Rotate(
	ctx context.Context, from int, auth rotation.Authorization,
	batch, max int, report func(RotationProgress),
) (RotationProgress, error) {
	return s.RotateKind(ctx, KindOperational, from, "", auth, batch, max, report)
}

// RotationScope is what an authorization has to name as its vault for a rotation of a kind.
// The restricted KEK has custodians of its own, so an approval to rotate the operational
// one does not move what it wraps.
func (s *Store) RotationScope(kind string) string {
	if kind == KindRestricted {
		return s.vaultName + "/" + KindRestricted
	}
	return s.vaultName
}

// RotateKind is Rotate for one kind of KEK: the subjects' keys, or the retained copies. A
// copy keeps its class, its expiry and its owner; only its envelope is new, and nothing is
// read out, so no investigation is recorded.
//
// after is the Last of the call before, or empty to begin at the first row.
func (s *Store) RotateKind(
	ctx context.Context, kind string, from int, after string, auth rotation.Authorization,
	batch, max int, report func(RotationProgress),
) (RotationProgress, error) {
	started := time.Now()
	progress := RotationProgress{Kind: kind, From: from, Started: started}
	set, rotateBatch := s.op, s.rotateBatch
	switch kind {
	case KindOperational:
		if err := s.refuseWrite("rotating keys"); err != nil {
			return progress, err
		}
	case KindRestricted:
		if err := s.needRestricted("rotating retained copies"); err != nil {
			return progress, err
		}
		set, rotateBatch = s.restricted, s.rotateRetainedBatch
	default:
		return progress, fmt.Errorf("pgstore: there is no %q KEK; it is %s or %s", kind, KindOperational, KindRestricted)
	}
	progress.To = set.Version()
	if from == set.Version() {
		return progress, fmt.Errorf(
			"pgstore: version %d is already current; there is nothing to rotate to", from)
	}
	// Without it no row under it opens, which would look as if every one were damaged.
	if !slices.Contains(set.Versions(), from) {
		return progress, fmt.Errorf("%w: the %s KEK version %d", ErrKEKNotHeld, kind, from)
	}

	// What is actually about to happen, assembled from this vault rather than
	// from the document asking for it. An authorization that described itself
	// would authorise whatever it liked.
	attempting := rotation.Request{Vault: s.RotationScope(kind), From: from, To: set.Version()}
	if err := s.rotationPolicy.Verify(auth, attempting); err != nil {
		return progress, err
	}
	if batch <= 0 {
		batch = 1000
	}

	for looked := 0; ; {
		moved, last, unopened, err := rotateBatch(ctx, from, batch, after)
		if err != nil {
			return progress, err
		}
		after = last
		progress.Rewrapped += moved
		progress.Unopened += len(unopened)
		progress.UnopenedOf = append(progress.UnopenedOf, unopened[:min(len(unopened), 10-len(progress.UnopenedOf))]...)
		progress.Elapsed = time.Since(started)
		if report != nil {
			report(progress)
		}
		looked += batch
		if last == "" {
			break
		}
		if max > 0 && looked >= max {
			progress.Last = last
			break
		}
		if err := ctx.Err(); err != nil {
			return progress, err
		}
	}

	coverage, err := s.CoverageOf(ctx, kind)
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
	// The table has no column for the kind, and what stands in the others is the requester's.
	// The approval at merge_commit names it, as RotateKind checked, and so does the log.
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

// rotateBatch moves one batch, in the order of the subjects and beginning behind after. It
// returns the last subject it looked at, or "" at the end.
//
// A key that does not open is left as it is and named: ending there would keep every other one
// under the old KEK for good.
func (s *Store) rotateBatch(ctx context.Context, from, batch int, after string) (moved int, last string, unopened []string, err error) {
	s.awaitStandbys(ctx)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, "", nil, fmt.Errorf("pgstore: begin rotation batch: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// SKIP LOCKED so a rotation and a live mint do not wait on each other, and
	// so two rotations of the same version divide the work instead of
	// colliding on it.
	rows, err := tx.Query(ctx, `
		SELECT subject_id, dek_ct FROM subject
		 WHERE dek_version = $1 AND subject_id > $3 AND dek_ct IS NOT NULL AND shredded_at IS NULL
		 ORDER BY subject_id
		 LIMIT $2
		   FOR UPDATE SKIP LOCKED`, from, batch, after)
	if err != nil {
		return 0, "", nil, fmt.Errorf("pgstore: selecting rows to rotate: %w", err)
	}
	var ids []string
	var olds [][]byte
	for rows.Next() {
		var id string
		var ct []byte
		if err := rows.Scan(&id, &ct); err != nil {
			rows.Close()
			return 0, "", nil, fmt.Errorf("pgstore: scanning row to rotate: %w", err)
		}
		ids = append(ids, id)
		olds = append(olds, ct)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, "", nil, err
	}
	if len(ids) == 0 {
		return 0, "", nil, nil
	}

	if len(ids) == batch {
		last = ids[batch-1]
	}

	// A finished rotation is what allows the old KEK to be destroyed. A
	// re-wrap lost to a failover after that would leave rows only the old KEK
	// opens, so each batch must reach the standby as a mint must.
	if _, err := s.durabilityGate(ctx, tx); err != nil {
		return 0, "", nil, err
	}

	var opened []string
	var news [][]byte
	for i, id := range ids {
		dek, err := s.op.Unwrap(id, from, olds[i])
		if err != nil {
			unopened = append(unopened, id)
			continue
		}
		wrapped, _, err := s.op.Wrap(id, dek)
		zeroBytes(dek)
		if err != nil {
			return 0, "", nil, fmt.Errorf("pgstore: re-wrapping %s: %w", id, err)
		}
		opened, news = append(opened, id), append(news, wrapped)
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
		opened, news, s.op.Version(), from); err != nil {
		return 0, "", nil, fmt.Errorf("pgstore: writing re-wrapped keys: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, "", nil, fmt.Errorf("pgstore: committing rotation batch: %w", err)
	}
	// Held keys follow the rows. Without this a rotation would leave this
	// process serving the old envelope until its KEK version was retired, and
	// then failing on it.
	s.index.RewrapKeys(opened, news, s.op.Version())
	return len(opened), last, unopened, nil
}

// rotateRetainedBatch is rotateBatch for retained copies. A copy is sealed for the
// identifier whose key it was, which can be another name of the same person, and stays so.
func (s *Store) rotateRetainedBatch(ctx context.Context, from, batch int, after string) (moved int, last string, unopened []string, err error) {
	s.awaitStandbys(ctx)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, "", nil, fmt.Errorf("pgstore: begin rotation batch: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		SELECT subject_id, dek_ct FROM retained_copy
		 WHERE dek_version = $1 AND subject_id > $3
		 ORDER BY subject_id LIMIT $2 FOR UPDATE SKIP LOCKED`, from, batch, after)
	if err != nil {
		return 0, "", nil, fmt.Errorf("pgstore: selecting retained copies to rotate: %w", err)
	}
	var ids []string
	var cts [][]byte
	for rows.Next() {
		var id string
		var ct []byte
		if err := rows.Scan(&id, &ct); err != nil {
			rows.Close()
			return 0, "", nil, fmt.Errorf("pgstore: scanning a retained copy to rotate: %w", err)
		}
		ids, cts = append(ids, id), append(cts, ct)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, "", nil, err
	}
	if len(ids) == 0 {
		return 0, "", nil, nil
	}
	if len(ids) == batch {
		last = ids[batch-1]
	}
	// As in rotateBatch: once this is done the old KEK may be destroyed.
	if _, err := s.durabilityGate(ctx, tx); err != nil {
		return 0, "", nil, err
	}
	var opened []string
	var news [][]byte
	for i, id := range ids {
		people, err := reachable(ctx, tx, []string{id})
		if err != nil {
			return 0, "", nil, err
		}
		dek, owner, err := s.openRetained(people, id, from, cts[i])
		if err != nil {
			unopened = append(unopened, id)
			continue
		}
		ct, _, err := s.restricted.Wrap(owner, dek)
		zeroBytes(dek)
		if err != nil {
			return 0, "", nil, fmt.Errorf("pgstore: re-wrapping the retained copy for %s: %w", id, err)
		}
		opened, news = append(opened, id), append(news, ct)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE retained_copy AS r
		   SET dek_ct = u.ct, dek_version = $3
		  FROM unnest($1::text[], $2::bytea[]) AS u(sid, ct)
		 WHERE r.subject_id = u.sid AND r.dek_version = $4`,
		opened, news, s.restricted.Version(), from); err != nil {
		return 0, "", nil, fmt.Errorf("pgstore: writing re-wrapped retained copies: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, "", nil, fmt.Errorf("pgstore: committing rotation batch: %w", err)
	}
	return len(opened), last, unopened, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// CurrentKEKVersion is the version everything new is wrapped under.
func (s *Store) CurrentKEKVersion() int { return s.op.Version() }

// RestrictedKEKVersions is the current version of the restricted KEK and all of them. Zero
// and none for a vault that does not hold it.
func (s *Store) RestrictedKEKVersions() (current int, all []int) {
	if s.restricted == nil {
		return 0, nil
	}
	return s.restricted.Version(), s.restricted.Versions()
}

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
//
// These are versions of the operational KEK. RetirableOf says it of either.
func (s *Store) RetirableKEKVersions(ctx context.Context) ([]int, error) {
	return s.RetirableOf(ctx, KindOperational)
}

// RetirableOf is RetirableKEKVersions for one kind. A restricted KEK is finished with when no
// retained copy is under it, whoever's: until then it is all that opens those.
func (s *Store) RetirableOf(ctx context.Context, kind string) ([]int, error) {
	set := s.op
	if kind == KindRestricted {
		if set = s.restricted; set == nil {
			return nil, nil
		}
	}
	coverage, err := s.CoverageOf(ctx, kind)
	if err != nil {
		return nil, err
	}
	current := set.Version()
	var out []int
	for _, version := range set.Versions() {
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
