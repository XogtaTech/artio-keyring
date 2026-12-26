package pgstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

// VaultID reads which vault this database is: the id made when the schema was
// applied, which a standby shares with its primary.
func VaultID(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var id string
	if err := pool.QueryRow(ctx, `SELECT vault_id::text FROM vault_state`).Scan(&id); err != nil {
		return "", fmt.Errorf("pgstore: reading vault identity (has -migrate been run?): %w", err)
	}
	return id, nil
}

// kekCheckTimeout bounds the sample of one KEK version, so what a start costs
// does not depend on the size of the vault. The query for subject keys reads a
// handful of index entries; what can still take long is a version whose rows have all
// moved, while no VACUUM could remove their entries, or retained copies, which have no
// index by version. What did not finish is finished beside the vault's work
// (FinishKEKChecks). A variable for the tests.
var kekCheckTimeout = 2 * time.Second

// Up to five rows per version, so one damaged row does not condemn a KEK.
//
// The operational query takes the last row there is in a range of versions, in the
// order of subject_rotation_idx: versions $1 to below ($2, $3). An equality would be simpler
// and is a trap: when the statistics still call a drained version common, or the
// plan is a generic one, Postgres expects to meet matches at once and scans the whole
// table for them. Only the index gives this order.
//
// From the end, as a rotation goes from the beginning: of each row that it moved the
// index keeps an entry until a VACUUM may remove it, which an old transaction prevents. The rows
// that are still to move are behind all of those. And one at a time: asking for five where three
// are left reads all those entries for the other two.
//
// A retained copy is sealed for the identifier whose key it was, which may be
// another name of the same person (openRetained), so all of them are tried.
// The limit is a literal so that the planner knows the joins start from five
// rows, whatever the plan mode.
const (
	lastSubjectSQL = `
		SELECT dek_version, subject_id, dek_ct FROM subject
		 WHERE dek_version >= $1 AND (dek_version, subject_id) < ($2, $3) AND dek_ct IS NOT NULL AND shredded_at IS NULL
		 ORDER BY dek_version DESC, subject_id DESC LIMIT 1`
	restrictedSampleSQL = `
		SELECT r.dek_version, array_agg(n.subject_id), r.dek_ct
		  FROM (SELECT subject_id, dek_version, dek_ct FROM retained_copy WHERE dek_version = $1 LIMIT 5) r
		  JOIN subject s ON s.subject_id = r.subject_id
		  JOIN subject n ON n.canonical_id = s.canonical_id
		 GROUP BY r.subject_id, r.dek_version, r.dek_ct`

	// A row above the vault's current version, by the same index and with the
	// same literal limit.
	operationalAboveSQL = `
		SELECT dek_version FROM subject
		 WHERE dek_version > $1 AND dek_ct IS NOT NULL AND shredded_at IS NULL
		 ORDER BY dek_version, subject_id LIMIT 1`
	restrictedAboveSQL = `SELECT dek_version FROM retained_copy WHERE dek_version > $1 LIMIT 1`
)

// KEKCheck is what CheckKEKs learned about one KEK version.
type KEKCheck struct {
	Kind    string
	Version int
	// Rows is how many rows recorded under the version were tried. Zero, when
	// Sampled, means there are none.
	Rows, Opened int
	// Sampled is false when a question did not finish in time: nothing is
	// known about this version, and the caller must say so.
	Sampled bool
	// LeftBehind is that nothing under this version opens, and that these are the rows that a
	// rotation away from it tried and left because they do not. That proves nothing of the KEK.
	LeftBehind bool
	// Left is how many rows a rotation left, where one is on record that tried them all, and
	// Under how many there are now, for one that is refused. -1 is more than Left, and not counted in time.
	Left, Under int
}

// Wrong is that the KEK opens none of the rows under it, and that a rotation does not explain it.
func (c KEKCheck) Wrong() bool { return c.Sampled && c.Rows > 0 && c.Opened == 0 && !c.LeftBehind }

// more is what a rotation left and what there is, for a KEK that is refused.
func (c KEKCheck) more() string {
	switch {
	case c.Left == 0:
		return ""
	case c.Under < 0:
		return fmt.Sprintf(". A rotation left %d rows under it that did not open, and there are more now", c.Left)
	}
	return fmt.Sprintf(". A rotation left %d rows under it that did not open, and there are %d now", c.Left, c.Under)
}

// CheckKEKs tries each KEK on a sample of the rows recorded under its version,
// and fails if one opens none of them.
//
// A KMS answers for a wrapped KEK's integrity and not for which KEK was put
// in: a custodian who wraps the wrong one, or someone who may encrypt with the
// KMS key and wraps one of their own, produces a file that opens. Serving
// would then wrap new subjects under it. A version no row records yet cannot
// be checked this way.
//
// It fails as well if a row is recorded under a version above the current one:
// the newer KEK is missing here, and new subjects would go back under the one
// it superseded.
func (s *Store) CheckKEKs(ctx context.Context) ([]KEKCheck, error) {
	return s.CheckKEKsWithin(ctx, kekCheckTimeout)
}

// CheckKEKsWithin is CheckKEKs with limit for each question, for a caller that
// would sooner wait than not know.
func (s *Store) CheckKEKsWithin(ctx context.Context, limit time.Duration) ([]KEKCheck, error) {
	var out []KEKCheck
	for _, k := range []struct {
		set   *subjectkey.Set
		above string
	}{{s.op, operationalAboveSQL}, {s.restricted, restrictedAboveSQL}} {
		if k.set == nil {
			continue
		}
		newer, known, err := s.rowAbove(ctx, limit, k.above, k.set.Version())
		if err != nil {
			return out, fmt.Errorf("pgstore: looking for rows above the %s KEK version %d: %w", k.set.Label(), k.set.Version(), err)
		}
		if newer != 0 {
			return out, fmt.Errorf("pgstore: a row is recorded under the %s KEK version %d, above this vault's current version %d: "+
				"the newer KEK is missing here", k.set.Label(), newer, k.set.Version())
		}
		for _, version := range k.set.Versions() {
			c, err := s.checkKEK(ctx, limit, k.set, version)
			if err != nil {
				return out, fmt.Errorf("pgstore: checking the %s KEK version %d: %w", k.set.Label(), version, err)
			}
			c.Sampled = c.Sampled && known
			out = append(out, c)
			if c.Wrong() {
				return out, fmt.Errorf("pgstore: the %s KEK version %d opens none of %d rows recorded under it: "+
					"it is not the KEK that wrapped them%s", c.Kind, version, c.Rows, c.more())
			}
		}
	}
	return out, nil
}

// MissingKEK is a KEK that rows are recorded under and that this vault does not have.
type MissingKEK struct {
	Kind    string
	Version int
	Rows    int // zero when they could not be counted in time
}

// MissingKEKs looks for rows under a version that this vault was not given. They cannot be
// opened here: a subject's values, or a copy that an investigation will need. unknown names a
// kind that could not be read within limit. A vault without the restricted KEK, which
// serves a standby, is not asked about it. The limit is for each question.
func (s *Store) MissingKEKs(ctx context.Context, limit time.Duration) (missing []MissingKEK, unknown []string, err error) {
	// Which versions there are takes a few probes of an index; how many rows, a read of them.
	lacking, known, err := s.versionsNotHeld(ctx, limit)
	if err != nil {
		return nil, nil, err
	}
	if !known {
		unknown = append(unknown, KindOperational)
	}
	for _, version := range lacking {
		m := MissingKEK{Kind: KindOperational, Version: version}
		timedOut, err := s.bounded(ctx, limit, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM subject WHERE dek_version = $1 AND dek_ct IS NOT NULL AND shredded_at IS NULL`,
				version).Scan(&m.Rows)
		})
		if err != nil {
			return missing, unknown, fmt.Errorf("pgstore: counting the keys under the operational KEK version %d: %w", version, err)
		}
		if timedOut {
			m.Rows = 0
		}
		missing = append(missing, m)
	}
	if s.restricted == nil {
		return missing, unknown, nil
	}
	var copies []MissingKEK
	timedOut, err := s.bounded(ctx, limit, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT dek_version, count(*) FROM retained_copy WHERE dek_version <> ALL($1) GROUP BY 1 ORDER BY 1`,
			s.restricted.Versions())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m := MissingKEK{Kind: KindRestricted}
			if err := rows.Scan(&m.Version, &m.Rows); err != nil {
				return err
			}
			copies = append(copies, m)
		}
		return rows.Err()
	})
	if err != nil {
		return missing, unknown, fmt.Errorf("pgstore: looking for retained copies under a KEK that is not here: %w", err)
	}
	if timedOut {
		return missing, append(unknown, KindRestricted), nil
	}
	return append(missing, copies...), unknown, nil
}

// bounded runs f in a transaction whose statements the server ends after
// limit, waiting for a lock included, and says whether it did.
func (s *Store) bounded(ctx context.Context, limit time.Duration, f func(pgx.Tx) error) (timedOut bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`,
			strconv.FormatInt(limit.Milliseconds(), 10)); err != nil {
			return err
		}
		return f(tx)
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "57014" { // query_canceled: the timeout
		return true, nil
	}
	return false, err
}

// rowAbove is a version above current that a row is recorded under, or zero.
// known is false when the question took too long.
func (s *Store) rowAbove(ctx context.Context, limit time.Duration, query string, current int) (version int, known bool, err error) {
	timedOut, err := s.bounded(ctx, limit, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, query, current).Scan(&version)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return version, !timedOut, err
}

// checkKEK tries a KEK on up to five rows. Within limit all of them, or else those it got to:
// one that opens is an answer, and one that does not may be a damaged row.
func (s *Store) checkKEK(ctx context.Context, limit time.Duration, set *subjectkey.Set, version int) (KEKCheck, error) {
	c := KEKCheck{Kind: set.Label(), Version: version}
	try := func(names []string, ct []byte) {
		c.Rows++
		for _, name := range names {
			if dek, err := set.Unwrap(name, version, ct); err == nil {
				zeroBytes(dek)
				c.Opened++
				break
			}
		}
	}
	var timedOut bool
	var err error
	if set.Label() == KindOperational {
		until, to, before := time.Now().Add(limit), version+1, ""
		for range 5 {
			wait := time.Until(until)
			if c.Opened > 0 {
				wait = min(wait, 100*time.Millisecond) // the KEK is the right one; are there damaged rows beside
			}
			var row lastSubject
			if row, timedOut, err = s.lastSubjectIn(ctx, wait, version, to, before); err != nil || timedOut || !row.found {
				break
			}
			try([]string{row.id}, row.ct)
			to, before = version, row.id
		}
	} else {
		timedOut, err = s.bounded(ctx, limit, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, restrictedSampleSQL, version)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var recorded int
				var names []string
				var ct []byte
				if err := rows.Scan(&recorded, &names, &ct); err != nil {
					return err
				}
				try(names, ct)
			}
			return rows.Err()
		})
	}
	if timedOut && c.Opened == 0 {
		return KEKCheck{Kind: c.Kind, Version: version}, nil
	}
	c.Sampled = err == nil
	if c.Wrong() && version != set.Version() {
		var known bool
		if known, err = s.leftBehind(ctx, limit, &c); !known {
			c = KEKCheck{Kind: c.Kind, Version: version}
		}
	}
	return c, err
}

// leftBehind is whether the rows under a prior version are no more than a rotation left there after
// it had tried every one. Nothing in the database says which KEK a version was, so this is the
// strongest sign there is. One that was cut in the middle has rows left that it never saw: with a
// wrong KEK in the place of the prior one, those are people who could be served, and a start is
// refused.
//
// A call of rotate looks at up to MaxRowsPerCall rows, and records how many it moved and how many
// are left. Where the two together are fewer, it saw them all, or the call before it did. (Up to
// v1.7.0 a caller of the API could have it look at fewer.) What counts is the last call of a rotation. The record has no column for the kind; but an approval is for one kind and
// one pair of versions, so the calls under one are one rotation. That the rows are of this kind,
// the count says: no more than that rotation left.
//
// known is false when they could not be counted in time.
func (s *Store) leftBehind(ctx context.Context, limit time.Duration, c *KEKCheck) (known bool, err error) {
	if err := s.pool.QueryRow(ctx, `
		SELECT coalesce(max(remaining), 0) FROM (
		       SELECT DISTINCT ON (merge_commit) rewrapped, remaining FROM rotation_event WHERE from_version = $1 ORDER BY merge_commit, id DESC) last
		 WHERE rewrapped + remaining < $2`, c.Version, MaxRowsPerCall).Scan(&c.Left); err != nil {
		return false, fmt.Errorf("pgstore: looking for a rotation away from version %d: %w", c.Version, err)
	}
	if c.Left == 0 {
		return true, nil
	}
	// In the order of the index, as in lastSubjectSQL.
	q := `SELECT count(*) FROM (SELECT 1 FROM subject WHERE dek_version >= $1 AND (dek_version, subject_id) < ($1 + 1, '')
		AND dek_ct IS NOT NULL AND shredded_at IS NULL ORDER BY dek_version DESC, subject_id DESC LIMIT $2) x`
	if c.Kind == KindRestricted {
		q = `SELECT count(*) FROM (SELECT 1 FROM retained_copy WHERE dek_version = $1 LIMIT $2) x`
	}
	count := func(most int) (rows int, timedOut bool, err error) {
		timedOut, err = s.bounded(ctx, limit, func(tx pgx.Tx) error { return tx.QueryRow(ctx, q, c.Version, most).Scan(&rows) })
		return rows, timedOut, err
	}
	rows, timedOut, err := count(c.Left + 1)
	if err != nil || timedOut {
		return false, err
	}
	if c.LeftBehind = rows <= c.Left; c.LeftBehind {
		return true, nil
	}
	if c.Under, timedOut, err = count(math.MaxInt32); timedOut {
		c.Under = -1
	}
	return true, err
}

// lastSubject is what lastSubjectSQL finds, if anything.
type lastSubject struct {
	found   bool
	version int
	id      string
	ct      []byte
}

// lastSubjectIn is the last subject with a key under the versions from one to before another
// and, of that one, a name.
func (s *Store) lastSubjectIn(ctx context.Context, limit time.Duration, from, to int, before string) (row lastSubject, timedOut bool, err error) {
	if limit < time.Millisecond {
		return row, true, nil // 0 would be no limit
	}
	timedOut, err = s.bounded(ctx, limit, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, lastSubjectSQL, from, to, before).Scan(&row.version, &row.id, &row.ct)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		row.found = err == nil
		return err
	})
	return row, timedOut, err
}

// versionsNotHeld is the operational KEK versions that subjects' keys are under and that this
// vault was not given. It looks between the versions it holds and not at those: so the entries
// that a rotation leaves behind are not in its way, unless the KEK they were under is gone from
// here already. known is false when a part of it could not be read within limit.
func (s *Store) versionsNotHeld(ctx context.Context, limit time.Duration) (versions []int, known bool, err error) {
	held := slices.Sorted(slices.Values(s.op.Versions()))
	known = true
	for i, from := 0, math.MinInt32; i <= len(held); i++ {
		to, next := math.MaxInt32, 0
		if i < len(held) {
			to, next = held[i], held[i]+1
		}
		for from < to {
			row, timedOut, err := s.lastSubjectIn(ctx, limit, from, to, "")
			if err != nil {
				return nil, false, fmt.Errorf("pgstore: looking for keys under a KEK that is not here: %w", err)
			}
			if known = known && !timedOut; timedOut || !row.found {
				break
			}
			versions, to = append(versions, row.version), row.version
		}
		from = next
	}
	slices.Sort(versions)
	return versions, known, nil
}

// kekState is what this process has found out about its KEKs since it started.
type kekState struct {
	mu        sync.Mutex
	unchecked map[string]int
	wrong     map[string]int
}

// KEKsUnchecked is, by kind, how many questions about the KEKs are open: a version that was not
// tried on its rows in time, or whether rows need one that is not here.
func (s *Store) KEKsUnchecked() map[string]int {
	s.keks.mu.Lock()
	defer s.keks.mu.Unlock()
	return maps.Clone(s.keks.unchecked)
}

// KEKsWrong is, by kind, how many versions open none of the rows under them.
func (s *Store) KEKsWrong() map[string]int {
	s.keks.mu.Lock()
	defer s.keks.mu.Unlock()
	return maps.Clone(s.keks.wrong)
}

func (s *Store) setOf(kind string) *subjectkey.Set {
	if kind == KindRestricted {
		return s.restricted
	}
	return s.op
}

// noteKEKs keeps what is still open, and that a version was found to be wrong.
func (s *Store) noteKEKs(open []KEKCheck, unknown []string, found KEKCheck) {
	s.keks.mu.Lock()
	defer s.keks.mu.Unlock()
	s.keks.unchecked = map[string]int{}
	for _, c := range open {
		s.keks.unchecked[c.Kind]++
	}
	for _, kind := range unknown {
		s.keks.unchecked[kind]++
	}
	if found.Wrong() || found.LeftBehind {
		if s.keks.wrong == nil {
			s.keks.wrong = map[string]int{}
		}
		s.keks.wrong[found.Kind]++
	}
}

// FinishKEKChecks asks again what a start could not find out in time, beside the vault's work
// and with as much time as it takes, until everything is known or ctx ends. checked is told of
// each version, and lacking of the KEKs that are not here.
func (s *Store) FinishKEKChecks(ctx context.Context, checks []KEKCheck, unknown []string, limit, every time.Duration,
	checked func(KEKCheck), lacking func([]MissingKEK)) {
	open := slices.DeleteFunc(slices.Clone(checks), func(c KEKCheck) bool { return c.Sampled })
	// The ones in use first: each question may take long, and everybody new is put under those.
	inUse := func(c KEKCheck) int {
		if c.Version == s.setOf(c.Kind).Version() {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(open, func(a, b KEKCheck) int { return inUse(a) - inUse(b) })
	for _, c := range append(checks, KEKCheck{}) {
		s.noteKEKs(open, unknown, c)
	}
	for len(open)+len(unknown) > 0 {
		var still []KEKCheck
		for i, c := range open {
			got, err := s.checkKEK(ctx, limit, s.setOf(c.Kind), c.Version)
			if err != nil || !got.Sampled {
				still = append(still, c)
				continue
			}
			s.noteKEKs(append(slices.Clone(still), open[i+1:]...), unknown, got)
			checked(got)
		}
		open = still
		if len(unknown) > 0 {
			if missing, u, err := s.MissingKEKs(ctx, limit); err == nil {
				if len(u) < len(unknown) {
					lacking(missing)
				}
				unknown = u
				s.noteKEKs(open, unknown, KEKCheck{})
			}
		}
		if len(open)+len(unknown) == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// RowsUnderKEK is whether any row is recorded under a version of a KEK. While one is,
// that KEK is the only thing that opens it.
func RowsUnderKEK(ctx context.Context, pool *pgxpool.Pool, kind string, version int) (bool, error) {
	q := `SELECT EXISTS (SELECT 1 FROM subject WHERE dek_version = $1 AND dek_ct IS NOT NULL)`
	if kind == KindRestricted {
		q = `SELECT EXISTS (SELECT 1 FROM retained_copy WHERE dek_version = $1)`
	}
	var any bool
	if err := pool.QueryRow(ctx, q, version).Scan(&any); err != nil {
		return true, fmt.Errorf("asking for rows under the %s KEK version %d: %w", kind, version, err)
	}
	return any, nil
}
