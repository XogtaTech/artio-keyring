package pgstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// Readiness probes run every few seconds on every box, and used to call
// Coverage, a GROUP BY over the whole subject table, twice each time. At 259M
// rows that is a parallel full scan which the 5 s probe timeout cancelled
// before it finished, and which competed with the service for CPU while it
// ran. A probe now asks the database whether it is there (Ping) and reads a
// coverage snapshot that a background loop refreshes on its own long timeout.

// Ping asks the database whether it is answering. A SELECT 1, because whether
// the database is reachable is the whole of what a readiness probe means by
// "database", and reading the estate to find out is the bug.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	if err := s.pool.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil {
		return fmt.Errorf("pgstore: ping: %w", err)
	}
	return nil
}

// CoverageSnapshot is which KEK versions live keys sit under, as of At.
//
// Presence only, not counts: what a probe decides is whether a version is
// present and whether a prior one is finished with, and presence can be read
// from the rotation index without visiting the rows.
type CoverageSnapshot struct {
	Versions map[int]bool
	// Unknown is the versions this vault holds of which it was not found out in time whether a
	// key is under them, and LacksUnknown the same of any version that it does not hold.
	Unknown      []int
	LacksUnknown bool
	At           time.Time
	// Retained is the versions of the restricted KEK that retained copies sit under. Nil
	// while it was not read: not yet, or by a vault without that KEK, which does not ask. That table has no index
	// by version, so it is read less often.
	Retained   map[int]bool
	retainedAt time.Time
}

// Has reports whether any live key is sealed under the version.
func (c CoverageSnapshot) Has(version int) bool { return c.Versions[version] }

// RetirableRestrictedFrom is the prior versions of the restricted KEK that no retained copy
// is under, according to a snapshot.
func (s *Store) RetirableRestrictedFrom(c CoverageSnapshot) []int {
	if s.restricted == nil || c.Retained == nil {
		return nil
	}
	var out []int
	for _, v := range s.restricted.Versions() {
		if v != s.restricted.Version() && !c.Retained[v] {
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

// UnopenableRestrictedFrom is the versions of the restricted KEK that retained copies are
// under and that this vault does not have.
func (s *Store) UnopenableRestrictedFrom(c CoverageSnapshot) []int {
	if s.restricted == nil {
		return nil
	}
	var out []int
	for v := range c.Retained {
		if !slices.Contains(s.restricted.Versions(), v) {
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

// RetirableFrom is the prior versions the vault holds that nothing live is
// sealed under, according to a snapshot; see RetirableKEKVersions.
func (s *Store) RetirableFrom(c CoverageSnapshot) []int {
	current := s.CurrentKEKVersion()
	var out []int
	for _, v := range s.UnwrappableVersions() {
		if v != current && !c.Versions[v] && !slices.Contains(c.Unknown, v) {
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

// coverageWithin finds the KEK versions that live keys sit under, with limit for each question.
//
// subject_rotation_idx is partial on exactly this predicate and ordered by dek_version, so each
// question is a probe of it (a loose index scan, which Postgres does not do for SELECT DISTINCT
// before version 18), however many rows there are, where DISTINCT or GROUP BY would read the
// index end to end. It is not a probe for a version whose rows have all moved, until a VACUUM has
// removed their entries. Hence a question for each version, so that one of them holds up no other.
func (s *Store) coverageWithin(ctx context.Context, limit time.Duration) (c CoverageSnapshot, err error) {
	lacking, known, err := s.versionsNotHeld(ctx, limit)
	if err != nil {
		return c, err
	}
	c = CoverageSnapshot{Versions: map[int]bool{}, LacksUnknown: !known, At: time.Now()}
	for _, v := range lacking {
		c.Versions[v] = true
	}
	for _, v := range s.op.Versions() {
		row, timedOut, err := s.lastSubjectIn(ctx, limit, v, v+1, "")
		switch {
		case err != nil:
			return c, fmt.Errorf("pgstore: reading coverage: %w", err)
		case timedOut:
			c.Unknown = append(c.Unknown, v)
		case row.found:
			c.Versions[v] = true
		}
	}
	return c, nil
}

// retainedVersions lists the versions of the restricted KEK that retained copies sit under.
func (s *Store) retainedVersions(ctx context.Context) (map[int]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT dek_version FROM retained_copy`)
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading the coverage of retained copies: %w", err)
	}
	versions, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return nil, fmt.Errorf("pgstore: reading the coverage of retained copies: %w", err)
	}
	out := map[int]bool{}
	for _, v := range versions {
		out[v] = true
	}
	return out, nil
}

// coverageCache holds the latest snapshot.
type coverageCache struct {
	refresh sync.Mutex // one read at a time

	mu      sync.RWMutex // guards the fields below
	snap    CoverageSnapshot
	have    bool
	err     error // the last refresh's, nil on success
	running bool  // a refresh loop is keeping the snapshot current
	timeout time.Duration

	reads atomic.Int64
}

const (
	defaultCoverageEvery   = 60 * time.Second
	defaultCoverageTimeout = 10 * time.Minute
	// How old what is known of the retained copies may be, which takes reading them all.
	retainedCoverageEvery = 15 * time.Minute
)

// RefreshCoverage reads the snapshot now, on its own timeout rather than the
// caller's, and stores it. A failed refresh leaves the previous snapshot in
// place: a probe should not turn unready because one slow scan was cancelled.
func (s *Store) RefreshCoverage(ctx context.Context) error {
	c := &s.coverage
	c.refresh.Lock()
	defer c.refresh.Unlock()
	c.mu.RLock()
	timeout := c.timeout
	c.mu.RUnlock()
	if timeout <= 0 {
		timeout = defaultCoverageTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c.reads.Add(1)
	c.mu.RLock()
	first := !c.have
	c.mu.RUnlock()
	next, err := CoverageSnapshot{}, error(nil)
	// Whoever waits for the first answer gets what can be said at once, and the rest later.
	for _, limit := range []time.Duration{kekCheckTimeout, timeout} {
		if limit == kekCheckTimeout && !first {
			continue
		}
		next, err = s.coverageWithin(ctx, limit)
		c.mu.Lock()
		if err != nil {
			c.err = err
			c.mu.Unlock()
			return err
		}
		next.Retained, next.retainedAt = c.snap.Retained, c.snap.retainedAt
		c.snap, c.have, c.err = next, true, nil
		c.mu.Unlock()
		if len(next.Unknown) == 0 && !next.LacksUnknown {
			break
		}
	}
	// The vault serves on the part above, so it does not wait for this one, nor for one that
	// fails: what is known of the copies stays as it was, and it is asked again next time.
	if s.restricted != nil && time.Since(next.retainedAt) > retainedCoverageEvery {
		if retained, err := s.retainedVersions(ctx); err == nil {
			c.mu.Lock()
			c.snap.Retained, c.snap.retainedAt = retained, time.Now()
			c.mu.Unlock()
		}
	}
	return nil
}

// StartCoverageRefresh keeps the snapshot current until ctx ends: once now, then
// every `every`. Zero values mean 60 s and a ten-minute timeout per read.
func (s *Store) StartCoverageRefresh(ctx context.Context, every, timeout time.Duration) {
	if every <= 0 {
		every = defaultCoverageEvery
	}
	c := &s.coverage
	c.mu.Lock()
	c.running, c.timeout = true, timeout
	c.mu.Unlock()
	go func() {
		defer func() {
			c.mu.Lock()
			c.running = false
			c.mu.Unlock()
		}()
		_ = s.RefreshCoverage(ctx)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = s.RefreshCoverage(ctx)
			}
		}
	}()
}

// ErrCoverageUnknown means no coverage snapshot has been read yet.
var ErrCoverageUnknown = errors.New("pgstore: KEK coverage has not been computed yet")

// CachedCoverage returns the latest snapshot without touching the database,
// except in two cases where nothing is running to keep it fresh: there is no
// snapshot at all, or no refresher was started and the snapshot is older than
// a minute. Those read once, inline, so a vault embedded without the refresh
// loop (the tests, a tool) still answers truthfully.
func (s *Store) CachedCoverage(ctx context.Context) (CoverageSnapshot, error) {
	c := &s.coverage
	c.mu.RLock()
	snap, have, running, lastErr := c.snap, c.have, c.running, c.err
	c.mu.RUnlock()
	stale := !running && time.Since(snap.At) > defaultCoverageEvery
	if !have || stale {
		if running && !have {
			// The loop's first read is in flight or failed; do not start a
			// second full read from a probe.
			if lastErr == nil {
				lastErr = ErrCoverageUnknown
			}
			return CoverageSnapshot{}, lastErr
		}
		if err := s.RefreshCoverage(ctx); err != nil {
			return CoverageSnapshot{}, err
		}
		c.mu.RLock()
		snap = c.snap
		c.mu.RUnlock()
	}
	return snap, nil
}

// CoverageReads is how many coverage statements this store has issued.
func (s *Store) CoverageReads() int { return int(s.coverage.reads.Load()) }
