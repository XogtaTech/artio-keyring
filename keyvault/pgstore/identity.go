package pgstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- a pause, and no secret
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// identities is the rows of one or more people, locked: every identifier
// reachable from the ones asked for by following canonical_id either way.
//
// In a sound vault that is each one's group, all pointing at a canonical that
// points at itself. Following the pointers finds the whole person where an
// earlier release left a group in pieces.
type identities struct {
	canonical map[string]string
	erased    map[string]time.Time
}

// ErrIdentityMoved means the groups kept changing while they were being locked. Nothing was changed, and the same request
// goes through once it is quieter.
var ErrIdentityMoved = errors.New("pgstore: identities kept changing while they were being locked; try again")

// lockIdentities locks the groups of subjects FOR UPDATE and returns them.
//
// Every write that changes or depends on who belongs to a group takes these
// locks first, so links and erasures of the same people happen one after the
// other. The rows are locked in subject order, the order a reveal and a mint
// take them in, so none of them can deadlock.
//
// The groups can change while this waits for a lock, so they are read again
// once it holds them; if they are not what was locked, the locks are given up
// (taking more would break the order) and it starts over, after a moment: two of these at work on the same people
// would otherwise meet again in each round.
func lockIdentities(ctx context.Context, tx pgx.Tx, subjects ...string) (identities, error) {
	for round := range 20 {
		sp, err := tx.Begin(ctx)
		if err != nil {
			return identities{}, fmt.Errorf("pgstore: locking identities: %w", err)
		}
		want, err := reachable(ctx, sp, subjects)
		if err != nil {
			return identities{}, err
		}
		if _, err := sp.Exec(ctx, `
			SELECT 1 FROM subject WHERE subject_id = ANY($1) ORDER BY subject_id FOR UPDATE`,
			slices.Collect(maps.Keys(want.canonical))); err != nil {
			return identities{}, fmt.Errorf("pgstore: locking identities: %w", err)
		}
		now, err := reachable(ctx, sp, subjects)
		if err != nil {
			return identities{}, err
		}
		if maps.Equal(want.canonical, now.canonical) {
			if err := sp.Commit(ctx); err != nil {
				return identities{}, fmt.Errorf("pgstore: locking identities: %w", err)
			}
			return now, nil
		}
		if err := sp.Rollback(ctx); err != nil {
			return identities{}, fmt.Errorf("pgstore: locking identities: %w", err)
		}
		if err := pauseFor(ctx, untilNextRound(round)); err != nil {
			return identities{}, err
		}
	}
	return identities{}, ErrIdentityMoved
}

// untilNextRound is some time up to 10 ms, and up to 160 later on.
func untilNextRound(round int) time.Duration {
	return time.Duration(rand.Int64N(int64(10 * time.Millisecond << min(round, 4)))) // #nosec G404 -- a pause, and no secret
}

// reachable reads the rows of subjects and of everyone who is the same person.
//
// A query per step rather than one recursive one: the planner cannot see how
// few rows the recursion finds, and chose to scan the whole table. An
// unlinked subject takes one step and a linked one three.
func reachable(ctx context.Context, q querier, subjects []string) (identities, error) {
	out := identities{canonical: map[string]string{}, erased: map[string]time.Time{}}
	seen := map[string]bool{}
	step := func(ids []string) (next []string, err error) {
		rows, err := q.Query(ctx, `
			SELECT subject_id, canonical_id, shredded_at FROM subject WHERE subject_id = ANY($1)
			UNION ALL
			SELECT subject_id, canonical_id, shredded_at FROM subject WHERE canonical_id = ANY($1)`, ids)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id, canonical string
			var at *time.Time
			if err := rows.Scan(&id, &canonical, &at); err != nil {
				return nil, err
			}
			out.canonical[id] = canonical
			if at != nil {
				out.erased[id] = *at
			}
			for _, other := range []string{id, canonical} {
				if !seen[other] {
					seen[other] = true
					next = append(next, other)
				}
			}
		}
		return next, rows.Err()
	}
	for _, id := range subjects {
		seen[id] = true
	}
	for ids := subjects; len(ids) > 0; {
		next, err := step(ids)
		if err != nil {
			return out, fmt.Errorf("pgstore: reading identities: %w", err)
		}
		ids = next
	}
	return out, nil
}

func (g identities) known(id string) bool { _, ok := g.canonical[id]; return ok }

// root follows id to the identifier that points at itself. Pointers that go
// round in a circle, which two opposite links at once could once leave, end
// at the first of the circle in order, whichever of them is asked about.
func (g identities) root(id string) string {
	var path []string
	for {
		next, ok := g.canonical[id]
		if !ok || next == id {
			return id
		}
		if i := slices.Index(path, id); i >= 0 {
			return slices.Min(path[i:])
		}
		path = append(path, id)
		id = next
	}
}

// erasedAt is when any identifier of id's person was erased, or nil.
func (g identities) erasedAt(id string) *time.Time {
	root := g.root(id)
	for other, at := range g.erased {
		if g.root(other) == root {
			return &at
		}
	}
	return nil
}

// pointAt makes canonical the canonical of every row held.
func (g identities) pointAt(ctx context.Context, tx pgx.Tx, canonical string) error {
	var move []string
	for id, c := range g.canonical {
		if c != canonical {
			move = append(move, id)
		}
	}
	if len(move) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx,
		`UPDATE subject SET canonical_id = $2 WHERE subject_id = ANY($1)`, move, canonical)
	return err
}
