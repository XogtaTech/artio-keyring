// Package revealstate keeps reveal grant counters in Postgres: the volume a
// grant has used in its window, its rate bucket, and what each run has
// revealed toward bulk_above.
//
// In memory they were per process: a restart reset every ceiling and each
// replica granted the full ceiling again. Here they are rows, and every
// increment checks its ceiling in the same statement that makes it (INSERT
// ... ON CONFLICT DO UPDATE ... WHERE <the new value is within the ceiling>),
// so two replicas racing for the last of a ceiling serialise on the row and
// one of them is refused. The three increments of one request run in one
// transaction, so a request refused by one ceiling charges none.
//
// The same file is carried by Artio Keyring (keyvault/revealstate) and Artio
// Custody (vaultsvc/revealstate); keep the two copies identical. The tables
// are in each vault's schema.
package revealstate

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Schema creates the tables. It is part of each vault's schema; tests and a
// fresh database can apply it on its own. It is idempotent.
const Schema = `
-- Reveal grant counters (Artio's reveal policy). A grant's ceilings are only
-- ceilings if every replica, and the process after a restart, reads and
-- charges the same counters. No column holds a value, a subject or a token;
-- run_key is a SHA-256 of the identity's issuer and run.
CREATE TABLE IF NOT EXISTS reveal_grant_window (
    grant_id     text        PRIMARY KEY,
    window_start timestamptz NOT NULL,
    used         bigint      NOT NULL CHECK (used >= 0)
);
CREATE TABLE IF NOT EXISTS reveal_grant_rate (
    grant_id text             PRIMARY KEY,
    tokens   double precision NOT NULL,
    last     timestamptz      NOT NULL
);
CREATE TABLE IF NOT EXISTS reveal_run_count (
    run_key text        PRIMARY KEY,
    n       bigint      NOT NULL CHECK (n >= 0),
    expires timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS reveal_run_count_expires_idx ON reveal_run_count (expires);
`

// Charge is one request's charge against a grant. Its fields are those of
// the reveal package's Charge, so one converts to the other.
type Charge struct {
	Grant      string
	Rows       int64
	Max        int64
	Window     time.Duration
	Rate       float64
	Burst      float64
	Run        string
	RunExpires time.Time
	BulkAbove  int64
	Now        time.Time
}

// Outcome mirrors the reveal package's Outcome.
type Outcome struct {
	Refused    string
	RetryAfter time.Duration
}

// The ceilings a Charge can be refused by, as the reveal package names them.
const (
	RefusedVolume = "volume"
	RefusedRate   = "rate"
	RefusedBulk   = "bulk"
)

// Store keeps the counters in a pool's database.
type Store struct {
	pool *pgxpool.Pool

	mu        sync.Mutex
	lastSweep time.Time
}

// New returns a Store over pool.
func New(pool *pgxpool.Pool) (*Store, error) {
	if pool == nil {
		return nil, errors.New("revealstate: no database pool")
	}
	return &Store{pool: pool}, nil
}

// Ping confirms the tables exist, so a vault whose schema predates them
// refuses to start rather than refusing every reveal.
func (s *Store) Ping(ctx context.Context) error {
	for _, t := range []string{"reveal_grant_window", "reveal_grant_rate", "reveal_run_count"} {
		var ok bool
		if err := s.pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", t).Scan(&ok); err != nil {
			return fmt.Errorf("revealstate: %w", err)
		}
		if !ok {
			return fmt.Errorf("revealstate: table %s is missing; apply the schema", t)
		}
	}
	return nil
}

const usedSQL = `
SELECT CASE WHEN $2::timestamptz - window_start >= $3::bigint * interval '1 microsecond' THEN 0 ELSE used END
FROM reveal_grant_window WHERE grant_id = $1`

// Used is what the grant's current window has revealed.
func (s *Store) Used(ctx context.Context, grant string, window time.Duration, now time.Time) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx, usedSQL, grant, now, window.Microseconds()).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("revealstate: %w", err)
	}
	return n, nil
}

// The window starts again once it has run its length; within it, used grows
// only while it stays within max. $2 now, $3 rows, $4 window in
// microseconds, $5 max.
const windowSQL = `
INSERT INTO reveal_grant_window AS w (grant_id, window_start, used)
VALUES ($1, $2, $3)
ON CONFLICT (grant_id) DO UPDATE SET
    window_start = CASE WHEN $2::timestamptz - w.window_start >= $4::bigint * interval '1 microsecond'
                        THEN $2::timestamptz ELSE w.window_start END,
    used = CASE WHEN $2::timestamptz - w.window_start >= $4::bigint * interval '1 microsecond'
                THEN $3::bigint ELSE w.used + $3::bigint END
WHERE (CASE WHEN $2::timestamptz - w.window_start >= $4::bigint * interval '1 microsecond'
            THEN $3::bigint ELSE w.used + $3::bigint END) <= $5::bigint
RETURNING used`

// The bucket refills at rate per second up to burst, and is charged only when
// it holds the rows. $2 now, $3 burst, $4 rows, $5 rate.
const rateSQL = `
INSERT INTO reveal_grant_rate AS b (grant_id, tokens, last)
VALUES ($1, $3::float8 - $4::float8, $2)
ON CONFLICT (grant_id) DO UPDATE SET
    tokens = LEAST($3::float8, b.tokens + GREATEST(0, EXTRACT(EPOCH FROM ($2::timestamptz - b.last))::float8) * $5::float8) - $4::float8,
    last = GREATEST(b.last, $2::timestamptz)
WHERE LEAST($3::float8, b.tokens + GREATEST(0, EXTRACT(EPOCH FROM ($2::timestamptz - b.last))::float8) * $5::float8) >= $4::float8
RETURNING tokens`

const rateNowSQL = `
SELECT LEAST($3::float8, tokens + GREATEST(0, EXTRACT(EPOCH FROM ($2::timestamptz - last))::float8) * $4::float8)
FROM reveal_grant_rate WHERE grant_id = $1`

// A run's count starts again once its tokens have expired. $2 now, $3 rows,
// $4 expires, $5 bulk_above.
const runSQL = `
INSERT INTO reveal_run_count AS r (run_key, n, expires)
VALUES ($1, $3, $4)
ON CONFLICT (run_key) DO UPDATE SET
    n = CASE WHEN $2::timestamptz > r.expires THEN $3::bigint ELSE r.n + $3::bigint END,
    expires = CASE WHEN $2::timestamptz > r.expires THEN $4::timestamptz ELSE GREATEST(r.expires, $4::timestamptz) END
WHERE (CASE WHEN $2::timestamptz > r.expires THEN $3::bigint ELSE r.n + $3::bigint END) <= $5::bigint
RETURNING n`

// Charge charges the window, the rate bucket and the run in one transaction,
// each checking its ceiling as it increments, or charges nothing.
func (s *Store) Charge(ctx context.Context, c Charge) (Outcome, error) {
	if c.Grant == "" || c.Rows < 0 || c.Window <= 0 {
		return Outcome{}, errors.New("revealstate: a charge names a grant, a window and a row count")
	}
	// What no counter could allow is refused without a round trip, and so
	// that a refused first charge never inserts a row over its ceiling.
	if c.Rows > c.Max {
		return Outcome{Refused: RefusedVolume}, nil
	}
	if c.Rate > 0 && float64(c.Rows) > c.Burst {
		return Outcome{Refused: RefusedRate}, nil
	}
	if c.Run != "" && c.Rows > c.BulkAbove {
		return Outcome{Refused: RefusedBulk}, nil
	}
	s.sweep(ctx, c.Now)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("revealstate: %w", err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // a no-op after Commit

	var n int64
	err = tx.QueryRow(ctx, windowSQL, c.Grant, c.Now, c.Rows, c.Window.Microseconds(), c.Max).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return Outcome{Refused: RefusedVolume}, nil
	}
	if err != nil {
		return Outcome{}, fmt.Errorf("revealstate: window: %w", err)
	}

	if c.Rate > 0 {
		var tokens float64
		err = tx.QueryRow(ctx, rateSQL, c.Grant, c.Now, c.Burst, float64(c.Rows), c.Rate).Scan(&tokens)
		if errors.Is(err, pgx.ErrNoRows) {
			var have float64
			if err := tx.QueryRow(ctx, rateNowSQL, c.Grant, c.Now, c.Burst, c.Rate).Scan(&have); err != nil {
				return Outcome{}, fmt.Errorf("revealstate: rate: %w", err)
			}
			wait := time.Duration(math.Max(0, (float64(c.Rows)-have)/c.Rate) * float64(time.Second))
			return Outcome{Refused: RefusedRate, RetryAfter: wait}, nil
		}
		if err != nil {
			return Outcome{}, fmt.Errorf("revealstate: rate: %w", err)
		}
	}

	if c.Run != "" {
		err = tx.QueryRow(ctx, runSQL, c.Run, c.Now, c.Rows, c.RunExpires, c.BulkAbove).Scan(&n)
		if errors.Is(err, pgx.ErrNoRows) {
			return Outcome{Refused: RefusedBulk}, nil
		}
		if err != nil {
			return Outcome{}, fmt.Errorf("revealstate: run: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return Outcome{}, fmt.Errorf("revealstate: commit: %w", err)
	}
	return Outcome{}, nil
}

// sweep deletes run counts whose tokens have expired, at most once a minute
// per process. A failure is left for the next sweep: an expired row is
// already ignored by runSQL.
func (s *Store) sweep(ctx context.Context, now time.Time) {
	s.mu.Lock()
	due := now.Sub(s.lastSweep) >= time.Minute
	if due {
		s.lastSweep = now
	}
	s.mu.Unlock()
	if due {
		_, _ = s.pool.Exec(ctx, "DELETE FROM reveal_run_count WHERE expires < $1", now)
	}
}
