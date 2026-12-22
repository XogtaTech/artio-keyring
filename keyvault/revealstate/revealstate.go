// Package revealstate keeps reveal grant counters in Postgres: what a grant
// has revealed in its window (in all, in the clear, sealed in exports, and
// what failed), its rate bucket, and what each run has revealed toward
// bulk_above.
//
// In memory they were per process: a restart reset every ceiling and each
// replica granted the full ceiling again. Here they are rows. A grant's
// window is kept as WindowSlots slots and slides: a charge counts the current
// slot and the WindowSlots before it, so there is no boundary at which a
// fresh window lets a grant take its ceiling twice. A charge takes a
// transaction-scoped advisory lock on its grant, sums the window, checks
// every ceiling and charges them, so two replicas racing for the last of a
// ceiling serialise and one of them is refused; the rate bucket and the run
// count are incremented in the same transaction, each checking its ceiling in
// the statement that makes it, so a request refused by one ceiling charges
// none. A refund takes the same lock and gives back what a charged request
// did not reveal.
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
-- run_key is a SHA-256 of the identity's issuer and run. A grant's window is
-- kept in slots of slot_len microseconds and slides.
DROP TABLE IF EXISTS reveal_grant_window;
CREATE TABLE IF NOT EXISTS reveal_grant_slot (
    grant_id text   NOT NULL,
    slot_len bigint NOT NULL CHECK (slot_len > 0),
    slot     bigint NOT NULL,
    used     bigint NOT NULL DEFAULT 0 CHECK (used >= 0),
    clear    bigint NOT NULL DEFAULT 0 CHECK (clear >= 0),
    exported bigint NOT NULL DEFAULT 0 CHECK (exported >= 0),
    failed   bigint NOT NULL DEFAULT 0 CHECK (failed >= 0),
    PRIMARY KEY (grant_id, slot_len, slot)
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

// WindowSlots is how many slots a grant's window is kept in; it must equal
// the reveal package's.
const WindowSlots = 64

// Charge is one request's charge against a grant. Its fields are those of
// the reveal package's Charge, so one converts to the other.
type Charge struct {
	Grant          string
	Rows           int64
	Max            int64
	Window         time.Duration
	Export         bool
	ClearMax       int64
	ExportApproved bool
	ExportMax      int64
	MaxFailed      int64
	Rate           float64
	Burst          float64
	Run            string
	RunExpires     time.Time
	BulkAbove      int64
	Now            time.Time
}

// Outcome mirrors the reveal package's Outcome.
type Outcome struct {
	Refused    string
	RetryAfter time.Duration
	Slot       int64
}

// Refund mirrors the reveal package's Refund.
type Refund struct {
	Grant  string
	Window time.Duration
	Slot   int64
	Rows   int64
	Export bool
	Run    string
	Failed int64
	Now    time.Time
}

// The ceilings a Charge can be refused by, as the reveal package names them.
const (
	RefusedVolume   = "volume"
	RefusedRate     = "rate"
	RefusedBulk     = "bulk"
	RefusedApproval = "approval"
	RefusedFailures = "failures"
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
	for _, t := range []string{"reveal_grant_slot", "reveal_grant_rate", "reveal_run_count"} {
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

func slotLength(window time.Duration) int64 { return max(1, window.Microseconds()/WindowSlots) }

// lockKey namespaces the grant advisory locks (two-key form: this, then
// hashtext of the grant id).
const lockKey = 0x52564c47 // "RVLG"

const lockSQL = `SELECT pg_advisory_xact_lock($1::int4, hashtext($2::text))`

// The window: the current slot and the WindowSlots before it. $2 slot_len,
// $3 the current slot.
const windowSumSQL = `
SELECT COALESCE(sum(used), 0)::bigint, COALESCE(sum(clear), 0)::bigint,
       COALESCE(sum(exported), 0)::bigint, COALESCE(sum(failed), 0)::bigint
FROM reveal_grant_slot
WHERE grant_id = $1 AND slot_len = $2 AND slot BETWEEN $3::bigint - 64 AND $3::bigint`

// Slots that have aged out, and any kept for another window length.
const pruneSQL = `
DELETE FROM reveal_grant_slot
WHERE grant_id = $1 AND (slot_len <> $2 OR slot < $3::bigint - 64)`

const slotAddSQL = `
INSERT INTO reveal_grant_slot AS s (grant_id, slot_len, slot, used, clear, exported, failed)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (grant_id, slot_len, slot) DO UPDATE SET
    used = s.used + EXCLUDED.used, clear = s.clear + EXCLUDED.clear,
    exported = s.exported + EXCLUDED.exported, failed = s.failed + EXCLUDED.failed`

const slotRefundSQL = `
UPDATE reveal_grant_slot SET
    used = GREATEST(0, used - $4::bigint),
    clear = CASE WHEN $5 THEN clear ELSE GREATEST(0, clear - $4::bigint) END,
    exported = CASE WHEN $5 THEN GREATEST(0, exported - $4::bigint) ELSE exported END
WHERE grant_id = $1 AND slot_len = $2 AND slot = $3`

const runRefundSQL = `UPDATE reveal_run_count SET n = GREATEST(0, n - $2::bigint) WHERE run_key = $1`

// Used is what the grant's current window has charged.
func (s *Store) Used(ctx context.Context, grant string, window time.Duration, now time.Time) (int64, error) {
	if window <= 0 {
		return 0, errors.New("revealstate: no window")
	}
	sl := slotLength(window)
	var used, clear, exported, failed int64
	err := s.pool.QueryRow(ctx, windowSumSQL, grant, sl, now.UnixMicro()/sl).Scan(&used, &clear, &exported, &failed)
	if err != nil {
		return 0, fmt.Errorf("revealstate: %w", err)
	}
	return used, nil
}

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

// valid is the reveal package's ValidCharge: a ceiling of zero is never "no
// ceiling".
func valid(c Charge) error {
	switch {
	case c.Grant == "" || c.Rows < 0 || c.Window <= 0 || c.Max <= 0 || c.Now.IsZero():
		return errors.New("revealstate: a charge names a grant, a window, a ceiling, a time and a row count")
	case c.MaxFailed <= 0:
		return errors.New("revealstate: a charge names its grant's failure ceiling")
	case !c.Export && c.ClearMax <= 0:
		return errors.New("revealstate: a reveal names its grant's bulk_above")
	case c.Export && !c.ExportApproved && c.ExportMax <= 0:
		return errors.New("revealstate: an unapproved export names its grant's bulk_above")
	}
	return nil
}

// windowRefusal is the reveal package's: a grant locked by failures says so
// first.
func windowRefusal(c Charge, used, clear, exported, failed int64) string {
	switch {
	case failed >= c.MaxFailed:
		return RefusedFailures
	case used+c.Rows > c.Max:
		return RefusedVolume
	case !c.Export && clear+c.Rows > c.ClearMax:
		return RefusedBulk
	case c.Export && !c.ExportApproved && exported+c.Rows > c.ExportMax:
		return RefusedApproval
	}
	return ""
}

// Charge checks the grant's window, its rate bucket and the run, and charges
// them in one transaction, or charges nothing.
func (s *Store) Charge(ctx context.Context, c Charge) (Outcome, error) {
	if err := valid(c); err != nil {
		return Outcome{}, err
	}
	// What no counter could allow is refused without a round trip.
	if refused := windowRefusal(c, 0, 0, 0, 0); refused != "" {
		return Outcome{Refused: refused}, nil
	}
	if c.Rate > 0 && float64(c.Rows) > c.Burst {
		return Outcome{Refused: RefusedRate}, nil
	}
	if c.Run != "" && c.Rows > c.BulkAbove {
		return Outcome{Refused: RefusedBulk}, nil
	}
	s.sweep(ctx, c.Now)

	sl := slotLength(c.Window)
	k := c.Now.UnixMicro() / sl
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("revealstate: %w", err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // a no-op after Commit

	if _, err := tx.Exec(ctx, lockSQL, lockKey, c.Grant); err != nil {
		return Outcome{}, fmt.Errorf("revealstate: lock: %w", err)
	}
	if _, err := tx.Exec(ctx, pruneSQL, c.Grant, sl, k); err != nil {
		return Outcome{}, fmt.Errorf("revealstate: window: %w", err)
	}
	var used, clear, exported, failed int64
	if err := tx.QueryRow(ctx, windowSumSQL, c.Grant, sl, k).Scan(&used, &clear, &exported, &failed); err != nil {
		return Outcome{}, fmt.Errorf("revealstate: window: %w", err)
	}
	if refused := windowRefusal(c, used, clear, exported, failed); refused != "" {
		return Outcome{Refused: refused}, nil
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
		var n int64
		err = tx.QueryRow(ctx, runSQL, c.Run, c.Now, c.Rows, c.RunExpires, c.BulkAbove).Scan(&n)
		if errors.Is(err, pgx.ErrNoRows) {
			return Outcome{Refused: RefusedBulk}, nil
		}
		if err != nil {
			return Outcome{}, fmt.Errorf("revealstate: run: %w", err)
		}
	}

	clearRows, exportRows := c.Rows, int64(0)
	if c.Export {
		clearRows, exportRows = 0, c.Rows
	}
	if _, err := tx.Exec(ctx, slotAddSQL, c.Grant, sl, k, c.Rows, clearRows, exportRows, 0); err != nil {
		return Outcome{}, fmt.Errorf("revealstate: window: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Outcome{}, fmt.Errorf("revealstate: commit: %w", err)
	}
	return Outcome{Slot: k}, nil
}

// refundTimeout bounds a refund, which runs on its own context: the request
// that was charged may already be cancelled.
const refundTimeout = 10 * time.Second

// Refund gives back Rows of a charge made in r.Slot (the window, the clear
// or export count and the run) and counts Failed of them toward the grant's
// failure ceiling, in the current slot. The rate bucket is not refunded. A
// charge whose slot has aged out of the window has nothing left to give back.
func (s *Store) Refund(ctx context.Context, r Refund) error {
	if r.Grant == "" || r.Window <= 0 || r.Rows < 0 || r.Failed < 0 || r.Failed > r.Rows || r.Now.IsZero() {
		return errors.New("revealstate: a refund names a grant, a window, a time and its counts")
	}
	// A refund gives back what a charged request did not reveal, often
	// because the request was cancelled: it runs on its own context, bounded
	// by refundTimeout, so a caller gone mid-reveal does not cancel it and
	// leave the grant charged.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refundTimeout)
	defer cancel()
	sl := slotLength(r.Window)
	k := r.Now.UnixMicro() / sl
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("revealstate: %w", err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // a no-op after Commit

	if _, err := tx.Exec(ctx, lockSQL, lockKey, r.Grant); err != nil {
		return fmt.Errorf("revealstate: lock: %w", err)
	}
	if _, err := tx.Exec(ctx, slotRefundSQL, r.Grant, sl, r.Slot, r.Rows, r.Export); err != nil {
		return fmt.Errorf("revealstate: refund: %w", err)
	}
	if r.Failed > 0 {
		if _, err := tx.Exec(ctx, slotAddSQL, r.Grant, sl, k, 0, 0, 0, r.Failed); err != nil {
			return fmt.Errorf("revealstate: refund: %w", err)
		}
	}
	if r.Run != "" {
		if _, err := tx.Exec(ctx, runRefundSQL, r.Run, r.Rows); err != nil {
			return fmt.Errorf("revealstate: refund: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("revealstate: commit: %w", err)
	}
	return nil
}

// sweep deletes run counts whose tokens have expired, at most once a minute
// per process. A failure is left for the next sweep: an expired row is
// already ignored by runSQL. Aged-out slots are pruned per grant by Charge.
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
