package remains

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// notAtWork is the code with which clean_answered refuses the answer to a run that is over, or
// that was on another timeline.
const notAtWork = "KR001"

// answer is a standby's part. What is asked comes with the primary's log, in clean_ask; what
// is found goes to the primary over a login that may call clean_answered and nothing else. It
// is connected there from its beginning to its end, so that a run knows it is at work.
//
// It takes the run that is at work, or else the next one. One that was cut looks as if it were
// at work until the next one begins, so that is looked for all the while.
func (s *side) answer(ctx context.Context) error {
	var ended int64
	var slot *string
	if err := s.db.QueryRow(ctx, `SELECT coalesce(max(id) FILTER (WHERE ended_at IS NOT NULL), 0) FROM clean_run`).Scan(&ended); err != nil {
		return fmt.Errorf("remains: the runs that there were: %w", err)
	}
	if err := s.super.QueryRow(ctx, `SELECT (SELECT nullif(slot_name, '') FROM pg_stat_wal_receiver)`).Scan(&slot); err != nil {
		return fmt.Errorf("remains: the primary that this side follows: %w", err)
	}
	if slot == nil {
		return errors.New("remains: this host's database follows no primary, or does so without a replication slot")
	}
	primary, err := s.primary(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = primary.Close(context.WithoutCancel(ctx)) }()
	defer func() {
		if s.conf.left() {
			end, done := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
			defer done()
			if err := s.conf.unset(end); err != nil {
				s.log.Error("the settings for the log stay", "error", err)
			}
		}
	}()
	s.log.Info("waiting for a run", "after", ended)
	deadline := time.Now().Add(s.Idle)
	var id int64
	for i := 0; ; i++ {
		// The next question of the newest run that this side has not answered, once it has
		// replayed the log up to its place.
		var now int64
		var over bool
		var step *int
		var what, place *string
		var arg []byte
		err := s.db.QueryRow(ctx, `
			SELECT r.id, r.ended_at IS NOT NULL, a.step, a.what, a.arg, a.after::text
			  FROM clean_run r LEFT JOIN LATERAL (
			       SELECT * FROM clean_ask a WHERE a.run = r.id AND a.after <= pg_last_wal_replay_lsn()
			          AND NOT EXISTS (SELECT 1 FROM clean_answer w WHERE w.run = a.run AND w.step = a.step) ORDER BY a.step LIMIT 1) a ON true
			 WHERE r.id > $1 ORDER BY r.id DESC LIMIT 1`, ended).Scan(&now, &over, &step, &what, &arg, &place)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("remains: waiting for the run's next step: %w", err)
		}
		if err == nil && now != id {
			s.log.Info("a run", "run", now)
			id = now
		}
		switch {
		case err == nil && over:
			s.log.Info("run ended", "run", id)
			return nil
		case err == nil && what != nil:
			err := s.tell(ctx, primary, id, *step, *what, arg, *place)
			if err == nil {
				deadline = time.Now().Add(s.Idle)
				continue
			}
			// It was a question of a run that was cut, by a failover for one, and is over. The next
			// one has begun, or will.
			var refused *pgconn.PgError
			if !errors.As(err, &refused) || refused.Code != notAtWork {
				return err
			}
			s.log.Info("that run is not at work any more", "run", id)
			ended = id
		}
		if err := s.stillStandby(ctx); err != nil {
			return err
		}
		if id == 0 {
			if late, err := s.late(ctx); err != nil || late {
				return err
			}
		}
		if time.Now().After(deadline) {
			return errors.New("remains: no run is at work on the primary's host")
		}
		if i%100 == 99 {
			if err := s.abandoned(ctx, primary); err != nil {
				return err
			}
		}
		if err := pause(ctx, pollEvery); err != nil {
			return err
		}
	}
}

// abandoned takes the settings for the log back when the other host's program is gone: it was
// killed, or could not write that its run is over. The next run sets them again.
func (s *side) abandoned(ctx context.Context, primary *pgx.Conn) error {
	var there bool
	if err := primary.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks l, (SELECT hashtextextended('artio-keyringd -migrate ' || $1, 0)) k(k)
		WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1 AND l.classid::bigint = (k >> 32) & 4294967295 AND l.objid::bigint = k & 4294967295 AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()))`, s.schema).Scan(&there); err != nil {
		return fmt.Errorf("remains: the primary's database: %w", err)
	}
	if there || !s.conf.left() {
		return nil
	}
	s.log.Warn("nobody is at work on the primary's host any more; the settings for the log are taken back")
	return s.conf.unset(ctx)
}

// late is that the run was over before this side came, and that nothing waits for another: where
// nothing was erased, a run needs no standby and ends at once. If it is the next one that is
// about to begin, that has nothing to do either.
func (s *side) late(ctx context.Context) (over bool, err error) {
	if err := s.db.QueryRow(ctx, `
		SELECT coalesce((SELECT outcome = 'clean' AND ended_at > now() - interval '10 minutes' FROM clean_run ORDER BY id DESC LIMIT 1), false)
		   AND NOT EXISTS (SELECT 1 FROM erased_note) AND NOT EXISTS (SELECT 1 FROM erasure_event WHERE live_store_gone_at IS NULL)`).Scan(&over); err != nil {
		return false, fmt.Errorf("remains: looking whether the run is over: %w", err)
	}
	if over {
		s.log.Info("the run was over before this side came, and nothing was erased since")
	}
	return over, nil
}

func (s *side) primary(ctx context.Context) (*pgx.Conn, error) {
	dsn, err := s.Primary()
	if err != nil {
		return nil, err
	}
	c, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("remains: the primary's DSN cannot be read") // which it would quote
	}
	c.RuntimeParams["application_name"] = answering
	// An answer waits for no standby: that is this side, and in a failover it is the primary by
	// now. It comes back with the log, or the run is over.
	c.RuntimeParams["synchronous_commit"] = "local"
	waitsForLocks(c)
	conn, err := pgx.ConnectConfig(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("remains: the primary's database, to answer: %w", err)
	}
	if err := only(ctx, conn, s.schema); err != nil {
		_ = conn.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	return conn, nil
}

// tell does what a step asks and answers it.
func (s *side) tell(ctx context.Context, primary *pgx.Conn, run int64, step int, what string, arg []byte, place string) error {
	say, err := s.step(ctx, run, what, arg)
	err = s.locked(ctx, err)
	var p *Pending
	if errors.As(err, &p) {
		say = Findings{Why: p.Why}
	} else if err != nil {
		return err
	}
	raw, err := json.Marshal(say)
	if err != nil {
		return err
	}
	// Its own timeline, and not what the run says of itself: after a failover it is another.
	var own string
	if err := s.super.QueryRow(ctx, `SELECT upper(lpad(to_hex(received_tli), 8, '0')) FROM pg_stat_wal_receiver`).Scan(&own); err != nil {
		return fmt.Errorf("remains: this side follows no primary: %w", err)
	}
	// Of the place that was asked for, which this side had replayed before it looked.
	short, done := context.WithTimeout(ctx, time.Minute) // a primary that went without a word
	defer done()
	if _, err := primary.Exec(short, `SELECT clean_answered($1, $2, $3, $4, $5::text::pg_lsn, $6)`, run, step, s.system, own, place, raw); err != nil {
		return fmt.Errorf("remains: answering step %d: %w", step, err)
	}
	// Until the answer has come back with the log, the question looks open.
	return until(ctx, func() (there bool, err error) {
		err = s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM clean_answer WHERE run = $1 AND step = $2)
			OR EXISTS (SELECT 1 FROM clean_run WHERE id >= $1 AND ended_at IS NOT NULL)`, run, step).Scan(&there)
		return there, err
	}, "the answer went to the primary and does not come back with its log")
}

func (s *side) step(ctx context.Context, run int64, what string, arg []byte) (out Findings, err error) {
	switch what {
	case "hello":
		err = s.super.QueryRow(ctx, `SELECT coalesce(array_agg(n), '{}') FROM (SELECT DISTINCT application_name FROM pg_stat_replication) x(n)`).Scan(&out.Feeds)
		if err == nil {
			out.Looks = true
			out.Server, err = OwnName(filepath.Join(s.DataDir, serverName))
		}
	case "search":
		out, err = s.search(ctx)
	case "pages":
		var a passArg
		if err := json.Unmarshal(arg, &a); err != nil {
			return out, err
		}
		if _, err := s.super.Exec(ctx, `CHECKPOINT`); err != nil {
			return out, err
		}
		for _, t := range tables {
			if t.name == a.Table {
				f, err := s.newFiller(ctx, t)
				if err != nil {
					return out, err
				}
				a.Before = 0 // the rows are the primary's, which looks at them itself
				out.Dirty, _, err = s.dirtyPages(ctx, f, a)
				return out, err
			}
		}
		err = fmt.Errorf("remains: the primary's host asks about a table %q", a.Table)
	case "look":
		var a lookArg
		if err := json.Unmarshal(arg, &a); err != nil {
			return out, err
		}
		if _, err := s.super.Exec(ctx, `CHECKPOINT`); err != nil {
			return out, err
		}
		out.Look, err = s.look(ctx, a)
	case "files":
		var files []string
		if err := json.Unmarshal(arg, &files); err != nil {
			return out, err
		}
		out.Files, err = s.stillFiles(ctx, files)
	case "index":
		if out.Indexes, err = s.indexFiles(ctx, run); err == nil {
			out.Noted, err = s.notes(ctx, out.Clean)
		}
	case "settings":
		if err := s.conf.set(ctx); err != nil {
			return out, err
		}
		// One that was at work when the setting came could still use an old file again.
		if _, err := s.super.Exec(ctx, `CHECKPOINT`); err != nil {
			return out, err
		}
		out.Log, err = s.logState(ctx, false)
	case "log":
		if _, err := s.super.Exec(ctx, `CHECKPOINT`); err != nil {
			return out, err
		}
		out.Log, err = s.logState(ctx, true)
	default:
		err = fmt.Errorf("remains: the primary's host asks for %q, which this release does not know", what)
	}
	return out, err
}

func (s *side) stillStandby(ctx context.Context) error {
	var standby bool
	if err := s.super.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&standby); err != nil {
		return err
	}
	if !standby {
		return errors.New("remains: this host's database is the primary now; the run is void")
	}
	return nil
}
