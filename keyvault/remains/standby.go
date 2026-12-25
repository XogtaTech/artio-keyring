package remains

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// answer is the standby's part. What is asked comes with the primary's log, in clean_ask; what
// is found goes to the primary over a login that may call clean_answered and nothing else.
//
// It takes the run that is at work, or else the next one. One that was cut looks as if it were
// at work until the next one begins, so that is looked for all the while.
func (s *side) answer(ctx context.Context) error {
	var ended int64
	if err := s.db.QueryRow(ctx, `SELECT coalesce(max(id) FILTER (WHERE ended_at IS NOT NULL), 0) FROM clean_run`).Scan(&ended); err != nil {
		return fmt.Errorf("remains: the runs that there were: %w", err)
	}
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
	var primary *pgx.Conn
	defer func() {
		if primary != nil {
			_ = primary.Close(context.WithoutCancel(ctx))
		}
	}()
	var id, lastNote int64
	for {
		// The next question of the newest run that nobody has answered, once this side has
		// replayed the log up to its place.
		var now, note int64
		var over bool
		var step *int
		var what, place *string
		err := s.db.QueryRow(ctx, `
			SELECT r.id, r.last_note, r.ended_at IS NOT NULL, a.step, a.what, a.after::text
			  FROM clean_run r LEFT JOIN LATERAL (
			       SELECT * FROM clean_ask a WHERE a.run = r.id AND a.after <= pg_last_wal_replay_lsn()
			          AND NOT EXISTS (SELECT 1 FROM clean_answer w WHERE w.run = a.run AND w.step = a.step) ORDER BY a.step LIMIT 1) a ON true
			 WHERE r.id > $1 ORDER BY r.id DESC LIMIT 1`, ended).Scan(&now, &note, &over, &step, &what, &place)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("remains: waiting for the run's next step: %w", err)
		}
		if err == nil && now != id {
			s.log.Info("a run", "run", now)
			id, lastNote = now, note
		}
		switch {
		case err == nil && (over || what != nil && *what == "end"):
			s.log.Info("run ended", "run", id)
			return nil
		case err == nil && what != nil:
			if primary == nil {
				dsn, err := s.Primary()
				if err != nil {
					return err
				}
				if primary, err = pgx.Connect(ctx, dsn); err != nil {
					return fmt.Errorf("remains: the primary's database, to answer: %w", err)
				}
			}
			if err := s.tell(ctx, primary, id, *step, *what, *place, lastNote); err != nil {
				return err
			}
			deadline = time.Now().Add(s.Idle)
			continue
		}
		if err := s.stillStandby(ctx); err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("remains: no run is at work on the primary's host")
		}
		if err := pause(ctx, 200*time.Millisecond); err != nil {
			return err
		}
	}
}

// tell does what a step asks and answers it.
func (s *side) tell(ctx context.Context, primary *pgx.Conn, run int64, step int, what, place string, lastNote int64) error {
	say, err := s.step(ctx, what, lastNote)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(say)
	if err != nil {
		return err
	}
	// Its own timeline, and not what the run says of itself: after a failover it is another.
	var own string
	if err := s.db.QueryRow(ctx, `SELECT upper(lpad(to_hex(received_tli), 8, '0')) FROM pg_stat_wal_receiver`).Scan(&own); err != nil {
		return fmt.Errorf("remains: this side follows no primary: %w", err)
	}
	// Of the place that was asked for, which this side had replayed before it looked.
	if _, err := primary.Exec(ctx, `SELECT clean_answered($1, $2, $3, $4, $5::text::pg_lsn, $6)`, run, step, s.system, own, place, raw); err != nil {
		return fmt.Errorf("remains: answering step %d: %w", step, err)
	}
	// Until the answer has come back with the log, the question looks open.
	return until(ctx, func() (there bool, err error) {
		err = s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM clean_answer WHERE run = $1 AND step = $2)`, run, step).Scan(&there)
		return there, err
	}, "the answer went to the primary and does not come back with its log")
}

func (s *side) step(ctx context.Context, what string, lastNote int64) (any, error) {
	switch what {
	case "search":
		var marks []int64
		if err := s.db.QueryRow(ctx, `SELECT coalesce(array_agg(m), '{}') FROM erased_note, unnest(marks) m WHERE id <= $1`, lastNote).Scan(&marks); err != nil {
			return nil, err
		}
		return s.search(ctx, marks)
	case "settings":
		if err := s.conf.set(ctx); err != nil {
			return nil, err
		}
		// One that was at work when the setting came could still use an old file again.
		if _, err := s.db.Exec(ctx, `CHECKPOINT`); err != nil {
			return nil, err
		}
		return logState(s.DataDir)
	case "log":
		if _, err := s.db.Exec(ctx, `CHECKPOINT`); err != nil {
			return nil, err
		}
		return logState(s.DataDir)
	}
	return nil, fmt.Errorf("remains: the primary's host asks for %q, which this release does not know", what)
}

func (s *side) stillStandby(ctx context.Context) error {
	var standby bool
	if err := s.db.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&standby); err != nil {
		return err
	}
	if !standby {
		return errors.New("remains: this host's database is the primary now; the run is void")
	}
	return nil
}
