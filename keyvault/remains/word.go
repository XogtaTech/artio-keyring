package remains

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"strings"
)

// What no program can find out, an operator says: that a disk was destroyed, or that a slot
// feeds an archive. The evidence relies on that, so it is written down with who said it and
// when, and is in each run and each erasure that relied on it (clean_word).

// Word is what an operator says.
type Word struct {
	What    string // "forgotten", "elsewhere", or "withdrawn" of the latter
	Name    string // server:<name> or index:<name>; of a slot, its own
	By      string
	Confirm string // the slot's name once more, where a standby may be behind it
}

// Words is SQL for what an operator said that matters for the key of a person with these
// identities: about a place that was forgotten when that key was there or later, or a slot that
// fed something else since.
func Words(identities string) string {
	return `(SELECT jsonb_agg(` + wordJSON + ` ORDER BY w.id) FROM clean_word w
	          WHERE coalesce(CASE w.what WHEN 'forgotten' THEN w.said_at ELSE coalesce(w.withdrawn_at, 'infinity') END
	                >= (SELECT min(created_at) FROM subject WHERE subject_id = ANY (` + identities + `)), true))`
}

const wordJSON = `jsonb_build_object('id', w.id, 'said', w.what, 'of', w.name, 'about', w.about, 'confirmed', w.confirmed, 'by', w.said_by, 'as', w.os_user, 'at', w.said_at, 'withdrawn_at', w.withdrawn_at, 'withdrawn_by', w.withdrawn_by)`

// Say writes it down, on the primary's host.
func Say(ctx context.Context, local string, w Word) error {
	if strings.TrimSpace(w.By) == "" {
		return errors.New("remains: -by is needed: who says so, for the evidence")
	}
	as := "unknown"
	if u, err := user.Current(); err == nil {
		as = u.Username
	}
	return withDB(ctx, local, func(s *side) error {
		switch w.What {
		case "forgotten":
			kind, name, _ := strings.Cut(w.Name, ":")
			tag, err := s.db.Exec(ctx, `
				WITH gone AS (DELETE FROM clean_place WHERE kind = $1 AND name = $2 RETURNING kind, name, about, system_id)
				INSERT INTO clean_word (what, name, about, system_id, said_by, os_user) SELECT 'forgotten', kind || ':' || name, about, system_id, $3, $4 FROM gone`,
				kind, name, w.By, as)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return fmt.Errorf("remains: no %s of the name %s has been seen", kind, name)
			}
			return nil
		case "withdrawn":
			tag, err := s.db.Exec(ctx, `UPDATE clean_word SET withdrawn_at = now(), withdrawn_by = $2 WHERE what = 'elsewhere' AND name = $1 AND withdrawn_at IS NULL AND system_id = $3`, w.Name, w.By, s.system)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return fmt.Errorf("remains: nobody has said of a slot %s that it feeds something else", w.Name)
			}
			return nil
		}
		var there, archive bool
		if err := s.db.QueryRow(ctx, `
			SELECT count(*) > 0, coalesce(bool_and(p.pid IS NOT NULL AND p.replay_lsn IS NULL), false)
			  FROM pg_replication_slots s LEFT JOIN pg_stat_replication p ON p.pid = s.active_pid WHERE slot_name = $1 AND slot_type = 'physical'`, w.Name).Scan(&there, &archive); err != nil {
			return err
		}
		if !there {
			return fmt.Errorf("remains: there is no physical replication slot %s", w.Name)
		}
		// Who only receives the log says nothing of replaying it.
		if !archive && w.Confirm != w.Name {
			return fmt.Errorf("remains: a standby is behind the slot %s, or was, as far as can be seen: with this its disk keeps what is erased, and the evidence does not speak of it. If that is meant, say it again with -confirm %s", w.Name, w.Name)
		}
		tag, err := s.db.Exec(ctx, `
			INSERT INTO clean_word (what, name, confirmed, system_id, said_by, os_user) SELECT 'elsewhere', $1, $2, $3, $4, $5
			 WHERE NOT EXISTS (SELECT 1 FROM clean_word WHERE what = 'elsewhere' AND name = $1 AND system_id = $3 AND withdrawn_at IS NULL)`,
			w.Name, !archive, s.system, w.By, as)
		if err == nil && tag.RowsAffected() == 0 {
			return fmt.Errorf("remains: that has been said of the slot %s already", w.Name)
		}
		return err
	})
}
