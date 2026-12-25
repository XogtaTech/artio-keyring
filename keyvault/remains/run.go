package remains

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Options are of one side's part in a run. It is on the database's host, as the account that
// Postgres runs as: that one may read the files, and is the database's superuser over the
// local socket.
type Options struct {
	DataDir string // of this side's server
	Local   string // this side's database, over the socket
	// Primary is the DSN of the primary's database, to answer. Only the standby's side asks.
	Primary  func() (string, error)
	Settings string // the file that this side's server includes if it is there
	Workers  int
	// How long a run waits for a transaction that still sees what was erased, spends on log
	// files, and spends on what was dropped before there were notes. The next run goes on.
	Readers, Log, Whole time.Duration
	// Idle is how long the standby's side waits for a run to begin.
	Idle time.Duration
}

// Pending is why an erasure is not proved to be gone from the live store. It is no fault of
// the run: the next one tries again.
type Pending struct{ Why string }

func (p *Pending) Error() string { return "remains: pending: " + p.Why }

func pending(format string, a ...any) error { return &Pending{fmt.Sprintf(format, a...)} }

// Run does this host's part: it leads on the primary's, and answers on the standby's.
func Run(ctx context.Context, log *slog.Logger, o Options) error {
	db, err := pgx.Connect(ctx, o.Local)
	if err != nil {
		return fmt.Errorf("remains: this host's database: %w", err)
	}
	defer func() { _ = db.Close(context.WithoutCancel(ctx)) }()
	s := &side{Options: o, db: db, log: log, conf: settings{o.Settings, db}}
	if s.conf.left() {
		log.Warn("a run that was cut left the settings for the log; taken back", "file", o.Settings)
		if err := s.conf.unset(ctx); err != nil {
			return err
		}
	}
	var standby bool
	if err := db.QueryRow(ctx, `SELECT pg_is_in_recovery(), (SELECT system_identifier::text FROM pg_control_system()),
		(SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&standby, &s.system, &s.database); err != nil {
		return fmt.Errorf("remains: this host's database: %w", err)
	}
	if standby {
		return s.answer(ctx)
	}
	return s.lead(ctx)
}

// side is one of the two hosts at work.
type side struct {
	Options
	db       *pgx.Conn
	log      *slog.Logger
	conf     settings
	system   string
	database uint32
}

// search looks in all of this side's files, and again at the pages that changed meanwhile, each
// time after a checkpoint, until none did or it has been four times. Those that are left are
// written all the time, and were looked at each time.
func (s *side) search(ctx context.Context, marks []int64) ([]Found, error) {
	set := newMarkSet(marks)
	all := map[Found]bool{}
	var again []place
	for round := 0; round < 4 && (round == 0 || len(again) > 0); round++ {
		// The place first and then the checkpoint, so that all up to it is in the files. A
		// standby makes one only when it has replayed one of the primary's since its last:
		// the primary made one just before it asked.
		var since int64
		if err := s.db.QueryRow(ctx, `SELECT ((CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_insert_lsn() END) - '0/0')::bigint`).Scan(&since); err != nil {
			return nil, err
		}
		if _, err := s.db.Exec(ctx, `CHECKPOINT`); err != nil {
			return nil, err
		}
		var found []Found
		var err error
		if round == 0 {
			var files []string
			if files, err = databaseFiles(s.DataDir, s.database); err != nil {
				return nil, err
			}
			found, again, err = search(ctx, s.DataDir, files, set, s.Workers, uint64(since)) // #nosec G115 -- a place in the log is not negative
		} else {
			found, again, err = searchPlaces(ctx, s.DataDir, again, pageSize, set, s.Workers, uint64(since)) // #nosec G115 -- as above
		}
		if err != nil {
			return nil, err
		}
		s.log.Info("searched", "round", round+1, "found", len(found), "changed_meanwhile", len(again))
		for _, f := range found {
			all[f] = true
		}
	}
	out := make([]Found, 0, len(all))
	for f := range all {
		out = append(out, f)
	}
	return out, nil
}

// lead is the primary's part, and the order of the whole.
func (s *side) lead(ctx context.Context) (err error) {
	hold, err := pgx.Connect(ctx, s.Local) // has the locks, and nothing else to do
	if err != nil {
		return err
	}
	defer func() { _ = hold.Close(context.WithoutCancel(ctx)) }()
	// The same lock as -migrate's: neither begins beside the other, nor a second run.
	var alone bool
	if err := hold.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('artio-keyringd -migrate ' || current_schema(), 0))`).Scan(&alone); err != nil {
		return err
	}
	if !alone {
		return errors.New("remains: another run, or a -migrate, is at work on this database")
	}

	// What a run writes for itself waits for no standby, as that one may be away, which is then
	// what there is to say. The evidence does wait.
	if _, err := s.db.Exec(ctx, `SET synchronous_commit = local; UPDATE clean_run SET ended_at = now(), outcome = 'pending', why = 'cut' WHERE ended_at IS NULL`); err != nil {
		return err
	}
	r := &run{side: s}
	if err := s.db.QueryRow(ctx, `
		INSERT INTO clean_run (system_id, timeline, last_note)
		VALUES ($1, left(pg_walfile_name(pg_current_wal_lsn()), 8), (SELECT coalesce(max(id), 0) FROM erased_note))
		RETURNING id, timeline, last_note, started_at`, s.system).Scan(&r.id, &r.timeline, &r.lastNote, &r.began); err != nil {
		return fmt.Errorf("remains: beginning a run: %w", err)
	}
	s.log.Info("run begun", "run", r.id, "notes_up_to", r.lastNote)
	defer func() {
		// Whatever happened, neither side keeps the settings, and the run has an end.
		end, done := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer done()
		if s.conf.left() {
			err = errors.Join(err, s.conf.unset(end))
		}
		_, askErr := r.ask(end, "end")
		var p *Pending
		if errors.As(err, &p) {
			s.log.Warn("run ended", "run", r.id, "outcome", "pending", "why", p.Why)
			_, e := s.db.Exec(end, `UPDATE clean_run SET ended_at = now(), outcome = 'pending', why = $2 WHERE id = $1`, r.id, p.Why)
			askErr = errors.Join(askErr, e)
		} else if err != nil {
			_, e := s.db.Exec(end, `UPDATE clean_run SET ended_at = now(), outcome = 'pending', why = $2 WHERE id = $1 AND ended_at IS NULL`, r.id, err.Error())
			askErr = errors.Join(askErr, e)
		}
		err = errors.Join(err, askErr)
	}()
	if nothing, err := r.nothing(ctx); err != nil || nothing {
		return err
	}
	if err := r.standbyThere(ctx); err != nil {
		return err
	}
	if err := r.tables(ctx, hold); err != nil {
		return err
	}
	if err := r.logs(ctx); err != nil {
		return err
	}
	return r.evidence(ctx)
}

type run struct {
	*side
	id       int64
	timeline string
	lastNote int64
	began    time.Time
	step     int
}

// nothing is that no erasure, purge or replacement waits for a run.
func (r *run) nothing(ctx context.Context) (bool, error) {
	var none bool
	if err := r.db.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM erased_note WHERE id <= $1)
		AND NOT EXISTS (SELECT 1 FROM erasure_event WHERE live_store_gone_at IS NULL AND erased_at < $2)
		AND (SELECT count(*) FROM clean_whole WHERE done_at IS NOT NULL) = $3`, r.lastNote, r.began, len(tables)).Scan(&none); err != nil || !none {
		return false, err
	}
	r.log.Info("nothing was erased since the last run", "run", r.id)
	_, err := r.db.Exec(ctx, `UPDATE clean_run SET ended_at = now(), outcome = 'clean', why = 'nothing to do' WHERE id = $1`, r.id)
	return true, err
}

// standbyThere is that a standby is in sync, and its slot in use. The disk of one that is not
// has what was erased, and nothing that is done here changes that.
func (r *run) standbyThere(ctx context.Context) error {
	var there, slots bool
	if err := r.db.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM pg_stat_replication p JOIN pg_replication_slots s ON s.active_pid = p.pid WHERE p.sync_state IN ('sync', 'quorum') AND p.state = 'streaming'),
		NOT EXISTS (SELECT 1 FROM pg_replication_slots WHERE NOT active)`).Scan(&there, &slots); err != nil {
		return err
	}
	switch {
	case !there:
		return pending("no standby is in sync with its slot in use; its disk still has what was erased")
	case !slots:
		return pending("a replication slot is not in use, and keeps the log for a standby that is away")
	}
	return nil
}

// tables overwrites what is left in the tables, until neither side finds any of it.
func (r *run) tables(ctx context.Context, hold *pgx.Conn) error {
	if err := r.nobodySees(ctx); err != nil {
		return err
	}
	for _, t := range tables {
		// With the indexes: only so does VACUUM enter every page's room in its map.
		if _, err := r.db.Exec(ctx, `VACUUM (INDEX_CLEANUP ON) `+t.name); err != nil {
			return fmt.Errorf("remains: VACUUM of %s: %w", t.name, err)
		}
	}
	// While this is held, nothing takes a row to another page: no VACUUM, and no rewrite. It is
	// in nobody's way who reads or writes, and its transaction sees nothing that it would keep.
	if _, err := hold.Exec(ctx, `BEGIN; LOCK TABLE subject, retained_copy IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
		return fmt.Errorf("remains: keeping VACUUM away: %w", err)
	}
	defer func() { _, _ = hold.Exec(context.WithoutCancel(ctx), `ROLLBACK`) }()

	fillers := map[string]*filler{}
	for _, t := range tables {
		f, err := newFiller(ctx, r.db, r.DataDir, t)
		if err != nil {
			return err
		}
		fillers[f.file[len(strings.TrimSuffix(r.DataDir, "/"))+1:]] = f
	}
	if err := r.whole(ctx, fillers); err != nil {
		return err
	}

	var marks []int64
	if err := r.db.QueryRow(ctx, `SELECT coalesce(array_agg(m), '{}') FROM erased_note, unnest(marks) m WHERE id <= $1`, r.lastNote).Scan(&marks); err != nil {
		return err
	}
	for round := 1; ; round++ {
		found, err := r.both(ctx, marks)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			r.log.Info("nothing of an erased key is in the database's files, on either side", "run", r.id, "marks", len(marks), "rounds", round)
			return nil
		}
		blocks, elsewhere := map[*filler][]int64{}, []string{}
		for _, f := range found {
			first, block, err := f.block()
			if err != nil {
				return err
			}
			if t := fillers[first]; t != nil && f.Row == 0 {
				blocks[t] = append(blocks[t], block)
			} else {
				elsewhere = append(elsewhere, r.name(ctx, f))
			}
		}
		if len(elsewhere) > 0 {
			return pending("the bytes of an erased key are in %d places that are not free space of the vault's tables: %s", len(elsewhere), some(elsewhere))
		}
		if round == 4 {
			return pending("%d pages did not come clean: %s", len(found), some(found))
		}
		for t, b := range blocks {
			left, err := t.fill(ctx, unique(b))
			if err != nil {
				return err
			}
			r.log.Info("overwritten", "run", r.id, "table", t.name, "pages", len(b)-len(left), "left", len(left))
		}
	}
}

// name says what table or index a file is of, for whoever has to look.
func (r *run) name(ctx context.Context, f Found) string {
	first, block, err := f.block()
	if err != nil {
		return f.String()
	}
	var of *string
	node := first[strings.LastIndexByte(first, '/')+1:]
	if err := r.db.QueryRow(ctx, `SELECT max(oid::regclass::text) FROM pg_class WHERE pg_relation_filenode(oid)::text = $1`, node).Scan(&of); err != nil || of == nil {
		return f.String()
	}
	if f.Row > 0 {
		return fmt.Sprintf("%s, row (%d,%d)", *of, block, f.Row)
	}
	return fmt.Sprintf("%s, block %d", *of, block)
}

func some[T any](all []T) string {
	var out []string
	for i, a := range all {
		if i == 5 {
			out = append(out, "...")
			break
		}
		out = append(out, fmt.Sprint(a))
	}
	return strings.Join(out, "; ")
}

func unique(blocks []int64) (out []int64) {
	seen := map[int64]bool{}
	for _, b := range blocks {
		if !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	return out
}

// both searches this side and has the standby's search, from after a checkpoint on.
func (r *run) both(ctx context.Context, marks []int64) ([]Found, error) {
	if _, err := r.db.Exec(ctx, `CHECKPOINT`); err != nil {
		return nil, err
	}
	step, err := r.ask(ctx, "search")
	if err != nil {
		return nil, err
	}
	here, err := r.search(ctx, marks)
	if err != nil {
		return nil, err
	}
	var there []Found
	if err := r.answered(ctx, step, &there); err != nil {
		return nil, err
	}
	seen := map[Found]bool{}
	var all []Found
	for _, f := range append(here, there...) {
		f := Found{File: f.File, Block: f.Block, Row: f.Row}
		if !seen[f] {
			seen[f] = true
			all = append(all, f)
		}
	}
	return all, nil
}

// nobodySees waits until no transaction is left that began before this run and could still
// see what was erased: VACUUM leaves those rows whole.
func (r *run) nobodySees(ctx context.Context) error {
	var now string
	if err := r.db.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&now); err != nil {
		return err
	}
	var who string
	deadline := time.Now().Add(r.Readers)
	for {
		err := r.db.QueryRow(ctx, `
			SELECT coalesce(string_agg(w, '; '), '') FROM (
				SELECT format('pid %s (%s) since %s', pid, coalesce(nullif(application_name, ''), backend_type), xact_start::timestamptz(0)) FROM pg_stat_activity
				 WHERE pid <> pg_backend_pid() AND backend_xmin IS NOT NULL AND age(backend_xmin) > age($1::text::xid8::xid)
				UNION ALL SELECT format('standby %s, which reads', application_name) FROM pg_stat_replication WHERE backend_xmin IS NOT NULL AND age(backend_xmin) > age($1::text::xid8::xid)
				UNION ALL SELECT format('replication slot %s', slot_name) FROM pg_replication_slots WHERE xmin IS NOT NULL AND age(xmin) > age($1::text::xid8::xid)
				UNION ALL SELECT format('prepared transaction %s', gid) FROM pg_prepared_xacts WHERE age(transaction) > age($1::text::xid8::xid)
			) x(w)`, now).Scan(&who)
		if err != nil {
			return fmt.Errorf("remains: looking for old transactions: %w", err)
		}
		if who == "" {
			return nil
		}
		if time.Now().After(deadline) {
			return pending("a transaction from before this run can still see what was erased: %s", who)
		}
		if err := pause(ctx, time.Second); err != nil {
			return err
		}
	}
}

// whole overwrites, once for each table, all the free space there is: for what was dropped
// before this release wrote notes. A large table takes several nights.
func (r *run) whole(ctx context.Context, fillers map[string]*filler) error {
	deadline := time.Now().Add(r.Whole)
	for _, f := range fillers {
		var next int64
		var done *time.Time
		if err := r.db.QueryRow(ctx, `
			INSERT INTO clean_whole (of_table, from_time) VALUES ($1, $2)
			ON CONFLICT (of_table) DO UPDATE SET of_table = EXCLUDED.of_table RETURNING next_block, done_at`, f.name, r.began).Scan(&next, &done); err != nil {
			return err
		}
		for done == nil && time.Now().Before(deadline) {
			// The files are read here, so they have to have what memory has.
			if _, err := r.db.Exec(ctx, `CHECKPOINT`); err != nil {
				return err
			}
			blocks, to, err := f.dirty(ctx, next, 2000)
			if err != nil {
				return err
			}
			left, err := f.fill(ctx, blocks)
			if err != nil {
				return err
			}
			if len(left) > 0 {
				r.log.Warn("pages that could not be overwritten; tried again in the next run", "table", f.name, "pages", len(left), "blocks", some(left))
				to = left[0]
			}
			if _, err := r.db.Exec(ctx, `UPDATE clean_whole SET next_block = $2, done_at = CASE WHEN $3 THEN now() END WHERE of_table = $1`,
				f.name, to, to >= f.blocks); err != nil {
				return err
			}
			if to >= f.blocks || len(left) > 0 {
				break
			}
			next = to
		}
	}
	return nil
}

// logs lets the log go on both sides, up to a place after the last page was overwritten.
func (r *run) logs(ctx context.Context) error {
	if err := r.standbyThere(ctx); err != nil {
		return err
	}
	step, err := r.ask(ctx, "settings")
	if err != nil {
		return err
	}
	if err := r.conf.set(ctx); err != nil {
		return err
	}
	// One that was at work when the setting came could still use an old file again.
	if _, err := r.db.Exec(ctx, `CHECKPOINT`); err != nil {
		return err
	}
	var there LogState
	if err := r.answered(ctx, step, &there); err != nil {
		return err
	}
	here, err := logState(r.DataDir)
	if err != nil {
		return err
	}
	// Go through every file that either side had, and one more: only a file with a number
	// above them all was made anew.
	last := max(here.Newest, there.Newest)
	deadline := time.Now().Add(r.Log)
	for switched := 0; ; switched++ {
		var at string
		if err := r.db.QueryRow(ctx, `SELECT pg_walfile_name(pg_switch_wal())`).Scan(&at); err != nil {
			return err
		}
		// A commit in each file, for whoever compares the two sides by their commits.
		if err := r.db.QueryRow(ctx, `UPDATE clean_run SET why = 'at the log' WHERE id = $1 RETURNING pg_walfile_name(pg_current_wal_insert_lsn())`, r.id).Scan(&at); err != nil {
			return err
		}
		n, err := number(at)
		if err != nil {
			return err
		}
		if n > last {
			r.log.Info("through the log", "run", r.id, "files", switched+1)
			break
		}
		if time.Now().After(deadline) {
			return pending("%d files of old log are still to go through; the next run goes on", last-n+1)
		}
	}
	// Each side's checkpoint removes what is older than the one before it on the other.
	for range 2 {
		if _, err := r.db.Exec(ctx, `CHECKPOINT`); err != nil {
			return err
		}
		if step, err = r.ask(ctx, "log"); err != nil {
			return err
		}
		if err := r.answered(ctx, step, &there); err != nil {
			return err
		}
	}
	if here, err = logState(r.DataDir); err != nil {
		return err
	}
	if here.Oldest <= last || there.Oldest <= last {
		return pending("old log is still there: its files begin at %d here and at %d on the standby, and were to go up to %d", here.Oldest, there.Oldest, last)
	}
	clean, err := r.lastFileClean(ctx)
	if err != nil {
		return err
	}
	if !clean {
		return pending("the last file of the log has something behind its end")
	}
	return r.conf.unset(ctx)
}

// lastFileClean is that there are only zeros behind the end of the log.
func (r *run) lastFileClean(ctx context.Context) (bool, error) {
	for range 10 {
		var name, after string
		var at int64
		if err := r.db.QueryRow(ctx, `SELECT pg_walfile_name(pg_current_wal_insert_lsn())`).Scan(&name); err != nil {
			return false, err
		}
		end, err := endOf(r.DataDir, name)
		if err != nil {
			return false, err
		}
		// Only now where its end is: what was written meanwhile is before it.
		if err := r.db.QueryRow(ctx, `SELECT pg_walfile_name(pg_current_wal_insert_lsn()), (pg_current_wal_insert_lsn() - '0/0')::numeric % 16777216`).Scan(&after, &at); err != nil {
			return false, err
		}
		if after == name {
			return end <= at, nil
		}
	}
	return false, nil
}

// evidence says of the erasures that they are gone from the live store, in one commit that
// the standby has: on the timeline that the run began on, from the same standby.
func (r *run) evidence(ctx context.Context) error {
	if err := r.standbyThere(ctx); err != nil {
		return err
	}
	var gone, held, waiting int64
	err := pgx.BeginFunc(ctx, r.db, func(tx pgx.Tx) error {
		var timeline string
		if err := tx.QueryRow(ctx, `SELECT left(pg_walfile_name(pg_current_wal_lsn()), 8)`).Scan(&timeline); err != nil {
			return err
		}
		if timeline != r.timeline {
			return pending("the vault failed over during the run")
		}
		if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
			return err
		}
		// A form of the key from before a rotation has other bytes, and is of no use without
		// the KEK of that time. So that one has to be gone. Before this release each load
		// made a new form of a retained copy: those are gone once the whole table was done.
		tag, err := tx.Exec(ctx, `
			DELETE FROM erased_note n WHERE id <= $1
			   AND EXISTS (SELECT 1 FROM vault_kek k WHERE k.kind = n.kek)
			   AND NOT EXISTS (SELECT 1 FROM vault_kek k WHERE k.kind = n.kek AND k.version < n.kek_version)
			   AND (n.kek = 'operational' OR EXISTS (SELECT 1 FROM clean_whole WHERE of_table = 'retained_copy' AND done_at IS NOT NULL))`, r.lastNote)
		if err != nil {
			return err
		}
		r.log.Info("notes done with", "run", r.id, "notes", tag.RowsAffected())
		if tag, err = tx.Exec(ctx, `
			UPDATE erasure_event e SET live_store_gone_at = now(), live_store_run = $1
			 WHERE live_store_gone_at IS NULL AND erased_at < $2
			   AND NOT EXISTS (SELECT 1 FROM erased_note n WHERE n.erasure_id = e.id)
			   AND (e.noted OR EXISTS (SELECT 1 FROM clean_whole w WHERE w.of_table = 'subject' AND w.done_at IS NOT NULL AND e.erased_at < w.from_time
			                              AND NOT EXISTS (SELECT 1 FROM vault_kek a JOIN vault_kek b ON a.kind = b.kind AND a.version < b.version WHERE a.kind = 'operational')))`,
			r.id, r.began); err != nil {
			return err
		}
		gone = tag.RowsAffected()
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM erased_note WHERE id <= $1), (SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL AND erased_at < $2)`,
			r.lastNote, r.began).Scan(&held, &waiting); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE clean_run SET ended_at = now(), outcome = 'clean', why = '' WHERE id = $1`, r.id)
		return err
	})
	if err != nil {
		return err
	}
	r.log.Info("evidence", "run", r.id, "erasures_gone", gone, "erasures_that_wait", waiting, "notes_that_stay", held)
	if held+waiting > 0 {
		return pending("nothing of the last form of the keys is left; %d erasures and %d notes wait all the same: the vault still holds a KEK from before a rotation, "+
			"or has not said which it holds, or what older releases left is not overwritten yet", waiting, held)
	}
	return nil
}

// ask puts a question for the standby's host, of the place that the log is at now.
func (r *run) ask(ctx context.Context, what string) (step int, err error) {
	r.step++
	if _, err := r.db.Exec(ctx, `INSERT INTO clean_ask (run, step, what, after) VALUES ($1, $2, $3, pg_current_wal_insert_lsn())`, r.id, r.step, what); err != nil {
		return 0, fmt.Errorf("remains: asking the standby's host: %w", err)
	}
	return r.step, nil
}

func (r *run) answered(ctx context.Context, step int, into any) error {
	var raw []byte
	wait, done := context.WithTimeout(ctx, time.Hour)
	defer done()
	err := until(wait, func() (bool, error) {
		err := r.db.QueryRow(wait, `SELECT answer FROM clean_answer WHERE run = $1 AND step = $2`, r.id, step).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			if err := r.standbyThere(wait); err != nil {
				return false, err
			}
			return false, nil
		}
		return err == nil, err
	}, "")
	if errors.Is(err, context.DeadlineExceeded) {
		return pending("the standby's host did not answer; is artio-keyringd clean at work there?")
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// until asks ten times a second. With a word for it, it gives up after 20 seconds.
func until(ctx context.Context, ok func() (bool, error), or string) error {
	for i := 0; ; i++ {
		done, err := ok()
		if done || err != nil {
			return err
		}
		if or != "" && i == 200 {
			return errors.New("remains: " + or)
		}
		if err := pause(ctx, 100*time.Millisecond); err != nil {
			return err
		}
	}
}
