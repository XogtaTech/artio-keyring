package remains

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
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
	// Primary is the DSN of the primary's database, to answer. Only a standby's side asks.
	Primary  func() (string, error)
	Settings string // the file that this side's server includes if it is there
	Workers  int
	// How long a run waits for the other hosts' programs, and for a transaction that still sees
	// what was erased; and spends on files of the log, and on pages. The next run goes on.
	Others, Readers, Log, Pages time.Duration
	// Idle is how long a standby's side waits for a run to begin.
	Idle time.Duration
}

// Pending is why an erasure is not proved to be gone from the live store. It is no fault of
// the run: the next one tries again.
type Pending struct{ Why string }

func (p *Pending) Error() string { return "remains: pending: " + p.Why }

func pending(format string, a ...any) error { return &Pending{fmt.Sprintf(format, a...)} }

// side is one of the hosts at work.
type side struct {
	Options
	db       *pgx.Conn
	log      *slog.Logger
	conf     settings
	system   string
	database uint32
	logSize  uint64
	had      map[int64][]remnant // in the pages last asked about, from the first time on
	hadOf    string              // which pages
}

// Run does this host's part: it leads on the primary's, and answers on a standby's.
func Run(ctx context.Context, log *slog.Logger, o Options) error {
	db, err := pgx.Connect(ctx, o.Local)
	if err != nil {
		return fmt.Errorf("remains: this host's database: %w", err)
	}
	defer func() { _ = db.Close(context.WithoutCancel(ctx)) }()
	s := &side{Options: o, db: db, log: log, conf: settings{o.Settings, db}}
	var standby bool
	var blockSize, segment string
	if err := db.QueryRow(ctx, `SELECT pg_is_in_recovery(), (SELECT system_identifier::text FROM pg_control_system()),
		(SELECT oid FROM pg_database WHERE datname = current_database()), (SELECT setting::bigint FROM pg_settings WHERE name = 'wal_segment_size'),
		current_setting('block_size'), current_setting('segment_size')`).Scan(&standby, &s.system, &s.database, &s.logSize, &blockSize, &segment); err != nil {
		return fmt.Errorf("remains: this host's database: %w", err)
	}
	if blockSize != "8192" || segment != "1GB" {
		return fmt.Errorf("remains: this Postgres was built with pages of %s and files of %s; this reads the ones of 8192 bytes and 1GB, which it has unless somebody chose others", blockSize, segment)
	}
	// One program for each server, and none beside a -migrate: before anything else, as
	// what follows is another one's to do while that is at work.
	hold, err := pgx.Connect(ctx, o.Local)
	if err != nil {
		return err
	}
	defer func() { _ = hold.Close(context.WithoutCancel(ctx)) }()
	var alone bool
	if err := hold.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('artio-keyringd -migrate ' || current_schema(), 0))`).Scan(&alone); err != nil {
		return err
	}
	if !alone {
		return errors.New("remains: another run, or a -migrate, is at work on this database")
	}
	if s.conf.left() {
		log.Warn("a run that was killed left the settings for the log; taken back", "file", o.Settings)
		if err := s.conf.unset(ctx); err != nil {
			return err
		}
	}
	if standby {
		return s.answer(ctx)
	}
	return s.lead(ctx, hold)
}

type run struct {
	*side
	hold     *pgx.Conn // has the locks, and nothing else to do
	id       int64
	timeline string
	step     int
	standbys []string // by their slots
	servers  []string // all of them by their own names, sorted
	fillers  []*filler
	place    string // in the log, before xid
	xid      string // older transactions are over, once nobodySees has said so
	// everyPage is the tables where VACUUM has to go to every page.
	everyPage map[string]bool
	anew      []int64 // the pages because of which
}

// lead is the primary's part, and the order of the whole.
func (s *side) lead(ctx context.Context, hold *pgx.Conn) (err error) {
	// What a run writes for itself waits for no standby, as that one may be away, which is then
	// what there is to say. The evidence does wait.
	if _, err := s.db.Exec(ctx, `SET synchronous_commit = local`); err != nil {
		return err
	}
	r := &run{side: s, hold: hold, everyPage: map[string]bool{}}
	// In one commit, or a standby's side sees no run at work in between and goes home. What it
	// is about is what it sees now, by name: something with a lower number can be on its way.
	if err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE clean_run SET ended_at = now(), outcome = 'pending', why = 'cut' WHERE ended_at IS NULL`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO clean_run (system_id, timeline) VALUES ($1, left(pg_walfile_name(pg_current_wal_lsn()), 8)) RETURNING id, timeline`,
			s.system).Scan(&r.id, &r.timeline); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE erased_note SET run = $1 WHERE run IS NULL`, r.id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE erasure_event SET live_store_run = $1 WHERE live_store_run IS NULL AND live_store_gone_at IS NULL`, r.id)
		return err
	}); err != nil {
		return fmt.Errorf("remains: beginning a run: %w", err)
	}
	s.log.Info("run begun", "run", r.id)
	defer func() {
		// Whatever happened, no side keeps the settings, and the run has an end.
		end, done := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer done()
		if s.conf.left() {
			err = errors.Join(err, s.conf.unset(end))
		}
		if err != nil {
			why := err.Error()
			var p *Pending
			if errors.As(err, &p) {
				why = p.Why
			}
			s.log.Warn("run ended", "run", r.id, "outcome", "pending", "why", why)
			_, e := s.db.Exec(end, `UPDATE clean_run SET ended_at = now(), outcome = 'pending', why = $2 WHERE id = $1`, r.id, why)
			err = errors.Join(err, e)
		}
	}()
	if nothing, err := r.nothing(ctx); err != nil || nothing {
		return err
	}
	for _, part := range []func(context.Context) error{r.gather, r.tables, r.indexes, r.logs, r.evidence} {
		if err := part(ctx); err != nil {
			return err
		}
	}
	return nil
}

// nothing is that no erasure, purge or replacement waits for a run.
func (r *run) nothing(ctx context.Context) (bool, error) {
	var none bool
	if err := r.db.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM erased_note WHERE run IS NOT NULL)
		AND NOT EXISTS (SELECT 1 FROM erasure_event WHERE live_store_gone_at IS NULL AND live_store_run IS NOT NULL)`).Scan(&none); err != nil || !none {
		return false, err
	}
	r.log.Info("nothing was erased since the last run", "run", r.id)
	_, err := r.db.Exec(ctx, `UPDATE clean_run SET ended_at = now(), outcome = 'clean', why = 'nothing to do' WHERE id = $1`, r.id)
	return true, err
}

// tables overwrites what is left in the tables, and searches every file of the database until
// no side finds any of it.
func (r *run) tables(ctx context.Context) error {
	if err := r.begin(ctx); err != nil {
		return err
	}
	if err := r.nobodySees(ctx); err != nil {
		return err
	}
	deadline := time.Now().Add(r.Pages)
	last := ""
	for try := 1; ; try++ {
		for _, t := range tables {
			// With the indexes the first time: only so does VACUUM enter every page's room in its map.
			how := ``
			if try == 1 {
				how = `(INDEX_CLEANUP ON) `
			}
			if r.everyPage[t.name] {
				how = `(DISABLE_PAGE_SKIPPING) `
				delete(r.everyPage, t.name)
			}
			if _, err := r.db.Exec(ctx, `VACUUM `+how+t.name); err != nil {
				return fmt.Errorf("remains: VACUUM of %s: %w", t.name, err)
			}
		}
		again, err := r.locked(ctx, deadline)
		if p := (&Pending{}); errors.As(err, &p) && last != "" {
			return pending("%s; before that: %s", p.Why, last)
		}
		last = again
		if err != nil || again == "" {
			return err
		}
		// A page that somebody was reading at that moment is one that VACUUM passes by.
		if try == 5 || time.Now().After(deadline) {
			return pending("%s", again)
		}
		r.log.Info("VACUUM passed something by; again", "run", r.id, "what", again)
		if err := pause(ctx, time.Duration(try)*time.Second); err != nil {
			return err
		}
	}
}

// locked is the part of tables during which nothing takes a row to another page: no VACUUM,
// and no rewrite. The lock is in nobody's way who reads or writes, and its transaction sees
// nothing that it would keep. again is what another VACUUM may help with.
func (r *run) locked(ctx context.Context, deadline time.Time) (again string, err error) {
	if _, err := r.hold.Exec(ctx, `BEGIN; LOCK TABLE subject, retained_copy IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
		return "", fmt.Errorf("remains: keeping VACUUM away: %w", err)
	}
	defer func() { _, _ = r.hold.Exec(context.WithoutCancel(ctx), `ROLLBACK`) }()
	r.fillers = nil
	for _, t := range tables {
		f, err := newFiller(ctx, r.db, r.DataDir, t)
		if err != nil {
			return "", err
		}
		r.fillers = append(r.fillers, f)
	}
	for _, f := range r.fillers {
		if again, err := r.pass(ctx, f, deadline); err != nil || again != "" {
			return again, err
		}
	}

	for round := 1; ; round++ {
		if err := r.level(ctx); err != nil {
			return "", err
		}
		var here Findings
		there, err := r.everywhere(ctx, "search", nil, func() (err error) { here, err = r.search(ctx); return err })
		if err != nil {
			return "", err
		}
		found := map[Found]bool{}
		for _, a := range append(there, here) {
			for _, f := range a.Found {
				found[f] = true
			}
		}
		if len(found) == 0 {
			r.log.Info("nothing of an erased key is in the database's files, on any side", "run", r.id, "marks", here.Marks, "rounds", round)
			return "", nil
		}
		blocks, dead, alive := map[*filler][]int64{}, []string{}, []string{}
		for f := range found {
			first, block, err := f.block()
			if err != nil {
				return "", err
			}
			i := slices.IndexFunc(r.fillers, func(t *filler) bool { return t.path == first })
			switch {
			case i < 0:
				alive = append(alive, r.name(ctx, f))
			case f.Row == 0:
				blocks[r.fillers[i]] = append(blocks[r.fillers[i]], block)
			default:
				var there bool
				if err := r.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+r.fillers[i].name+` WHERE ctid = $1::text::tid)`, fmt.Sprintf("(%d,%d)", block, f.Row)).Scan(&there); err != nil {
					return "", err
				}
				if there {
					alive = append(alive, r.name(ctx, f))
				} else {
					dead = append(dead, r.name(ctx, f))
				}
			}
		}
		if len(alive) > 0 {
			return "", pending("the bytes of an erased key are in %d places that are not free space of the vault's tables: %s", len(alive), some(alive))
		}
		if len(dead) > 0 {
			return fmt.Sprintf("rows that nobody sees any more are still there: %s", some(dead)), nil
		}
		if round == 4 {
			return fmt.Sprintf("%d pages did not come clean: %s", len(found), some(slices.Collect(maps.Keys(found)))), nil
		}
		for t, b := range blocks {
			slices.Sort(b)
			left, err := t.fill(ctx, slices.Compact(b))
			if err != nil {
				return "", err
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

// nobodySees waits until no transaction is left that began before this run. One that reads
// could still see what was erased, and VACUUM leaves those rows whole; one that has written and
// is not done can still leave a form of a key behind, by being rolled back.
func (r *run) nobodySees(ctx context.Context) error {
	deadline := time.Now().Add(r.Readers)
	for {
		var who string
		if err := r.db.QueryRow(ctx, `
			SELECT coalesce(string_agg(w, '; '), '') FROM (
				SELECT format('pid %s (%s) since %s', pid, coalesce(nullif(application_name, ''), backend_type), xact_start::timestamptz(0)) FROM pg_stat_activity
				 WHERE pid <> pg_backend_pid() AND (backend_xmin IS NOT NULL AND age(backend_xmin) > age($1::text::xid8::xid) OR backend_xid IS NOT NULL AND age(backend_xid) > age($1::text::xid8::xid))
				UNION ALL SELECT format('standby %s, which reads', application_name) FROM pg_stat_replication WHERE backend_xmin IS NOT NULL AND age(backend_xmin) > age($1::text::xid8::xid)
				UNION ALL SELECT format('replication slot %s', slot_name) FROM pg_replication_slots WHERE xmin IS NOT NULL AND age(xmin) > age($1::text::xid8::xid)
				UNION ALL SELECT format('prepared transaction %s', gid) FROM pg_prepared_xacts WHERE age(transaction) > age($1::text::xid8::xid)
			) x(w)`, r.xid).Scan(&who); err != nil {
			return fmt.Errorf("remains: looking for old transactions: %w", err)
		}
		if who == "" {
			return nil
		}
		if time.Now().After(deadline) {
			return pending("a transaction from before this run is still open, and can see what was erased or leave something behind: %s", who)
		}
		if err := pause(ctx, time.Second); err != nil {
			return err
		}
	}
}

// indexes has every daemon that keeps an index file say that its file on disk has none of
// this. It is a file of the daemon's, which it alone reads and writes.
func (r *run) indexes(ctx context.Context) error {
	var here Indexes
	there, err := r.everywhere(ctx, "index", nil, func() (err error) { here, err = r.indexFiles(ctx, r.id); return err })
	if err != nil {
		return err
	}
	clean, not := []string{}, []string{}
	for _, a := range append(there, Findings{Indexes: here}) {
		clean, not = append(clean, a.Clean...), append(not, a.Not...)
	}
	for _, n := range append(slices.Clone(clean), not...) {
		if err := r.seen(ctx, "index", n, ""); err != nil {
			return err
		}
	}
	// One of the same name on another side may say otherwise.
	clean = slices.DeleteFunc(clean, func(n string) bool { return slices.Contains(not, n) })
	missing, err := r.silent(ctx, "index", clean)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return pending("the index file of a daemon can still have an erased key: %s. A daemon that serves from it says so when it is clean; where there is none any more, delete the file and run: artio-keyringd clean -forget index:<name> -by <who>", some(missing))
	}
	r.log.Info("every index file is clean", "run", r.id, "files", len(clean))
	return nil
}

// logs lets the log go on every side, up to a place after the last page was overwritten.
func (r *run) logs(ctx context.Context) error {
	there, err := r.everywhere(ctx, "settings", nil, func() error {
		if err := r.conf.set(ctx); err != nil {
			return err
		}
		// One that was at work when the setting came could still use an old file again.
		_, err := r.db.Exec(ctx, `CHECKPOINT`)
		return err
	})
	if err != nil {
		return err
	}
	here, err := r.logState(ctx, false)
	if err != nil {
		return err
	}
	loaded := []string{here.Loaded}
	last := here.Newest
	for _, a := range there {
		last, loaded = max(last, a.Log.Newest), append(loaded, a.Log.Loaded)
	}
	// Go through every file that any side had, and one more: only a file with a number above
	// them all was made anew.
	deadline := time.Now().Add(r.Log)
	for switched := 0; ; switched++ {
		if _, err := r.db.Exec(ctx, `SELECT pg_switch_wal()`); err != nil {
			return err
		}
		// A commit in each file, for whoever compares two sides by their commits.
		if _, err := r.db.Exec(ctx, `UPDATE clean_run SET why = 'at the log' WHERE id = $1`, r.id); err != nil {
			return err
		}
		at, err := r.logEnd(ctx)
		if err != nil {
			return err
		}
		if at/r.logSize > last {
			r.log.Info("through the log", "run", r.id, "files", switched+1)
			break
		}
		if time.Now().After(deadline) {
			return pending("%d files of old log are still to go through; the next run goes on", last-at/r.logSize+1)
		}
	}
	// A checkpoint leaves what a slot still needs, and whoever is behind one says only every ten
	// seconds how far it is, unless a commit waits for it. A slot that stays behind shows below.
	for range 60 {
		var passed bool
		if err := r.db.QueryRow(ctx, `SELECT coalesce(bool_and((restart_lsn - '0/0') >= $1::numeric), true) FROM pg_replication_slots WHERE restart_lsn IS NOT NULL`,
			fmt.Sprint((last+1)*r.logSize)).Scan(&passed); err != nil {
			return err
		}
		if passed {
			break
		}
		if err := pause(ctx, time.Second); err != nil {
			return err
		}
	}
	// Each side's checkpoint removes what is older than the one before it on the other.
	for range 2 {
		if there, err = r.levelThen(ctx, "log", func() (err error) { here, err = r.logState(ctx, true); return err }); err != nil {
			return err
		}
	}
	for i, st := range append([]LogState{here}, logsOf(there)...) {
		where := "here"
		if i > 0 {
			where = "on standby " + r.standbys[i-1]
		}
		switch {
		case st.Loaded != loaded[i]:
			return pending("the server %s read its configuration again while the log was let go, so the settings may not have held", where)
		case st.Oldest <= last:
			return pending("old log is still there %s: its files begin at %d, and were to go up to %d. A replication slot or wal_keep_size keeps them", where, st.Oldest, last)
		case st.Old != "":
			return pending("the file %s of the log %s has old contents ahead of where the log is", st.Old, where)
		}
	}
	r.log.Info("the log is new on every side", "run", r.id)
	return r.conf.unset(ctx)
}

func logsOf(all []Findings) (out []LogState) {
	for _, a := range all {
		out = append(out, a.Log)
	}
	return out
}

// level brings every side's files to where the database is now.
func (r *run) level(ctx context.Context) error {
	_, err := r.db.Exec(ctx, `CHECKPOINT`)
	return err
}

func (r *run) levelThen(ctx context.Context, what string, here func() error) ([]Findings, error) {
	if err := r.level(ctx); err != nil {
		return nil, err
	}
	return r.everywhere(ctx, what, nil, here)
}

// evidence says of the erasures that they are gone from the live store, in one commit that a
// standby has: on the timeline that the run began on, with every standby still there.
func (r *run) evidence(ctx context.Context) error {
	if err := r.allThere(ctx); err != nil {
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
		// Only what this run or an earlier one saw when it began, and only when a whole pass
		// over both tables has begun since. A form of the key from before a rotation is of no use
		// without the KEK of that time, so that one has to be gone too.
		const covered = `(SELECT count(*) = $2 AND coalesce(min(done_run), 0) >= x.run FROM clean_pass)`
		var noted []int64
		if err := tx.QueryRow(ctx, `
			WITH done AS (DELETE FROM erased_note x WHERE x.run <= $1 AND `+covered+`
			   AND EXISTS (SELECT 1 FROM vault_kek k WHERE k.kind = x.kek AND k.system_id = $3)
			   AND NOT EXISTS (SELECT 1 FROM vault_kek k WHERE k.kind = x.kek AND k.system_id = $3 AND k.version < x.kek_version) RETURNING coalesce(erasure_id, 0) AS e)
			SELECT coalesce(array_agg(e), '{}') FROM done`, r.id, len(tables), r.system).Scan(&noted); err != nil {
			return err
		}
		r.log.Info("notes done with", "run", r.id, "notes", len(noted))
		// What an operator said counts for a person whose key was there at the time, or came
		// later. One without a note is of an earlier release, or came with a dump that left the
		// notes out.
		tag, err := tx.Exec(ctx, `
			UPDATE erasure_event e SET live_store_gone_at = now(), live_store_relied_on = `+Words("e.identities")+`
			  FROM (SELECT id, live_store_run AS run FROM erasure_event WHERE live_store_gone_at IS NULL AND live_store_run <= $1) x
			 WHERE e.id = x.id AND `+covered+`
			   AND NOT EXISTS (SELECT 1 FROM erased_note n WHERE n.erasure_id = e.id)
			   AND (e.id = ANY ($4) OR EXISTS (SELECT 1 FROM vault_kek WHERE system_id = $3) AND NOT EXISTS (
			        SELECT 1 FROM vault_kek a JOIN vault_kek b ON a.kind = b.kind AND a.version < b.version WHERE a.kind = 'operational' AND a.system_id = $3 AND b.system_id = $3))`,
			r.id, len(tables), r.system, noted)
		if err != nil {
			return err
		}
		gone = tag.RowsAffected()
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM erased_note WHERE run <= $1), (SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL AND live_store_run <= $1)`,
			r.id).Scan(&held, &waiting); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE clean_run SET ended_at = now(), outcome = 'clean', why = '', relied_on = (
			       SELECT jsonb_agg(`+wordJSON+` ORDER BY w.id) FROM clean_word w
			        WHERE w.what = 'elsewhere' AND w.withdrawn_at IS NULL AND w.system_id = $2
			           OR EXISTS (SELECT 1 FROM erasure_event e, jsonb_array_elements(e.live_store_relied_on) o
			                       WHERE e.live_store_gone_at = now() AND (o->>'id')::bigint = w.id))
			 WHERE id = $1`, r.id, r.system)
		return err
	})
	if err != nil {
		return err
	}
	r.log.Info("evidence", "run", r.id, "erasures_gone", gone, "erasures_that_wait", waiting, "notes_that_stay", held)
	if held+waiting > 0 {
		return pending("nothing of the last form of the keys is left; %d erasures and %d notes wait all the same: the vault still holds a KEK from before a rotation, "+
			"or has not said which it holds, or the pass over its tables is not through", waiting, held)
	}
	return nil
}

const pollEvery = 100 * time.Millisecond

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
		if err := pause(ctx, pollEvery); err != nil {
			return err
		}
	}
}

// Findings is what a side answers, whatever it was asked.
type Findings struct {
	Found []Found  `json:"found,omitempty"`
	Marks int      `json:"marks,omitempty"`
	Dirty []int64  `json:"dirty,omitempty"`
	Log   LogState `json:"log,omitzero"`
	Indexes
	// Feeds are standbys of the standby.
	Feeds []string `json:"feeds,omitempty"`
	// Server is that side's own name.
	Server string `json:"server,omitempty"`
	// Why is what keeps that side from an answer.
	Why string `json:"why,omitempty"`
}

// ask puts a question for the standbys' hosts, of the place that the log is at now.
func (r *run) ask(ctx context.Context, what string, arg any) (step int, err error) {
	r.step++
	raw, err := json.Marshal(arg)
	if err != nil {
		return 0, err
	}
	if arg == nil {
		raw = []byte(`{}`)
	}
	if _, err := r.db.Exec(ctx, `INSERT INTO clean_ask (run, step, what, arg, after) VALUES ($1, $2, $3, $4, pg_current_wal_insert_lsn())`, r.id, r.step, what, raw); err != nil {
		return 0, fmt.Errorf("remains: asking the standbys' hosts: %w", err)
	}
	return r.step, nil
}

// everywhere asks every standby's host, does the same here meanwhile, and returns their
// answers in the order of r.standbys.
func (r *run) everywhere(ctx context.Context, what string, arg any, here func() error) ([]Findings, error) {
	step, err := r.ask(ctx, what, arg)
	if err != nil {
		return nil, err
	}
	if err := here(); err != nil {
		return nil, err
	}
	out := make([]Findings, len(r.standbys))
	for i, name := range r.standbys {
		var raw []byte
		if err := until(ctx, func() (bool, error) {
			err := r.db.QueryRow(ctx, `SELECT answer FROM clean_answer WHERE run = $1 AND step = $2 AND standby = $3`, r.id, step, name).Scan(&raw)
			if errors.Is(err, pgx.ErrNoRows) {
				if err := r.allThere(ctx); err != nil {
					return false, err
				}
				return false, r.atWork(ctx, name)
			}
			return err == nil, err
		}, ""); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &out[i]); err != nil {
			return nil, fmt.Errorf("remains: the answer of standby %s: %w", name, err)
		}
		if out[i].Why != "" {
			return nil, pending("on standby %s: %s", name, out[i].Why)
		}
	}
	return out, nil
}
