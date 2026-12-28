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
	Local   string // this side's database, over the socket, as the superuser
	// Owner is the DSN of this side's database for the login that owns the vault's tables.
	Owner func() (string, error)
	// Primary is the DSN of the primary's database, to answer. Only a standby's side asks.
	Primary  func() (string, error)
	Settings string // the file that this side's server includes if it is there
	Notes    HostNotes
	Workers  int
	// How long a run waits for the other host's program, and for a transaction that still sees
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
	db       *pgx.Conn // the login that owns the vault's tables (session.go)
	super    *pgx.Conn // Postgres's superuser, who never names one of them
	schema   string
	log      *slog.Logger
	conf     settings
	system   string
	database uint32
	logSize  uint64
	unsigned error               // why the place for the notes has no sign of this run
	had      map[int64][]remnant // in the pages last asked about, from the first time on
	hadOf    string              // which pages
	looks    map[string]*looking // the second look's, by table
}

// Run does this host's part: it leads on the primary's, and answers on a standby's.
func Run(ctx context.Context, log *slog.Logger, o Options) error {
	if without != "" {
		log.Error("THIS PROGRAM WAS BUILT FOR A TEST AND LEAVES A CHECK OUT. What it says is no evidence", "without", without)
	}
	super, err := connectSuper(ctx, o.Local, "")
	if err != nil {
		return err
	}
	defer func() { _ = super.Close(context.WithoutCancel(ctx)) }()
	owner, err := o.Owner()
	if err != nil {
		return err
	}
	db, schema, err := connectOwner(ctx, super, owner)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close(context.WithoutCancel(ctx)) }()
	s := &side{Options: o, db: db, super: super, schema: schema, log: log, conf: settings{o.Settings, super}}
	var standby bool
	var blockSize, segment string
	if err := super.QueryRow(ctx, `SELECT pg_is_in_recovery(), (SELECT system_identifier::text FROM pg_control_system()),
		(SELECT oid FROM pg_database WHERE datname = current_database()), (SELECT setting::bigint FROM pg_settings WHERE name = 'wal_segment_size'),
		current_setting('block_size'), current_setting('segment_size')`).Scan(&standby, &s.system, &s.database, &s.logSize, &blockSize, &segment); err != nil {
		return fmt.Errorf("remains: this host's database: %w", err)
	}
	if blockSize != "8192" || segment != "1GB" {
		return fmt.Errorf("remains: this Postgres was built with pages of %s and files of %s; this reads the ones of 8192 bytes and 1GB, which it has unless somebody chose others", blockSize, segment)
	}
	if there, err := o.Notes.Sign(s.system); err != nil {
		s.unsigned = err
	} else if !there {
		log.Info("no place for the daemons' notes on this host, so a daemon here uses no index file that the vault does not know of", "place", o.Notes)
	}
	// One program for each server, and none beside a -migrate: before anything else, as
	// what follows is another one's to do while that is at work.
	hold, _, err := connectOwner(ctx, super, owner)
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
		err = s.answer(ctx)
	} else {
		err = s.lead(ctx, hold)
	}
	var said *Pending
	if errors.As(err, &said) {
		return err
	}
	// Before a run has begun, or after its end.
	if err = s.locked(ctx, err); errors.As(err, &said) {
		log.Warn("run ended", "outcome", "pending", "why", said.Why)
	}
	return err
}

type run struct {
	*side
	hold     *pgx.Conn // has the locks, and nothing else to do
	id       int64
	timeline string
	step     int
	standby  string            // by its slot
	servers  []string          // both by their own names, sorted
	own      string            // this one's
	other    string            // and the standby's
	stands   string            // where the standby's replay was last, if it had more to do
	since    time.Time         // and since when it was there
	looked   map[string]string // the files that the second look was at, by table
	fillers  []*filler
	place    string // in the log, before xid
	xid      string // older transactions are over, once nobodySees has said so
	groups   uint32 // of transactions (MultiXact), made since then: none has an older one in it
	// everyPage is the tables where VACUUM has to go to every page.
	everyPage map[string]bool
	anew      []int64 // the pages because of which
}

// lead is the primary's part, and the order of the whole.
func (s *side) lead(ctx context.Context, hold *pgx.Conn) (err error) {
	// What a run writes for itself waits for no standby, as that one may be away, which is then
	// what there is to say. The evidence does wait.
	for _, c := range []*pgx.Conn{s.db, s.super} {
		if _, err := c.Exec(ctx, `SET synchronous_commit = local`); err != nil {
			return err
		}
	}
	r := &run{side: s, hold: hold, everyPage: map[string]bool{}}
	if done, err := r.withoutStandby(ctx); done || err != nil {
		return err
	}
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
			err = s.locked(ctx, err)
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
	for _, part := range []func(context.Context) error{r.gather, r.alone, r.tables, r.indexes, r.logs, r.evidence} {
		if err := part(ctx); err != nil {
			return err
		}
	}
	return nil
}

// withoutStandby is for a primary that has no standby in sync: it writes nothing, not even that a run was there. It may be
// one that lost its place to its standby and came back, and one commit puts it ahead of the new primary. There could be no
// evidence anyway.
func (r *run) withoutStandby(ctx context.Context) (done bool, err error) {
	var synchronous, waits bool
	if err := r.super.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_replication WHERE state = 'streaming' AND sync_state IN ('sync', 'quorum'))`).Scan(&synchronous); err != nil || synchronous {
		return false, err
	}
	if err := r.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM erased_note) OR EXISTS (SELECT 1 FROM erasure_event WHERE live_store_gone_at IS NULL)`).Scan(&waits); err != nil {
		return false, err
	}
	if !waits {
		r.log.Info("nothing was erased since the last run. No standby is in sync, so this is written nowhere else")
		return true, nil
	}
	if _, err = r.present(ctx); err == nil { // it came at this moment
		return false, nil
	}
	var p *Pending
	if errors.As(err, &p) {
		r.log.Warn("run ended", "outcome", "pending", "why", p.Why)
	}
	return true, err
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
	// A group that is made from now on has no transaction in it from before the run: whoever is in one is at
	// work when it is made, and nobody from before is. There is one exception in Postgres, who locks
	// FOR KEY SHARE, as a foreign key does: that keeps an updater from long ago in the new group.
	// So these tables have no foreign key to them, and nothing here locks that way
	// (TestNoForeignKeyLeadsToTheKeys). The checkpoint says which number is next. One that was given just
	// before it counts as old, and the next VACUUM takes that row.
	var groups int64
	if err := r.level(ctx); err != nil {
		return err
	}
	if err := r.super.QueryRow(ctx, `SELECT next_multixact_id::text::bigint FROM pg_control_checkpoint()`).Scan(&groups); err != nil {
		return fmt.Errorf("remains: asking which groups of transactions are younger: %w", err)
	}
	r.groups = uint32(groups) // #nosec G115 -- it is one of 32 bits
	if err := r.statistics(ctx); err != nil {
		return err
	}
	if !leftOut("second") && !leftOut("order") {
		if err := r.second(ctx); err != nil {
			return err
		}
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
		if err == nil && again == "" && leftOut("order") {
			return r.second(ctx)
		}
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
		f, err := r.newFiller(ctx, t)
		if err != nil {
			return "", err
		}
		if f.path != r.looked[t.name] && !leftOut("second") && !leftOut("order") {
			return "", pending("%s was written anew after the second look at it", t.name)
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
		there, err := r.both(ctx, "search", nil, func() (err error) { here, err = r.search(ctx); return err })
		if err != nil {
			return "", err
		}
		found := map[Found]bool{}
		for _, f := range append(there.Found, here.Found...) {
			found[f] = true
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
	if err != nil || !strings.HasPrefix(f.File, fmt.Sprintf("base/%d/", r.database)) {
		return f.String()
	}
	var of *string
	node := first[strings.LastIndexByte(first, '/')+1:]
	if err := r.super.QueryRow(ctx, `SELECT max(oid::regclass::text) FROM pg_class WHERE pg_relation_filenode(oid)::text = $1`, node).Scan(&of); err != nil || of == nil {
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
	if leftOut("wait") {
		return nil
	}
	deadline := time.Now().Add(r.Readers)
	for {
		var who string
		if err := r.super.QueryRow(ctx, `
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
	there, err := r.both(ctx, "index", nil, func() (err error) { here, err = r.indexFiles(ctx, r.id); return err })
	if err != nil {
		return err
	}
	if here.Noted, err = r.notes(ctx, here.Clean); err != nil { // the standby's host has looked for itself
		return err
	}
	clean, not := append([]string{}, append(here.Clean, there.Clean...)...), append(here.Not, there.Not...)
	for _, n := range append(slices.Clone(clean), not...) {
		if err := r.seen(ctx, "index", n, ""); err != nil {
			return err
		}
	}
	for _, side := range []Indexes{here, there.Indexes} { // with its place, and so the note is needed no more
		for _, n := range side.Noted {
			if !slices.Contains(side.Clean, n.Name) {
				return pending("a side answered for an index file that did not answer it: %s", n.about())
			}
			// What the vault knows already is not for a note to change: another daemon would lose its file's name with that.
			about, err := Where(ctx, r.db, "index", n.Name)
			if err != nil {
				return err
			}
			if about != "" && about != n.about() {
				return pending("a note on a host is of an index file with a name that the vault knows from another place: %s, and in the vault %s. One is a copy with the other's name: "+
					"delete that one there with artio-keyringd -index <file> -delete-index, remove <file>.name, and build it anew", n.about(), about)
			}
			if err := r.seen(ctx, "index", n.Name, n.about()); err != nil {
				return err
			}
		}
	}
	if apart := append(here.Apart, there.Apart...); len(apart) > 0 {
		return pending("two daemons answer for one index file from different addresses: %s. If they are on one host and share the file, let both reach the database in the same way, over the socket or at one address. "+
			"If they are on two hosts, one is a copy with the other's name: delete that one there with artio-keyringd -index <file> -delete-index, remove <file>.name, and build it anew", some(apart))
	}
	// One of the same name on another side may say otherwise.
	clean = slices.DeleteFunc(clean, func(n string) bool { return slices.Contains(not, n) })
	missing, err := r.silent(ctx, "index", clean)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		name, twin, err := r.sameFile(ctx, clean)
		if err != nil {
			return err
		}
		if twin != "" {
			return pending("the index file of a daemon can still have an erased key: %s. The same file answers as %s, so that host may have been given another name. Only if no host, disk or image is left that has it under the old one, say so on the primary's host: artio-keyringd clean -forget index:%s -by <who>", some(missing), twin, name)
		}
		return pending("the index file of a daemon can still have an erased key: %s. Its daemon says so when it is clean: if that is only stopped, start it. Where there is none any more, run on that host: artio-keyringd -index <file> -delete-index, and then on the primary's: artio-keyringd clean -forget index:%s -by <who>", some(missing), name)
	}
	r.log.Info("every index file is clean", "run", r.id, "files", len(clean))
	return nil
}

// sameFile is the first index file that did not answer, and where one with the same path did, if any: a host that was given
// another name has both.
func (r *run) sameFile(ctx context.Context, clean []string) (name, twin string, err error) {
	if err := r.db.QueryRow(ctx, `SELECT m.name, coalesce((SELECT c.about FROM clean_place c WHERE c.kind = 'index' AND c.name = ANY ($1) AND c.about <> m.about
			AND regexp_replace(c.about, ' on [^ ]*$', '') = regexp_replace(m.about, ' on [^ ]*$', '') ORDER BY c.last_seen DESC LIMIT 1), '')
		FROM clean_place m WHERE m.kind = 'index' AND m.name <> ALL ($1) ORDER BY m.last_seen LIMIT 1`, clean).Scan(&name, &twin); err != nil {
		return "", "", fmt.Errorf("remains: which index file did not answer: %w", err)
	}
	return name, twin, nil
}

// logs lets the log go on every side, up to a place after the last page was overwritten.
func (r *run) logs(ctx context.Context) error {
	there, err := r.both(ctx, "settings", nil, func() error {
		if err := r.conf.set(ctx); err != nil {
			return err
		}
		// One that was at work when the setting came could still use an old file again.
		_, err := r.super.Exec(ctx, `CHECKPOINT`)
		return err
	})
	if err != nil {
		return err
	}
	here, err := r.logState(ctx, false)
	if err != nil {
		return err
	}
	loaded := []string{here.Loaded, there.Log.Loaded}
	last := max(here.Newest, there.Log.Newest)
	// Go through every file that any side had, and one more: only a file with a number above
	// them all was made anew.
	deadline := time.Now().Add(r.Log)
	for switched := 0; ; switched++ {
		if _, err := r.super.Exec(ctx, `SELECT pg_switch_wal()`); err != nil {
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
	// Each side's checkpoint removes what is older than the one before it on the other.
	for range 2 {
		if err := r.level(ctx); err != nil {
			return err
		}
		if there, err = r.both(ctx, "log", nil, func() (err error) { here, err = r.logState(ctx, true); return err }); err != nil {
			return err
		}
	}
	for i, st := range []LogState{here, there.Log} {
		where := []string{"on the primary", "on the standby"}[i]
		switch {
		case st.Loaded != loaded[i]:
			return pending("the server read its configuration again %s while the log was let go, so the settings may not have held", where)
		case st.Oldest <= last:
			return pending("old log is still there %s: its files begin at %d, and were to go up to %d", where, st.Oldest, last)
		case st.Old != "":
			return pending("the file %s of the log %s has old contents ahead of where the log is", st.Old, where)
		}
	}
	r.log.Info("the log is new on every side", "run", r.id)
	return r.conf.unset(ctx)
}

// level brings every side's files to where the database is now.
func (r *run) level(ctx context.Context) error {
	_, err := r.super.Exec(ctx, `CHECKPOINT`)
	return err
}

// evidence says of the erasures that this run or an earlier one saw that they are gone from the
// live store: a whole pass has begun since. It is one commit that the standby has, on the timeline
// that the run began on.
func (r *run) evidence(ctx context.Context) error {
	if err := r.stillThere(ctx); err != nil {
		return err
	}
	if err := r.alone(ctx); err != nil {
		return err
	}
	// Once more: a daemon can have come with a file of its own since this was asked.
	if err := r.indexes(ctx); err != nil {
		return err
	}
	var notes, gone int64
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
		tag, err := tx.Exec(ctx, `DELETE FROM erased_note WHERE run <= $1`, r.id)
		if err != nil {
			return err
		}
		notes = tag.RowsAffected()
		if tag, err = tx.Exec(ctx, `UPDATE erasure_event e SET live_store_gone_at = now(), live_store_relied_on = `+Words+`
			 WHERE live_store_gone_at IS NULL AND live_store_run <= $1`, r.id); err != nil {
			return err
		}
		gone = tag.RowsAffected()
		_, err = tx.Exec(ctx, `
			UPDATE clean_run SET ended_at = now(), outcome = 'clean', why = '', relied_on = (
			       SELECT jsonb_agg(DISTINCT o) FROM erasure_event e, jsonb_array_elements(e.live_store_relied_on) o WHERE e.live_store_gone_at = now())
			 WHERE id = $1`, r.id)
		return err
	})
	if err != nil {
		return err
	}
	r.log.Info("evidence", "run", r.id, "erasures_gone", gone, "notes_done_with", notes)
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
	Found []Found   `json:"found,omitempty"`
	Marks int       `json:"marks,omitempty"`
	Dirty []int64   `json:"dirty,omitempty"`
	Log   LogState  `json:"log,omitzero"`
	Look  LookState `json:"look,omitzero"`
	Indexes
	Files []string `json:"files,omitempty"` // that are still there
	// Feeds are standbys of the standby.
	Feeds []string `json:"feeds,omitempty"`
	// Server is that side's own name.
	Server string `json:"server,omitempty"`
	// Looks is that this side knows the second look (second.go). A release before it does not.
	Looks bool `json:"looks,omitempty"`
	// Why is what keeps that side from an answer.
	Why string `json:"why,omitempty"`
}

// ask puts a question for the standby's host, of the place that the log is at now.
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
		return 0, fmt.Errorf("remains: asking the standby's host: %w", err)
	}
	return r.step, nil
}

// both asks the standby's host, does the same here meanwhile, and returns its answer.
func (r *run) both(ctx context.Context, what string, arg any, here func() error) (there Findings, err error) {
	return r.bothWithin(ctx, 0, what, arg, here)
}

// errNoAnswer is that the standby's host did not answer in the time that it had.
var errNoAnswer = errors.New("remains: no answer from the standby's host")

// bothWithin gives the standby's host so long after this side has done its part, or all the time that it takes.
func (r *run) bothWithin(ctx context.Context, limit time.Duration, what string, arg any, here func() error) (there Findings, err error) {
	step, err := r.ask(ctx, what, arg)
	if err != nil {
		return there, err
	}
	if err := here(); err != nil {
		return there, err
	}
	var raw []byte
	deadline := time.Now().Add(limit)
	if err := until(ctx, func() (bool, error) {
		if limit > 0 && time.Now().After(deadline) {
			return false, errNoAnswer
		}
		err := r.db.QueryRow(ctx, `SELECT answer FROM clean_answer WHERE run = $1 AND step = $2`, r.id, step).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			if err := r.stillThere(ctx); err != nil {
				return false, err
			}
			return false, r.atWork(ctx)
		}
		return err == nil, err
	}, ""); err != nil {
		return there, err
	}
	if err := json.Unmarshal(raw, &there); err != nil {
		return there, fmt.Errorf("remains: the standby's answer: %w", err)
	}
	if there.Why != "" {
		return there, pending("on the standby: %s", there.Why)
	}
	return there, nil
}
