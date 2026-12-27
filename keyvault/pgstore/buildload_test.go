package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/shardidx"
	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// A file is read in pieces while people come, are erased, linked and rotated, before the place where
// the build is and behind it. Afterwards every record is compared with the table, and a daemon
// that starts with the file gives everybody the key that they have.
func TestABuildWhileTheTableChanges(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	n := func(i int) string { return fmt.Sprintf("p:%05d", i) }
	var all []string
	for i := 0; i < 4000; i += 2 { // the odd ones come later
		all = append(all, n(i))
	}
	deks := map[string][]byte{} // what everybody was first given
	var mu sync.Mutex
	give := func(ids []string) error {
		got, err := s.Keys(ctx, "orders", ids)
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		for i, id := range ids {
			if had := deks[id]; had != nil && !bytes.Equal(had, got[i].DEK) {
				return fmt.Errorf("%s got a second key", id)
			}
			deks[id] = bytes.Clone(got[i].DEK)
		}
		return nil
	}
	if err := give(all); err != nil {
		t.Fatal(err)
	}
	grow(t, s, 2)

	// One transaction that is open from before the build, and ends when its piece was read.
	early, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = early.Rollback(ctx) }()
	var began time.Time
	if err := early.QueryRow(ctx, `SELECT now()`).Scan(&began); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)

	gone := map[string]bool{}
	var steps atomic.Int64 // that the others have made
	pieces, busy, stop := 0, sync.WaitGroup{}, make(chan struct{})
	buildPiece = 100
	afterPiece = func(last string) {
		pieces++
		var at int
		if _, err := fmt.Sscanf(last, "p:%05d", &at); err != nil && pieces <= 8 {
			t.Error(err)
		}
		step := func(err error) {
			if err != nil {
				t.Error(err)
			}
		}
		switch pieces {
		case 1:
			step(give([]string{n(1), n(at + 501), "z:new"}))
		case 3:
			for _, id := range []string{n(2), n(at + 600)} { // read already, and not yet
				_, err := s.Shred(ctx, id, "DSR")
				step(err)
				gone[id] = true
			}
		case 5:
			for _, p := range [][2]string{{n(4), n(at + 800)}, {n(at + 802), n(6)}, {n(8), n(10)}} {
				_, err := s.Link(ctx, p[0], p[1], "mdm", "ticket")
				step(err)
			}
		case 7:
			_, err := s.Rotate(ctx, 1, approved(1, 2), 500, 0, nil)
			step(err)
		case 8:
			// Written long ago by the clock of the table, and seen only now.
			_, err := early.Exec(ctx, `INSERT INTO identity_link (subject_id, master_id, authority, reference) VALUES ($1, $2, 'mdm', 'early')`, n(12), n(14))
			step(err)
			_, err = early.Exec(ctx, `UPDATE subject SET canonical_id = $2 WHERE subject_id = $1`, n(12), n(14))
			step(err)
			step(early.Commit(ctx))
			// And others go on by themselves.
			for w := range 3 {
				busy.Add(1)
				go func() {
					defer busy.Done()
					at := uint64(w) // a mixed order, the same each time
					pick := func(n int) int {
						at = at*6364136223846793005 + 1
						return int(at>>33) % n
					}
					for {
						select {
						case <-stop:
							return
						default:
						}
						steps.Add(1)
						switch pick(3) {
						case 0:
							step(give([]string{n(2001 + 2*(pick(300)*3+w))}))
						case 1:
							id := n(1000 + 2*(pick(100)*3+w))
							if _, err := s.Shred(ctx, id, "DSR"); err != nil {
								var was *ErrShredded
								if !errors.As(err, &was) {
									step(err)
								}
							}
							mu.Lock()
							gone[id] = true
							mu.Unlock()
						case 2:
							a, b := n(2400+4*(pick(60)*3+w)), n(2402+4*(pick(60)*3+w))
							if _, err := s.Link(ctx, a, b, "mdm", "ticket"); err != nil {
								continue // linked already, one way or the other
							}
						}
					}
				}()
			}
		}
	}
	// However little the machine has to spare, the others get something done between two pieces.
	each := afterPiece
	afterPiece = func(last string) {
		each(last)
		for want, until := steps.Load()+12, time.Now().Add(10*time.Second); pieces > 8 && steps.Load() < want && time.Now().Before(until); {
			time.Sleep(time.Millisecond)
		}
	}
	margin := watermarkMargin
	watermarkMargin = time.Microsecond // or it alone would be older than the one that was open
	defer func() { buildPiece, afterPiece, watermarkMargin = 20_000, nil, margin }()
	path := filepath.Join(t.TempDir(), "resolve.idx")
	built, err := s.BuildIndex(ctx, path)
	close(stop)
	busy.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if t.Failed() {
		return
	}
	if pieces < 15 || len(gone) < 20 {
		t.Fatalf("%d pieces and %d erased: this shows nothing", pieces, len(gone))
	}

	r, err := shardidx.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.VerifyKeyed(); err != nil {
		t.Fatal(err)
	}
	if !time.Unix(0, r.Watermark()).Before(began) {
		t.Errorf("the file claims to know what a transaction did that began before it (%v, %v)", time.Unix(0, r.Watermark()), began)
	}
	// Read already when they were erased, linked, and linked by the one from before.
	for _, id := range []string{n(2), n(4), n(8), n(12)} {
		if _, st := r.LookupKeyed(id); st == shardidx.KeyedLive {
			t.Errorf("%s was erased or linked during the build, and the file has a key for them", id)
		}
	}
	moved := map[string]bool{} // linked since, and so left out
	rows, err := pool.Query(ctx, linkedSinceSQL, time.Unix(0, r.Watermark()).UTC())
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		moved[id] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows, err = pool.Query(ctx, `SELECT subject_id, canonical_id, coalesce(key_id, ''), coalesce(dek_version, 0), dek_ct, shredded_at IS NOT NULL, created_at FROM subject`)
	if err != nil {
		t.Fatal(err)
	}
	var live, old, absent, erased, elsewhere int
	for rows.Next() {
		var id, canon, keyID string
		var version int
		var ct []byte
		var dead bool
		var created time.Time
		if err := rows.Scan(&id, &canon, &keyID, &version, &ct, &dead, &created); err != nil {
			t.Fatal(err)
		}
		rec, st := r.LookupKeyed(id)
		switch {
		case st != shardidx.KeyedLive:
			absent++
			if !dead && canon == id && len(ct) > 0 && created.UnixNano() <= r.Watermark() && !moved[id] {
				t.Errorf("%s was there before the build and is not in the file", id)
			}
		case dead:
			erased++ // after the file had its name: its tombstone refuses, and the run zeroes it
		case canon != id:
			elsewhere++ // the same: Load distrusts it
		default:
			live++
			if rec.KeyID != keyID {
				t.Errorf("%s: the file has the key %s, and the table %s", id, rec.KeyID, keyID)
			}
			if rec.Version == version {
				if !bytes.Equal(rec.CT, ct) {
					t.Errorf("%s: another wrap of the same version", id)
				}
				continue
			}
			old++
			if rec.Version != 1 || version != 2 {
				t.Errorf("%s: version %d in the file and %d in the table", id, rec.Version, version)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	t.Logf("%d built; in the file are %d with the table's key, %d of them in the wrap from before the rotation; %d have no record, %d were erased and %d linked after it had its name", built, live, old, absent, erased, elsewhere)
	if live < 1000 || old == 0 {
		t.Error("this shows nothing")
	}

	// A daemon that starts with it, and has to be right about everybody.
	d := reload(t, s, path)
	var before, after int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM subject WHERE dek_ct IS NOT NULL`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for id, dek := range deks {
		var canon string
		var dead bool
		if err := pool.QueryRow(ctx, `SELECT canonical_id, shredded_at IS NOT NULL FROM subject WHERE subject_id = $1`, id).Scan(&canon, &dead); err != nil {
			t.Fatal(err)
		}
		if k, _, ok, was := d.index.ResolveKey(id); dead && (ok || !was) || canon != id && ok {
			t.Errorf("%s, erased %v and linked to %s, is answered from memory with %v", id, dead, canon, k.keyID)
		}
		got, err := d.Keys(ctx, "orders", []string{id})
		if dead {
			var was *ErrShredded
			if !errors.As(err, &was) {
				t.Errorf("%s is erased and got %v, %v", id, got, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if canon != id {
			dek = deks[canon]
		}
		if !bytes.Equal(got[0].DEK, dek) {
			t.Errorf("%s, of %s, got another key", id, canon)
		}
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM subject WHERE dek_ct IS NOT NULL`).Scan(&after); err != nil || before != after {
		t.Errorf("%d keys, and %d after everybody was asked for (%v)", before, after, err)
	}
}

// A transaction that begins just when the build looks which are open, and that links somebody after
// their piece was read, is younger than the watermark says: a reader hears of it.
func TestALinkThatBeganWhileTheWatermarkWasRead(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	want, err := s.Keys(ctx, "orders", subjectsN(4))
	if err != nil {
		t.Fatal(err)
	}
	margin := watermarkMargin
	defer func() { watermarkMargin, afterClock, afterPiece = margin, nil, nil }()
	watermarkMargin = time.Microsecond // the order alone has to do it
	tx, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Release()
	step := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	afterClock = func() { step(`BEGIN`) }
	afterPiece = func(string) {
		step(`INSERT INTO identity_link (subject_id, master_id, authority, reference) VALUES ('customer:1', 'customer:2', 'mdm', 'just then')`)
		step(`UPDATE subject SET canonical_id = 'customer:2' WHERE subject_id = 'customer:1'`)
		// Not over before the file has its name, or the build itself would see it.
		afterPiece = nil
	}
	path := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	step(`COMMIT`)
	r := reload(t, s, path)
	if k, _, ok, _ := r.index.ResolveKey("customer:1"); ok {
		t.Errorf("the key %s of somebody who was linked is answered from the file", k.keyID)
	}
	got, err := r.Keys(ctx, "orders", []string{"customer:1"})
	if err != nil || !bytes.Equal(got[0].DEK, want[2].DEK) {
		t.Errorf("customer:1 is not given the key of customer:2 (%v)", err)
	}
}

// The watermark keeps its distance, and goes back further when it may not see everything.
func TestTheWatermarkIsBeforeEverythingOpen(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	at := func(s *Store) time.Duration {
		t.Helper()
		var now time.Time
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		w, err := s.beforeAllOpen(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return now.Sub(w)
	}
	if d := at(s); d < watermarkMargin-time.Second {
		t.Errorf("it is %v before now", d)
	}
	name := fmt.Sprintf("other_%d", time.Now().UnixNano())
	do(t, pool, `CREATE ROLE `+name+` LOGIN PASSWORD 'other'`)
	defer do(t, pool, `DROP ROLE `+name)
	c, err := pgxpool.ParseConfig(os.Getenv("ARTIO_KEYRING_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	c.ConnConfig.User, c.ConnConfig.Password = name, "other"
	other, err := pgxpool.NewWithConfig(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if d := at(&Store{pool: other}); d < resyncOverlap-time.Second {
		t.Errorf("a role that may not see what others do has it %v before now", d)
	}
}

// Each night it is asked whether a build pays, and that does not read the whole table.
func TestAskingWhetherItPaysReadsLittle(t *testing.T) {
	_, pool := testStore(t)
	ctx := context.Background()
	do(t, pool,
		`INSERT INTO subject (subject_id, canonical_id, created_at) SELECT 'p:' || i, 'p:' || i, now() - interval '1 day' + i * interval '1 second' FROM generate_series(1, 80000) i`,
		`INSERT INTO identity_link (subject_id, master_id, authority, reference, linked_at) SELECT 'p:' || i, 'p:' || i + 1, 'mdm', 'ref', now() - i * interval '1 hour' FROM generate_series(1, 200) i`,
		`VACUUM ANALYZE subject`, `ANALYZE identity_link`)
	for name, q := range map[string]string{"by when they came": youngSQL, "by when they were linked": oldAndLinkedSQL} {
		rows, err := pool.Query(ctx, `EXPLAIN `+strings.ReplaceAll(q, "$1", `(now() - interval '3 hours')`))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		if all := strings.Join(plan, "\n"); strings.Contains(all, "Seq Scan on subject") {
			t.Errorf("%s:\n%s", name, all)
		}
	}
}

// A build that waits for another holds up no VACUUM. When it is its turn it looks again: a clean-up
// can have begun, and the other can have built what was wanted.
func TestABuildThatWaitsForAnother(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if _, err := s.Keys(ctx, "orders", subjectsN(50)); err != nil {
		t.Fatal(err)
	}
	other, err := s.namedConn(ctx, "another build")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close(ctx) }()
	exec := func(c *pgx.Conn, q string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "resolve.idx")
	for _, c := range []struct {
		name, why string
		meanwhile func() (after func())
	}{
		{"a clean-up began", "the clean-up", func() func() {
			c, err := s.namedConn(ctx, "a clean-up")
			if err != nil {
				t.Fatal(err)
			}
			exec(c, `SELECT pg_advisory_lock(hashtextextended('artio-keyringd -migrate ' || current_schema(), 0))`)
			return func() {
				exec(c, `SELECT pg_advisory_unlock_all()`) // a session that was closed can have it for a moment still
				_ = c.Close(ctx)
			}
		}},
		{"the other built it", "50 people are in it and 0 are not", func() func() {
			exec(other, `SELECT pg_advisory_unlock_all()`)
			if _, err := s.BuildIndex(ctx, path); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}},
	} {
		exec(other, `SELECT pg_advisory_lock($1, 0)`, int32(remains.IndexBuildLock))
		type result struct {
			paid bool
			why  string
			err  error
		}
		done := make(chan result, 1)
		go func() {
			_, paid, why, err := s.BuildIndexWhenItPays(ctx, path)
			done <- result{paid, why, err}
		}()
		// It has been refused the lock, and waits.
		for held, until := 0, time.Now().Add(20*time.Second); ; time.Sleep(5 * time.Millisecond) {
			var waits, snapshot bool
			if err := pool.QueryRow(ctx, `SELECT coalesce(bool_or(query LIKE '%advisory_lock%' AND state = 'idle'), false), coalesce(bool_or(query LIKE '%advisory_lock%' AND backend_xmin IS NOT NULL), false)
				FROM pg_stat_activity WHERE application_name = 'artio-keyringd -build-index' AND datname = current_database()`).Scan(&waits, &snapshot); err != nil {
				t.Fatal(err)
			}
			if waits {
				break
			}
			if snapshot {
				held++
			}
			if held > 100 || time.Now().After(until) {
				t.Fatalf("%s: the build that waits holds a snapshot (%v)", c.name, snapshot)
			}
		}
		after := c.meanwhile()
		exec(other, `SELECT pg_advisory_unlock_all()`)
		got := <-done
		after()
		if got.err != nil || got.paid || !strings.Contains(got.why, c.why) {
			t.Errorf("%s: built %v, %q (%v)", c.name, got.paid, got.why, got.err)
		}
	}
}

// A build each night does what is worth it, and nothing beside a clean-up.
func TestWhenAnIndexPays(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	subs := subjectsN(1100)
	path := filepath.Join(t.TempDir(), "resolve.idx")
	pays := func(want bool, words string) {
		t.Helper()
		got, why, err := s.IndexPays(ctx, path)
		if err != nil || got != want || !bytes.Contains([]byte(why), []byte(words)) {
			t.Errorf("it pays: %v, %q (%v); want %v, %q", got, why, err, want, words)
		}
	}
	if _, err := s.Keys(ctx, "orders", subs[:1000]); err != nil {
		t.Fatal(err)
	}
	pays(true, "none that can be used")
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	pays(false, "1000 people are in it and 0 are not")
	if _, err := s.Keys(ctx, "orders", subs[1000:1050]); err != nil {
		t.Fatal(err)
	}
	pays(false, "50 are not")
	if _, err := s.Keys(ctx, "orders", subs[1050:]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Keys(ctx, "orders", []string{"x:1", "x:2", "x:3", "x:4", "x:5", "x:6", "x:7", "x:8", "x:9", "x:10", "x:11", "x:12"}); err != nil {
		t.Fatal(err)
	}
	pays(true, "112 are not")
	c, err := s.namedConn(ctx, "a clean-up")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended('artio-keyringd -migrate ' || current_schema(), 0))`); err != nil {
		t.Fatal(err)
	}
	pays(false, "the clean-up")
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}

	// The clean-up of a vault in another database of the same server is none of this one's.
	name := fmt.Sprintf("other_vault_%d", time.Now().UnixNano())
	do(t, pool, `CREATE DATABASE `+name)
	defer do(t, pool, `DROP DATABASE `+name)
	conf := pool.Config().ConnConfig.Copy()
	conf.Database = name
	o, err := pgx.ConnectConfig(ctx, conf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended('artio-keyringd -migrate ' || $1, 0))`, pool.Config().ConnConfig.RuntimeParams["search_path"]); err != nil {
		t.Fatal(err)
	}
	pays(true, "112 are not")
	if err := o.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
