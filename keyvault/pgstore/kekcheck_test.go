package pgstore

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
)

func randomKEK(t *testing.T, label string, version int) *subjectkey.KEK {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	k, err := subjectkey.NewKEK(raw, version, label)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func randomSet(t *testing.T, label string) *subjectkey.Set {
	t.Helper()
	set, err := subjectkey.NewSet(randomKEK(t, label, 1))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// A KMS opens whatever was wrapped with it, so the rows are what say whether
// it was the right KEK.
func TestCheckKEKsFindsTheWrongKEK(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	if _, err := s.CheckKEKs(ctx); err != nil {
		t.Fatalf("an empty vault: %v", err)
	}
	if _, err := s.Keys(ctx, "d", []string{"customer:1", "customer:2"}); err != nil {
		t.Fatal(err)
	}
	// A copy sealed for another name of the same person, as a link leaves one.
	dek := make([]byte, subjectkey.DEKBytes)
	ct, _, err := s.restricted.Wrap("customer:2", dek)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE subject SET canonical_id = 'customer:2' WHERE subject_id = 'customer:1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO retained_copy (subject_id, dek_ct, dek_version, class, expires_at)
		VALUES ('customer:1', $1, 1, 'aml', $2)`, ct, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckKEKs(ctx); err != nil {
		t.Fatalf("the right KEKs: %v", err)
	}

	op, restricted := s.op, s.restricted
	s.op = randomSet(t, "operational")
	if _, err := s.CheckKEKs(ctx); err == nil || !strings.Contains(err.Error(), "operational KEK version 1") {
		t.Errorf("wrong operational KEK: err = %v", err)
	}
	s.op, s.restricted = op, randomSet(t, "restricted")
	if _, err := s.CheckKEKs(ctx); err == nil || !strings.Contains(err.Error(), "restricted KEK version 1") {
		t.Errorf("wrong restricted KEK: err = %v", err)
	}
	s.restricted = restricted

	// One damaged row does not condemn a KEK.
	if _, err := pool.Exec(ctx, `UPDATE subject SET dek_ct = '\x00' WHERE subject_id = 'customer:1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckKEKs(ctx); err != nil {
		t.Errorf("one damaged row: %v", err)
	}
}

// blocksRead runs query as a prepared statement and reports how many blocks it
// touched, which is what a scan of the whole table shows whatever the machine.
func blocksRead(t *testing.T, conn *pgxpool.Conn, mode, query, types string, args ...any) int {
	t.Helper()
	ctx := context.Background()
	for _, q := range []string{"DEALLOCATE ALL", "SET plan_cache_mode = " + mode, "PREPARE sample(" + types + ") AS " + query} {
		if _, err := conn.Conn().PgConn().Exec(ctx, q).ReadAll(); err != nil {
			t.Fatal(err)
		}
	}
	var values []string
	for _, a := range args {
		values = append(values, fmt.Sprintf("'%v'", a))
	}
	res, err := conn.Conn().PgConn().Exec(ctx,
		"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE sample("+strings.Join(values, ", ")+")").ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var plan []struct {
		Plan struct {
			Hit  int `json:"Shared Hit Blocks"`
			Read int `json:"Shared Read Blocks"`
		}
	}
	if err := json.Unmarshal(res[0].Rows[0][0], &plan); err != nil {
		t.Fatal(err)
	}
	return plan[0].Plan.Hit + plan[0].Plan.Read
}

// A start costs a few index entries and not a scan, before a rotation, in its middle and at its
// end, with either kind of plan, and with statistics from before it. A transaction that is
// older than all of it stays open, so no VACUUM removes the entries of a row that has moved.
// That is the worst there is, and it is the same whatever else runs on the server.
func TestCheckKEKsDoesNotScanTheTable(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	do := func(queries ...string) {
		t.Helper()
		for _, q := range queries {
			if _, err := pool.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
	}
	do(`ALTER TABLE subject SET (autovacuum_enabled = off)`,
		`ALTER TABLE retained_copy SET (autovacuum_enabled = off)`,
		`INSERT INTO subject (subject_id, canonical_id, key_id, dek_ct, dek_version)
		 SELECT id, id, id, decode(repeat(md5(id), 4), 'hex'), 1
		   FROM (SELECT 'c:' || lpad(i::text, 9, '0') AS id FROM generate_series(1, 100000) i) x`,
		`INSERT INTO retained_copy (subject_id, dek_ct, dek_version, class, expires_at)
		 SELECT subject_id, dek_ct, 1, 'aml', now() FROM subject`,
		`ANALYZE subject, retained_copy`) // every key under version 1
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	old, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Rollback(ctx) }()
	if _, err := old.Exec(ctx, `SELECT 1 FROM vault_state`); err != nil {
		t.Fatal(err)
	}

	const most, lowest, highest = 60, math.MinInt32, math.MaxInt32 // the table is over two thousand blocks
	for _, state := range []struct {
		name string
		do   []string
		held []int
		// The versions that have rows: each is found at once, and one without is not asked for here.
		has     []int
		lacking []int
	}{
		{"before a rotation", nil, []int{1, 2}, []int{1}, nil},
		{"in the middle", []string{`UPDATE subject SET dek_version = 2 WHERE subject_id <= 'c:000050000'`}, []int{1, 2}, []int{1, 2}, nil},
		{"three left", []string{`UPDATE subject SET dek_version = 2 WHERE dek_version = 1 AND subject_id <= 'c:000099997'`, `VACUUM subject`}, []int{1, 2}, []int{1, 2}, nil},
		{"all moved", []string{`UPDATE subject SET dek_version = 2 WHERE dek_version = 1`, `VACUUM subject`}, []int{1, 2}, []int{2}, nil},
		{"one left between two others", []string{`UPDATE subject SET dek_version = 3 WHERE subject_id < 'c:000100000'`, `VACUUM subject`}, []int{1, 2, 3}, []int{2, 3}, nil},
		{"and its KEK is not here", nil, []int{1, 3}, []int{3}, []int{2}},
	} {
		do(state.do...)
		var set []*subjectkey.KEK
		for _, v := range state.held {
			set = append(set, randomKEK(t, "operational", v))
		}
		if s.op, err = subjectkey.NewSet(set...); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			read := func(what string, from, to int, before string) {
				t.Helper()
				n := blocksRead(t, conn, mode, lastSubjectSQL, "int, int, text", from, to, before)
				t.Logf("%s, %s, %s: %d blocks", state.name, mode, what, n)
				if n > most {
					t.Errorf("%s, %s, %s: it read %d blocks, want at most %d", state.name, mode, what, n, most)
				}
			}
			for _, v := range state.has {
				read(fmt.Sprintf("a row under %d", v), v, v+1, "")
			}
			from := lowest
			for _, v := range append(slices.Clone(state.held), highest) {
				if from < v {
					read(fmt.Sprintf("one from %d to below %d", from, v), from, v, "")
				}
				from = v + 1
			}
			if n := blocksRead(t, conn, mode, operationalAboveSQL, "int", 3); n > most {
				t.Errorf("%s, %s: looking above the current version read %d blocks", state.name, mode, n)
			}
			// Retained copies have no index by version. What must not happen is the join scanning
			// subject for the five it found. Of each it reads the row's older forms too.
			if n := blocksRead(t, conn, mode, restrictedSampleSQL, "int", 1); n > 2*most {
				t.Errorf("%s, %s: the restricted sample read %d blocks", state.name, mode, n)
			}
		}
		c, err := s.coverageWithin(ctx, time.Minute)
		if err != nil || len(c.Unknown) > 0 || c.LacksUnknown {
			t.Fatalf("%s: %+v, %v", state.name, c, err)
		}
		if got, want := slices.Sorted(maps.Keys(c.Versions)), slices.Sorted(slices.Values(append(slices.Clone(state.has), state.lacking...))); !slices.Equal(got, want) {
			t.Errorf("%s: rows under %v, want %v", state.name, got, want)
		}
		missing, unknown, err := s.MissingKEKs(ctx, time.Minute)
		var lacks []int
		for _, m := range missing {
			lacks = append(lacks, m.Version)
		}
		if err != nil || len(unknown) > 0 || !slices.Equal(lacks, state.lacking) {
			t.Errorf("%s: it lacks %v, %v, %v, want %v", state.name, lacks, unknown, err, state.lacking)
		}
		// Random bytes, so none opens. Three are found where three are left, in time.
		if state.name == "three left" {
			if got, err := s.checkKEK(ctx, time.Minute, s.op, 1); err != nil || !got.Sampled || got.Rows != 3 || !got.Wrong() {
				t.Errorf("three left: %+v, %v", got, err)
			}
		}
	}
}

// What a start could not find out in time is open until it is found out, and then said: also
// that a KEK of before is a wrong one.
func TestWhatAStartLeavesOpenIsFinished(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	was := kekCheckTimeout
	kekCheckTimeout = 100 * time.Millisecond
	t.Cleanup(func() { kekCheckTimeout = was })
	if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
		t.Fatal(err)
	}
	var err error
	if s.op, err = subjectkey.NewSet(randomKEK(t, "operational", 2), randomKEK(t, "operational", 1)); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `LOCK TABLE subject IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	checks, err := s.CheckKEKs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	missing, unknown, err := s.MissingKEKs(ctx, kekCheckTimeout)
	if err != nil || len(missing) != 0 || !slices.Equal(unknown, []string{KindOperational}) || time.Since(began) > 5*time.Second {
		t.Fatalf("missing %v, unknown %v, %v after %s", missing, unknown, err, time.Since(began))
	}
	// Readiness does not wait for it either, and names nothing as retirable that is not known.
	s.StartCoverageRefresh(ctx, time.Hour, time.Minute)
	var snap CoverageSnapshot
	for range 100 {
		if snap, err = s.CachedCoverage(ctx); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil || !slices.Equal(snap.Unknown, []int{1, 2}) || !snap.LacksUnknown || len(s.RetirableFrom(snap)) != 0 {
		t.Errorf("the first snapshot is %+v, %v", snap, err)
	}

	var got []KEKCheck
	told := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.FinishKEKChecks(ctx, checks, unknown, 200*time.Millisecond, 10*time.Millisecond,
			func(c KEKCheck) { got = append(got, c) }, func([]MissingKEK) { told++ })
	}()
	time.Sleep(500 * time.Millisecond)
	if open := s.KEKsUnchecked(); open[KindOperational] != 3 || len(s.KEKsWrong()) != 0 {
		t.Errorf("while it is locked, open are %v", open)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	if len(got) != 3 || told != 1 || len(s.KEKsUnchecked()) != 0 {
		t.Errorf("then %+v, told %d times, and open are %v", got, told, s.KEKsUnchecked())
	}
	if wrong := s.KEKsWrong(); wrong[KindOperational] != 1 {
		t.Errorf("version 1 is not the KEK that wrapped the row, and wrong are %v", wrong)
	}
}

// The KEKs in use are asked about first: everybody new is put under those, and each of the others
// can take minutes.
func TestTheKEKInUseIsFinishedFirst(t *testing.T) {
	s, _ := testStore(t)
	grow(t, s, 3)
	growRestricted(t, s, 2)
	var asked []string
	s.FinishKEKChecks(context.Background(), []KEKCheck{
		{Kind: KindOperational, Version: 1}, {Kind: KindOperational, Version: 3}, {Kind: KindRestricted, Version: 1}, {Kind: KindRestricted, Version: 2},
	}, nil, time.Minute, time.Minute, func(c KEKCheck) { asked = append(asked, fmt.Sprint(c.Kind, " ", c.Version)) }, nil)
	if want := []string{"operational 3", "restricted 2", "operational 1", "restricted 1"}; !slices.Equal(asked, want) {
		t.Errorf("asked about %v, want %v", asked, want)
	}
}

// A sample that cannot finish in time is reported by kind and version, and is
// neither a pass nor a failure to start.
func TestCheckKEKsSaysWhatItCouldNotSample(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	was := kekCheckTimeout
	kekCheckTimeout = 100 * time.Millisecond
	t.Cleanup(func() { kekCheckTimeout = was })
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `LOCK TABLE retained_copy IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	got, err := s.CheckKEKs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []KEKCheck{
		{Kind: "operational", Version: 1, Sampled: true},
		{Kind: "restricted", Version: 1, Sampled: false},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// Rows under a version above the current one say that the newer KEK is missing
// here: serving would put new subjects back under the superseded one.
func TestCheckKEKsRefusesAnOlderVersion(t *testing.T) {
	for _, q := range []string{
		`UPDATE subject SET dek_version = 2`,
		`INSERT INTO retained_copy (subject_id, dek_ct, dek_version, class, expires_at) VALUES ('customer:1', '\x00', 2, 'aml', now())`,
	} {
		t.Run(strings.Fields(q)[0], func(t *testing.T) {
			s, pool := testStore(t)
			ctx := context.Background()
			if _, err := s.Keys(ctx, "d", []string{"customer:1"}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CheckKEKs(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CheckKEKs(ctx); err == nil || !strings.Contains(err.Error(), "above") {
				t.Errorf("err = %v, want a refusal of a version below the rows'", err)
			}
		})
	}
}
