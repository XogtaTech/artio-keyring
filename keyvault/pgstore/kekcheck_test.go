package pgstore

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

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
func blocksRead(t *testing.T, conn *pgxpool.Conn, mode, query string, version int) int {
	t.Helper()
	ctx := context.Background()
	for _, q := range []string{"DEALLOCATE ALL", "SET plan_cache_mode = " + mode, "PREPARE sample(int) AS " + query} {
		if _, err := conn.Conn().PgConn().Exec(ctx, q).ReadAll(); err != nil {
			t.Fatal(err)
		}
	}
	res, err := conn.Conn().PgConn().Exec(ctx,
		fmt.Sprintf("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE sample(%d)", version)).ReadAll()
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

// A start costs a few index entries and not a scan, for a version that is
// absent, nearly drained or common, when the statistics are from before the
// rotation, and with either kind of plan.
func TestCheckKEKsDoesNotScanTheTable(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	for _, q := range []string{
		`ALTER TABLE subject SET (autovacuum_enabled = off)`,
		`ALTER TABLE retained_copy SET (autovacuum_enabled = off)`,
		`INSERT INTO subject (subject_id, canonical_id, key_id, dek_ct, dek_version)
		 SELECT id, id, id, decode(repeat(md5(id), 4), 'hex'), 1
		   FROM (SELECT 'c:' || lpad(i::text, 9, '0') AS id FROM generate_series(1, 100000) i) x`,
		`INSERT INTO retained_copy (subject_id, dek_ct, dek_version, class, expires_at)
		 SELECT subject_id, dek_ct, 1, 'aml', now() FROM subject`,
		`ANALYZE subject, retained_copy`, // every key under version 1
		`UPDATE subject SET dek_version = 2 WHERE subject_id <= 'c:000099997'`,
		`VACUUM subject`, // and the statistics still say so
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	const most = 60 // the table is over two thousand blocks
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for what, version := range map[string]int{"nearly drained": 1, "common": 2, "absent": 3} {
			if n := blocksRead(t, conn, mode, operationalSampleSQL, version); n > most {
				t.Errorf("%s, %s: the operational sample read %d blocks, want at most %d", mode, what, n, most)
			}
		}
		// Retained copies have no index by version. What must not happen is the
		// join scanning subject for the five it found.
		if n := blocksRead(t, conn, mode, restrictedSampleSQL, 1); n > most {
			t.Errorf("%s: the restricted sample read %d blocks, want at most %d", mode, n, most)
		}
	}

	set, err := subjectkey.NewSet(s.op.KEK(1), randomKEK(t, "operational", 2), randomKEK(t, "operational", 3))
	if err != nil {
		t.Fatal(err)
	}
	// Three rows of version 1 are left, at the end of the table: found, and
	// (being random bytes) not opened.
	c, err := s.checkKEK(ctx, kekCheckTimeout, set, 1, operationalSampleSQL)
	if err != nil || !c.Sampled || c.Rows != 3 || c.Opened != 0 {
		t.Errorf("nearly drained: %+v, %v", c, err)
	}
	if c, err = s.checkKEK(ctx, kekCheckTimeout, set, 3, operationalSampleSQL); err != nil || !c.Sampled || c.Rows != 0 {
		t.Errorf("absent: %+v, %v", c, err)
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
