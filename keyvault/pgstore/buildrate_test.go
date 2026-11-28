package pgstore

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// Numbers, not assertions: how fast BuildIndex turns table rows into a file,
// how big the file is per subject, and how long a Load from it takes. Skipped
// unless ARTIO_KEYRING_BENCH_ROWS is set, because it fills the table with synthetic
// rows (a 60-byte wrap, a key id in the derived form, two sightings each).
//
//	ARTIO_KEYRING_BENCH_ROWS=1000000 go test ./pgstore -run BuildRate -v
func TestBuildRateAndLoadTime(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("ARTIO_KEYRING_BENCH_ROWS"))
	if n == 0 {
		t.Skip("set ARTIO_KEYRING_BENCH_ROWS to run")
	}
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO subject (subject_id, canonical_id, key_id, dek_ct, dek_version)
		SELECT 'cust:' || g, 'cust:' || g,
		       'dek-' || substr(translate(encode(sha256(('k' || g)::bytea), 'base64'), '+/=', '-_'), 1, 12),
		       decode(substr(encode(sha256(('c' || g)::bytea), 'hex') || encode(sha256(('d' || g)::bytea), 'hex'), 1, 120), 'hex'),
		       1
		  FROM generate_series(1, $1) g`, n); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO dataset_sighting (subject_id, dataset)
		SELECT 'cust:' || g, d FROM generate_series(1, $1) g, unnest(ARRAY['orders','claims']) d`, n); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `ANALYZE subject; ANALYZE dataset_sighting`); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "bench.idx")
	t0 := time.Now()
	built, err := s.BuildIndex(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	build := time.Since(t0)
	fi, _ := os.Stat(path)

	r := secondStore(t, s)
	r.UseMappedIndex(path)
	t1 := time.Now()
	if err := r.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	load := time.Since(t1)
	if mapped, delta := r.IndexCoverage(); mapped != built || delta != 0 {
		t.Errorf("mapped %d delta %d, built %d", mapped, delta, built)
	}
	t.Logf("%d subjects: file %.2f bytes per subject, BuildIndex %s (%.0f subjects/s), Load %s",
		built, float64(fi.Size())/float64(built), build.Round(time.Millisecond),
		float64(built)/build.Seconds(), load.Round(time.Millisecond))
}
