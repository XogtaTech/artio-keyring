package shardidx

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func build(t *testing.T, n int) (*Reader, []Entry) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "index")
	var vid [16]byte
	copy(vid[:], "vault-0000000001")

	w, err := Create(path, vid)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]Entry, 0, n)
	for i := 0; i < n; i++ {
		e := Entry{
			Subject:   fmt.Sprintf("cust:%d", i),
			Canonical: fmt.Sprintf("MC:%d", i/3),
			KeyID:     fmt.Sprintf("dek-%08d", i),
			Wrapped:   []byte(fmt.Sprintf("wrapped-key-material-for-%d", i)),
		}
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
		want = append(want, e)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r, want
}

// Every subject written comes back, with every field intact. Run over more than
// one stride so the sparse search is exercised rather than skipped.
func TestEverySubjectIsFoundAcrossStrides(t *testing.T) {
	const n = SparseStride*3 + 17
	r, want := build(t, n)
	if r.Count() != n {
		t.Fatalf("count = %d, want %d", r.Count(), n)
	}
	for _, e := range want {
		got, ok := r.Lookup(e.Subject)
		if !ok {
			t.Fatalf("%s not found", e.Subject)
		}
		if got.Canonical != e.Canonical || got.KeyID != e.KeyID ||
			string(got.Wrapped) != string(e.Wrapped) {
			t.Fatalf("%s = %+v, want %+v", e.Subject, got, e)
		}
	}
}

// A subject the index does not hold is reported absent rather than answered
// with a neighbour, which a binary search that forgets to compare would do.
func TestAbsentSubjectsAreNotAnswered(t *testing.T) {
	r, _ := build(t, SparseStride+5)
	for _, s := range []string{"cust:999999", "", "cust:", "CUST:1", "patient:1"} {
		if _, ok := r.Lookup(s); ok {
			t.Errorf("%q was answered, want absent", s)
		}
	}
}

// The resident structure is the sparse index, and it is a fraction of the
// entries — this is the whole point of the layout.
func TestResidentSparseIndexIsAFractionOfTheEntries(t *testing.T) {
	const n = SparseStride * 8
	r, _ := build(t, n)
	if len(r.sparse) > n/SparseStride+1 {
		t.Errorf("sparse holds %d of %d entries, want about one in %d",
			len(r.sparse), n, SparseStride)
	}
	// The bytes that matter: 24 an entry resident, against the file's size.
	resident := len(r.sparse) * EntryLen
	if resident*100 > n*EntryLen {
		t.Errorf("resident %d bytes is not small against %d mapped", resident, n*EntryLen)
	}
}

func TestAnEmptyIndexAnswersNothing(t *testing.T) {
	r, _ := build(t, 0)
	if r.Count() != 0 {
		t.Fatalf("count = %d", r.Count())
	}
	if _, ok := r.Lookup("cust:1"); ok {
		t.Error("an empty index answered a lookup")
	}
}

func TestADuplicateSubjectIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index")
	w, err := Create(path, [16]byte{})
	if err != nil {
		t.Fatal(err)
	}
	e := Entry{Subject: "cust:1", Wrapped: []byte("k")}
	if err := w.Add(e); err != nil {
		t.Fatal(err)
	}
	if err := w.Add(e); err == nil {
		t.Error("the same subject was added twice without complaint")
	}
}

// A file that is not one of ours, or is cut short, is refused rather than
// mapped and misread.
func TestAForeignOrTruncatedFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	foreign := filepath.Join(dir, "foreign")
	if err := os.WriteFile(foreign, make([]byte, 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(foreign); err == nil {
		t.Error("a file with no magic was opened")
	}

	path := filepath.Join(dir, "index")
	w, _ := Create(path, [16]byte{})
	for i := 0; i < 10; i++ {
		_ = w.Add(Entry{Subject: fmt.Sprintf("cust:%d", i), Wrapped: []byte("k")})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	full, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cut := filepath.Join(dir, "cut")
	if err := os.WriteFile(cut, full[:HeaderLen+2*EntryLen], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(cut); err == nil {
		t.Error("a truncated index was opened")
	}
}

// The index names the database it was built from, so one left behind by a
// replaced vault can be refused instead of served.
func TestTheIndexNamesItsVault(t *testing.T) {
	r, _ := build(t, 4)
	var want [16]byte
	copy(want[:], "vault-0000000001")
	if r.VaultID() != want {
		t.Errorf("vault id = %q, want %q", r.VaultID(), want)
	}
}
