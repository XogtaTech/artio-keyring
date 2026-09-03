package shardidx

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func build(t *testing.T, n int) (*Reader, []Entry) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "index")
	var vid [16]byte
	copy(vid[:], "vault-0000000001")

	w, err := Create(path, vid, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]Entry, 0, n)
	for i := 0; i < n; i++ {
		e := Entry{
			Subject:   fmt.Sprintf("cust:%d", i),
			Canonical: fmt.Sprintf("MC:%d", i/3),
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
		if got.Canonical != e.Canonical {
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
	w, err := Create(path, [16]byte{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	e := Entry{Subject: "cust:1", Canonical: "MC:1"}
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
	w, _ := Create(path, [16]byte{}, 0)
	for i := 0; i < 10; i++ {
		_ = w.Add(Entry{Subject: fmt.Sprintf("cust:%d", i), Canonical: "MC:0"})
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

// The index holds identifiers, and the guard is structural because the cost of
// losing this is not a failing test somewhere else — it is key material sitting
// in a file that is backed up, copied between environments, and handled as
// ordinary data because it holds none.
//
// If a future change adds a field that could carry a key, this fails and says
// why rather than letting the file quietly become a secret.
func TestTheEntryCannotCarryKeyMaterial(t *testing.T) {
	ty := reflect.TypeOf(Entry{})
	allowed := map[string]reflect.Kind{"Subject": reflect.String, "Canonical": reflect.String}
	for i := 0; i < ty.NumField(); i++ {
		f := ty.Field(i)
		want, ok := allowed[f.Name]
		if !ok {
			t.Errorf("Entry gained field %q (%s). The index holds identifiers; "+
				"a key belongs in the row fetched by id, not in a mapped file",
				f.Name, f.Type)
			continue
		}
		if f.Type.Kind() != want {
			t.Errorf("Entry.%s is %s, want %s", f.Name, f.Type.Kind(), want)
		}
	}
	if ty.NumField() != len(allowed) {
		t.Errorf("Entry has %d fields, want %d", ty.NumField(), len(allowed))
	}
}

// And the file itself: nothing a caller supplied as a key can appear in it,
// because there is no way to supply one.
func TestTheFileHoldsNoSecretTheCallerSupplied(t *testing.T) {
	const secret = "THIS-WOULD-BE-A-WRAPPED-DEK"
	path := filepath.Join(t.TempDir(), "index")
	w, err := Create(path, [16]byte{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		if err := w.Add(Entry{
			Subject:   fmt.Sprintf("cust:%d", i),
			Canonical: fmt.Sprintf("MC:%d", i/3),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secret)) {
		t.Error("the index file carries caller-supplied key material")
	}
	// It should carry the identifiers, or it is not doing its job.
	if !bytes.Contains(raw, []byte("cust:42")) {
		t.Error("the index file does not carry the subject ids it is for")
	}
}
