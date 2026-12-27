package shardidx

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A wrapped DEK as the vault produces it: 12-byte nonce, 32-byte DEK, 16-byte
// tag, which is 60 bytes. The content is derived so a test can recompute it.
func ctFor(i int) []byte {
	sum := sha256.Sum256([]byte(fmt.Sprintf("ct-%d", i)))
	out := make([]byte, 0, 60)
	out = append(out, sum[:]...)
	out = append(out, sum[:28]...)
	return out
}

func keyIDFor(i int) string {
	sum := sha256.Sum256(ctFor(i))
	return "dek-" + base64.RawURLEncoding.EncodeToString(sum[:9])
}

func subjectFor(i int) string { return fmt.Sprintf("cust:%09d", i) }

func writeKeyedFile(t testing.TB, path string, n int, aliases int) {
	t.Helper()
	w, err := Create(path, [16]byte{7}, 12345)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SetDatasets([]string{"orders", "claims"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		err := w.AddKeyed(KeyedRecord{
			Subject: subjectFor(i), KeyID: keyIDFor(i), Version: 1 + i%3,
			CT: ctFor(i), Sighted: uint64(i % 4),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < aliases; i++ {
		if err := w.Add(Entry{Subject: fmt.Sprintf("alias:%d", i), Canonical: subjectFor(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestKeyedRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.idx")
	const n = 5000
	writeKeyedFile(t, path, n, 10)

	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Version() != 2 || !r.HasKeys() || r.KeyedCount() != n || r.Count() != 10 || r.Total() != n+10 {
		t.Fatalf("version %d keyed %d count %d", r.Version(), r.KeyedCount(), r.Count())
	}
	if err := r.VerifyKeyed(); err != nil {
		t.Fatal(err)
	}
	if r.Watermark() != 12345 || r.VaultID() != [16]byte{7} {
		t.Error("header fields lost")
	}
	if got := r.Datasets(); len(got) != 2 || got[0] != "orders" || r.DatasetBit("claims") != 1 || r.DatasetBit("nope") != -1 {
		t.Errorf("dataset table: %v", got)
	}
	for i := 0; i < n; i++ {
		rec, st := r.LookupKeyed(subjectFor(i))
		if st != KeyedLive {
			t.Fatalf("%d: state %v", i, st)
		}
		if rec.KeyID != keyIDFor(i) || rec.Version != 1+i%3 || !bytes.Equal(rec.CT, ctFor(i)) || rec.Sighted != uint64(i%4) {
			t.Fatalf("%d: wrong record %+v", i, rec)
		}
		// Lookup answers a keyed subject as its own canonical.
		if e, ok := r.Lookup(subjectFor(i)); !ok || e.Canonical != subjectFor(i) {
			t.Fatalf("%d: Lookup %v %v", i, e, ok)
		}
	}
	if _, st := r.LookupKeyed("cust:absent"); st != KeyedAbsent {
		t.Error("an unknown subject was found")
	}
	if e, ok := r.Lookup("alias:3"); !ok || e.Canonical != subjectFor(3) {
		t.Errorf("identifier section: %v %v", e, ok)
	}
}

func TestKeyedFileWithNoKeyedRecordsOpens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.idx")
	writeKeyedFile(t, path, 0, 4)
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, ok := r.Lookup("alias:1"); !ok {
		t.Error("alias lost")
	}
	if _, st := r.LookupKeyed("x"); st != KeyedAbsent {
		t.Error("found in an empty section")
	}
}

// A version 1 file, which is what every vault upgraded in place has on disk,
// still opens and answers. Built by taking a version 2 file's identifier part
// and restoring the version 1 header, which is what version 1 wrote.
func TestVersion1FileStillOpens(t *testing.T) {
	dir := t.TempDir()
	v2 := filepath.Join(dir, "v2.idx")
	writeKeyedFile(t, v2, 0, 50)
	b, err := os.ReadFile(v2)
	if err != nil {
		t.Fatal(err)
	}
	keyedOff := binary.LittleEndian.Uint64(b[48:56])
	b = b[:keyedOff]
	b[7] = 1
	for i := 48; i < 64; i++ {
		b[i] = 0
	}
	v1 := filepath.Join(dir, "v1.idx")
	if err := os.WriteFile(v1, b, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(v1)
	if err != nil {
		t.Fatalf("a version 1 file was refused: %v", err)
	}
	defer r.Close()
	if r.Version() != 1 || r.HasKeys() || r.Count() != 50 {
		t.Errorf("version %d keys %v count %d", r.Version(), r.HasKeys(), r.Count())
	}
	if e, ok := r.Lookup("alias:7"); !ok || e.Canonical != subjectFor(7) {
		t.Errorf("lookup: %v %v", e, ok)
	}
	if _, st := r.LookupKeyed(subjectFor(7)); st != KeyedAbsent {
		t.Error("a version 1 file claimed a key")
	}
}

func TestHeaderChecksumIsVerifiedAtOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.idx")
	writeKeyedFile(t, path, 100, 0)
	b, _ := os.ReadFile(path)
	off := binary.LittleEndian.Uint64(b[48:56])
	b[off+keyedHeaderLen+1] ^= 0xff // inside the dataset table
	os.WriteFile(path, b, 0o600)
	if _, err := Open(path); err == nil {
		t.Error("a file with a damaged dataset table opened")
	}
}

func TestACorruptRecordReadsAsAbsent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.idx")
	writeKeyedFile(t, path, 100, 0)
	r, _ := Open(path)
	i, _ := r.findKeyed(subjectFor(5))
	off := int(r.keyed.records) + i*KeyedRecordLen
	r.Close()
	b, _ := os.ReadFile(path)
	b[off+recCT+3] ^= 1
	os.WriteFile(path, b, 0o600)
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, st := r.LookupKeyed(subjectFor(5)); st != KeyedAbsent {
		t.Errorf("a record failing its checksum read as %v", st)
	}
	if err := r.VerifyKeyed(); err == nil {
		t.Error("VerifyKeyed missed it")
	}
	if _, st := r.LookupKeyed(subjectFor(6)); st != KeyedLive {
		t.Error("its neighbour was lost")
	}
}

func TestEraseZeroesTheRecordInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.idx")
	writeKeyedFile(t, path, 300, 0)

	ro, _ := Open(path)
	if _, err := ro.Erase(subjectFor(1)); err == nil {
		t.Error("a read-only reader erased")
	}
	defer ro.Close()

	r, err := OpenRW(path)
	if err != nil {
		t.Fatal(err)
	}
	ct := ctFor(9)
	if ok, err := r.Erase(subjectFor(9)); !ok || err != nil {
		t.Fatalf("erase: %v %v", ok, err)
	}
	if _, st := r.LookupKeyed(subjectFor(9)); st != KeyedErased {
		t.Errorf("state after erase: %v", st)
	}
	// The other mapping of the same file sees it: the write is coherent.
	if _, st := ro.LookupKeyed(subjectFor(9)); st != KeyedErased {
		t.Errorf("a second mapping still sees the record: %v", st)
	}
	if _, ok := r.Lookup(subjectFor(9)); ok {
		t.Error("Lookup answers an erased subject")
	}
	if ok, _ := r.Erase("cust:absent"); ok {
		t.Error("erased something that is not there")
	}
	if r.Has(subjectFor(9)) || !r.Has(subjectFor(10)) || r.Has("cust:absent") {
		t.Error("Has is wrong of the erased, of a live one or of nobody")
	}
	if !r.Erased(subjectFor(9)) || r.Erased(subjectFor(10)) || r.Erased("cust:absent") {
		t.Error("Erased is wrong of the erased, of a live one or of nobody")
	}
	// Each is counted once, whoever zeroed it.
	if n := r.Zeroed(); n != 1 {
		t.Errorf("%d zeroed, want 1", n)
	}
	other, err := OpenRW(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for _, i := range []int{9, 11, 11} {
		if _, err := r.Erase(subjectFor(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := other.Erase(subjectFor(12)); err != nil {
		t.Fatal(err)
	}
	if n, o := r.Zeroed(), other.Zeroed(); n != 2 || o != 3 {
		t.Errorf("%d and %d zeroed, want 2 and 3", n, o)
	}
	r.countedAt = r.countedAt.Add(-countAgain - time.Second)
	if n := r.Zeroed(); n != 3 {
		t.Errorf("%d zeroed when it looked again, want 3", n)
	}
	r.Close()

	// On disk: no ciphertext, no key id, no bitmap left.
	b, _ := os.ReadFile(path)
	if bytes.Contains(b, ct) {
		t.Error("the ciphertext is still in the file")
	}
	r, _ = Open(path)
	defer r.Close()
	if err := r.VerifyKeyed(); err != nil {
		t.Errorf("erase broke the checksum scheme: %v", err)
	}
	if _, st := r.LookupKeyed(subjectFor(9)); st != KeyedErased {
		t.Error("erase did not survive a reopen")
	}
	if _, st := r.LookupKeyed(subjectFor(10)); st != KeyedLive {
		t.Error("neighbour damaged")
	}
}

func TestRewrapUpdatesInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.idx")
	writeKeyedFile(t, path, 50, 0)
	r, _ := OpenRW(path)
	defer r.Close()
	fresh := bytes.Repeat([]byte{9}, 60)
	if ok, err := r.Rewrap(subjectFor(4), 7, fresh); !ok || err != nil {
		t.Fatal(ok, err)
	}
	rec, st := r.LookupKeyed(subjectFor(4))
	if st != KeyedLive || rec.Version != 7 || !bytes.Equal(rec.CT, fresh) || rec.KeyID != keyIDFor(4) {
		t.Errorf("%v %+v", st, rec)
	}
	if err := r.VerifyKeyed(); err != nil {
		t.Error(err)
	}
	if _, err := r.Rewrap(subjectFor(4), 300, fresh); err == nil {
		t.Error("a version that does not fit was accepted")
	}
	r.Erase(subjectFor(5))
	if ok, _ := r.Rewrap(subjectFor(5), 2, fresh); ok {
		t.Error("an erased record was rewrapped")
	}
}

func TestNotKeyableIsRefused(t *testing.T) {
	w, _ := Create(filepath.Join(t.TempDir(), "k.idx"), [16]byte{}, 0)
	defer w.Close()
	for name, r := range map[string]KeyedRecord{
		"id form":   {Subject: "a", KeyID: "dek-short", Version: 1, CT: ctFor(1)},
		"version":   {Subject: "a", KeyID: keyIDFor(1), Version: 256, CT: ctFor(1)},
		"too long":  {Subject: "a", KeyID: keyIDFor(1), Version: 1, CT: make([]byte, 61)},
		"no wrap":   {Subject: "a", KeyID: keyIDFor(1), Version: 1},
		"bad chars": {Subject: "a", KeyID: "dek-!!!!!!!!!!!!", Version: 1, CT: ctFor(1)},
	} {
		if err := w.AddKeyed(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if !Keyable(keyIDFor(1), 1, ctFor(1)) || Keyable("x", 1, ctFor(1)) {
		t.Error("Keyable disagrees with AddKeyed")
	}
}

func TestDuplicateKeyedSubjectIsRefusedAtClose(t *testing.T) {
	w, _ := Create(filepath.Join(t.TempDir(), "k.idx"), [16]byte{}, 0)
	for i := 0; i < 2; i++ {
		w.AddKeyed(KeyedRecord{Subject: "a", KeyID: keyIDFor(1), Version: 1, CT: ctFor(1)})
	}
	if err := w.Close(); err == nil {
		t.Error("a repeated subject was written")
	}
}

// The numbers the design is judged by: bytes per subject for a million
// synthetic subjects, how long the file takes to open, and the build rate.
func TestKeyedFileSizeOpenAndBuildRate(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 100 MB file")
	}
	const n = 1_000_000
	path := filepath.Join(t.TempDir(), "big.idx")
	t0 := time.Now()
	writeKeyedFile(t, path, n, 0)
	build := time.Since(t0)
	fi, _ := os.Stat(path)
	perSubject := float64(fi.Size()) / n

	t1 := time.Now()
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	open := time.Since(t1)
	defer r.Close()

	t2 := time.Now()
	for i := 0; i < n; i += 7 {
		if _, st := r.LookupKeyed(subjectFor(i)); st != KeyedLive {
			t.Fatalf("%d lost", i)
		}
	}
	look := time.Since(t2) / (n / 7)

	t3 := time.Now()
	if err := r.VerifyKeyed(); err != nil {
		t.Fatal(err)
	}
	verify := time.Since(t3)
	t.Logf("1M subjects: %.2f bytes per subject (%d bytes), build %s (%.0f subjects/s), open %s, lookup %s each, full verify %s",
		perSubject, fi.Size(), build.Round(time.Millisecond), n/build.Seconds(), open, look, verify.Round(time.Millisecond))
	if perSubject > 101 {
		t.Errorf("%.2f bytes per subject, want about 100", perSubject)
	}
}

// A dataset name longer than the table's 16-bit length field is refused rather
// than written with a wrapped length, which corrupted the table: the reader
// then parsed the name's tail as further datasets.
func TestSetDatasetsRefusesANameTheTableCannotHold(t *testing.T) {
	w, err := Create(filepath.Join(t.TempDir(), "idx"), [16]byte{7}, 12345)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.SetDatasets([]string{"orders", string(bytes.Repeat([]byte("d"), MaxDatasetName))}); err != nil {
		t.Fatalf("a name of exactly MaxDatasetName bytes was refused: %v", err)
	}
	if err := w.SetDatasets([]string{"orders", string(bytes.Repeat([]byte("d"), MaxDatasetName+1))}); err == nil {
		t.Fatal("a dataset name longer than MaxDatasetName was accepted")
	}
}
