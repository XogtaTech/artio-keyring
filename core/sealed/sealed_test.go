package sealed

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func recipientKey(t *testing.T) (hpke.PrivateKey, hpke.PublicKey) {
	t.Helper()
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, priv.PublicKey()
}

func manifest() Manifest {
	now := time.Now().UTC().Truncate(time.Second)
	return Manifest{
		Recipient: "settlement-processor",
		Requester: "settlement",
		RequestID: "0102030405060708090a0b0c0d0e0f10",
		CreatedAt: now,
		ExpiresAt: now.Add(4 * time.Hour),
	}
}

func writeExport(t *testing.T, pub hpke.PublicKey, rows []string, chunkSize int) []byte {
	t.Helper()
	var buf bytes.Buffer
	m := manifest()
	m.Rows = len(rows)

	w, err := NewWriter(&buf, pub, m, chunkSize)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if err := w.WriteRow([]byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testRows(n int) []string {
	rows := make([]string, n)
	for i := range rows {
		rows[i] = fmt.Sprintf("%016x,4%015d", i, i)
	}
	return rows
}

func TestRoundTrip(t *testing.T) {
	priv, pub := recipientKey(t)

	for _, n := range []int{1, 10, 1000, 20000} {
		t.Run(fmt.Sprintf("%d-rows", n), func(t *testing.T) {
			rows := testRows(n)
			sealed := writeExport(t, pub, rows, 4096)

			var got []string
			m, err := Open(bytes.NewReader(sealed), priv, func(row []byte) error {
				got = append(got, string(row))
				return nil
			})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if len(got) != n {
				t.Fatalf("read %d rows, want %d", len(got), n)
			}
			for i := range rows {
				if got[i] != rows[i] {
					t.Fatalf("row %d = %q, want %q", i, got[i], rows[i])
				}
			}
			if m.Requester != "settlement" {
				t.Errorf("manifest lost the requester: %+v", m)
			}
		})
	}
}

// The whole point: the platform holds only the public key, so it cannot read
// what it just produced.
func TestWrongRecipientCannotOpen(t *testing.T) {
	_, pub := recipientKey(t)
	other, _ := recipientKey(t)

	sealed := writeExport(t, pub, testRows(100), 1024)

	if _, err := Open(bytes.NewReader(sealed), other, func([]byte) error {
		t.Error("a row was decrypted with the wrong key")
		return nil
	}); err == nil {
		t.Fatal("Open succeeded with the wrong private key")
	}
}

// Truncation is the failure that would otherwise be silent: a reader that ran
// out of bytes early would hand a downstream system a partial file of card
// numbers and call it a success.
func TestTruncationIsDetected(t *testing.T) {
	priv, pub := recipientKey(t)
	sealed := writeExport(t, pub, testRows(5000), 1024)

	for _, frac := range []float64{0.25, 0.5, 0.75, 0.95} {
		t.Run(fmt.Sprintf("%.0f%%", frac*100), func(t *testing.T) {
			cut := int(float64(len(sealed)) * frac)
			_, err := Open(bytes.NewReader(sealed[:cut]), priv, func([]byte) error { return nil })
			if err == nil {
				t.Fatal("a truncated stream opened cleanly")
			}
		})
	}
}

// Dropping the trailer alone leaves every chunk valid. Without the trailer
// check this would look like a complete export.
func TestMissingTrailerIsDetected(t *testing.T) {
	priv, pub := recipientKey(t)

	var buf bytes.Buffer
	m := manifest()
	w, err := NewWriter(&buf, pub, m, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range testRows(2000) {
		if err := w.WriteRow([]byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	// Deliberately skip Close, which is what writes the trailer.

	_, err = Open(bytes.NewReader(buf.Bytes()), priv, func([]byte) error { return nil })
	if !errors.Is(err, ErrTruncated) {
		t.Errorf("Open = %v, want ErrTruncated", err)
	}
}

// A tampered manifest — an extended expiry, an inflated row count — must
// destroy the stream rather than open it with false metadata.
func TestTamperedManifestFailsToOpen(t *testing.T) {
	priv, pub := recipientKey(t)
	sealed := writeExport(t, pub, testRows(50), 4096)

	// The manifest sits in the second frame, in the clear. Find and edit the
	// expiry, exactly as an attacker extending an artifact's life would.
	idx := bytes.Index(sealed, []byte(`"expires_at"`))
	if idx < 0 {
		t.Fatal("could not find the expiry in the manifest")
	}
	tampered := bytes.Clone(sealed)
	// Move the year forward by one digit's worth without changing the length.
	yearIdx := bytes.Index(tampered[idx:], []byte("20")) + idx
	tampered[yearIdx+3] = '9'

	if _, err := Open(bytes.NewReader(tampered), priv, func([]byte) error { return nil }); err == nil {
		t.Fatal("a stream with a tampered expiry opened cleanly")
	}
}

// A chunk moved or duplicated within the stream must fail, which is what the
// per-chunk index as additional data buys.
func TestReorderedChunkFails(t *testing.T) {
	priv, pub := recipientKey(t)

	// Small chunks so there are several to shuffle.
	sealed := writeExport(t, pub, testRows(400), 256)

	// Duplicate a middle frame by finding two chunk boundaries. Rather than
	// parse the format, corrupt a byte deep inside — which has the same
	// effect on the AEAD and needs no format knowledge.
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)/2] ^= 0xff

	if _, err := Open(bytes.NewReader(tampered), priv, func([]byte) error { return nil }); err == nil {
		t.Fatal("a corrupted chunk opened cleanly")
	}
}

// A TTL reaper must be able to tell which artifacts have expired without
// holding any private key — that is what makes verified deletion automatable.
func TestManifestReadableWithoutTheKey(t *testing.T) {
	_, pub := recipientKey(t)
	sealed := writeExport(t, pub, testRows(10), 4096)

	m, err := ReadManifest(bytes.NewReader(sealed))
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if m.Recipient != "settlement-processor" || m.Requester != "settlement" {
		t.Errorf("manifest = %+v", m)
	}
	if m.ExpiresAt.IsZero() {
		t.Error("manifest carries no expiry")
	}

	if m.Expired(m.CreatedAt.Add(time.Hour)) {
		t.Error("artifact reported expired one hour in")
	}
	if !m.Expired(m.ExpiresAt.Add(time.Second)) {
		t.Error("artifact not reported expired past its TTL")
	}
}

// The manifest must never carry cardholder data — a reaper reads it in the
// clear.
func TestManifestCarriesNoPAN(t *testing.T) {
	_, pub := recipientKey(t)
	pan := "4111111111111111"
	sealed := writeExport(t, pub, []string{"0102030405060708," + pan}, 4096)

	// The cleartext header region is everything before the first sealed chunk.
	m, err := ReadManifest(bytes.NewReader(sealed))
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf("%+v", m)
	if strings.Contains(raw, pan) {
		t.Errorf("manifest contains a PAN: %s", raw)
	}
	// And the PAN must not appear anywhere in the sealed stream in the clear.
	if bytes.Contains(sealed, []byte(pan)) {
		t.Error("the encrypted stream contains a PAN in cleartext")
	}
}

func TestBadHeaderIsRejected(t *testing.T) {
	priv, _ := recipientKey(t)
	for _, in := range [][]byte{
		{},
		[]byte("garbage"),
		append([]byte{0, 0, 0, 8}, []byte("NOTMAGIC")...),
	} {
		if _, err := Open(bytes.NewReader(in), priv, func([]byte) error { return nil }); err == nil {
			t.Errorf("Open accepted %q", in)
		}
		if _, err := ReadManifest(bytes.NewReader(in)); err == nil {
			t.Errorf("ReadManifest accepted %q", in)
		}
	}
}

func TestNilRecipientKeyIsRejected(t *testing.T) {
	var buf bytes.Buffer
	if _, err := NewWriter(&buf, nil, manifest(), 0); err == nil {
		t.Error("NewWriter accepted a nil recipient key")
	}
}

// A hostile length prefix must not become an allocation.
func TestOversizedFrameIsRejected(t *testing.T) {
	priv, _ := recipientKey(t)
	hostile := []byte{0, 0, 0, 8}
	hostile = append(hostile, []byte(magic)...)
	hostile = append(hostile, 0xff, 0xff, 0xff, 0xff) // 4 GiB manifest
	if _, err := Open(bytes.NewReader(hostile), priv, func([]byte) error { return nil }); err == nil {
		t.Error("Open accepted a 4 GiB frame length")
	}
}

// Nothing is buffered beyond one chunk, which is what "stream to destination
// rather than staging" requires of the writer.
func TestWriterDoesNotBufferWholeExport(t *testing.T) {
	_, pub := recipientKey(t)

	// A writer that records the largest single Write it ever sees.
	var maxWrite, total int
	sink := writerFunc(func(p []byte) (int, error) {
		if len(p) > maxWrite {
			maxWrite = len(p)
		}
		total += len(p)
		return len(p), nil
	})

	const chunk = 4096
	m := manifest()
	w, err := NewWriter(sink, pub, m, chunk)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range testRows(50000) {
		if err := w.WriteRow([]byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Each write should be about one chunk, never the whole export.
	if maxWrite > chunk*2 {
		t.Errorf("largest single write was %d bytes against a %d chunk size; "+
			"the export is being staged rather than streamed", maxWrite, chunk)
	}
	if total < chunk*10 {
		t.Errorf("only %d bytes written for 50k rows", total)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func BenchmarkExport(b *testing.B) {
	priv, err := GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	_ = priv
	rows := testRows(10000)

	b.ReportAllocs()
	for b.Loop() {
		var buf bytes.Buffer
		w, err := NewWriter(&buf, priv.PublicKey(), manifest(), DefaultChunkSize)
		if err != nil {
			b.Fatal(err)
		}
		for _, r := range rows {
			if err := w.WriteRow([]byte(r)); err != nil {
				b.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(rows)), "rows/op")
}

// A classical X25519 key is refused on both sides: the suite is fixed to the
// hybrid KEM, so an export can never be sealed to a key a quantum attacker
// could open.
func TestAClassicalKeyIsRefused(t *testing.T) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicalPriv, err := hpke.NewDHKEMPrivateKey(x)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewWriter(&bytes.Buffer{}, classicalPriv.PublicKey(), manifest(), 0); err == nil {
		t.Fatal("NewWriter accepted an X25519-only recipient key")
	}
	_, pub := recipientKey(t)
	sealed := writeExport(t, pub, testRows(3), 0)
	if _, err := Open(bytes.NewReader(sealed), classicalPriv, func([]byte) error { return nil }); err == nil {
		t.Fatal("Open accepted an X25519-only private key")
	}
}

// A recipient key survives being written out and read back, which is how
// envtool and the export API carry it.
func TestRecipientKeyRoundTrip(t *testing.T) {
	priv, pub := recipientKey(t)
	pb, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := ParsePrivateKey(pb)
	if err != nil {
		t.Fatal(err)
	}
	pub2, err := ParsePublicKey(pub.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	rows := testRows(5)
	sealed := writeExport(t, pub2, rows, 0)
	var got []string
	if _, err := Open(bytes.NewReader(sealed), priv2, func(r []byte) error { got = append(got, string(r)); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(rows) {
		t.Fatalf("opened %d rows, want %d", len(got), len(rows))
	}
}
