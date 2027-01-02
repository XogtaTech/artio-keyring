package sealed

import (
	"bytes"
	"testing"
)

// FuzzOpen feeds arbitrary bytes to what reads an export. It is refused, and never panics; and no row comes out that was
// not sealed for this recipient, in its place.
func FuzzOpen(f *testing.F) {
	priv, err := GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	rows := []string{"one", "two", "three"}
	var whole bytes.Buffer
	m := manifest()
	m.Rows = len(rows)
	w, err := NewWriter(&whole, priv.PublicKey(), m, 4)
	if err != nil {
		f.Fatal(err)
	}
	for _, r := range rows {
		if err := w.WriteRow([]byte(r)); err != nil {
			f.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		f.Fatal(err)
	}
	f.Add(whole.Bytes())
	f.Add(whole.Bytes()[:whole.Len()-3])
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ReadManifest(bytes.NewReader(b))
		n := 0
		_, err := Open(bytes.NewReader(b), priv, func(row []byte) error {
			if n >= len(rows) || string(row) != rows[n] {
				t.Fatalf("row %d is %q", n, row)
			}
			n++
			return nil
		})
		if err == nil && n != len(rows) {
			t.Fatalf("it opened with %d rows of %d", n, len(rows))
		}
	})
}
