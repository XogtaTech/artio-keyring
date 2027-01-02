package wrapped

import (
	"bytes"
	"log/slog"
	"testing"
)

// FuzzOpen feeds arbitrary text to what reads a stored key. It is refused, and never panics; only the stored key itself
// opens, in its one spelling.
func FuzzOpen(f *testing.F) {
	k, _, _ := keeper(f)
	k.Log = slog.New(slog.DiscardHandler) // a line for each try, for minutes, would fill the memory
	form, err := k.Wrap(ctx, op1, pins, key)
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{form, form[:len(form)-1], form + "\n", "", Prefix, Prefix + ".........", "000102030405060708090a0b0c0d0e0f"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = Said(s)
		got, err := k.Open(ctx, op1, s)
		if err == nil && (s != form || !bytes.Equal(got, key)) {
			t.Fatalf("opened: %q", s)
		}
	})
}
