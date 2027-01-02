package set

import (
	"strings"
	"testing"
)

// FuzzWords feeds arbitrary bytes to what shows an approver the request that they sign. Nothing in it reaches their
// terminal but plain characters.
func FuzzWords(f *testing.F) {
	f.Add([]byte(`{"product":"artio","action":"switch","vault":"v","from":{"kms":"a","keys":{"operational":{"name":"n","address":"https://a","ca":"c"}},"approver":"p"},"to":{"kms":"b","keys":{},"approver":"q"},"expires":"2027-01-02T00:00:00Z","random":"r"}`))
	f.Add([]byte(`{"product":"artio","action":"retire","vault":"\u001b[2J\u202e\n","from":{},"to":{},"random":"r"}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		words, err := Words(b)
		if err != nil {
			return
		}
		if i := strings.IndexFunc(words, func(r rune) bool { return r != '\n' && (r < ' ' || r > '~') }); i >= 0 {
			t.Fatalf("an approver is shown %q", words[i:])
		}
	})
}
