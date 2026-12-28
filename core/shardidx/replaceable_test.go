package shardidx

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWhatMayBeReplaced(t *testing.T) {
	large := make([]byte, 1<<20+5)
	last := bytes.Clone(large)
	last[len(last)-1] = 1
	for name, c := range map[string]struct {
		has []byte
		may bool
	}{
		"this version":                 {append(magicPrefix[:], FormatVersion, 7), true},
		"an earlier one":               {append(magicPrefix[:], 1), true},
		"a later one":                  {append(magicPrefix[:], 9), true},
		"nothing":                      {nil, true},
		"zeros":                        {large, true},
		"zeros, and something after":   {last, false},
		"text":                         {[]byte("not an index\n"), false},
		"cut off in the first bytes":   {magicPrefix[:5], false},
		"the marker, and not at first": {append([]byte{0}, magicPrefix[:]...), false},
	} {
		path := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(path, c.has, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Replaceable(path); (err == nil) != c.may || err != nil && !errors.Is(err, ErrNoIndex) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := Replaceable(filepath.Join(t.TempDir(), "none")); err != nil {
		t.Error(err)
	}
}
