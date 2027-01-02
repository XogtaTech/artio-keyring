package pgstore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xogtatech/artio-keyring/core/shardidx"
)

// What a build leaves when it is killed is known by its name alone, and has people's keys. So each file that it makes on the
// way has to be one that a sweep takes.
func TestAllThatABuildMakesIsKnown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolve.idx")
	w, err := shardidx.Create(path+".building", [16]byte{1}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Discard()
	if err := w.Add(shardidx.Entry{Subject: "a", Canonical: "b"}); err != nil {
		t.Fatal(err)
	}
	if err := w.AddKeyed(shardidx.KeyedRecord{Subject: "c", KeyID: "dek-AAAAAAAAAAAA", Version: 1, CT: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	made, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(made) < 2 {
		t.Fatalf("a build under way has made %v, %v", made, err)
	}
	_, others, err := besideIndex(path)
	if err != nil || len(others) != len(made) {
		t.Errorf("of %v a sweep takes %v, %v", made, others, err)
	}
}
