// looks looks for wrapped keys, given in hex, in every byte below a directory, and says of how
// many there are 23 bytes or more in one piece: in the database's log, and in anything else. It
// is the test's own look at what artio-keyringd clean says, and shares nothing with that.
package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const piece = 23

func main() {
	if err := look(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func look(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: looks <directory or file> <file with keys in hex>")
	}
	f, err := os.Open(args[1]) // #nosec G304 G703 -- a test's own file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	want, keys := map[[piece]byte]int{}, 0
	for s := bufio.NewScanner(f); s.Scan(); keys++ {
		k, err := hex.DecodeString(s.Text())
		if err != nil || len(k) < piece {
			return fmt.Errorf("line %d is no key", keys+1)
		}
		for i := 0; i+piece <= len(k); i++ {
			want[[piece]byte(k[i:])] = keys
		}
	}
	if keys == 0 {
		return errors.New("no key to look for")
	}
	inLog, inFiles, files := map[int]bool{}, map[int]bool{}, 0
	if err := filepath.WalkDir(args[0], func(path string, d fs.DirEntry, err error) error { // #nosec G703 -- a test's own directory
		if errors.Is(err, fs.ErrNotExist) {
			return nil // it went meanwhile
		} else if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		c, err := os.ReadFile(path) // #nosec G122 G304 -- as above
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		files++
		seen := inFiles
		if strings.Contains(path, "/pg_wal/") {
			seen = inLog
		}
		for i := 0; i+piece <= len(c); i++ {
			if n, ok := want[[piece]byte(c[i:])]; ok {
				seen[n] = true
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if files == 0 {
		return errors.New("there is nothing to look into")
	}
	fmt.Printf("%d in the files, %d in the log\n", len(inFiles), len(inLog))
	return nil
}
