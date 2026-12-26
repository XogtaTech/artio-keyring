// marks prints the note of a wrapped key given in hex, as an array for Postgres. For a test
// that writes an erasure by hand.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: marks <a wrapped key in hex>")
		os.Exit(2)
	}
	key, err := hex.DecodeString(strings.TrimSpace(os.Args[1]))
	if err != nil {
		fmt.Fprintln(os.Stderr, "that is not hex")
		os.Exit(2)
	}
	var out []string
	for _, m := range remains.Marks(key) {
		out = append(out, fmt.Sprint(m))
	}
	fmt.Println("ARRAY[" + strings.Join(out, ",") + "]::bigint[]")
}
