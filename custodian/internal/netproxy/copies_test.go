package netproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The client module carries the same package (each module is released on its
// own, and neither may depend on the other): the copies must not drift. They
// differ only in the module path of the proxytest import.
func TestCopiesAreIdentical(t *testing.T) {
	for _, f := range []string{"netproxy.go", "netproxy_test.go", "conformance_test.go",
		filepath.Join("proxytest", "proxytest.go")} {
		mine, err := os.ReadFile(f) // #nosec G304 -- a file of this package
		if err != nil {
			t.Fatal(err)
		}
		theirs, err := os.ReadFile(filepath.Join("..", "..", "..", "client", "internal", "netproxy", f)) // #nosec G304 -- the client module's copy
		if err != nil {
			t.Fatal(err)
		}
		norm := strings.ReplaceAll(string(theirs), "artio-keyring/client/internal/", "artio-keyring/custodian/internal/")
		if string(mine) != norm {
			t.Errorf("%s differs from client/internal/netproxy/%s", f, f)
		}
	}
}
