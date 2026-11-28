package main

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

// The product was renamed to Artio Keyring before its first release, and every
// variable gained the ARTIO_ prefix. Deployments written against the old names
// keep working: an unset ARTIO_KEYRING_X falls back to KEYRING_X, and says so
// once on stderr so the configuration gets moved rather than forgotten.
var legacyWarned sync.Map

func getenv(name string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	legacy, found := strings.CutPrefix(name, "ARTIO_")
	if !found {
		return ""
	}
	v, ok := os.LookupEnv(legacy)
	if !ok {
		return ""
	}
	if _, seen := legacyWarned.LoadOrStore(legacy, true); !seen {
		fmt.Fprintf(os.Stderr, "warning: %s is deprecated and will be removed; set %s instead\n", legacy, name)
	}
	return v
}
