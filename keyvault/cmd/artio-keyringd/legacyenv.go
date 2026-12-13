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

// processEnv is the process environment as secretenv sees it, with the same
// legacy fallback as getenv. Unsetting a variable unsets both spellings, so a
// secret read through the old name does not linger under it.
type processEnv struct{}

func (processEnv) Lookup(name string) (string, bool) {
	if v, ok := os.LookupEnv(name); ok {
		return v, true
	}
	legacy, found := strings.CutPrefix(name, "ARTIO_")
	if !found {
		return "", false
	}
	v, ok := os.LookupEnv(legacy)
	if ok {
		if _, seen := legacyWarned.LoadOrStore(legacy, true); !seen {
			fmt.Fprintf(os.Stderr, "warning: %s is deprecated and will be removed; set %s instead\n", legacy, name)
		}
	}
	return v, ok
}

func (processEnv) Unset(name string) {
	_ = os.Unsetenv(name)
	if legacy, found := strings.CutPrefix(name, "ARTIO_"); found {
		_ = os.Unsetenv(legacy)
	}
}
