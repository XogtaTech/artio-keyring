package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/xogtatech/artio-keyring/core/secretenv"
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
// legacy fallback as getenv; unsetting removes both spellings.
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

// envWarnings keeps the environment-form warning to one per variable.
var envWarnings = &secretenv.Warnings{}

// warnOut is where that warning goes; tests replace it.
var warnOut io.Writer = os.Stderr

// credential reads a credential from name_FILE (an owner-only file) or from
// name, through secretenv. With requireFiles the variable form is refused;
// without it, it is accepted and warned about once.
func credential(env secretenv.Env, name string, requireFiles bool) (string, error) {
	b, src, err := secretenv.LoadStrict(env, name, requireFiles)
	if err != nil {
		return "", err
	}
	defer secretenv.Clear(b)
	if src == secretenv.Var && envWarnings.First(name) {
		fmt.Fprintf(warnOut, "warning: %s\n", secretenv.EnvWarning(name))
	}
	return string(b), nil
}
