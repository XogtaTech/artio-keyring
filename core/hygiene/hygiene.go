// Package hygiene applies the process-level memory protections required of any
// process holding key material.
//
// Copied from Artio Ingest Artio Custody rather than shared as a module. The two are
// deliberately separate products with opposite lifecycles — a mapping that must
// never be lost, and a key that must be destroyable — and a shared dependency
// would couple their release cycles for 190 lines of syscalls that have not
// changed. The copy is verbatim; if one gains a protection the other should
// too.
//
// Three things, all of which must succeed before a key is fetched:
//
//	mlockall(MCL_CURRENT|MCL_FUTURE)  keeps pages out of swap
//	RLIMIT_CORE = 0                   suppresses core dumps
//	prctl(PR_SET_DUMPABLE, 0)         blocks ptrace and /proc/pid/mem
//
// None of it exists on macOS in the form the design calls for, so this package
// is split behind build tags: real syscalls on Linux, a stub elsewhere that
// reports honestly that nothing was applied. Section 15 requires the code to
// compile and run on the development Mac; it does not permit pretending the
// protections are in place there.
//
// # Why syscall rather than golang.org/x/sys/unix
//
// core deliberately has no non-stdlib dependencies. The four calls needed here
// are stable kernel ABI reachable through the standard syscall package, which
// is a better trade than pulling a module into every service that holds a key.
package hygiene

import (
	"errors"
	"fmt"
	"strings"
)

// Report describes what was actually applied. It is deliberately not a bool:
// the caller needs to log which protections took effect, and an operator
// reading that log on UCS needs to be able to tell a stubbed platform from a
// failed syscall.
type Report struct {
	// Platform is the GOOS the process was built for.
	Platform string

	// Supported is false on platforms where these protections do not exist.
	// On such a platform the process must not hold production key material.
	Supported bool

	// Applied lists the protections that succeeded, in the order attempted.
	Applied []string

	// Skipped lists protections that were not attempted, with the reason.
	Skipped []string
}

func (r Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "memory hygiene on %s: ", r.Platform)
	if !r.Supported {
		b.WriteString("NOT SUPPORTED — key material is unprotected on this platform")
	} else {
		fmt.Fprintf(&b, "applied [%s]", strings.Join(r.Applied, " "))
	}
	if len(r.Skipped) > 0 {
		fmt.Fprintf(&b, ", skipped [%s]", strings.Join(r.Skipped, " "))
	}
	return b.String()
}

// ErrUnsupported is returned by Apply on platforms with no implementation.
// It is a distinct error so that a development build can log and continue while
// a production build refuses to start — see MustApply.
var ErrUnsupported = errors.New("hygiene: not supported on this platform")

// Apply installs every available protection. On a supported platform a partial
// failure is an error: mlockall succeeding while PR_SET_DUMPABLE fails still
// leaves the key readable through /proc, so there is no useful middle state.
//
// Call this before fetching key material and before starting any goroutine that
// will touch it. MCL_FUTURE covers later allocations, but a key already read
// into a page that was swapped out before the call is already on disk.
func Apply() (Report, error) {
	return apply()
}

// MustApply is Apply for processes that hold key material: it fails the process
// rather than running unprotected.
//
// allowUnsupported exists for the macOS and container development loops in
// section 15. It must be false in every production configuration, and the
// caller should source it from an explicit config field rather than a default,
// so that "we ran the dev flag in prod" shows up in a config diff.
func MustApply(allowUnsupported bool) (Report, error) {
	rep, err := Apply()
	switch {
	case err == nil:
		return rep, nil
	case errors.Is(err, ErrUnsupported) && allowUnsupported:
		return rep, nil
	default:
		return rep, fmt.Errorf("refusing to hold key material: %w", err)
	}
}
