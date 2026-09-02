//go:build !linux

package hygiene

import (
	"fmt"
	"runtime"
)

// apply does nothing and says so.
//
// macOS has no prctl and no /proc, and while it has mlock, applying it alone
// would produce a report claiming protections that are not there. Section 15 of
// the design is explicit that memory hygiene syscalls cannot be validated on
// macOS and belong in the linux/arm64 container. A stub that reported success
// would defeat the point of testing them at all.
func apply() (Report, error) {
	return Report{
			Platform:  runtime.GOOS,
			Supported: false,
			Skipped: []string{
				"RLIMIT_CORE=0", "PR_SET_DUMPABLE=0", "mlockall",
			},
		}, fmt.Errorf("%w: %s has no prctl and no /proc; "+
			"run under linux/arm64 in Docker to exercise these paths",
			ErrUnsupported, runtime.GOOS)
}
