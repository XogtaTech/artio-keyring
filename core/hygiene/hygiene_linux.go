//go:build linux

package hygiene

import (
	"fmt"
	"runtime"
	"syscall"
)

// Values are stable Linux ABI. They are declared here rather than imported from
// golang.org/x/sys/unix to keep core free of non-stdlib dependencies.
//
// MCL_CURRENT and MCL_FUTURE are 1 and 2 on every architecture this platform
// targets — amd64 for UCS, arm64 for the development containers. They differ on
// alpha, sparc and powerpc, which is why the build tag below pins the
// architectures rather than accepting any linux.
const (
	mclCurrent = 0x1
	mclFuture  = 0x2

	prSetDumpable = 4
)

func apply() (Report, error) {
	rep := Report{Platform: runtime.GOOS, Supported: true}

	switch runtime.GOARCH {
	case "amd64", "arm64":
	default:
		// The MCL_* constants above are not universal. Rather than lock a
		// wrong value in silently, refuse.
		rep.Supported = false
		return rep, fmt.Errorf("%w: GOARCH %s has unverified MCL_ constants",
			ErrUnsupported, runtime.GOARCH)
	}

	// Order matters. RLIMIT_CORE and PR_SET_DUMPABLE are cheap and cannot
	// fail for capacity reasons, so apply them first: if mlockall then fails
	// on RLIMIT_MEMLOCK, the process is at least not dumpable while the
	// caller decides what to do.
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return rep, fmt.Errorf("hygiene: setting RLIMIT_CORE to 0: %w", err)
	}
	rep.Applied = append(rep.Applied, "RLIMIT_CORE=0")

	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return rep, fmt.Errorf("hygiene: prctl(PR_SET_DUMPABLE, 0): %w", errno)
	}
	rep.Applied = append(rep.Applied, "PR_SET_DUMPABLE=0")

	// MCL_FUTURE covers pages faulted in later, which is what actually matters
	// for a key fetched after startup.
	if _, _, errno := syscall.Syscall(syscall.SYS_MLOCKALL, mclCurrent|mclFuture, 0, 0); errno != 0 {
		if errno == syscall.ENOMEM || errno == syscall.EPERM {
			return rep, fmt.Errorf("hygiene: mlockall: %w "+
				"(needs CAP_IPC_LOCK or a raised RLIMIT_MEMLOCK; "+
				"in containers add --cap-add IPC_LOCK --ulimit memlock=-1)", errno)
		}
		return rep, fmt.Errorf("hygiene: mlockall: %w", errno)
	}
	rep.Applied = append(rep.Applied, "mlockall(MCL_CURRENT|MCL_FUTURE)")

	return rep, nil
}
