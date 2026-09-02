package hygiene

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

// The point of this test is that it asserts different things per platform
// rather than skipping on macOS. Section 15 requires the code to run in the
// development loop; it also requires that the loop not pretend the protections
// are in place.
func TestApply(t *testing.T) {
	rep, err := Apply()
	t.Logf("%s", rep)

	if rep.Platform != runtime.GOOS {
		t.Errorf("Platform = %q, want %q", rep.Platform, runtime.GOOS)
	}

	if runtime.GOOS != "linux" {
		if !errors.Is(err, ErrUnsupported) {
			t.Errorf("on %s, Apply = %v, want ErrUnsupported", runtime.GOOS, err)
		}
		if rep.Supported {
			t.Errorf("on %s, Supported = true", runtime.GOOS)
		}
		if len(rep.Applied) != 0 {
			t.Errorf("on %s, claimed to apply %v", runtime.GOOS, rep.Applied)
		}
		return
	}

	// On Linux, mlockall may still fail without CAP_IPC_LOCK. RLIMIT_CORE and
	// PR_SET_DUMPABLE must not.
	if err != nil {
		if !strings.Contains(err.Error(), "mlockall") {
			t.Fatalf("Apply failed before mlockall: %v", err)
		}
		t.Logf("mlockall unavailable in this environment: %v", err)
	}
	for _, want := range []string{"RLIMIT_CORE=0", "PR_SET_DUMPABLE=0"} {
		if !containsString(rep.Applied, want) {
			t.Errorf("%s was not applied; got %v", want, rep.Applied)
		}
	}
}

// A process holding key material must fail rather than run unprotected, unless
// it has been explicitly told this is a development platform.
func TestMustApply(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("MustApply's tolerance only differs on unsupported platforms")
	}

	if _, err := MustApply(false); err == nil {
		t.Error("MustApply(false) succeeded on an unsupported platform")
	} else if !errors.Is(err, ErrUnsupported) {
		t.Errorf("MustApply(false) = %v, want an ErrUnsupported", err)
	}

	if _, err := MustApply(true); err != nil {
		t.Errorf("MustApply(true) = %v, want nil on a development platform", err)
	}
}

// The report is what an operator reads in the UCS startup log to tell a stubbed
// platform from a failed syscall, so it must say which.
func TestReportStringIsUnambiguous(t *testing.T) {
	unsupported := Report{Platform: "darwin", Supported: false,
		Skipped: []string{"mlockall"}}
	if s := unsupported.String(); !strings.Contains(s, "NOT SUPPORTED") {
		t.Errorf("unsupported report reads %q", s)
	}

	supported := Report{Platform: "linux", Supported: true,
		Applied: []string{"RLIMIT_CORE=0", "mlockall(MCL_CURRENT|MCL_FUTURE)"}}
	s := supported.String()
	if strings.Contains(s, "NOT SUPPORTED") {
		t.Errorf("supported report reads %q", s)
	}
	if !strings.Contains(s, "mlockall") {
		t.Errorf("supported report omits what it applied: %q", s)
	}
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
