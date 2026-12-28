//go:build !leaveout

package remains

// without is nothing in every program but the ones that deploy/testenv/clean.sh builds for itself with the tag leaveout.
// It is a constant here, so that nothing can set it: no flag, no variable, no linker.
const without = ""

func leftOut(string) bool { return false }
