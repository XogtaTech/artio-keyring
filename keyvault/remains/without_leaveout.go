//go:build leaveout

package remains

import (
	"slices"
	"strings"
)

// without is what a test leaves out, to see that another check does without it, or that this one is needed: "first" and
// "second" for the two looks at the rows, "wait" for the wait for older transactions, "taken back" for what became of a
// transaction, "order" for the second look being before the pass, "place" for its record being only of what was good,
// "long wait" for all but five seconds of the time that a standby has for it. The linker sets it.
var without string

func leftOut(what string) bool { return slices.Contains(strings.Split(without, ","), what) }
