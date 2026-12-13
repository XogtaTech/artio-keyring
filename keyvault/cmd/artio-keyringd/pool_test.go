package main

import (
	"strings"
	"testing"
)

func TestCheckPoolSize(t *testing.T) {
	cases := []struct {
		max     int32
		callers string
		warn    bool
	}{
		{4, "", true},                 // pgx's default when the DSN sets nothing
		{PoolFloor - 1, "", true},     // just under the floor
		{PoolFloor, "", false},        // at the floor
		{256, "", false},              // the 11-box installer default
		{96, "96", true},              // equal to callers is not "exceeds"
		{97, "96", false},             // one more than callers
		{600, "896", true},            // the 25 Sep estate
		{PoolFloor, "nonsense", true}, // a bad value is reported, not ignored silently
	}
	for _, c := range cases {
		msg, warn := checkPoolSize(c.max, c.callers)
		if warn != c.warn {
			t.Errorf("checkPoolSize(%d, %q) warn=%v (%s), want %v", c.max, c.callers, warn, msg, c.warn)
		}
		if warn && c.callers != "nonsense" && !strings.Contains(msg, "must exceed") {
			t.Errorf("message does not state the rule: %s", msg)
		}
	}
}

func TestInFlightLimit(t *testing.T) {
	for _, c := range []struct {
		flag int
		pool int32
		want int
	}{
		{-1, 256, 254}, // auto: below the pool, leaving the listener and refresh theirs
		{-1, 2, 1},     // never zero, which would mean unbounded
		{-1, 1, 1},
		{0, 256, 0}, // explicit: unbounded
		{100, 256, 100},
	} {
		if got := inFlightLimit(c.flag, c.pool); got != c.want {
			t.Errorf("inFlightLimit(%d, %d) = %d, want %d", c.flag, c.pool, got, c.want)
		}
	}
}
