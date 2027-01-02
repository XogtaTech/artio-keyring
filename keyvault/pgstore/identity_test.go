package pgstore

import (
	"testing"
	"time"
)

// Two that are at work on the same people must not meet again in each round; and a request does not wait for long.
func TestRoundsAreApart(t *testing.T) {
	var most time.Duration
	seen := map[time.Duration]bool{}
	for range 50 {
		var all time.Duration
		for round := range 20 {
			d := untilNextRound(round)
			if d < 0 || d > 160*time.Millisecond {
				t.Fatalf("round %d: %s", round, d)
			}
			all += d
		}
		most, seen[all] = max(most, all), true
	}
	if most > 3*time.Second || len(seen) < 40 {
		t.Errorf("up to %s, and %d of 50 differ", most, len(seen))
	}
}
