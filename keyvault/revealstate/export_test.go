package revealstate

import "time"

// SetClock replaces the database's clock with now, for the tests that move
// time. It is in a _test file so that no build of a vault can reach it.
func (s *Store) SetClock(now func() time.Time) { s.testNow = now }
