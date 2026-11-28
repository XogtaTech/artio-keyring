package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A deployment that never configured the capability must refuse, not admit.
//
// The existing tests all present a wrong capability and check for 403, which
// covers the comparison. None covers the branch above it: what happens when
// nothing was configured at all. That is the branch that decides whether an
// operator who forgot a setting gets a locked door or an open one, and it is
// the branch a well-meaning change would alter first — "if it is not
// configured, let it through, so development is not annoying" passes every
// other test in this package.
//
// Behind this gate: decrypt, erase, rotate, holds, and investigate, which
// recovers a key somebody asked to have destroyed.
//
// No database is needed, which matters: the rest of the suite skips without
// ARTIO_KEYRING_TEST_DSN, and a test that skips is not a test of anything.
func TestAnUnconfiguredCapabilityRefuses(t *testing.T) {
	var s server // cap is empty: nothing configured

	reached := false
	guarded := s.restricted(func(http.ResponseWriter, *http.Request) { reached = true })

	for _, presented := range []string{"", "guess", "the-real-one"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/v1/investigate", nil)
		if presented != "" {
			req.Header.Set("x-restricted-capability", presented)
		}
		guarded(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("capability %q against an unconfigured deployment: got %d, want 403",
				presented, rec.Code)
		}
		if reached {
			t.Fatalf("capability %q reached the handler on an unconfigured deployment", presented)
		}
	}
}

// And a configured deployment still admits the right capability, or the test
// above would pass on a gate that refuses everything for ever.
func TestAConfiguredCapabilityIsStillAdmitted(t *testing.T) {
	s := server{cap: "the-real-one"}

	reached := false
	guarded := s.restricted(func(http.ResponseWriter, *http.Request) { reached = true })

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/investigate", nil)
	req.Header.Set("x-restricted-capability", "the-real-one")
	guarded(rec, req)

	if !reached {
		t.Errorf("the correct capability was refused: %d", rec.Code)
	}
}
