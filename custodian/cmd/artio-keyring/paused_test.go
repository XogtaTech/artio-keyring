package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A vault with no synchronous standby refuses to destroy anything. The
// operator is told that nothing happened and that it can be retried, and no
// evidence is written for an erasure that did not take place.
func TestAPausedVaultLeavesNoEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("retry-after", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"erasure is paused","detail":"no standby is connected",` +
			`"note":"nothing was destroyed"}`))
	}))
	defer srv.Close()
	c := &client{token: "t", cap: "c", endpoint: srv.URL, http: srv.Client()}

	for name, run := range map[string]func(dir string) int{
		"erase": func(dir string) int {
			return cmdErase(c, []string{"-subject", "a:1", "-reason", "DSR-1", "-evidence-dir", dir})
		},
		"sweep": func(dir string) int {
			return cmdSweep(c, []string{"-reason", "scheduled", "-evidence-dir", dir})
		},
		"link": func(dir string) int {
			return cmdLink(c, []string{"-subject", "a:1", "-master", "MC:1", "-authority", "MDM",
				"-reference", "M-1", "-evidence-dir", dir})
		},
		"investigate": func(dir string) int {
			return cmdInvestigate(c, []string{"-subject", "a:1", "-authority", "FIU",
				"-reference", "SAR-1", "-evidence-dir", dir})
		},
		"rotate": func(string) int {
			return cmdRotate(c, []string{"-from", "1", "-authorization", authFile(t)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "evidence")
			stderr := quiet(t)
			if got := run(dir); got != 1 {
				t.Errorf("exited %d, want 1", got)
			}
			said := stderr()
			for _, want := range []string{"503", "no standby is connected", "nothing was destroyed", "again later"} {
				if !strings.Contains(said, want) {
					t.Errorf("stderr does not mention %q:\n%s", want, said)
				}
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("evidence was written for a refused %s", name)
			}
		})
	}
}
