package api

import (
	"encoding/json"
	"net/http"

	"github.com/xogtatech/keyring/core/rotation"
)

// The rotation control surface: what is where, and move it.
//
// Both are restricted. Reading which versions the estate sits under tells an
// attacker how far a rotation has got and therefore which key is still worth
// stealing; running one is the widest operation the vault has. An administrative
// interface calls these, and so does the custodian.

type coverageResponse struct {
	Current   int            `json:"current_version"`
	Versions  []int          `json:"unwrappable_versions"`
	ByVersion map[string]int `json:"keys_by_version"`
	Total     int            `json:"keys_total"`
}

// coverage reports how many live keys sit under each KEK version.
//
// The number a rotation is finished by: when nothing records the old version,
// its key can be retired, and not before. An interface showing progress is
// showing this.
func (s *server) coverage(w http.ResponseWriter, r *http.Request) {
	got, err := s.store.Coverage(r.Context())
	if err != nil {
		s.log.Printf("coverage: %v", err)
		writeErr(w, http.StatusInternalServerError, "could not read key coverage")
		return
	}
	out := coverageResponse{
		Current: s.store.CurrentKEKVersion(), Versions: s.store.UnwrappableVersions(),
		ByVersion: map[string]int{}, Total: got.Total,
	}
	for version, n := range got.ByVersion {
		out.ByVersion[itoa(version)] = n
	}
	writeJSON(w, http.StatusOK, out)
}

type rotateRequest struct {
	From          int                    `json:"from"`
	Batch         int                    `json:"batch,omitempty"`
	Authorization rotation.Authorization `json:"authorization"`
}

type rotateResponse struct {
	From      int    `json:"from"`
	To        int    `json:"to"`
	Rewrapped int    `json:"rewrapped"`
	Remaining int    `json:"remaining"`
	Elapsed   string `json:"elapsed"`
}

// rotate re-wraps keys off one version onto the current one.
//
// The authorization travels in the request rather than being fetched here, so
// the vault verifies a document it was handed rather than trusting a call it
// makes: a vault that asked GitHub itself would be authorised by whatever could
// answer as GitHub.
func (s *server) rotate(w http.ResponseWriter, r *http.Request) {
	var req rotateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	progress, err := s.store.Rotate(r.Context(), req.From, req.Authorization, req.Batch, nil)
	if err != nil {
		// A refusal here is nearly always an approval that does not carry, and
		// the message says which rule failed. Reported as 403 rather than 400:
		// the request was well formed and was not permitted.
		s.log.Printf("rotate from %d: %v", req.From, err)
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":     err.Error(),
			"rewrapped": progress.Rewrapped,
		})
		return
	}
	s.log.Printf("rotated %d keys from version %d to %d in %s",
		progress.Rewrapped, progress.From, progress.To, progress.Elapsed)
	writeJSON(w, http.StatusOK, rotateResponse{
		From: progress.From, To: progress.To,
		Rewrapped: progress.Rewrapped, Remaining: progress.Remaining,
		Elapsed: progress.Elapsed.Round(1e6).String(),
	})
}
