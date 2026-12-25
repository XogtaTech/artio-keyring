package api

import (
	"encoding/json"
	"net/http"

	"github.com/xogtatech/artio-keyring/core/rotation"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// The rotation control surface: what is where, and move it.
//
// Both are restricted. Reading which versions the estate sits under tells an
// attacker how far a rotation has got and therefore which key is still worth
// stealing; running one is the widest operation the vault has. An administrative
// interface calls these, and so does the custodian.

// maxRowsPerCall bounds one rotate request.
//
// Sized against the measured rate rather than picked round: a vault committing
// each batch to a synchronous standby moves roughly 2,800 keys a second, so
// twenty thousand is about seven seconds — comfortably inside a client timeout
// with room for a slower disk. Fifty thousand was eighteen seconds against a
// thirty second timeout, which is not margin, it is luck.
const maxRowsPerCall = 20_000

type coverageResponse struct {
	Current   int            `json:"current_version"`
	Versions  []int          `json:"unwrappable_versions"`
	ByVersion map[string]int `json:"keys_by_version"`
	Total     int            `json:"keys_total"`
	// Restricted is the same of the restricted KEK and the copies retained under it, which
	// rotate by themselves. Absent when this vault does not hold it.
	Restricted *coverageResponse `json:"restricted,omitempty"`
}

// coverage reports how many live keys sit under each KEK version.
//
// The number a rotation is finished by: when nothing records the old version,
// its key can be retired, and not before. An interface showing progress is
// showing this.
func (s *server) coverage(w http.ResponseWriter, r *http.Request) {
	read := func(kind string, current int, versions []int) (*coverageResponse, error) {
		got, err := s.store.CoverageOf(r.Context(), kind)
		if err != nil {
			return nil, err
		}
		out := &coverageResponse{Current: current, Versions: versions, ByVersion: map[string]int{}, Total: got.Total}
		for version, n := range got.ByVersion {
			out.ByVersion[itoa(version)] = n
		}
		return out, nil
	}
	out, err := read(pgstore.KindOperational, s.store.CurrentKEKVersion(), s.store.UnwrappableVersions())
	if err == nil {
		if current, versions := s.store.RestrictedKEKVersions(); current != 0 {
			out.Restricted, err = read(pgstore.KindRestricted, current, versions)
		}
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "coverage failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "could not read key coverage")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type rotateRequest struct {
	// Kind is the KEK to rotate, operational or restricted; operational when it is not said.
	Kind          string                 `json:"kind,omitempty"`
	From          int                    `json:"from"`
	Batch         int                    `json:"batch,omitempty"`
	Max           int                    `json:"max,omitempty"`
	Authorization rotation.Authorization `json:"authorization"`
}

type rotateResponse struct {
	Kind      string `json:"kind"`
	From      int    `json:"from"`
	To        int    `json:"to"`
	Rewrapped int    `json:"rewrapped"`
	Remaining int    `json:"remaining"`
	Unopened  int    `json:"unopened,omitempty"`
	Error     string `json:"error,omitempty"`
	Elapsed   string `json:"elapsed"`
}

// rotate re-wraps keys off one version onto the current one.
//
// The authorization travels in the request rather than being fetched here, so
// the vault verifies a document it was handed rather than trusting a call it
// makes: a vault that asked GitHub itself would be authorised by whatever could
// answer as GitHub.
func (s *server) rotate(w http.ResponseWriter, r *http.Request) {
	// Strict, as the CLI is: a misspelt key in the authorization is refused
	// rather than read as an empty field.
	var req rotateRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	// Bounded, always. A rotation of a large estate takes far longer than any
	// sensible timeout, and a request that held the connection for it would
	// report nothing until it finished and lose the report if anything blinked.
	// The work already done survives either way — each batch commits — so the
	// caller simply asks again.
	max := req.Max
	if max <= 0 || max > maxRowsPerCall {
		max = maxRowsPerCall
	}
	if req.Kind == "" {
		req.Kind = pgstore.KindOperational
	}
	progress, err := s.store.RotateKind(r.Context(), req.Kind, req.From, req.Authorization, req.Batch, max, nil) // nosemgrep: trailofbits.go.invalid-usage-of-modified-variable.invalid-usage-of-modified-variable -- Rotate returns the partial progress with its error by design (each batch commits), and the error branch reports only how many were rewrapped
	if s.writeReplicationPaused(w, err, "rotation is",
		"batches already committed stand; retry once a standby is in sync to move the rest",
		map[string]any{"rewrapped": progress.Rewrapped}) {
		s.log.WarnContext(r.Context(), "rotation paused", "kind", req.Kind, "from", req.From,
			"rewrapped", progress.Rewrapped, "error", err)
		return
	}
	if err != nil {
		// A refusal here is nearly always an approval that does not carry, and
		// the message says which rule failed. Reported as 403 rather than 400:
		// the request was well formed and was not permitted.
		s.log.WarnContext(r.Context(), "rotation refused", "kind", req.Kind, "from", req.From, "error", err)
		s.m.refused.With("rotation").Inc()
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":     err.Error(),
			"rewrapped": progress.Rewrapped,
		})
		return
	}
	s.log.InfoContext(r.Context(), "rotated",
		"kind", progress.Kind, "rewrapped", progress.Rewrapped, "from", progress.From, "to", progress.To,
		"remaining", progress.Remaining, "elapsed", progress.Elapsed)
	s.m.rewrapped.With().Add(float64(progress.Rewrapped))
	out := rotateResponse{
		Kind: progress.Kind, From: progress.From, To: progress.To,
		Rewrapped: progress.Rewrapped, Remaining: progress.Remaining,
		Unopened: progress.Unopened,
		Elapsed:  progress.Elapsed.Round(1e6).String(),
	}
	code := http.StatusOK
	if progress.Unopened > 0 {
		s.log.ErrorContext(r.Context(), "retained copies do not open under the KEK that they are recorded under, and were left as they are",
			"version", progress.From, "copies", progress.Unopened, "first", progress.UnopenedOf)
		// Not a refusal, and not done either. While there is more to move the caller goes on.
		if !progress.Bounded {
			code = http.StatusUnprocessableEntity
			out.Error = itoa(progress.Unopened) + " retained copies do not open under version " + itoa(progress.From) +
				" and were left under it; every other one was moved. The vault's log names them"
		}
	}
	writeJSON(w, code, out)
}
