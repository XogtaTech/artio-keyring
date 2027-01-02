package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"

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
const maxRowsPerCall = pgstore.MaxRowsPerCall

// minBatch is the fewest rows of one transaction. Each commit waits for the standby, so with a few rows in each a request
// would take longer than its caller waits; and it cannot end before its rows are through (rotateRequest.Max).
const minBatch = 100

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

// place is where a rotation goes on after a bounded call.
type place struct {
	kind     string
	from     int
	after    string // a subject's identifier: it does not leave the vault
	unopened int    // so far, from the first row on
}

// places are the latest of them, each under a random name, which is all that a caller gets.
type places struct {
	mu    sync.Mutex
	at    map[string]place
	names []string // the oldest first
}

const maxPlaces = 64

func (p *places) keep(at place) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	name := hex.EncodeToString(raw)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.at == nil {
		p.at = map[string]place{}
	}
	if len(p.names) >= maxPlaces {
		delete(p.at, p.names[0])
		p.names = p.names[1:]
	}
	p.at[name], p.names = at, append(p.names, name)
	return name, nil
}

// find is the place of that name, if it is one of this rotation.
func (p *places) find(name, kind string, from int) (place, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	at, ok := p.at[name]
	return at, ok && at.kind == kind && at.from == from
}

type rotateRequest struct {
	// Kind is the KEK to rotate, operational or restricted; operational when it is not said.
	Kind  string `json:"kind,omitempty"`
	From  int    `json:"from"`
	Batch int    `json:"batch,omitempty"`
	// Max is taken and makes no difference: each call looks at up to maxRowsPerCall rows. What
	// the vault records of a call says by that number whether it saw every row, and a start relies
	// on it (pgstore, leftBehind); one that looked at fewer would be on record as a whole rotation.
	Max int `json:"max,omitempty"`
	// Place is that of the answer before, to go on behind the rows it looked at. Without one a
	// call begins at the first row that is left.
	Place         string                 `json:"place,omitempty"`
	Authorization rotation.Authorization `json:"authorization"`
}

type rotateResponse struct {
	Kind      string `json:"kind"`
	From      int    `json:"from"`
	To        int    `json:"to"`
	Rewrapped int    `json:"rewrapped"`
	Remaining int    `json:"remaining"`
	// Unopened is how many rows did not open, since the call that began at the first one.
	Unopened int `json:"unopened,omitempty"`
	// Place is there while there are rows that this rotation has not looked at.
	Place   string `json:"place,omitempty"`
	Error   string `json:"error,omitempty"`
	Elapsed string `json:"elapsed"`
}

// leftWords says what a rotation that is through has left under the version, where some did not open.
func leftWords(what string, from, unopened, remaining int) string {
	said := itoa(unopened) + " " + what + " do not open under version " + itoa(from) + " and were left under it. The vault's log names them"
	switch others := remaining - unopened; {
	case others > 0:
		return said + ". " + itoa(others) + " more are left for another reason, such as a write that held them: run the rotation again for those"
	case others < 0:
		return said + ". Only " + itoa(remaining) + " of them are there still: the others were erased or purged meanwhile"
	}
	return said + ". Every other one was moved"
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
	if req.Kind == "" {
		req.Kind = pgstore.KindOperational
	}
	if req.Batch > 0 { // without one it is the store's own
		req.Batch = min(max(req.Batch, minBatch), maxRowsPerCall)
	}
	var at place
	if req.Place != "" {
		var known bool
		if at, known = s.places.find(req.Place, req.Kind, req.From); !known {
			writeErr(w, http.StatusConflict, "this vault does not know that place in this rotation, as after a restart: begin again without one; what was moved stays moved")
			return
		}
	}
	progress, err := s.store.RotateKind(r.Context(), req.Kind, req.From, at.after, req.Authorization, req.Batch, maxRowsPerCall, nil) // nosemgrep: trailofbits.go.invalid-usage-of-modified-variable.invalid-usage-of-modified-variable -- Rotate returns the partial progress with its error by design (each batch commits), and the error branch reports only how many were rewrapped
	if s.writeReplicationPaused(w, err, "rotation is",
		"batches already committed stand; retry once a standby is in sync to move the rest",
		map[string]any{"rewrapped": progress.Rewrapped}) {
		s.log.WarnContext(r.Context(), "rotation paused", "kind", req.Kind, "from", req.From,
			"rewrapped", progress.Rewrapped, "error", err)
		return
	}
	if errors.Is(err, pgstore.ErrKEKNotHeld) {
		writeErr(w, http.StatusBadRequest, err.Error()+". No row was looked at")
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
		Unopened: at.unopened + progress.Unopened,
		Elapsed:  progress.Elapsed.Round(1e6).String(),
	}
	what := "keys"
	if progress.Kind == pgstore.KindRestricted {
		what = "retained copies"
	}
	if progress.Unopened > 0 {
		s.log.ErrorContext(r.Context(), what+" do not open under the KEK that they are recorded under, and were left as they are",
			"kind", progress.Kind, "version", progress.From, "rows", progress.Unopened, "first", progress.UnopenedOf)
	}
	code := http.StatusOK
	switch {
	case progress.Last != "":
		if out.Place, err = s.places.keep(place{progress.Kind, progress.From, progress.Last, out.Unopened}); err != nil {
			s.log.ErrorContext(r.Context(), "no place for the next call", "error", err)
			writeErr(w, http.StatusInternalServerError, "what this call moved is moved; ask again")
			return
		}
	case out.Unopened > 0 && out.Remaining > 0: // with none that remains, those were erased or purged meanwhile, and it is done
		// Not a refusal, and not done either.
		code = http.StatusUnprocessableEntity
		out.Error = leftWords(what, progress.From, out.Unopened, out.Remaining)
	}
	writeJSON(w, code, out)
}
