package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/xogtatech/artio-keyring/core/envelope"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// The endpoints where the data comes to the key, rather than the key going to
// the data.
//
// This is Artio Custody's shape: /v1/encrypt answers /v1/tokenize, and /v1/decrypt
// answers /v1/detokenize and is gated the same way, because reading protected
// values back is the privileged direction in both products. The one difference
// is what a stolen database yields. Artio Custody's mapping table holds real card
// numbers; this one holds DEKs wrapped under a KEK held only by the vault process, so the
// rows are inert without a second, separately-held secret.
//
// A DEK never appears in a response. It is unwrapped, used, and zeroed inside
// the request that needed it.

type encryptRequest struct {
	Dataset        string   `json:"dataset"`
	Subjects       []string `json:"subjects"`
	Values         []string `json:"values"`
	RetentionClass string   `json:"retention_class,omitempty"`
	Determinism    string   `json:"determinism,omitempty"`
}

type cryptoResponse struct {
	Values []string       `json:"values"`
	Stats  map[string]int `json:"stats"`
}

type decryptRequest struct {
	Subjects []string `json:"subjects"`
	Values   []string `json:"values"`
}

// encrypt seals each value under its subject's key, minting where a subject is
// new. Positional, like keys: subject[i] owns value[i], because a caller
// protecting a column needs the correspondence kept rather than rebuilt.
func (s *server) encrypt(w http.ResponseWriter, r *http.Request) {
	var req encryptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.Subjects) != len(req.Values) {
		writeErr(w, http.StatusBadRequest,
			"subjects and values must be the same length; they are positional")
		return
	}
	if len(req.Subjects) == 0 {
		writeJSON(w, http.StatusOK, cryptoResponse{Values: []string{}, Stats: map[string]int{}})
		return
	}
	det := envelope.None
	switch req.Determinism {
	case "", string(envelope.None):
	case string(envelope.Subject):
		det = envelope.Subject
	default:
		writeErr(w, http.StatusBadRequest, "determinism must be \"none\" or \"subject\"")
		return
	}

	// The equality-preserving mode is the one that can be used as an oracle
	// (see Options.APIToken), so it is the one that can be switched off,
	// rate-limited per caller and audited on its own line.
	caller := callerOf(r)
	if det == envelope.Subject {
		if s.noDeterministic {
			s.m.refused.With("deterministic_disabled").Inc()
			writeErr(w, http.StatusForbidden,
				"deterministic encryption is disabled on this deployment")
			return
		}
		if s.detLimit != nil {
			if ok, wait := s.detLimit.allow(caller, len(req.Values)); !ok {
				s.m.refused.With("deterministic_rate").Inc()
				s.log.WarnContext(r.Context(), "deterministic encrypt refused: rate",
					"caller", caller, "values", len(req.Values), "dataset", req.Dataset)
				if wait <= 0 {
					writeErr(w, http.StatusRequestEntityTooLarge,
						"more values than this deployment's deterministic burst allows in one request; split it")
					return
				}
				w.Header().Set("retry-after", strconv.Itoa(int(wait/time.Second)+1))
				writeErr(w, http.StatusTooManyRequests,
					"deterministic encryption rate exceeded for this caller")
				return
			}
		}
	}

	keys, err := s.store.KeysWithRetention(
		r.Context(), req.Dataset, req.RetentionClass, req.Subjects)
	if err != nil {
		s.writeKeyError(w, err)
		return
	}
	defer pgstore.Zero(keys)

	out := cryptoResponse{Values: make([]string, len(keys)), Stats: map[string]int{}}
	minted := 0
	batch := envelope.NewBatch(len(keys))
	for i, k := range keys {
		sealed, err := batch.Encrypt(k.DEK, k.KeyID, req.Values[i], det)
		if err != nil {
			s.log.ErrorContext(r.Context(), "encrypt failed", "error", err)
			writeErr(w, http.StatusInternalServerError, "encryption failed")
			return
		}
		out.Values[i] = sealed
		if k.Minted {
			minted++
		}
	}
	out.Stats["values"] = len(keys)
	out.Stats["minted"] = minted
	s.log.InfoContext(r.Context(), "encrypted", "values", len(keys), "minted", minted,
		"dataset", req.Dataset, "determinism", string(det), "caller", caller)
	s.m.values.With("encrypt").Add(float64(len(keys)))
	if det == envelope.Subject {
		s.m.detValues.With().Add(float64(len(keys)))
	}
	s.m.minted.With().Add(float64(minted))
	writeJSON(w, http.StatusOK, out)
}

// keyIDs is the key id each value names, empty for one that is not enciphered,
// which then does not open.
func keyIDs(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i], _ = envelope.KeyID(v)
	}
	return out
}

// decrypt opens each value under the key it names, which must be one of its
// subject's: their own, or one they share with a person they were linked to.
//
// It resolves and never mints: reading back a subject this vault never
// protected is a caller error, and minting on a read path would manufacture
// the very thing an erasure destroyed. An erased subject answers 410, the same
// code the key path uses, because the answer is the same — it existed, and it
// was deliberately destroyed.
func (s *server) decrypt(w http.ResponseWriter, r *http.Request) {
	var req decryptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.Subjects) != len(req.Values) {
		writeErr(w, http.StatusBadRequest,
			"subjects and values must be the same length; they are positional")
		return
	}
	if len(req.Subjects) == 0 {
		writeJSON(w, http.StatusOK, cryptoResponse{Values: []string{}, Stats: map[string]int{}})
		return
	}

	keys, err := s.store.Resolve(r.Context(), req.Subjects, keyIDs(req.Values))
	if err != nil {
		if errors.Is(err, pgstore.ErrUnknownSubject) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		s.writeKeyError(w, err)
		return
	}
	defer pgstore.Zero(keys)

	out := cryptoResponse{Values: make([]string, len(keys)), Stats: map[string]int{}}
	batch := envelope.NewBatch(0)
	for i, k := range keys {
		plain, err := batch.Decrypt(k.DEK, req.Values[i])
		if err != nil {
			// Not logged with the value: a failure to open is reported by
			// position, never by content.
			writeErr(w, http.StatusBadRequest,
				"value at position "+itoa(i)+" does not open under this subject's key")
			return
		}
		out.Values[i] = plain
	}
	out.Stats["values"] = len(keys)
	s.log.InfoContext(r.Context(), "decrypted", "values", len(keys))
	s.m.values.With("decrypt").Add(float64(len(keys)))
	writeJSON(w, http.StatusOK, out)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	p := len(b)
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	return string(b[p:])
}

// writeKeyError maps the store's typed refusals onto status codes, shared by
// every endpoint that asks for a key so the two directions cannot answer the
// same condition differently.
func (s *server) writeKeyError(w http.ResponseWriter, err error) {
	var shredded *pgstore.ErrShredded
	if errors.As(err, &shredded) {
		writeJSON(w, http.StatusGone, map[string]any{
			"error":     "subject has been erased",
			"subject":   shredded.Subject,
			"erased_at": shredded.ShreddedAt.Format(time.RFC3339),
			"remediation": "remove this subject from the source, " +
				"or the load will keep stopping here",
		})
		return
	}
	if errors.Is(err, pgstore.ErrReadOnly) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": err.Error(),
			"note": "This vault serves a standby and resolves keys that already " +
				"exist. Minting belongs where encryption happens.",
		})
		return
	}
	if errors.Is(err, pgstore.ErrUnknownClass) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.writeReplicationPaused(w, err, "minting and retention holds are",
		"keys that already exist are still being served; only new subjects, and loads naming a "+
			"retention class, are refused", nil) {
		return
	}
	s.log.Error("key request failed", "error", err)
	writeErr(w, http.StatusInternalServerError, "key request failed")
}

// writeMoved answers 503 with retry-after when a person's identifiers kept being linked while the request waited for
// them, and reports whether it did. It says what was not done, so that nobody takes it for a fault.
func (s *server) writeMoved(w http.ResponseWriter, err error, note string) bool {
	if !errors.Is(err, pgstore.ErrIdentityMoved) {
		return false
	}
	w.Header().Set("retry-after", "1")
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"error": "this person's identifiers are being linked just now; try again", "note": note,
	})
	return true
}

// writeReplicationPaused answers 503 with retry-after when err is the
// replication gate's refusal: no synchronous standby, or a time-boxed skip
// that has lapsed. It reports whether it answered. 503 because the request
// was permitted and will succeed once a standby is in sync; never 410, which
// says a subject has been erased.
func (s *server) writeReplicationPaused(w http.ResponseWriter, err error, what, note string, extra map[string]any) bool {
	if !errors.Is(err, pgstore.ErrReplicationNotEnforced) && !errors.Is(err, pgstore.ErrSkipExpired) {
		return false
	}
	s.m.refused.With("replication").Inc()
	body := map[string]any{
		"error":  what + " paused: synchronous replication is not being enforced",
		"detail": err.Error(),
		"note":   note,
	}
	for k, v := range extra {
		body[k] = v
	}
	w.Header().Set("retry-after", "30")
	writeJSON(w, http.StatusServiceUnavailable, body)
	return true
}
