// Package api is Keyring's wire surface.
//
// Every handler is registered on a mux this package returns, rather than on the
// package-global one, so a test can stand the whole service up in process. The
// previous implementation of this product could only be exercised by running
// the binary, and both of the defects it shipped with lived in handlers no test
// could reach.
package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xogtatech/keyring/keyvault/pgstore"
)

// Options configures the service.
type Options struct {
	Store *pgstore.Store

	// RestrictedCapability gates the endpoints that expose or alter identity.
	// Empty disables them entirely rather than leaving them open: a deployment
	// that has not decided who may merge two people should not be merging them.
	RestrictedCapability string

	Logger *log.Logger
}

type server struct {
	store *pgstore.Store
	cap   string
	log   *log.Logger
}

// Routes returns the service's handlers.
func Routes(o Options) http.Handler {
	s := &server{store: o.Store, cap: o.RestrictedCapability, log: o.Logger}
	if s.log == nil {
		s.log = log.Default()
	}
	mux := http.NewServeMux()
	// Data-in endpoints, Custody's shape: the key never leaves. Decrypting is
	// gated like Custody's detokenize, because reading protected values back is
	// the privileged direction.
	mux.HandleFunc("POST /v1/encrypt", s.encrypt)
	mux.HandleFunc("POST /v1/decrypt", s.restricted(s.decrypt))
	mux.HandleFunc("POST /v1/keys", s.keys)
	mux.HandleFunc("GET /v1/subject", s.subject)
	mux.HandleFunc("POST /v1/link", s.restricted(s.link))
	mux.HandleFunc("POST /v1/erase", s.erase)
	mux.HandleFunc("GET /v1/holds", s.restricted(s.holds))
	mux.HandleFunc("POST /v1/investigate", s.restricted(s.investigate))
	mux.HandleFunc("POST /v1/purge", s.restricted(s.purge))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

func (s *server) restricted(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cap == "" {
			writeErr(w, http.StatusForbidden,
				"restricted access is not configured on this deployment")
			return
		}
		if r.Header.Get("x-restricted-capability") != s.cap {
			writeErr(w, http.StatusForbidden, "restricted capability required")
			return
		}
		h(w, r)
	}
}

type keysRequest struct {
	Dataset        string   `json:"dataset"`
	Subjects       []string `json:"subjects"`
	RetentionClass string   `json:"retention_class,omitempty"`
}

type keysResponse struct {
	Keys   []string       `json:"keys"`
	KeyIDs []string       `json:"key_ids"`
	Stats  map[string]int `json:"stats"`
}

// keys resolves or mints a data encryption key per subject, positionally.
//
// DEPRECATED. This is the endpoint that hands a DEK out of the vault, and
// /v1/encrypt and /v1/decrypt exist so that it does not have to: the data comes
// to the key instead, and the key is unwrapped, used and zeroed inside one
// request. It remains only until the pipeline is migrated onto those, and it
// should be deleted rather than gated, because a key that leaves is a key that
// lives in another process's heap however the request was authorised.
//
// Positional because the caller is tokenising a column and needs key[i] for
// row[i]; returning a map would make the caller rebuild the correspondence and
// get it wrong under duplicate subjects.
func (s *server) keys(w http.ResponseWriter, r *http.Request) {
	var req keysRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.Subjects) == 0 {
		writeJSON(w, http.StatusOK, keysResponse{
			Keys: []string{}, KeyIDs: []string{}, Stats: map[string]int{},
		})
		return
	}

	keys, err := s.store.KeysWithRetention(
		r.Context(), req.Dataset, req.RetentionClass, req.Subjects)
	if err != nil {
		var shredded *pgstore.ErrShredded
		if errors.As(err, &shredded) {
			// 410 and not 404: the subject existed, and what is being reported
			// is that it was deliberately destroyed. A caller retrying past a
			// 404 would be right; retrying past this one never will be.
			writeJSON(w, http.StatusGone, map[string]any{
				"error":       "subject has been erased",
				"subject":     shredded.Subject,
				"erased_at":   shredded.ShreddedAt.Format(time.RFC3339),
				"remediation": "remove this subject from the source, or the load will keep stopping here",
			})
			return
		}
		if errors.Is(err, pgstore.ErrReadOnly) {
			// 403 rather than 500: the vault is working, and is declining
			// authority it was deliberately not given.
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": err.Error(),
				"note": "This vault serves a standby and resolves keys that already " +
					"exist. Minting belongs where encryption happens.",
			})
			return
		}
		if errors.Is(err, pgstore.ErrUnknownClass) {
			// Refused rather than defaulted: guessing how long to keep
			// someone's key is not a decision this software gets to make.
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, pgstore.ErrReplicationNotEnforced) {
			// 503 with a Retry-After: this is a transient operational state,
			// and the correct client behaviour is to wait rather than to fail
			// the batch or, worse, to proceed unprotected.
			w.Header().Set("retry-after", "30")
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error":  "minting is paused: synchronous replication is not being enforced",
				"detail": err.Error(),
				"note":   "keys that already exist are still being served; only new subjects are refused",
			})
			return
		}
		s.log.Printf("keys: %v", err)
		writeErr(w, http.StatusInternalServerError, "key request failed")
		return
	}

	out := keysResponse{
		Keys:   make([]string, len(keys)),
		KeyIDs: make([]string, len(keys)),
		Stats:  map[string]int{"subjects": len(keys)},
	}
	minted, unique := 0, map[string]struct{}{}
	for i, k := range keys {
		out.Keys[i] = base64.StdEncoding.EncodeToString(k.DEK)
		out.KeyIDs[i] = k.KeyID
		unique[k.Subject] = struct{}{}
		if k.Minted {
			minted++
		}
	}
	out.Stats["unique"] = len(unique)
	out.Stats["minted"] = minted
	out.Stats["resolved"] = len(keys) - minted

	s.log.Printf("keys subjects=%d unique=%d minted=%d dataset=%q",
		len(keys), len(unique), minted, req.Dataset)
	writeJSON(w, http.StatusOK, out)
}

// subject reports what is known about a person and changes nothing.
func (s *server) subject(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.URL.Query().Get("subject"))
	if subject == "" {
		writeErr(w, http.StatusBadRequest, "subject is required")
		return
	}
	st, err := s.store.Subject(r.Context(), subject)
	if err != nil {
		s.log.Printf("subject: %v", err)
		writeErr(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	out := map[string]any{
		"subject": st.Subject, "canonical": st.Canonical, "state": st.State,
		"group": orEmpty(st.Group), "datasets": orEmpty(st.Datasets),
	}
	if st.KeyID != "" {
		out["key_id"] = st.KeyID
	}
	if st.ShreddedAt != nil {
		out["erased_at"] = st.ShreddedAt.Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) link(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Subject   string `json:"subject"`
		Master    string `json:"master"`
		Authority string `json:"authority"`
		Reference string `json:"reference"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	group, err := s.store.Link(r.Context(), req.Subject, req.Master, req.Authority, req.Reference)
	if err != nil {
		if errors.Is(err, pgstore.ErrReadOnly) {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, pgstore.ErrLinkRefused) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		s.log.Printf("link: %v", err)
		writeErr(w, http.StatusInternalServerError, "link failed")
		return
	}
	s.log.Printf("link subject=%q master=%q authority=%q reference=%q",
		req.Subject, req.Master, req.Authority, req.Reference)
	writeJSON(w, http.StatusOK, map[string]any{
		"subject": req.Subject, "master": req.Master, "group": group,
		"note": "Existing ciphertext is unchanged. New data mints under the master's " +
			"key, and an erasure destroys every key in the group.",
	})
}

func (s *server) erase(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Subject     string `json:"subject"`
		Reason      string `json:"reason"`
		RequestedAt string `json:"requested_at,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	sr := pgstore.Request{Reason: req.Reason}
	if req.RequestedAt != "" {
		at, err := time.Parse(time.RFC3339, req.RequestedAt)
		if err != nil {
			writeErr(w, http.StatusBadRequest,
				"requested_at must be RFC3339: it is the day the estate received "+
					"the request, and the window is measured from it")
			return
		}
		sr.RequestedAt = at
	}
	att, err := s.store.ShredRequest(r.Context(), req.Subject, sr)
	if err != nil {
		if errors.Is(err, pgstore.ErrReadOnly) {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		if strings.Contains(err.Error(), "unknown subject") {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		if strings.Contains(err.Error(), "reason is required") {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Printf("erase: %v", err)
		writeErr(w, http.StatusInternalServerError, "erase failed")
		return
	}
	s.log.Printf("erase subject=%q identities=%d keys=%d datasets=%v reason=%q",
		att.Subject, len(att.Identities), len(att.KeysDestroyed), att.Datasets, att.Reason)
	writeJSON(w, http.StatusOK, map[string]any{
		"subject":            att.Subject,
		"canonical":          att.Canonical,
		"reason":             att.Reason,
		"identities_covered": orEmpty(att.Identities),
		"datasets_affected":  orEmpty(att.Datasets),
		"keys_destroyed":     orEmpty(att.KeysDestroyed),
		"erased_at":          att.ErasedAt.Format(time.RFC3339),
		"propagation": map[string]any{
			"in_force_everywhere_by": att.PropagatedBy.Format(time.RFC3339),
			"note": "The key is destroyed in the vault at erased_at. Every vault " +
				"process stops issuing it by the time above — typically within a " +
				"second, guaranteed within the stated window whether or not any " +
				"notification is delivered.",
		},
		"retained":   retainedJSON(att.Retained),
		"compliance": complianceJSON(att.Compliance),
	})
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// retainedJSON says plainly whether anything survived this erasure.
//
// An attestation silent about a retained copy would be a false statement:
// operational access is gone, but the data is not beyond reach.
func retainedJSON(r *pgstore.RetainedCopy) map[string]any {
	if r == nil {
		return map[string]any{
			"under_hold": false,
			"note":       "No copy is retained. The key existed only under the operational KEK.",
		}
	}
	return map[string]any{
		"under_hold": true,
		"class":      r.Class,
		"expires_at": r.ExpiresAt.Format(time.RFC3339),
		"note": "Operational access is destroyed. A copy wrapped under the restricted " +
			"KEK is retained under this obligation and is reachable only under a " +
			"named investigation authority.",
	}
}

func (s *server) holds(w http.ResponseWriter, r *http.Request) {
	var within time.Duration
	if v := r.URL.Query().Get("within_days"); v != "" {
		d, err := strconv.Atoi(v)
		if err != nil || d < 0 {
			writeErr(w, http.StatusBadRequest, "within_days must be a non-negative integer")
			return
		}
		within = time.Duration(d) * 24 * time.Hour
	}
	hs, err := s.store.Holds(r.Context(), within)
	if err != nil {
		s.log.Printf("holds: %v", err)
		writeErr(w, http.StatusInternalServerError, "reading holds failed")
		return
	}
	out := make([]map[string]any, 0, len(hs))
	for _, h := range hs {
		out = append(out, map[string]any{
			"subject": h.Subject, "class": h.Class,
			"expires_at": h.ExpiresAt.Format(time.RFC3339), "expired": h.Expired,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"holds": out, "as_of": time.Now().UTC()})
}

func (s *server) investigate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Subject   string `json:"subject"`
		Authority string `json:"authority"`
		Reference string `json:"reference"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	inv, err := s.store.Investigate(r.Context(), req.Subject, req.Authority, req.Reference)
	if err != nil {
		if errors.Is(err, pgstore.ErrNoRetainedCopy) {
			writeErr(w, http.StatusNotFound, "no retained copy for this subject")
			return
		}
		if strings.Contains(err.Error(), "is required") {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Printf("investigate: %v", err)
		writeErr(w, http.StatusInternalServerError, "investigation failed")
		return
	}
	// Logged as well as recorded in the database, because this is the one
	// operation that recovers data a person asked to have erased.
	s.log.Printf("INVESTIGATION subject=%q key=%q authority=%q reference=%q class=%q",
		inv.Subject, inv.KeyID, req.Authority, req.Reference, inv.Class)
	writeJSON(w, http.StatusOK, map[string]any{
		"subject": inv.Subject, "canonical": inv.Canonical, "key_id": inv.KeyID,
		"class": inv.Class, "key": base64.StdEncoding.EncodeToString(inv.DEK),
		"expires_at": inv.ExpiresAt.Format(time.RFC3339),
		"read_at":    inv.ReadAt.Format(time.RFC3339),
		"note":       "This read has been recorded and cannot be unrecorded.",
	})
}

func (s *server) purge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Subject string `json:"subject"`
		Reason  string `json:"reason"`
		Early   bool   `json:"early"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	purged, err := s.store.Purge(r.Context(), req.Subject, req.Reason, req.Early)
	if err != nil {
		switch {
		case errors.Is(err, pgstore.ErrReadOnly):
			writeErr(w, http.StatusForbidden, err.Error())
		case errors.Is(err, pgstore.ErrHoldLive):
			writeErr(w, http.StatusConflict, err.Error())
		case errors.Is(err, pgstore.ErrNoRetainedCopy):
			writeErr(w, http.StatusNotFound, "no retained copy for this subject")
		case strings.Contains(err.Error(), "reason is required"):
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			s.log.Printf("purge: %v", err)
			writeErr(w, http.StatusInternalServerError, "purge failed")
		}
		return
	}
	out := make([]map[string]any, 0, len(purged))
	for _, p := range purged {
		out = append(out, map[string]any{
			"subject": p.Subject, "class": p.Class,
			"expires_at": p.ExpiresAt.Format(time.RFC3339), "early": p.Early,
		})
		s.log.Printf("PURGE subject=%q class=%q early=%v reason=%q",
			p.Subject, p.Class, p.Early, req.Reason)
	}
	writeJSON(w, http.StatusOK, map[string]any{"purged": out, "count": len(out)})
}

// complianceJSON places the erasure against the window it had.
//
// The question an assessor asks is not when the keys were destroyed, it is how
// long the estate took from the day the request arrived — because a controller
// cannot act on receipt. It has to verify the requester, check for a retention
// obligation or litigation hold, and establish scope. Article 12(3) allows a
// month for exactly that work, and this is the evidence that the work fitted.
func complianceJSON(c *pgstore.Compliance) map[string]any {
	if c == nil {
		return map[string]any{
			"measured": false,
			"note": "No request date was supplied, so this erasure cannot be placed " +
				"against the statutory window. Pass requested_at to record it.",
		}
	}
	out := map[string]any{
		"measured":      true,
		"requested_at":  c.RequestedAt.Format(time.RFC3339),
		"actioned_at":   c.ActionedAt.Format(time.RFC3339),
		"due_by":        c.DueBy.Format(time.RFC3339),
		"elapsed_days":  int(c.Elapsed.Hours() / 24),
		"window_days":   int(c.Window.Hours() / 24),
		"within_window": c.WithinWindow,
	}
	if !c.WithinWindow {
		out["note"] = "This erasure was actioned outside the window. The keys are " +
			"destroyed; the delay is what needs explaining, and it is recorded here " +
			"rather than left to be reconstructed."
	}
	return out
}
