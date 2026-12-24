package api

import (
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
	"github.com/xogtatech/artio-keyring/core/envelope"
	"github.com/xogtatech/artio-keyring/core/sealed"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
	"github.com/xogtatech/artio-keyring/keyvault/reveal"
)

// Sealed bulk export under a workload identity: POST /v1/reveal/export.
//
// Values in bulk do not leave through /v1/reveal/decrypt: a run is held there
// to the policy's bulk_above. Above it they leave sealed, as Artio Custody's
// card numbers do: HPKE-sealed (MLKEM768-X25519) to a recipient's public key,
// in Custody's export format (core/sealed), with a manifest naming the
// recipient, the requester, the request id, the approvals and a TTL. The
// vault holds no key that opens what it wrote.
//
// The grant must cover the purpose, the column and the class; it must name
// the recipient's key (or its fingerprint) in its recipients, so an export to
// any other key is refused; above bulk_above it must name two approvers other
// than its principal; and its volume window is charged with the whole export.
// The per-request ceiling, the rate and the per-run count do not apply: an
// export is one request by design, and its volume and approvals bound it.
//
// Every value is opened once before anything is written, so a value that does
// not open, an erased subject or an unknown one fails the request with a
// status rather than leaving a short artifact behind a 200.
//
// Row i of the artifact is value i, JSON-encoded (a JSON string), so a value
// holding a newline cannot split a row. artio-keyring export-open prints them.

// maxRevealExportBytes bounds an export request: a few million enciphered
// values.
const maxRevealExportBytes = 256 << 20

// maxRevealExportTTL is the longest an export's manifest may say it lives,
// and the default: Custody's export policy's, "measured in hours".
const maxRevealExportTTL = 24 * time.Hour

type revealExportRequest struct {
	Purpose       string   `json:"purpose"`
	Column        string   `json:"column"`
	Class         string   `json:"class"`
	QueryID       string   `json:"query_id"`
	Subjects      []string `json:"subjects"`
	Values        []string `json:"values"`
	RecipientKey  string   `json:"recipient_key"`
	RecipientName string   `json:"recipient_name"`
	TTLSeconds    int      `json:"ttl_seconds"`
}

func (s *server) revealExport(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ev := reveal.Event{Time: start, Op: reveal.OpExport, Remote: r.RemoteAddr, RequestID: reqid.FromContext(r.Context())}
	done := func(status int, outcome, reason string) {
		ev.Status, ev.Outcome, ev.Reason = status, outcome, reason
		ev.Duration = time.Since(start)
		reveal.Record(r.Context(), s.log, ev)
		if outcome != reveal.OutcomeAllowed {
			s.m.refused.With("reveal_" + strings.ReplaceAll(reason, "-", "_")).Inc()
		}
	}
	fail := func(status int, reason, msg string) {
		writeJSON(w, status, map[string]string{"error": msg, "reason": reason})
	}
	malformed := func(msg string) {
		done(http.StatusBadRequest, reveal.OutcomeRefused, reveal.ReasonMalformed)
		fail(http.StatusBadRequest, reveal.ReasonMalformed, msg)
	}

	id, _ := r.Context().Value(identityKey{}).(reveal.Identity)
	ev.Principal, ev.Issuer, ev.Job, ev.RunID = id.Subject, id.Issuer, id.Job, id.RunID

	var req revealExportRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRevealExportBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		malformed("malformed request body")
		return
	}
	ev.Requested = len(req.Values)
	if !callerStrings(req.Column, req.QueryID, req.RecipientName) {
		malformed(callerStringsMsg)
		return
	}
	ev.Purpose, ev.Column, ev.Class, ev.QueryID = req.Purpose, req.Column, req.Class, req.QueryID
	ev.RecipientLabel = req.RecipientName
	distinct := map[string]struct{}{}
	for _, sub := range req.Subjects {
		distinct[sub] = struct{}{}
	}
	ev.Distinct = len(distinct)

	// Everything the caller could get wrong is checked before the grant is
	// charged.
	if len(req.Values) == 0 || len(req.Subjects) != len(req.Values) {
		malformed("an export names at least one value; subjects and values are positional and the same length")
		return
	}
	keyBytes, err := hex.DecodeString(req.RecipientKey)
	var pub hpke.PublicKey
	if err == nil {
		pub, err = sealed.ParsePublicKey(keyBytes)
	}
	if err != nil {
		malformed("recipient_key is not a hex MLKEM768-X25519 public key")
		return
	}
	// The recipient is the key, by its fingerprint, which the grant checks.
	// recipient_name is the caller's label and decides nothing.
	ev.Recipient = reveal.RecipientFingerprint(keyBytes)
	if req.TTLSeconds < 0 {
		malformed("ttl_seconds is negative")
		return
	}

	spend, err := s.reveal.AuthorizeSpend(r.Context(), id, reveal.Request{
		Purpose: req.Purpose, Column: req.Column, Class: req.Class, Rows: len(req.Values),
		Export: true, RecipientKey: keyBytes,
	})
	if err != nil {
		s.revealRefused(r, w, &ev, done, err)
		return
	}
	grant := spend.Grant
	ev.Grant = grant

	// Held until the artifact is written, as for a reveal: an erasure waits.
	keys, release, err := s.store.ResolveHeld(r.Context(), req.Subjects, keyIDs(req.Values))
	defer release()
	if err != nil {
		s.refund(r, spend, len(req.Values), revealFailedByCaller(err))
		var shredded *pgstore.ErrShredded
		switch {
		case errors.As(err, &shredded):
			done(http.StatusGone, reveal.OutcomeFailed, "erased")
			fail(http.StatusGone, "erased", "a subject in this request has been erased; its values cannot be read")
		case errors.Is(err, pgstore.ErrUnknownSubject):
			done(http.StatusNotFound, reveal.OutcomeFailed, "unknown-subject")
			fail(http.StatusNotFound, "unknown-subject", "a subject in this request was never protected by this vault")
		default:
			s.log.ErrorContext(r.Context(), "reveal export key request failed", "error", err)
			done(http.StatusInternalServerError, reveal.OutcomeFailed, "internal")
			fail(http.StatusInternalServerError, "internal", "key request failed")
		}
		return
	}
	defer pgstore.Zero(keys)

	// Every value must open before a byte is written: once the artifact has
	// started, the status is 200 and cannot change.
	batch := envelope.NewBatch(0)
	for i, k := range keys {
		plain, err := batch.Decrypt(k.DEK, req.Values[i])
		if err != nil {
			s.refund(r, spend, len(req.Values), true)
			done(http.StatusBadRequest, reveal.OutcomeFailed, "does-not-open")
			fail(http.StatusBadRequest, "does-not-open",
				"value at position "+itoa(i)+" does not open under its subject's key")
			return
		}
		_ = plain
	}

	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 || ttl > maxRevealExportTTL {
		ttl = maxRevealExportTTL
	}
	manifest := sealed.Manifest{
		Recipient: ev.Recipient, Requester: id.Subject, RequestID: ev.RequestID,
		CreatedAt: start.UTC(), ExpiresAt: start.Add(ttl).UTC(), Rows: len(req.Values),
		Approvals: s.reveal.Approvers(grant),
	}
	h := w.Header()
	h.Set("content-type", "application/octet-stream")
	h.Set("cache-control", "no-store")
	h.Set("Trailer", "X-Rows")
	sw, err := sealed.NewWriter(w, pub, manifest, 0)
	if err != nil {
		s.refund(r, spend, len(req.Values), false)
		s.log.ErrorContext(r.Context(), "reveal export could not start", "error", err)
		done(http.StatusInternalServerError, reveal.OutcomeFailed, "internal")
		return
	}
	rows := 0
	var werr error
	for i, k := range keys {
		plain, err := batch.Decrypt(k.DEK, req.Values[i])
		if err != nil {
			werr = err
			break
		}
		row, _ := json.Marshal(plain) // a string always marshals
		werr = sw.WriteRow(row)
		clear(row)
		if werr != nil {
			break
		}
		rows++
	}
	if werr == nil {
		werr = sw.Close()
	}
	h.Set("X-Rows", strconv.Itoa(rows))
	ev.Returned = rows
	if werr != nil {
		// The status is sent; the artifact's own framing makes a truncated
		// one fail to open, and this line says it is short.
		s.log.ErrorContext(r.Context(), "reveal export stream broke", "error", werr)
		done(http.StatusOK, reveal.OutcomeFailed, "stream")
		return
	}
	s.m.values.With("reveal_export").Add(float64(rows))
	s.log.WarnContext(r.Context(), "sealed export written: the artifact holds revealed values",
		"grant", grant, "recipient", ev.Recipient, "recipient_label", req.RecipientName, "rows", rows,
		"expires_at", manifest.ExpiresAt, "request_id", ev.RequestID)
	done(http.StatusOK, reveal.OutcomeAllowed, "")
}
