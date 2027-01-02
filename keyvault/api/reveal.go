package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
	"github.com/xogtatech/artio-keyring/core/envelope"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
	"github.com/xogtatech/artio-keyring/keyvault/reveal"
)

// Authorised reads: POST /v1/reveal/decrypt.
//
// /v1/decrypt opens values for whoever holds the API token and the restricted
// capability, which are shared secrets and say nothing about who asked or why.
// That is right for an operator and wrong for an engine: a Spark job or a
// pipeline reading identities back should hold no vault secret at all, and the
// vault should know which job it was and for what.
//
// This route is that narrower door (artio-ingest ADR 0004). The caller presents
// a short-lived workload identity token, not the API token or the capability;
// it names a purpose, a column and a class; and the vault opens the values
// only when a grant in the reveal policy covers all of them, within the grant's
// per-request ceiling, its volume per window and its lifetime. Every request,
// allowed or refused, is one "reveal" line on the audit stream, carrying
// counts and names and never a subject or a value.
//
// Like /v1/decrypt it resolves and never mints, and an erased subject answers
// 410: that value is gone by design, and the request fails rather than
// returning a gap the caller might read as a value.

type identityKey struct{}

// identified is s.authenticated's counterpart for the routes an engine calls:
// it requires a workload identity token the reveal policy's issuers signed, and
// puts the identity on the request. A request without one is refused and
// audited before any body is read.
func (s *server) identified(op string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.reveal == nil {
			writeErr(w, http.StatusForbidden, "reveal is not configured on this deployment")
			return
		}
		bearer := strings.TrimSpace(r.Header.Get("authorization"))
		if rest, ok := strings.CutPrefix(bearer, "Bearer "); ok {
			bearer = strings.TrimSpace(rest)
		}
		id, err := s.reveal.Verifier.Verify(bearer)
		if err != nil {
			s.log.WarnContext(r.Context(), "reveal identity refused", "error", err, "remote", r.RemoteAddr)
			reveal.Record(r.Context(), s.log, reveal.Event{
				Time: time.Now(), Op: op, Outcome: reveal.OutcomeRefused, Reason: reveal.ReasonIdentity,
				Status: http.StatusUnauthorized, Remote: r.RemoteAddr,
				RequestID: reqid.FromContext(r.Context()),
			})
			s.m.refused.With("reveal_identity").Inc()
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "unauthenticated", "reason": reveal.ReasonIdentity})
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	}
}

type revealRequest struct {
	Purpose  string   `json:"purpose"`
	Column   string   `json:"column"`
	Class    string   `json:"class"`
	QueryID  string   `json:"query_id"`
	Subjects []string `json:"subjects"`
	Values   []string `json:"values"`
}

func (s *server) revealDecrypt(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ev := reveal.Event{Time: start, Op: reveal.OpDecrypt, Remote: r.RemoteAddr, RequestID: reqid.FromContext(r.Context())}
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

	id, _ := r.Context().Value(identityKey{}).(reveal.Identity)
	ev.Principal, ev.Issuer, ev.Job, ev.RunID = id.Subject, id.Issuer, id.Job, id.RunID

	var req revealRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRevealBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || len(req.Subjects) != len(req.Values) {
		done(http.StatusBadRequest, reveal.OutcomeRefused, reveal.ReasonMalformed)
		fail(http.StatusBadRequest, reveal.ReasonMalformed,
			"malformed request: subjects and values are positional and the same length")
		return
	}
	ev.Requested = len(req.Values)
	if !callerStrings(req.Column, req.QueryID, "") {
		done(http.StatusBadRequest, reveal.OutcomeRefused, reveal.ReasonMalformed)
		fail(http.StatusBadRequest, reveal.ReasonMalformed, callerStringsMsg)
		return
	}
	ev.Purpose, ev.Column, ev.Class, ev.QueryID = req.Purpose, req.Column, req.Class, req.QueryID
	number, ok := reveal.BatchNumber(r.Header)
	if !ok {
		done(http.StatusBadRequest, reveal.OutcomeRefused, reveal.ReasonMalformed)
		fail(http.StatusBadRequest, reveal.ReasonMalformed, reveal.BatchHeaderMessage)
		return
	}
	distinct := map[string]struct{}{}
	for _, sub := range req.Subjects {
		distinct[sub] = struct{}{}
	}
	ev.Distinct = len(distinct)

	// CountRun holds the run to the policy's bulk_above: beyond it, values
	// leave only through the sealed export, as card numbers do in Custody.
	ask := reveal.Request{
		Purpose: req.Purpose, Column: req.Column, Class: req.Class, Rows: len(req.Values),
		CountRun: true,
	}
	if number != "" {
		ask.Repeat = reveal.RepeatKey(number, req.Subjects, req.Values)
	}
	spend, err := s.reveal.AuthorizeSpend(r.Context(), id, ask)
	if err != nil {
		s.revealRefused(r, w, &ev, done, err)
		return
	}
	ev.Grant, ev.Repeat = spend.Grant, spend.Repeat

	if len(req.Values) == 0 {
		done(http.StatusOK, reveal.OutcomeAllowed, "")
		writeJSON(w, http.StatusOK, map[string]any{"values": []string{}})
		return
	}

	// The subjects' rows are held until the answer is written, so an
	// erasure waits for this reveal and a reveal never answers after its
	// subject's erased_at.
	if beforeRevealResolve != nil {
		beforeRevealResolve()
	}
	keys, release, err := s.store.ResolveHeld(r.Context(), req.Subjects, keyIDs(req.Values))
	defer release()
	if err != nil {
		s.refund(r, spend, len(req.Values), revealFailedByCaller(err))
		var shredded *pgstore.ErrShredded
		switch {
		case errors.As(err, &shredded):
			// Not the subject: the caller sent it, and an error body is the
			// kind of thing that ends up in a job log.
			done(http.StatusGone, reveal.OutcomeFailed, "erased")
			fail(http.StatusGone, "erased", "a subject in this request has been erased; its values cannot be read")
		case errors.Is(err, pgstore.ErrUnknownSubject):
			done(http.StatusNotFound, reveal.OutcomeFailed, "unknown-subject")
			fail(http.StatusNotFound, "unknown-subject", "a subject in this request was never protected by this vault")
		default:
			s.log.ErrorContext(r.Context(), "reveal key request failed", "error", err)
			done(http.StatusInternalServerError, reveal.OutcomeFailed, "internal")
			fail(http.StatusInternalServerError, "internal", "key request failed")
		}
		return
	}
	defer pgstore.Zero(keys)
	if afterRevealResolve != nil {
		afterRevealResolve()
	}

	out := make([]string, len(keys))
	batch := envelope.NewBatch(0)
	for i, k := range keys {
		plain, err := batch.Decrypt(k.DEK, req.Values[i])
		if err != nil {
			s.refund(r, spend, len(req.Values), true)
			ev.Returned = 0
			done(http.StatusBadRequest, reveal.OutcomeFailed, "does-not-open")
			fail(http.StatusBadRequest, "does-not-open",
				"value at position "+itoa(i)+" does not open under its subject's key")
			return
		}
		out[i] = plain
	}
	ev.Returned = len(out)
	s.m.values.With("reveal").Add(float64(len(out)))
	done(http.StatusOK, reveal.OutcomeAllowed, "")
	writeJSON(w, http.StatusOK, map[string]any{"values": out})
}

type revealCheckRequest struct {
	Purpose string `json:"purpose"`
	Column  string `json:"column"`
	Class   string `json:"class"`
}

// revealCheck answers whether a grant covers the caller, a purpose, a column
// and a class. It opens nothing and charges nothing: an engine asks before it
// schedules a run, and the answer is the caller's own grant's terms.
func (s *server) revealCheck(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ev := reveal.Event{Time: start, Op: reveal.OpCheck, Remote: r.RemoteAddr, RequestID: reqid.FromContext(r.Context())}
	done := func(status int, outcome, reason string) {
		ev.Status, ev.Outcome, ev.Reason = status, outcome, reason
		ev.Duration = time.Since(start)
		reveal.Record(r.Context(), s.log, ev)
	}
	id, _ := r.Context().Value(identityKey{}).(reveal.Identity)
	ev.Principal, ev.Issuer, ev.Job, ev.RunID = id.Subject, id.Issuer, id.Job, id.RunID

	var req revealCheckRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || !callerStrings(req.Column, "", "") {
		done(http.StatusBadRequest, reveal.OutcomeRefused, reveal.ReasonMalformed)
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "malformed request body", "reason": reveal.ReasonMalformed})
		return
	}
	ev.Purpose, ev.Column, ev.Class = req.Purpose, req.Column, req.Class
	info, err := s.reveal.Check(r.Context(), id, reveal.Request{Purpose: req.Purpose, Column: req.Column, Class: req.Class})
	if err != nil {
		s.revealRefused(r, w, &ev, done, err)
		return
	}
	ev.Grant = info.ID
	done(http.StatusOK, reveal.OutcomeAllowed, "")
	writeJSON(w, http.StatusOK, reveal.CheckAnswer(info, req.Purpose, req.Column, req.Class))
}

// revealRefused answers and audits a refusal from Authorize or Check. A
// *reveal.Refusal is the caller's own grant's terms, so naming the reason
// discloses nothing the grant file does not. Any other error is the grant
// counters being unreachable: a ceiling that cannot be checked is not one, so
// the request fails with 503 and nothing is opened.
func (s *server) revealRefused(r *http.Request, w http.ResponseWriter, ev *reveal.Event,
	done func(status int, outcome, reason string), err error) {
	var ref *reveal.Refusal
	if !errors.As(err, &ref) {
		s.log.ErrorContext(r.Context(), "reveal grant state unavailable", "error", err)
		done(http.StatusServiceUnavailable, reveal.OutcomeFailed, "state")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "reveal grant state unavailable", "reason": "state"})
		return
	}
	ev.Grant = ref.Grant
	status := http.StatusForbidden
	switch ref.Reason {
	case reveal.ReasonRate:
		status = http.StatusTooManyRequests
		if ref.RetryAfter > 0 {
			w.Header().Set("retry-after", strconv.Itoa(int(ref.RetryAfter/time.Second)+1))
		}
	case reveal.ReasonMalformed:
		status = http.StatusBadRequest
	}
	done(status, reveal.OutcomeRefused, ref.Reason)
	msg := "reveal refused"
	if ref.Detail != "" {
		msg += ": " + ref.Detail
	}
	writeJSON(w, status, map[string]string{"error": msg, "reason": ref.Reason, "grant": ref.Grant})
}

// maxRevealBytes bounds a reveal request: a few hundred thousand enciphered
// values, well above the engines' batches.
const maxRevealBytes = 64 << 20

// afterRevealResolve, when set (by a test), runs while a reveal holds its
// subjects' keys, before it answers.
var afterRevealResolve func()

// beforeRevealResolve, when set (by a test), runs after a reveal is charged
// and before it asks for its subjects' keys.
var beforeRevealResolve func()

// callerStrings checks the caller strings a reveal writes to the audit
// stream: a column, and when given a query id and a recipient label. Each is
// printable text of bounded length, or the request is malformed.
func callerStrings(column, queryID, label string) bool {
	return reveal.CallerText(column, reveal.MaxColumnLength) &&
		(queryID == "" || reveal.CallerText(queryID, reveal.MaxLabelLength)) &&
		(label == "" || reveal.CallerText(label, reveal.MaxLabelLength))
}

var callerStringsMsg = "column (up to " + itoa(reveal.MaxColumnLength) + " bytes), query_id and recipient_name (up to " +
	itoa(reveal.MaxLabelLength) + ") are printable text"

// revealFailedByCaller says whether a key request failed because of what the
// caller sent (an erased or unknown subject), which counts toward the grant's
// max_failed_rows, rather than because of the vault.
func revealFailedByCaller(err error) bool {
	var shredded *pgstore.ErrShredded
	return errors.As(err, &shredded) || errors.Is(err, pgstore.ErrUnknownSubject)
}

// refund gives the grant back n values a reveal did not reveal. A failure to
// refund leaves the grant charged (over, never under) and is logged.
func (s *server) refund(r *http.Request, spend *reveal.Spend, n int, failed bool) {
	if err := s.reveal.Refund(r.Context(), spend, n, failed); err != nil {
		s.log.ErrorContext(r.Context(), "reveal refund failed; the grant stays charged", "error", err)
	}
}
