// Package api is Artio Keyring's wire surface.
//
// Every handler is registered on a mux this package returns, rather than on the
// package-global one, so a test can stand the whole service up in process. The
// previous implementation of this product could only be exercised by running
// the binary, and both of the defects it shipped with lived in handlers no test
// could reach.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xogtatech/artio-ingest/artio-obs"
	"github.com/xogtatech/artio-ingest/artio-obs/health"
	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
	"github.com/xogtatech/artio-ingest/artio-obs/trace"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
	"github.com/xogtatech/artio-keyring/keyvault/reveal"
)

// Options configures the service.
type Options struct {
	Store *pgstore.Store

	// RestrictedCapability gates the endpoints that expose or alter identity.
	// Empty disables them entirely rather than leaving them open: a deployment
	// that has not decided who may merge two people should not be merging them.
	RestrictedCapability string

	// APIToken is the bearer every data endpoint requires, including the ones
	// that only write. It is the credential the client has always sent as
	// Options.Auth and that this service used to discard unread.
	//
	// Encrypting needs it as much as decrypting does, which is not obvious,
	// because encrypting looks like the harmless direction: no plaintext comes
	// back and no DEK ever leaves. But /v1/encrypt with determinism "subject"
	// is a function of the subject's key and the value alone, so it answers
	// "would this subject's ciphertext be X?" for any value a caller cares to
	// name. The ciphertexts themselves sit in the customer's data lake — that
	// is the product — so a caller who can reach this port and read the lake
	// can confirm a guess, and confirm it again, until a low-entropy column is
	// recovered whole. No such caller ever touches /v1/decrypt, which is the
	// endpoint everyone remembers to gate.
	//
	// That is inherent to deterministic encryption rather than a flaw in it:
	// equal inputs must give equal outputs or the column cannot be joined on.
	// The oracle cannot be closed by changing the cipher, only by deciding who
	// may ask. Hence a credential rather than a cleverer construction.
	//
	// Empty refuses every data endpoint, on the same reasoning as
	// RestrictedCapability above: a deployment that has not decided who may
	// reach its vault should not be answering.
	APIToken string

	// MaxInFlight bounds how many data requests are served at once. Zero is
	// unbounded. artio-keyringd sets it below the database pool, so a burst of
	// callers waits here, in a queue with a deadline, rather than in the pool:
	// a request that cannot get a slot within QueueWait is refused with a
	// retryable 503 instead of holding a goroutine and a socket indefinitely.
	//
	// The pool itself can no longer deadlock — each request holds exactly one
	// connection from Begin to Commit, the replication gate included — so this
	// is the second line, not the first: it turns overload into a refusal an
	// operator can see on artio_keyring_refusals_total{reason="overloaded"}.
	MaxInFlight int

	// QueueWait is how long a request waits for a slot under MaxInFlight.
	// Zero means DefaultQueueWait.
	QueueWait time.Duration

	// DisableDeterministic refuses determinism "subject" on /v1/encrypt. For a
	// deployment whose columns never need joining on ciphertext, it closes the
	// equality oracle described under APIToken outright.
	DisableDeterministic bool

	// DeterministicRate caps the values per second each caller may encrypt
	// deterministically, with a burst of DeterministicBurst values. Zero is
	// unlimited. The caller is the client certificate's subject under mutual
	// TLS, otherwise the remote address. A bulk load encrypts at the rate it
	// ingests; an oracle confirming guesses one value at a time looks the
	// same per value, so the cap is a speed bump sized to the estate, and the
	// audit line below is what makes its use visible.
	DeterministicRate  float64
	DeterministicBurst int

	Logger *slog.Logger

	// Metrics receives the vault's counters; nil means metrics.Default.
	Metrics *metrics.Registry

	// Tracer starts a server span per request. Nil still propagates ids.
	Tracer *trace.Provider

	// Reveal is the reveal policy: trusted workload identity issuers and the
	// grants that let an engine read values back for a purpose. Nil leaves
	// POST /v1/reveal/decrypt unrouted.
	Reveal *reveal.Policy
}

type server struct {
	store *pgstore.Store
	cap   string
	token string
	log   *slog.Logger
	m     *vaultMetrics

	slots     chan struct{}
	queueWait time.Duration

	noDeterministic bool
	detLimit        *callerLimiter

	reveal *reveal.Policy

	places places
}

// DefaultQueueWait is how long a request waits for an in-flight slot.
const DefaultQueueWait = 30 * time.Second

// vaultMetrics are the counters that matter to this product: values
// protected and read back, keys minted and destroyed, and rotation
// progress. Erasures are counted because an erasure is the thing the
// product exists to evidence, and a dashboard that shows them stopping is
// a dashboard that shows the product has stopped.
type vaultMetrics struct {
	values    *metrics.CounterVec // artio_keyring_values_total{op}
	minted    *metrics.CounterVec // artio_keyring_keys_minted_total
	erasures  *metrics.CounterVec // artio_keyring_erasures_total
	destroyed *metrics.CounterVec // artio_keyring_keys_destroyed_total
	rewrapped *metrics.CounterVec // artio_keyring_keys_rewrapped_total
	refused   *metrics.CounterVec // artio_keyring_refusals_total{reason}
	detValues *metrics.CounterVec // artio_keyring_deterministic_values_total
}

func newVaultMetrics(reg *metrics.Registry) *vaultMetrics {
	return &vaultMetrics{
		values:    reg.NewCounter("artio_keyring_values_total", "Values encrypted and decrypted, by operation.", "op"),
		minted:    reg.NewCounter("artio_keyring_keys_minted_total", "Data encryption keys minted for new subjects."),
		erasures:  reg.NewCounter("artio_keyring_erasures_total", "Subjects erased."),
		destroyed: reg.NewCounter("artio_keyring_keys_destroyed_total", "Keys destroyed by erasure."),
		rewrapped: reg.NewCounter("artio_keyring_keys_rewrapped_total", "Keys re-wrapped onto a new KEK version by rotation."),
		refused:   reg.NewCounter("artio_keyring_refusals_total", "Requests refused, by reason.", "reason"),
		detValues: reg.NewCounter("artio_keyring_deterministic_values_total",
			"Values encrypted with determinism \"subject\", the equality-preserving mode."),
	}
}

// Routes returns the service's handlers.
func Routes(o Options) http.Handler {
	if o.Metrics == nil {
		o.Metrics = metrics.Default
	}
	s := &server{
		store: o.Store, cap: o.RestrictedCapability, token: o.APIToken,
		log: o.Logger, m: newVaultMetrics(o.Metrics),
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if o.MaxInFlight > 0 {
		s.slots = make(chan struct{}, o.MaxInFlight)
		s.queueWait = o.QueueWait
		if s.queueWait <= 0 {
			s.queueWait = DefaultQueueWait
		}
	}
	s.reveal = o.Reveal
	s.noDeterministic = o.DisableDeterministic
	if o.DeterministicRate > 0 {
		s.detLimit = newCallerLimiter(o.DeterministicRate, o.DeterministicBurst)
	}
	mux := http.NewServeMux()
	// Data-in endpoints, Artio Custody's shape: the key never leaves. Decrypting is
	// gated like Artio Custody's detokenize, because reading protected values back is
	// the privileged direction.
	//
	// Every one of them is behind s.authenticated as well, encrypt included,
	// and then s.limited, which admits it under Options.MaxInFlight once every
	// credential check has passed.
	// The capability decides who may read identity back; the token decides who
	// may reach the vault at all, and writing is not exempt from that — see
	// Options.APIToken for why an unauthenticated /v1/encrypt reads a column
	// out of the lake without ever calling /v1/decrypt.
	//
	// Every body is bounded (bounded): the data routes by maxDataBytes, the
	// operator routes by maxAdminBytes. Past it the answer is 413 and
	// nothing is decoded.
	mux.HandleFunc("POST /v1/encrypt", s.authenticated(s.limited(bounded(maxDataBytes, s.encrypt))))
	mux.HandleFunc("POST /v1/decrypt", s.authenticated(s.restricted(s.limited(bounded(maxDataBytes, s.decrypt)))))
	mux.HandleFunc("GET /v1/subject", s.authenticated(s.restricted(s.limited(s.subject))))
	mux.HandleFunc("POST /v1/link", s.authenticated(s.restricted(s.limited(bounded(maxAdminBytes, s.link)))))
	mux.HandleFunc("POST /v1/erase", s.authenticated(s.restricted(s.limited(bounded(maxAdminBytes, s.erase)))))
	mux.HandleFunc("GET /v1/rotation", s.authenticated(s.restricted(s.limited(s.coverage))))
	mux.HandleFunc("POST /v1/rotate", s.authenticated(s.restricted(s.limited(bounded(maxAdminBytes, s.rotate)))))
	mux.HandleFunc("GET /v1/holds", s.authenticated(s.restricted(s.limited(s.holds))))
	mux.HandleFunc("POST /v1/investigate", s.authenticated(s.restricted(s.limited(bounded(maxAdminBytes, s.investigate)))))
	mux.HandleFunc("POST /v1/purge", s.authenticated(s.restricted(s.limited(bounded(maxAdminBytes, s.purge)))))
	// Authorised reads for engines. Behind s.identified rather than
	// s.authenticated and s.restricted: the caller holds no vault secret, only
	// a workload identity token, and a grant in the reveal policy is the
	// authorisation. It still waits for a slot.
	if s.reveal != nil {
		mux.HandleFunc("POST /v1/reveal/decrypt", s.identified(reveal.OpDecrypt, s.limited(s.revealDecrypt)))
		mux.HandleFunc("POST /v1/reveal/check", s.identified(reveal.OpCheck, s.revealCheck))
		mux.HandleFunc("POST /v1/reveal/export", s.identified(reveal.OpExport, s.limited(s.revealExport)))
	}
	// healthz is kept because things point at it; livez and readyz are the
	// ones that answer different questions.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /livez", s.live)
	mux.HandleFunc("GET /readyz", s.ready)
	// The same two under the names an orchestrator's convention expects.
	mux.Handle("GET /live", health.Live())
	mux.HandleFunc("GET /ready", s.ready)

	// A request id, a server span and the request metrics on every route,
	// including the ones a caller reaches without a capability.
	return obs.Middleware(mux, obs.Options{
		Metrics:   metrics.NewHTTP(o.Metrics),
		Tracer:    o.Tracer,
		RequestID: true,
	})
}

// WatchKEKs keeps the metrics of the KEKs that rows need and this vault was not given, and of
// the erasures that wait for a clean-up, until ctx ends. The first come from the snapshot that
// the coverage loop keeps, the others from an index of those alone.
func WatchKEKs(ctx context.Context, store *pgstore.Store, reg *metrics.Registry) {
	missing := reg.NewGauge("artio_keyring_missing_kek_versions",
		"KEK versions that rows are recorded under and that this vault was not given.", "kind")
	unchecked := reg.NewGauge("artio_keyring_kek_questions_open",
		"KEK versions not tried on the rows under them yet, and whether one is missing where that is not known: 0 when all is known.", "kind")
	wrong := reg.NewGauge("artio_keyring_wrong_kek_versions",
		"KEK versions that open none of the rows under them.", "kind")
	look := func() {
		for _, kind := range []string{pgstore.KindOperational, pgstore.KindRestricted} {
			unchecked.With(kind).Set(float64(store.KEKsUnchecked()[kind]))
			wrong.With(kind).Set(float64(store.KEKsWrong()[kind]))
		}
		c, err := store.CachedCoverage(ctx)
		if err != nil {
			return
		}
		lacks := 0
		for v := range c.Versions {
			if !slices.Contains(store.UnwrappableVersions(), v) {
				lacks++
			}
		}
		missing.With(pgstore.KindOperational).Set(float64(lacks))
		if store.HoldsRestrictedKEK() && c.Retained != nil {
			missing.With(pgstore.KindRestricted).Set(float64(len(store.UnopenableRestrictedFrom(c))))
		}
	}
	waiting := reg.NewGauge("artio_keyring_erasures_waiting",
		"Erasures that are not proved to be gone from the live store yet (artio-keyringd clean).")
	oldest := reg.NewGauge("artio_keyring_erasures_waiting_oldest_seconds",
		"How long ago the oldest of those erasures was made.")
	remains := func() {
		r, err := store.Remains(ctx)
		if err != nil {
			return
		}
		waiting.With().Set(float64(r.Waiting))
		age := 0.0
		if r.Waiting > 0 {
			age = time.Since(r.Oldest).Seconds()
		}
		oldest.With().Set(age)
	}
	people := reg.NewGauge("artio_keyring_index_people",
		"People by where a lookup finds them: in the index file, in memory beside it, or only in the database, which is slower.", "where")
	built := reg.NewGauge("artio_keyring_index_built_timestamp_seconds",
		"When the index file in use was built, in Unix time; 0 without one.")
	index := func() {
		p := store.IndexPeople()
		people.With("file").Set(float64(p.File))
		people.With("memory").Set(float64(p.Memory))
		people.With("database").Set(float64(p.Database))
		at := 0.0
		if !p.Built.IsZero() {
			at = float64(p.Built.Unix())
		}
		built.With().Set(at)
	}
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			look()
			remains()
			index()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// Readiness returns the component checks for the admin listener. The
// detailed body stays on /readyz; this reports the same conditions as
// named components.
func Readiness(store *pgstore.Store) *health.Checker {
	c := health.New()
	c.Add("index", func(context.Context) error {
		if !store.IndexLoaded() {
			return errors.New("the resolve index has not loaded")
		}
		return nil
	})
	// A SELECT 1, not a scan of the estate: this runs on every probe.
	c.Add("database", store.Ping)
	// Read from the snapshot a background loop keeps, for the same reason.
	c.Add("kek_coverage", func(ctx context.Context) error {
		coverage, err := store.CachedCoverage(ctx)
		if err != nil {
			return err
		}
		held := map[int]bool{}
		for _, v := range store.UnwrappableVersions() {
			held[v] = true
		}
		for v := range coverage.Versions {
			if !held[v] {
				return errors.New("keys exist under a KEK version this vault was not given")
			}
		}
		return nil
	})
	return c
}

// authenticated requires the vault's bearer token on a data endpoint.
//
// The health endpoints are deliberately outside it: a probe cannot hold a
// credential, and liveness reveals nothing.
//
// The token arrives in the standard authorization header, with or without a
// "Bearer " prefix, because the client has been sending Options.Auth there
// unmodified since before this check existed and a deployment that set it was
// entitled to believe it did something.
func (s *server) authenticated(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token == "" {
			// Same reasoning as restricted below, applied to the whole
			// service: refusing is the answer a vault gives when nobody has
			// said who may talk to it. An unset credential that meant "open"
			// would put the decision in the hands of whoever forgot to set it.
			writeErr(w, http.StatusForbidden,
				"vault authentication is not configured on this deployment")
			return
		}
		presented := strings.TrimSpace(r.Header.Get("authorization"))
		if rest, ok := strings.CutPrefix(presented, "Bearer "); ok {
			presented = strings.TrimSpace(rest)
		}
		// Digests, compared in constant time, for the reason given below.
		got := sha256.Sum256([]byte(presented))
		want := sha256.Sum256([]byte(s.token))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			s.m.refused.With("token").Inc()
			writeErr(w, http.StatusUnauthorized, "vault token required")
			return
		}
		h(w, r)
	}
}

func (s *server) restricted(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cap == "" {
			writeErr(w, http.StatusForbidden,
				"restricted access is not configured on this deployment")
			return
		}
		// Compared in constant time, over digests so that the comparison does
		// not depend on the length of what was presented either: a capability
		// is a secret, and an attacker who can time the refusal can otherwise
		// recover it byte by byte.
		got := sha256.Sum256([]byte(r.Header.Get("x-restricted-capability")))
		want := sha256.Sum256([]byte(s.cap))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			s.m.refused.With("capability").Inc()
			writeErr(w, http.StatusForbidden, "restricted capability required")
			return
		}
		h(w, r)
	}
}

func (s *server) subject(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.URL.Query().Get("subject"))
	if subject == "" {
		writeErr(w, http.StatusBadRequest, "subject is required")
		return
	}
	st, err := s.store.Subject(r.Context(), subject)
	if err != nil {
		s.log.ErrorContext(r.Context(), "subject lookup failed", "error", err)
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
		if s.writeMoved(w, err, "nothing was linked") {
			s.log.WarnContext(r.Context(), "link not done", "subject", req.Subject, "error", err)
			return
		}
		if s.writeReplicationPaused(w, err, "linking is",
			"nothing was linked; retry once a standby is in sync", nil) {
			s.log.WarnContext(r.Context(), "link refused", "subject", req.Subject, "error", err)
			return
		}
		s.log.ErrorContext(r.Context(), "link failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "link failed")
		return
	}
	s.log.InfoContext(r.Context(), "linked",
		"subject", req.Subject, "master", req.Master, "authority", req.Authority, "reference", req.Reference)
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
		if s.writeMoved(w, err, "nothing was destroyed and no attestation was issued") {
			s.log.WarnContext(r.Context(), "erase not done", "subject", req.Subject, "error", err)
			return
		}
		if s.writeReplicationPaused(w, err, "erasure is",
			"nothing was destroyed and no attestation was issued; retry once a standby is in sync", nil) {
			s.log.WarnContext(r.Context(), "erase refused", "subject", req.Subject, "error", err)
			return
		}
		s.log.ErrorContext(r.Context(), "erase failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "erase failed")
		return
	}
	s.log.InfoContext(r.Context(), "erased",
		"subject", att.Subject, "identities", len(att.Identities), "keys", len(att.KeysDestroyed),
		"datasets", att.Datasets, "reason", att.Reason,
		"confirmed_on_standby", att.ConfirmedOnStandby)
	if !att.ConfirmedOnStandby {
		s.log.WarnContext(r.Context(), "erased without a synchronous standby under an authorised "+
			"skip of the replication gate; a failover may bring the key back", "subject", att.Subject)
	}
	if att.Unread != nil {
		s.log.WarnContext(r.Context(), "erased, and the answer lacks what could not be read", "subject", att.Subject, "error", att.Unread)
	}
	s.m.erasures.With().Inc()
	s.m.destroyed.With().Add(float64(len(att.KeysDestroyed)))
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
		"replication": replicationJSON(att.ConfirmedOnStandby,
			"The replication gate was skipped, so the erasure is durable on the "+
				"primary only. After a failover to a standby that missed it, the key exists "+
				"again: erase the subject again there."),
		"live_store": liveStoreJSON(att),
		"dumps":      dumpsJSON(att),
		"retained":   retainedJSON(att.Retained),
		"compliance": complianceJSON(att.Compliance),
	})
}

// replicationJSON says whether the write reached a synchronous standby, with
// skipped as the note when it did not. An attestation or a record of a read
// made under a skipped gate that did not say so would claim more than is true.
func replicationJSON(confirmed bool, skipped string) map[string]any {
	out := map[string]any{"confirmed_on_standby": confirmed}
	if !confirmed {
		out["note"] = skipped
	}
	return out
}

// unread is the answer about what could not be read: nothing is claimed, either way.
func unread(what string) map[string]any {
	return map[string]any{"state": "unknown", "gone_at": nil, "operators_word": nil,
		"note": "The erasure is done and recorded. " + what + " could not be read just now; the vault's log has why. Erasing the person once more asks again."}
}

// freeBlocks is what no date of ours can say.
const freeBlocks = "The date speaks of files, and not of the disk's free blocks: what was deleted or overwritten may still be in those. An encrypted disk covers them."

// liveStoreJSON is since when the key is gone from the database's own files and log.
func liveStoreJSON(att *pgstore.Attestation) map[string]any {
	if att.LiveStoreUnread {
		return unread("Since when the key is gone from the database's own files and log")
	}
	out := map[string]any{"state": "pending", "gone_at": nil, "operators_word": att.OperatorsWord,
		"note": "No query and no pg_dump finds the wrapped key any more. What is left of it in " +
			"the database's own files and log, on both hosts, is overwritten by the next run of " +
			"artio-keyringd clean, which records when it was proved to be gone. There is no such date yet. " +
			"A retained copy stays until it is purged. " +
			"Which servers or files an operator said are no more, as the proof will rely on it, is under operators_word. " + freeBlocks}
	if att.LiveStoreGoneAt != nil {
		out["state"], out["gone_at"] = "gone", att.LiveStoreGoneAt.UTC().Format(time.RFC3339)
		out["note"] = "The wrapped key was proved to be gone from the database's own files and log, and from the vault's index files, on both hosts. " +
			"A retained copy stays until it is purged. " + freeBlocks
	}
	return out
}

// dumpsJSON is since when the key is in no dump that Artio keeps. Without a date it says that
// there is none, and never that it is complete.
func dumpsJSON(att *pgstore.Attestation) map[string]any {
	if att.DumpsUnread {
		out := unread("Since when the key is in no dump")
		out["waits_for"] = nil
		return out
	}
	out := map[string]any{"state": "pending", "gone_at": nil, "operators_word": att.DumpsWord, "waits_for": orEmpty(att.DumpsWaitFor),
		"note": "Dumps from before the erasure have the wrapped key. There is no date yet on which none of them was kept any more."}
	switch {
	case att.DumpsGoneAt != nil:
		out["state"], out["gone_at"] = "gone", att.DumpsGoneAt.UTC().Format(time.RFC3339)
		out["note"] = "No dump that Artio keeps has the wrapped key any more. " + freeBlocks + " A retained copy is in them until it is purged, " +
			"and for as long as dumps from before that are kept. Copies that others made are not covered."
	case !att.DumpsRecorded:
		out["state"] = "unknown"
		out["note"] = "This vault has no record of dumps. Any that was made before the erasure, by whomever, has the wrapped key."
	}
	if att.WaitForUnread {
		out["waits_for"] = nil
		out["note"] = out["note"].(string) + " Which places the date waits for could not be read; the vault's log has why."
	}
	if len(att.DumpsWaitFor) > 0 {
		out["note"] = out["note"].(string) + " The date waits until each place under waits_for has answered that it has none of them."
	}
	if len(att.DumpsWord) > len("[]") {
		out["note"] = out["note"].(string) + " Of some places that kept dumps only an operator said that nothing is left there; a date relies on it. " +
			"Who, of which and when is under operators_word as this vault was given it, and is not verified."
	}
	if att.DumpsWordUnknown {
		if len(att.DumpsWord) <= len("[]") {
			out["operators_word"] = nil
		}
		out["note"] = out["note"].(string) + " Whether this date relied on an operator's word is not recorded: it was written before that was."
	}
	return out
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
		s.log.ErrorContext(r.Context(), "holds failed", "error", err)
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
		if errors.Is(err, pgstore.ErrReadOnly) {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, pgstore.ErrNoRetainedCopy) {
			writeErr(w, http.StatusNotFound, "no retained copy for this subject")
			return
		}
		if strings.Contains(err.Error(), "is required") {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if s.writeReplicationPaused(w, err, "investigation is",
			"the key was not read and nothing was recorded; retry once a standby is in sync", nil) {
			s.log.WarnContext(r.Context(), "investigation refused", "subject", req.Subject,
				"authority", req.Authority, "reference", req.Reference, "error", err)
			return
		}
		s.log.ErrorContext(r.Context(), "investigation failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "investigation failed")
		return
	}
	// Logged as well as recorded in the database, because this is the one
	// operation that recovers data a person asked to have erased.
	s.log.WarnContext(r.Context(), "INVESTIGATION recovered an erased key",
		"subject", inv.Subject, "key", inv.KeyID, "authority", req.Authority,
		"reference", req.Reference, "class", inv.Class,
		"confirmed_on_standby", inv.ConfirmedOnStandby)
	writeJSON(w, http.StatusOK, map[string]any{
		"subject": inv.Subject, "canonical": inv.Canonical, "key_id": inv.KeyID,
		"class": inv.Class, "key": base64.StdEncoding.EncodeToString(inv.DEK),
		"expires_at": inv.ExpiresAt.Format(time.RFC3339),
		"read_at":    inv.ReadAt.Format(time.RFC3339),
		"note":       "This read has been recorded and cannot be unrecorded.",
		"replication": replicationJSON(inv.ConfirmedOnStandby,
			"The replication gate was skipped, so the record of this read is on the primary "+
				"only and a failover can lose it. Keep this response's record."),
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
		case s.writeReplicationPaused(w, err, "purging is",
			"nothing was purged; retry once a standby is in sync", nil):
			s.log.WarnContext(r.Context(), "purge refused", "subject", req.Subject, "error", err)
		default:
			s.log.ErrorContext(r.Context(), "purge failed", "error", err)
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
		s.log.WarnContext(r.Context(), "PURGE",
			"subject", p.Subject, "class", p.Class, "early", p.Early, "reason", req.Reason)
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

// maxDataBytes bounds a /v1/encrypt or /v1/decrypt body, as maxRevealBytes
// bounds a reveal: a few hundred thousand values, well above the engines'
// batches. maxAdminBytes bounds the operator routes (link, erase, rotate,
// investigate, purge), whose bodies are a few fields and an authorization.
const (
	maxDataBytes  = maxRevealBytes
	maxAdminBytes = 1 << 20
)

// bounded refuses a body larger than limit with 413 before the handler reads
// it, and caps what the handler can read at limit, so a body without a
// declared length cannot run past it either.
func bounded(limit int64, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > limit {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		h(w, r)
	}
}
