package reveal

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// DefaultDualApprovalAbove is the window volume above which a grant must name
// two approvers. A grant is a standing permission, so the threshold is on what
// it can reveal in a window rather than in one request.
const DefaultDualApprovalAbove = 100_000

// RefundTimeout bounds a refund, which runs after its request may have been
// cancelled and so carries its own deadline instead of the request's.
const RefundTimeout = 10 * time.Second

// DefaultWindow is the volume window when a grant names none.
const DefaultWindow = 24 * time.Hour

// DefaultBulkAbove is how many values a grant may reveal in the clear in its
// window, and one run in all, before the rest must leave through the sealed
// export: the same 10,000 rows above which an export needs two approvers,
// which it also is, counted over the grant's window. Both vaults apply it,
// Custody on /v1/reveal/detokenize and Keyring on /v1/reveal/decrypt.
const DefaultBulkAbove = 10_000

// Caller strings are written to the audit stream, so they are bounded:
// MaxColumnLength for a column, MaxLabelLength for a query id or an export's
// recipient label. Each must be printable text without control characters.
const (
	MaxColumnLength = 256
	MaxLabelLength  = 128
)

// Reason codes, carried on a refusal and on its audit line. They are the
// caller's own grant's terms, so naming which one failed discloses nothing
// the caller could not read in the grant file.
const (
	ReasonIdentity     = "identity"
	ReasonNoGrant      = "no-grant"
	ReasonPurpose      = "purpose"
	ReasonColumn       = "column"
	ReasonClass        = "class"
	ReasonExpired      = "expired"
	ReasonRequestLimit = "request-limit"
	ReasonVolume       = "volume"
	ReasonRate         = "rate"
	ReasonMalformed    = "malformed"
	// ReasonBulk refuses a reveal that would take one run above the
	// policy's bulk_above: card numbers in bulk leave only through the sealed
	// export.
	ReasonBulk = "bulk"
	// ReasonApproval refuses an export above bulk_above whose grant names
	// fewer than two approvers other than its principal.
	ReasonApproval = "approval"
	// ReasonRecipient refuses an export sealed to a key the grant does not
	// name in its recipients.
	ReasonRecipient = "recipient"
	// ReasonFailures refuses a grant whose window holds max_failed_rows
	// values that failed (tokens not in the vault, subjects unknown or
	// erased, values that do not open): failed reveals are refunded, and
	// this bounds how far that can be used to probe.
	ReasonFailures = "failures"
)

// Operations, carried on the audit line as op, so an auditor can tell the
// reveal routes apart.
const (
	OpDetokenize = "detokenize"
	OpDecrypt    = "decrypt"
	OpExport     = "export"
	OpCheck      = "check"
)

// ErrRefused is wrapped by every refusal; Refusal carries the reason.
var ErrRefused = errors.New("reveal: refused")

// Refusal is a request the policy does not allow.
type Refusal struct {
	Reason string
	// Grant is the grant that came closest, when the principal holds any.
	Grant string
	// RetryAfter is set for a rate refusal.
	RetryAfter time.Duration
	Detail     string
}

func (r *Refusal) Error() string {
	if r.Detail != "" {
		return "reveal: refused (" + r.Reason + "): " + r.Detail
	}
	return "reveal: refused (" + r.Reason + ")"
}

func (r *Refusal) Unwrap() error { return ErrRefused }

// Grant is one standing permission to reveal.
type Grant struct {
	ID                string   `json:"id"`
	Principal         string   `json:"principal"`
	Purposes          []string `json:"purposes"`
	Columns           []string `json:"columns"`
	Classes           []string `json:"classes"`
	MaxRowsPerRequest int      `json:"max_rows_per_request"`
	MaxRows           int64    `json:"max_rows"`
	Window            string   `json:"window,omitempty"`
	RatePerSecond     float64  `json:"rate_per_second,omitempty"`
	Burst             int      `json:"burst,omitempty"`
	NotBefore         string   `json:"not_before,omitempty"`
	NotAfter          string   `json:"not_after"`
	ApprovedBy        []string `json:"approved_by,omitempty"`
	CDEAttested       bool     `json:"cde_attested,omitempty"`
	// Recipients are the keys a sealed export under this grant may be sealed
	// to: each a hex MLKEM768-X25519 public key or its fingerprint,
	// "sha256:" and the hex SHA-256 of the key's bytes. A grant naming none
	// cannot export. The caller supplies the key with the export, and an
	// export to any key not named here is refused.
	Recipients []string `json:"recipients,omitempty"`
	// MaxFailedRows is how many values that failed after the grant was
	// charged (and were refunded) its window may hold before the grant
	// refuses with ReasonFailures. Zero is max_rows_per_request.
	MaxFailedRows int64 `json:"max_failed_rows,omitempty"`

	window     time.Duration
	notBefore  time.Time
	notAfter   time.Time
	recipients map[string]bool // by fingerprint
}

// File is the policy file's shape.
type File struct {
	Issuers           []*Issuer `json:"issuers"`
	DualApprovalAbove int64     `json:"dual_approval_above,omitempty"`
	// BulkAbove is how many values a grant may reveal in the clear in its
	// window, and one run in all (Custody's POST /v1/reveal/detokenize,
	// Keyring's POST /v1/reveal/decrypt), before the rest must go through
	// the sealed export; and how many a grant without two approvers may
	// export in its window. Zero is DefaultBulkAbove.
	BulkAbove int      `json:"bulk_above,omitempty"`
	Grants    []*Grant `json:"grants"`
}

// Options are the vault's own requirements on its grants.
type Options struct {
	// Audience is the vault's name in identity tokens: "artio-custody",
	// "artio-keyring".
	Audience string
	// RequireCDE refuses a grant without cde_attested. Custody sets it: a
	// workload receiving card numbers is in the cardholder data environment
	// by definition, as for api:detokenize.
	RequireCDE bool
	// RequireRate refuses a grant without rate_per_second, as Custody refuses
	// an api:detokenize principal without one (residual risk 5).
	RequireRate bool
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// State keeps the grant counters. The services pass their database's
	// (see State); nil is a MemoryState, which a restart resets and replicas
	// do not share, for tests.
	State State
}

// Policy is a loaded, validated grant table and its issuers.
type Policy struct {
	Verifier *Verifier

	grants      map[string][]*Grant // by principal
	byID        map[string]*Grant
	dualAbove   int64
	bulkAbove   int
	now         func() time.Time
	state       State
	grantsTotal int
}

var (
	purposeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	classRE   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// Load reads and validates a policy file. Relative jwks_file paths resolve
// against the policy file's directory. Any defect is a startup error: a grant
// the vault half-understands is worse than none.
func Load(path string, o Options) (*Policy, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the path is artio-keyringd's -reveal-policy flag
	if err != nil {
		return nil, fmt.Errorf("reveal: policy: %w", err)
	}
	var f File
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("reveal: policy %s: %w", path, err)
	}
	for _, is := range f.Issuers {
		if err := is.loadKeys(filepath.Dir(path)); err != nil {
			return nil, err
		}
	}
	return New(&f, o)
}

// New validates an already-decoded policy whose issuers have keys loaded.
func New(f *File, o Options) (*Policy, error) {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	ver, err := NewVerifier(o.Audience, f.Issuers, now)
	if err != nil {
		return nil, err
	}
	state := o.State
	if state == nil {
		state = NewMemoryStateOn(now)
	}
	p := &Policy{
		Verifier: ver, grants: map[string][]*Grant{}, now: now, state: state,
		byID:      map[string]*Grant{},
		dualAbove: f.DualApprovalAbove, bulkAbove: f.BulkAbove,
	}
	if p.dualAbove <= 0 {
		p.dualAbove = DefaultDualApprovalAbove
	}
	if f.BulkAbove < 0 {
		return nil, errors.New("reveal: bulk_above is negative")
	}
	if p.bulkAbove == 0 {
		p.bulkAbove = DefaultBulkAbove
	}
	seen := map[string]bool{}
	for _, g := range f.Grants {
		if err := g.validate(o, p.dualAbove); err != nil {
			return nil, err
		}
		if seen[g.ID] {
			return nil, fmt.Errorf("reveal: grant %q listed twice", g.ID)
		}
		seen[g.ID] = true
		p.byID[g.ID] = g
		p.grants[g.Principal] = append(p.grants[g.Principal], g)
		p.grantsTotal++
	}
	return p, nil
}

// UseState replaces the policy's grant counters with s. It is for wiring at
// startup, before the policy serves a request: Custody's gateway reaches its
// State through vaultsvc, which it can only do once it is built.
func (p *Policy) UseState(s State) {
	if s != nil {
		p.state = s
	}
}

// Grants is how many grants the policy holds.
func (p *Policy) Grants() int { return p.grantsTotal }

// BulkAbove is the most values one run may reveal through Custody's gateway.
func (p *Policy) BulkAbove() int { return p.bulkAbove }

// Approvers returns a grant's distinct approvers other than its principal: the
// approval record an export carries to vaultsvc. Nil for an unknown grant.
func (p *Policy) Approvers(grantID string) []string {
	g := p.byID[grantID]
	if g == nil {
		return nil
	}
	return g.approvers()
}

// approvers is approved_by without blanks, repeats (ignoring case) or the
// principal itself: an approval the requester gives itself is not one.
func (g *Grant) approvers() []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range g.ApprovedBy {
		a = strings.TrimSpace(a)
		k := strings.ToLower(a)
		if a == "" || strings.EqualFold(a, g.Principal) || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, a)
	}
	return out
}

func (g *Grant) validate(o Options, dualAbove int64) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("reveal: grant %q: "+format, append([]any{g.ID}, a...)...)
	}
	if g.ID == "" {
		return errors.New("reveal: a grant with no id")
	}
	if g.Principal == "" {
		return bad("names no principal")
	}
	if len(g.Purposes) == 0 {
		return bad("names no purpose; a grant is for something")
	}
	for _, pu := range g.Purposes {
		if !purposeRE.MatchString(pu) {
			return bad("purpose %q is not a purpose name ([a-z0-9._-], up to 64)", pu)
		}
	}
	if len(g.Columns) == 0 {
		return bad("names no column (use \"*\" for every column of its classes)")
	}
	if len(g.Classes) == 0 {
		return bad("names no class")
	}
	for _, c := range g.Classes {
		if !classRE.MatchString(c) {
			return bad("class %q is not a class name", c)
		}
	}
	if g.MaxRowsPerRequest <= 0 {
		return bad("has no max_rows_per_request")
	}
	if g.MaxRows <= 0 {
		return bad("has no max_rows; a grant without a volume ceiling is not a grant")
	}
	g.window = DefaultWindow
	if g.Window != "" {
		w, err := time.ParseDuration(g.Window)
		if err != nil || w <= 0 {
			return bad("window %q is not a positive duration", g.Window)
		}
		if w > MaxWindow {
			return bad("window %q: %w", g.Window, ErrWindowTooLong)
		}
		g.window = w
	}
	if g.NotAfter == "" {
		return bad("has no not_after; grants are time-boxed")
	}
	t, err := time.Parse(time.RFC3339, g.NotAfter)
	if err != nil {
		return bad("not_after: %v", err)
	}
	g.notAfter = t
	if g.NotBefore != "" {
		t, err := time.Parse(time.RFC3339, g.NotBefore)
		if err != nil {
			return bad("not_before: %v", err)
		}
		g.notBefore = t
		if !g.notBefore.Before(g.notAfter) {
			return bad("not_before is not before not_after")
		}
	}
	if g.MaxFailedRows < 0 {
		return bad("max_failed_rows is negative")
	}
	if g.MaxFailedRows == 0 {
		g.MaxFailedRows = int64(g.MaxRowsPerRequest)
	}
	if g.RatePerSecond < 0 || g.Burst < 0 {
		return bad("negative rate or burst")
	}
	if o.RequireRate && g.RatePerSecond <= 0 {
		return bad("has no rate_per_second; a volume ceiling does not bound the rate of requests")
	}
	g.recipients = map[string]bool{}
	for _, r := range g.Recipients {
		fp, err := recipientFingerprint(r)
		if err != nil {
			return bad("recipient %.24q: %v", r, err)
		}
		g.recipients[fp] = true
	}
	if o.RequireCDE && !g.CDEAttested {
		return bad("is not cde_attested; a workload receiving card numbers is in the cardholder data environment by definition")
	}
	// Bulk needs two people who are not the requester. The grant file is the
	// approval record, and the review of the change to it is the approval.
	if g.MaxRows > dualAbove {
		if len(g.approvers()) < 2 {
			return bad("reveals up to %d values per window, above %d, and needs two approvers other than the principal",
				g.MaxRows, dualAbove)
		}
	}
	return nil
}

// Request is what a caller asks to reveal.
type Request struct {
	Purpose string
	Column  string
	Class   string
	Rows    int
	// CountRun applies the policy's bulk_above to the identity's run: the
	// values every request of one run has revealed, together, may not exceed
	// it. Both vaults set it on their reveal route.
	CountRun bool
	// Export is a sealed bulk export: one request by design, bounded by the
	// grant's volume and its approvals rather than by the per-request
	// ceiling, the rate or bulk_above. Above bulk_above the grant must name
	// two approvers other than its principal, and RecipientKey must be one
	// of the grant's recipients.
	Export bool
	// RecipientKey is the export's recipient public key, as sent.
	RecipientKey []byte
	// Repeat names the request, by RepeatKey, when its client numbered it: the
	// same one again is not charged twice.
	Repeat string
}

// GrantInfo is what Check reports about the grant that matches.
type GrantInfo struct {
	ID                string
	Principal         string
	NotAfter          time.Time
	MaxRows           int64
	MaxRowsPerRequest int
	// Remaining is MaxRows less what the current window has used.
	Remaining int64
	// Approvers are the grant's distinct approvers other than its principal.
	Approvers []string
}

// Check answers whether a grant covers the identity and the request, by the
// same matching as Authorize (purpose binding, principal, purpose, column,
// class and lifetime), without charging anything and without the
// per-request, volume, rate or per-run checks: it asks whether there is a
// grant, not whether this request may spend it. On no match it returns the
// same *Refusal Authorize would for the closest grant. An error that is not a
// *Refusal is the grant state being unreachable.
func (p *Policy) Check(ctx context.Context, id Identity, r Request) (*GrantInfo, error) {
	if ref := p.precheck(id, r); ref != nil {
		return nil, ref
	}
	now := p.now()
	var best *Refusal
	bestStage := -1
	for _, g := range p.grants[id.Subject] {
		stage, ref := p.match(g, r, now)
		if ref == nil {
			used, err := p.state.Used(ctx, g.ID, g.window, now)
			if err != nil {
				return nil, fmt.Errorf("reveal: grant state: %w", err)
			}
			info := &GrantInfo{
				ID: g.ID, Principal: g.Principal, NotAfter: g.notAfter,
				MaxRows: g.MaxRows, MaxRowsPerRequest: g.MaxRowsPerRequest,
				Remaining: g.MaxRows - used, Approvers: g.approvers(),
			}
			if info.Remaining < 0 {
				info.Remaining = 0
			}
			return info, nil
		}
		if stage > bestStage {
			best, bestStage = ref, stage
		}
	}
	return nil, best
}

// CheckAnswer is the body of a 200 from POST /v1/reveal/check, the same on
// both vaults.
func CheckAnswer(info *GrantInfo, purpose, column, class string) map[string]any {
	return map[string]any{
		"allowed": true, "grant": info.ID, "principal": info.Principal,
		"purpose": purpose, "column": column, "class": class,
		"not_after":            info.NotAfter.UTC().Format(time.RFC3339),
		"max_rows":             info.MaxRows,
		"max_rows_per_request": info.MaxRowsPerRequest,
		"remaining":            info.Remaining,
		"approvers":            len(info.Approvers),
	}
}

// precheck is what Check and Authorize refuse before looking at grants.
func (p *Policy) precheck(id Identity, r Request) *Refusal {
	if !purposeRE.MatchString(r.Purpose) || !CallerText(r.Column, MaxColumnLength) || !classRE.MatchString(r.Class) {
		return &Refusal{Reason: ReasonMalformed, Detail: fmt.Sprintf(
			"purpose, column and class are required; a column is printable text of up to %d bytes", MaxColumnLength)}
	}
	if id.Purpose != "" && id.Purpose != r.Purpose {
		return &Refusal{Reason: ReasonPurpose, Detail: "the identity token is bound to another purpose"}
	}
	if len(p.grants[id.Subject]) == 0 {
		return &Refusal{Reason: ReasonNoGrant}
	}
	return nil
}

// Spend is what Authorize charged: the grant, and what Refund needs to give
// back the values a request did not reveal.
type Spend struct {
	Grant   string
	rows    int64
	slot    int64
	slotLen int64
	export  bool
	run     string
	window  time.Duration
	name    string
	// Repeat is set when the request had been charged before and this time was
	// not. There is nothing to refund then.
	Repeat bool
}

// Authorize finds a grant for the identity and the request, and charges the
// rows against its volume, its rate and the run's bulk_above in the policy's
// State, all or nothing. It returns the grant's id, or a *Refusal. Any other
// error is the State being unreachable, and nothing is revealed: a ceiling
// that cannot be checked is not one.
func (p *Policy) Authorize(ctx context.Context, id Identity, r Request) (string, error) {
	s, err := p.AuthorizeSpend(ctx, id, r)
	if err != nil {
		return "", err
	}
	return s.Grant, nil
}

// AuthorizeSpend is Authorize, returning what was charged so that a request
// that then fails can Refund it.
func (p *Policy) AuthorizeSpend(ctx context.Context, id Identity, r Request) (*Spend, error) {
	if ref := p.precheck(id, r); ref != nil {
		return nil, ref
	}
	now := p.now()

	// The refusal reported is the one from the grant that came closest, so a
	// principal with several grants is told what to fix rather than the
	// first mismatch of an unrelated grant.
	var best *Refusal
	bestStage := -1
	for _, g := range p.grants[id.Subject] {
		stage, ref := p.check(g, r, now)
		if ref == nil {
			var (
				err   error
				spend *Spend
			)
			stage, ref, spend, err = p.charge(ctx, g, id, r, now)
			if err != nil {
				return nil, err
			}
			if ref == nil {
				return spend, nil
			}
			if ref.Reason == ReasonBulk {
				// The run's count is the identity's, and the clear count
				// the grant's own bulk_above, so a refusal here is final.
				return nil, ref
			}
		}
		if stage > bestStage {
			best, bestStage = ref, stage
		}
	}
	return nil, best
}

// Refund gives back n of the values s charged, which the request did not
// reveal. failed says the caller's input was why (a token not in the vault,
// a subject unknown or erased, a value that does not open); those count
// toward the grant's max_failed_rows. A vault-side failure refunds without
// counting. An error is the State failing, and leaves the grant charged:
// over-charged, never under.
//
// A refund runs on its own context, bounded by RefundTimeout, not on the
// request's: a caller that cancels mid-reveal (a client gone, a deadline
// passed) would otherwise cancel the refund too and leave the grant charged
// for values it was never shown.
func (p *Policy) Refund(ctx context.Context, s *Spend, n int, failed bool) error {
	if s == nil || n <= 0 || s.Repeat {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), RefundTimeout)
	defer cancel()
	rows := min(int64(n), s.rows)
	f := int64(0)
	if failed {
		f = rows
	}
	if err := p.state.Refund(ctx, Refund{
		Grant: s.Grant, Window: s.window, Slot: s.slot, SlotLen: s.slotLen, Rows: rows, Export: s.export,
		Run: s.run, Failed: f, Now: p.now(), Repeat: s.name,
	}); err != nil {
		return fmt.Errorf("reveal: grant state: %w", err)
	}
	s.rows -= rows
	return nil
}

// match is the part of a grant's terms that says whether it covers the
// request at all: purpose, column, class and lifetime.
func (p *Policy) match(g *Grant, r Request, now time.Time) (int, *Refusal) {
	if !contains(g.Purposes, r.Purpose) {
		return 0, &Refusal{Reason: ReasonPurpose, Grant: g.ID}
	}
	if !contains(g.Columns, r.Column) && !contains(g.Columns, "*") {
		return 1, &Refusal{Reason: ReasonColumn, Grant: g.ID}
	}
	if !contains(g.Classes, r.Class) {
		return 2, &Refusal{Reason: ReasonClass, Grant: g.ID}
	}
	if now.After(g.notAfter) || (!g.notBefore.IsZero() && now.Before(g.notBefore)) {
		return 3, &Refusal{Reason: ReasonExpired, Grant: g.ID}
	}
	return 4, nil
}

// check evaluates the grant's terms that need no counter, returning how far
// it got.
func (p *Policy) check(g *Grant, r Request, now time.Time) (int, *Refusal) {
	if stage, ref := p.match(g, r, now); ref != nil {
		return stage, ref
	}
	if r.Export {
		fp := ""
		if len(r.RecipientKey) > 0 {
			sum := sha256.Sum256(r.RecipientKey)
			fp = hex.EncodeToString(sum[:])
		}
		if fp == "" || !g.recipients[fp] {
			return 4, &Refusal{Reason: ReasonRecipient, Grant: g.ID,
				Detail: "the grant does not name this export's recipient key in its recipients"}
		}
		if r.Rows > p.bulkAbove && len(g.approvers()) < 2 {
			return 4, &Refusal{Reason: ReasonApproval, Grant: g.ID,
				Detail: fmt.Sprintf("export requires two approvers on the grant above %d rows", p.bulkAbove)}
		}
	} else if r.Rows > g.MaxRowsPerRequest {
		return 4, &Refusal{Reason: ReasonRequestLimit, Grant: g.ID,
			Detail: fmt.Sprintf("%d values requested, the grant allows %d per request", r.Rows, g.MaxRowsPerRequest)}
	}
	if int64(r.Rows) > g.MaxRows {
		return 5, p.volumeRefusal(g)
	}
	if g.RatePerSecond > 0 && !r.Export && float64(r.Rows) > p.burst(g) {
		return 6, &Refusal{Reason: ReasonRate, Grant: g.ID,
			Detail: "one request is larger than the grant's burst"}
	}
	return 7, nil
}

func (p *Policy) volumeRefusal(g *Grant) *Refusal {
	return &Refusal{Reason: ReasonVolume, Grant: g.ID,
		Detail: fmt.Sprintf("the grant's %d values per %s are spent", g.MaxRows, g.window)}
}

// charge spends the request against the grant's counters in State, or
// refuses and spends nothing. An error is State failing.
func (p *Policy) charge(ctx context.Context, g *Grant, id Identity, r Request, now time.Time) (int, *Refusal, *Spend, error) {
	c := Charge{
		Grant: g.ID, Rows: int64(r.Rows), Max: g.MaxRows, Window: g.window, Now: now,
		Export: r.Export, ClearMax: int64(p.bulkAbove),
		ExportApproved: len(g.approvers()) >= 2, ExportMax: int64(p.bulkAbove),
		MaxFailed: g.MaxFailedRows,
	}
	if g.RatePerSecond > 0 && !r.Export {
		c.Rate, c.Burst = g.RatePerSecond, p.burst(g)
	}
	if r.CountRun && !r.Export {
		// An entry lives until the identity token expires, so a run's count
		// lasts as long as anything can present it.
		c.Run, c.BulkAbove = RunKeyHash(id), int64(p.bulkAbove)
		c.RunExpires = id.Expires.Add(MaxSkew)
		if id.Expires.IsZero() {
			c.RunExpires = now.Add(DefaultWindow)
		}
	}
	if r.Repeat != "" && !r.Export {
		// Of this grant and this run, and for this use: a number taken from one
		// request opens nothing for another.
		c.Repeat = RepeatKey(r.Repeat, []string{g.ID, RunKeyHash(id), r.Purpose, r.Column, r.Class})
	}
	out, err := p.state.Charge(ctx, c)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("reveal: grant state: %w", err)
	}
	switch out.Refused {
	case "":
		return 7, nil, &Spend{Grant: g.ID, rows: c.Rows, slot: out.Slot, slotLen: out.SlotLen, export: c.Export, run: c.Run, window: g.window, name: c.Repeat, Repeat: out.Repeat}, nil
	case RefusedFailures:
		return 5, &Refusal{Reason: ReasonFailures, Grant: g.ID, Detail: fmt.Sprintf(
			"%d values that failed under this grant in its %s window reach its max_failed_rows", g.MaxFailedRows, g.window)}, nil, nil
	case RefusedVolume:
		return 5, p.volumeRefusal(g), nil, nil
	case RefusedRate:
		return 6, &Refusal{Reason: ReasonRate, Grant: g.ID, RetryAfter: out.RetryAfter}, nil, nil
	case RefusedApproval:
		return 6, &Refusal{Reason: ReasonApproval, Grant: g.ID, Detail: fmt.Sprintf(
			"the grant's exports in its %s window would pass %d rows, and above that it needs two approvers", g.window, p.bulkAbove)}, nil, nil
	case RefusedBulk:
		return 7, &Refusal{Reason: ReasonBulk, Grant: g.ID, Detail: fmt.Sprintf(
			"values above %d per run, or per grant in its %s window, leave only through the sealed export (POST /v1/reveal/export)",
			p.bulkAbove, g.window)}, nil, nil
	default:
		return 0, nil, nil, fmt.Errorf("reveal: grant state answered %q", out.Refused)
	}
}

func (p *Policy) burst(g *Grant) float64 {
	if g.Burst > 0 {
		return float64(g.Burst)
	}
	// A grant without a burst may take one full request at once.
	return math.Max(g.RatePerSecond, float64(g.MaxRowsPerRequest))
}

// runKey names the run an identity belongs to: Orchestra's run_id, else the
// token's jti, else the subject. The issuer is part of the key so two issuers
// cannot share a run.
func runKey(id Identity) string {
	switch {
	case id.RunID != "":
		return id.Issuer + "\x00run\x00" + id.RunID
	case id.JTI != "":
		return id.Issuer + "\x00jti\x00" + id.JTI
	default:
		return id.Issuer + "\x00sub\x00" + id.Subject
	}
}

// recipientFingerprint reads a grant's recipient: "sha256:" and 64 hex
// characters, or a hex MLKEM768-X25519 public key, which is fingerprinted.
func recipientFingerprint(s string) (string, error) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(strings.ToLower(s), "sha256:"); ok {
		b, err := hex.DecodeString(rest)
		if err != nil || len(b) != sha256.Size {
			return "", errors.New("a fingerprint is sha256: and 64 hex characters")
		}
		return rest, nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return "", errors.New("not a hex public key or a sha256: fingerprint")
	}
	if _, err := hpke.MLKEM768X25519().NewPublicKey(b); err != nil {
		return "", errors.New("not an MLKEM768-X25519 public key")
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// RecipientFingerprint is the fingerprint a grant names a recipient key by:
// "sha256:" and the hex SHA-256 of the public key's bytes.
func RecipientFingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// CallerText reports whether s is printable text of at most max bytes: valid
// UTF-8 with no control characters. Caller strings are written to the audit
// stream; one that is not is refused rather than recorded.
func CallerText(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
