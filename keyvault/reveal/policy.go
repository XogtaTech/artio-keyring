package reveal

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DefaultDualApprovalAbove is the window volume above which a grant must name
// two approvers. A grant is a standing permission, so the threshold is on what
// it can reveal in a window rather than in one request.
const DefaultDualApprovalAbove = 100_000

// DefaultWindow is the volume window when a grant names none.
const DefaultWindow = 24 * time.Hour

// DefaultBulkAbove is how many values one run may reveal through Custody's
// gateway before the rest must leave through the sealed export: the same
// 10,000 rows above which vaultsvc's export needs two approvers. Keyring does
// not apply it; bulk is a rule about card numbers.
const DefaultBulkAbove = 10_000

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

	window    time.Duration
	notBefore time.Time
	notAfter  time.Time
}

// File is the policy file's shape.
type File struct {
	Issuers           []*Issuer `json:"issuers"`
	DualApprovalAbove int64     `json:"dual_approval_above,omitempty"`
	// BulkAbove is how many values one run may reveal through Custody's
	// gateway (POST /v1/reveal/detokenize) before the rest must go through
	// the sealed export. Zero is DefaultBulkAbove. Keyring loads it and does
	// not apply it.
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
}

// Policy is a loaded, validated grant table and its issuers.
type Policy struct {
	Verifier *Verifier

	grants      map[string][]*Grant // by principal
	byID        map[string]*Grant
	dualAbove   int64
	bulkAbove   int
	now         func() time.Time
	mu          sync.Mutex
	used        map[string]*window   // by grant id
	buckets     map[string]*bucket   // by grant id
	runs        map[string]*runCount // by run, for bulk_above
	lastSweep   time.Time
	grantsTotal int
}

// runCount is what one run has revealed, kept until its identity token
// expires.
type runCount struct {
	n       int
	expires time.Time
}

type window struct {
	start time.Time
	n     int64
}

type bucket struct {
	tokens float64
	last   time.Time
}

var (
	purposeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	classRE   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// Load reads and validates a policy file. Relative jwks_file paths resolve
// against the policy file's directory. Any defect is a startup error: a grant
// the vault half-understands is worse than none.
func Load(path string, o Options) (*Policy, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the path comes from the operator's flags, environment or configuration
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
	p := &Policy{
		Verifier: ver, grants: map[string][]*Grant{}, now: now,
		used: map[string]*window{}, buckets: map[string]*bucket{},
		runs: map[string]*runCount{}, byID: map[string]*Grant{},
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
	if g.RatePerSecond < 0 || g.Burst < 0 {
		return bad("negative rate or burst")
	}
	if o.RequireRate && g.RatePerSecond <= 0 {
		return bad("has no rate_per_second; a volume ceiling does not bound the rate of requests")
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
	// it. Custody's gateway sets it on /v1/reveal/detokenize.
	CountRun bool
	// Export is a sealed bulk export: one request by design, bounded by the
	// grant's volume and its approvals rather than by the per-request
	// ceiling, the rate or bulk_above. Above bulk_above the grant must name
	// two approvers other than its principal.
	Export bool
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
// same *Refusal Authorize would for the closest grant.
func (p *Policy) Check(id Identity, r Request) (*GrantInfo, error) {
	if ref := p.precheck(id, r); ref != nil {
		return nil, ref
	}
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	var best *Refusal
	bestStage := -1
	for _, g := range p.grants[id.Subject] {
		stage, ref := p.match(g, r, now)
		if ref == nil {
			info := &GrantInfo{
				ID: g.ID, Principal: g.Principal, NotAfter: g.notAfter,
				MaxRows: g.MaxRows, MaxRowsPerRequest: g.MaxRowsPerRequest,
				Remaining: g.MaxRows - p.usedNow(g, now), Approvers: g.approvers(),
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
	if !purposeRE.MatchString(r.Purpose) || r.Column == "" || !classRE.MatchString(r.Class) {
		return &Refusal{Reason: ReasonMalformed, Detail: "purpose, column and class are required"}
	}
	if id.Purpose != "" && id.Purpose != r.Purpose {
		return &Refusal{Reason: ReasonPurpose, Detail: "the identity token is bound to another purpose"}
	}
	if len(p.grants[id.Subject]) == 0 {
		return &Refusal{Reason: ReasonNoGrant}
	}
	return nil
}

// Authorize finds a grant for the identity and the request, and charges the
// rows against its volume and rate. It returns the grant's id, or a
// *Refusal.
func (p *Policy) Authorize(id Identity, r Request) (string, error) {
	if ref := p.precheck(id, r); ref != nil {
		return "", ref
	}
	grants := p.grants[id.Subject]
	now := p.now()

	p.mu.Lock()
	defer p.mu.Unlock()

	// The refusal reported is the one from the grant that came closest, so a
	// principal with several grants is told what to fix rather than the
	// first mismatch of an unrelated grant.
	var best *Refusal
	bestStage := -1
	for _, g := range grants {
		stage, ref := p.check(g, r, now)
		if ref == nil {
			// The run's count is the identity's, not the grant's, so it
			// is checked once a grant allows the request, and a refusal
			// here is final.
			if r.CountRun && !r.Export {
				if ref := p.chargeRun(id, r.Rows, now); ref != nil {
					ref.Grant = g.ID
					return "", ref
				}
			}
			p.charge(g, r, now)
			return g.ID, nil
		}
		if stage > bestStage {
			best, bestStage = ref, stage
		}
	}
	return "", best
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

// usedNow is what the grant's current window has revealed.
func (p *Policy) usedNow(g *Grant, now time.Time) int64 {
	w := p.used[g.ID]
	if w == nil || now.Sub(w.start) >= g.window {
		return 0
	}
	return w.n
}

// check evaluates one grant in order, returning how far it got.
func (p *Policy) check(g *Grant, r Request, now time.Time) (int, *Refusal) {
	if stage, ref := p.match(g, r, now); ref != nil {
		return stage, ref
	}
	if r.Export {
		if r.Rows > p.bulkAbove && len(g.approvers()) < 2 {
			return 4, &Refusal{Reason: ReasonApproval, Grant: g.ID,
				Detail: fmt.Sprintf("export requires two approvers on the grant above %d rows", p.bulkAbove)}
		}
	} else if r.Rows > g.MaxRowsPerRequest {
		return 4, &Refusal{Reason: ReasonRequestLimit, Grant: g.ID,
			Detail: fmt.Sprintf("%d values requested, the grant allows %d per request", r.Rows, g.MaxRowsPerRequest)}
	}
	if p.usedNow(g, now)+int64(r.Rows) > g.MaxRows {
		return 5, &Refusal{Reason: ReasonVolume, Grant: g.ID,
			Detail: fmt.Sprintf("the grant's %d values per %s are spent", g.MaxRows, g.window)}
	}
	if g.RatePerSecond > 0 && !r.Export {
		b := p.bucketFor(g, now)
		if b.tokens < float64(r.Rows) {
			burst := p.burst(g)
			if float64(r.Rows) > burst {
				return 6, &Refusal{Reason: ReasonRate, Grant: g.ID,
					Detail: "one request is larger than the grant's burst"}
			}
			wait := time.Duration((float64(r.Rows) - b.tokens) / g.RatePerSecond * float64(time.Second))
			return 6, &Refusal{Reason: ReasonRate, Grant: g.ID, RetryAfter: wait}
		}
	}
	return 7, nil
}

func (p *Policy) burst(g *Grant) float64 {
	if g.Burst > 0 {
		return float64(g.Burst)
	}
	// A grant without a burst may take one full request at once.
	return math.Max(g.RatePerSecond, float64(g.MaxRowsPerRequest))
}

func (p *Policy) bucketFor(g *Grant, now time.Time) *bucket {
	b := p.buckets[g.ID]
	burst := p.burst(g)
	if b == nil {
		b = &bucket{tokens: burst, last: now}
		p.buckets[g.ID] = b
		return b
	}
	b.tokens = math.Min(burst, b.tokens+now.Sub(b.last).Seconds()*g.RatePerSecond)
	b.last = now
	return b
}

func (p *Policy) charge(g *Grant, r Request, now time.Time) {
	w := p.used[g.ID]
	if w == nil || now.Sub(w.start) >= g.window {
		w = &window{start: now}
		p.used[g.ID] = w
	}
	w.n += int64(r.Rows)
	if g.RatePerSecond > 0 && !r.Export {
		p.buckets[g.ID].tokens -= float64(r.Rows)
	}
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

// chargeRun adds rows to the run's count, or refuses when they would take it
// above bulk_above. An entry lives until the identity token expires, so a
// run's count lasts as long as anything can present it. Called under p.mu.
func (p *Policy) chargeRun(id Identity, rows int, now time.Time) *Refusal {
	if now.Sub(p.lastSweep) >= time.Minute {
		for k, rc := range p.runs {
			if now.After(rc.expires) {
				delete(p.runs, k)
			}
		}
		p.lastSweep = now
	}
	exp := id.Expires.Add(MaxSkew)
	if id.Expires.IsZero() {
		exp = now.Add(DefaultWindow)
	}
	k := runKey(id)
	rc := p.runs[k]
	if rc == nil || now.After(rc.expires) {
		rc = &runCount{}
		p.runs[k] = rc
	}
	if rc.n+rows > p.bulkAbove {
		return &Refusal{Reason: ReasonBulk, Detail: fmt.Sprintf(
			"card numbers above %d per run leave only through the sealed export (POST /v1/reveal/export)", p.bulkAbove)}
	}
	rc.n += rows
	if exp.After(rc.expires) {
		rc.expires = exp
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
