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
	Grants            []*Grant  `json:"grants"`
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
	dualAbove   int64
	now         func() time.Time
	mu          sync.Mutex
	used        map[string]*window // by grant id
	buckets     map[string]*bucket // by grant id
	grantsTotal int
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
	raw, err := os.ReadFile(path)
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
		dualAbove: f.DualApprovalAbove,
	}
	if p.dualAbove <= 0 {
		p.dualAbove = DefaultDualApprovalAbove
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
		p.grants[g.Principal] = append(p.grants[g.Principal], g)
		p.grantsTotal++
	}
	return p, nil
}

// Grants is how many grants the policy holds.
func (p *Policy) Grants() int { return p.grantsTotal }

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
		distinct := map[string]bool{}
		for _, a := range g.ApprovedBy {
			a = strings.TrimSpace(a)
			if a == "" || strings.EqualFold(a, g.Principal) {
				continue
			}
			distinct[strings.ToLower(a)] = true
		}
		if len(distinct) < 2 {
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
}

// Authorize finds a grant for the identity and the request, and charges the
// rows against its volume and rate. It returns the grant's id, or a
// *Refusal.
func (p *Policy) Authorize(id Identity, r Request) (string, error) {
	if !purposeRE.MatchString(r.Purpose) || r.Column == "" || !classRE.MatchString(r.Class) {
		return "", &Refusal{Reason: ReasonMalformed, Detail: "purpose, column and class are required"}
	}
	if id.Purpose != "" && id.Purpose != r.Purpose {
		return "", &Refusal{Reason: ReasonPurpose, Detail: "the identity token is bound to another purpose"}
	}
	grants := p.grants[id.Subject]
	if len(grants) == 0 {
		return "", &Refusal{Reason: ReasonNoGrant}
	}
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
			p.charge(g, r.Rows, now)
			return g.ID, nil
		}
		if stage > bestStage {
			best, bestStage = ref, stage
		}
	}
	return "", best
}

// check evaluates one grant in order, returning how far it got.
func (p *Policy) check(g *Grant, r Request, now time.Time) (int, *Refusal) {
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
	if r.Rows > g.MaxRowsPerRequest {
		return 4, &Refusal{Reason: ReasonRequestLimit, Grant: g.ID,
			Detail: fmt.Sprintf("%d values requested, the grant allows %d per request", r.Rows, g.MaxRowsPerRequest)}
	}
	w := p.used[g.ID]
	if w != nil && now.Sub(w.start) >= g.window {
		w = nil
	}
	used := int64(0)
	if w != nil {
		used = w.n
	}
	if used+int64(r.Rows) > g.MaxRows {
		return 5, &Refusal{Reason: ReasonVolume, Grant: g.ID,
			Detail: fmt.Sprintf("the grant's %d values per %s are spent", g.MaxRows, g.window)}
	}
	if g.RatePerSecond > 0 {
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

func (p *Policy) charge(g *Grant, rows int, now time.Time) {
	w := p.used[g.ID]
	if w == nil || now.Sub(w.start) >= g.window {
		w = &window{start: now}
		p.used[g.ID] = w
	}
	w.n += int64(rows)
	if g.RatePerSecond > 0 {
		p.buckets[g.ID].tokens -= float64(rows)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
