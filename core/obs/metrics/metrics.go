// Package metrics is a Prometheus exposition registry with no dependencies.
//
// The official client is the right choice for a service that can afford its
// dependency tree. Two of the services this package serves cannot: their core
// modules carry no third-party code at all, on purpose, because a
// key-holding process with a small import graph is a process whose supply
// chain can actually be reviewed. What Prometheus needs from a process is
// small — counters, gauges, histograms, and the text format on a GET — and
// that fits in a few hundred lines of stdlib.
//
// The text format emitted is version 0.0.4, which every Prometheus release and
// every scraper that speaks to one understands. Metric and label names are
// validated on registration rather than on scrape, so a typo fails at start-up
// and not in a dashboard three weeks later.
package metrics

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Kind is the metric type.
type Kind int

// The three kinds this registry serves. Summaries are deliberately absent:
// their quantiles cannot be aggregated across instances, and a histogram
// answers the same questions in a form that can.
const (
	CounterKind Kind = iota + 1
	GaugeKind
	HistogramKind
)

func (k Kind) String() string {
	switch k {
	case CounterKind:
		return "counter"
	case GaugeKind:
		return "gauge"
	case HistogramKind:
		return "histogram"
	}
	return "untyped"
}

// DefBuckets are the default histogram boundaries, in seconds. They match
// the official client's so that a dashboard built against one works against
// the other.
var DefBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

var nameRE = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
var labelRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Registry holds metric families and renders them.
type Registry struct {
	mu     sync.RWMutex
	fams   []*family
	byName map[string]*family
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byName: map[string]*family{}}
}

// Default is the process-wide registry.
var Default = NewRegistry()

type family struct {
	name    string
	help    string
	kind    Kind
	labels  []string
	buckets []float64

	mu     sync.Mutex
	series map[string]*series
	order  []*series
}

type series struct {
	values []string

	mu    sync.Mutex
	val   float64  // counter and gauge
	count uint64   // histogram
	sum   float64  // histogram
	bkts  []uint64 // histogram, per-bucket (non-cumulative)
}

func (r *Registry) register(name, help string, kind Kind, labels []string, buckets []float64) *family {
	if !nameRE.MatchString(name) {
		panic(fmt.Sprintf("metrics: invalid metric name %q", name))
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) || strings.HasPrefix(l, "__") {
			panic(fmt.Sprintf("metrics: invalid label name %q on %s", l, name))
		}
		if kind == HistogramKind && l == "le" {
			panic(fmt.Sprintf("metrics: histogram %s may not declare a label named le", name))
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if f, ok := r.byName[name]; ok {
		// Registration is idempotent so that a middleware constructed twice
		// against one registry shares the family rather than fighting over
		// it. A mismatch, though, is a programming error and says so.
		if f.kind != kind || strings.Join(f.labels, ",") != strings.Join(labels, ",") {
			panic(fmt.Sprintf("metrics: %s already registered as %s%v", name, f.kind, f.labels))
		}
		return f
	}
	if kind == HistogramKind {
		if len(buckets) == 0 {
			buckets = DefBuckets
		}
		buckets = append([]float64(nil), buckets...)
		sort.Float64s(buckets)
		// The +Inf bucket is implicit; strip it if a caller supplied one.
		for len(buckets) > 0 && math.IsInf(buckets[len(buckets)-1], 1) {
			buckets = buckets[:len(buckets)-1]
		}
	}
	f := &family{name: name, help: help, kind: kind, labels: append([]string(nil), labels...), buckets: buckets, series: map[string]*series{}}
	r.fams = append(r.fams, f)
	r.byName[name] = f
	return f
}

func (f *family) get(values []string) *series {
	if len(values) != len(f.labels) {
		panic(fmt.Sprintf("metrics: %s wants %d label values, got %d", f.name, len(f.labels), len(values)))
	}
	key := strings.Join(values, "\x00")
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.series[key]; ok {
		return s
	}
	s := &series{values: append([]string(nil), values...)}
	if f.kind == HistogramKind {
		s.bkts = make([]uint64, len(f.buckets))
	}
	f.series[key] = s
	f.order = append(f.order, s)
	return s
}

// Counter is a monotonically increasing value. The zero Counter records
// nowhere, so a struct can hold one before a registry has been wired.
type Counter struct{ s *series }

// CounterVec is a counter family, one series per label combination.
type CounterVec struct{ f *family }

// NewCounter registers a counter family. Calling it again with the same name
// and labels returns the existing family.
func (r *Registry) NewCounter(name, help string, labels ...string) *CounterVec {
	return &CounterVec{r.register(name, help, CounterKind, labels, nil)}
}

// With returns the series for one label combination.
func (v *CounterVec) With(values ...string) Counter { return Counter{v.f.get(values)} }

// Inc adds one.
func (c Counter) Inc() { c.Add(1) }

// Add adds a non-negative delta. A negative delta is a programming error and
// panics rather than quietly corrupting a rate.
func (c Counter) Add(d float64) {
	if d < 0 {
		panic("metrics: counter decreased")
	}
	if c.s == nil {
		return
	}
	c.s.mu.Lock()
	c.s.val += d
	c.s.mu.Unlock()
}

// Value returns the current count.
func (c Counter) Value() float64 {
	if c.s == nil {
		return 0
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	return c.s.val
}

// Gauge is a value that can go up and down. The zero Gauge records nowhere.
type Gauge struct{ s *series }

// GaugeVec is a gauge family.
type GaugeVec struct{ f *family }

// NewGauge registers a gauge family.
func (r *Registry) NewGauge(name, help string, labels ...string) *GaugeVec {
	return &GaugeVec{r.register(name, help, GaugeKind, labels, nil)}
}

// With returns the series for one label combination.
func (v *GaugeVec) With(values ...string) Gauge { return Gauge{v.f.get(values)} }

// Set replaces the value.
func (g Gauge) Set(x float64) {
	if g.s == nil {
		return
	}
	g.s.mu.Lock()
	g.s.val = x
	g.s.mu.Unlock()
}

// Add adds a delta, which may be negative.
func (g Gauge) Add(d float64) {
	if g.s == nil {
		return
	}
	g.s.mu.Lock()
	g.s.val += d
	g.s.mu.Unlock()
}

// Inc adds one.
func (g Gauge) Inc() { g.Add(1) }

// Dec subtracts one.
func (g Gauge) Dec() { g.Add(-1) }

// Value returns the current value.
func (g Gauge) Value() float64 {
	if g.s == nil {
		return 0
	}
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	return g.s.val
}

// Histogram samples observations into cumulative buckets. The zero
// Histogram records nowhere.
type Histogram struct {
	s *series
	f *family
}

// HistogramVec is a histogram family.
type HistogramVec struct{ f *family }

// NewHistogram registers a histogram family. Nil buckets means DefBuckets.
func (r *Registry) NewHistogram(name, help string, buckets []float64, labels ...string) *HistogramVec {
	return &HistogramVec{r.register(name, help, HistogramKind, labels, buckets)}
}

// With returns the series for one label combination.
func (v *HistogramVec) With(values ...string) Histogram {
	return Histogram{s: v.f.get(values), f: v.f}
}

// Observe records one sample.
func (h Histogram) Observe(x float64) {
	if h.s == nil {
		return
	}
	// Bucket boundaries are sorted; the first boundary >= x is the bucket.
	i := sort.SearchFloat64s(h.f.buckets, x)
	h.s.mu.Lock()
	if i < len(h.s.bkts) {
		h.s.bkts[i]++
	}
	h.s.count++
	h.s.sum += x
	h.s.mu.Unlock()
}

// Count returns the number of observations.
func (h Histogram) Count() uint64 {
	if h.s == nil {
		return 0
	}
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	return h.s.count
}

// Sum returns the sum of observations.
func (h Histogram) Sum() float64 {
	if h.s == nil {
		return 0
	}
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	return h.s.sum
}

// WriteTo renders the registry in the Prometheus text format.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.RLock()
	fams := append([]*family(nil), r.fams...)
	r.mu.RUnlock()

	var b strings.Builder
	for _, f := range fams {
		f.mu.Lock()
		order := append([]*series(nil), f.order...)
		f.mu.Unlock()
		if len(order) == 0 {
			continue
		}
		fmt.Fprintf(&b, "# HELP %s %s\n", f.name, escapeHelp(f.help))
		fmt.Fprintf(&b, "# TYPE %s %s\n", f.name, f.kind)
		for _, s := range order {
			s.mu.Lock()
			switch f.kind {
			case CounterKind, GaugeKind:
				b.WriteString(f.name)
				writeLabels(&b, f.labels, s.values, "", "")
				b.WriteByte(' ')
				b.WriteString(fmtFloat(s.val))
				b.WriteByte('\n')
			case HistogramKind:
				var cum uint64
				for i, ub := range f.buckets {
					cum += s.bkts[i]
					b.WriteString(f.name + "_bucket")
					writeLabels(&b, f.labels, s.values, "le", fmtFloat(ub))
					fmt.Fprintf(&b, " %d\n", cum)
				}
				b.WriteString(f.name + "_bucket")
				writeLabels(&b, f.labels, s.values, "le", "+Inf")
				fmt.Fprintf(&b, " %d\n", s.count)
				b.WriteString(f.name + "_sum")
				writeLabels(&b, f.labels, s.values, "", "")
				b.WriteString(" " + fmtFloat(s.sum) + "\n")
				b.WriteString(f.name + "_count")
				writeLabels(&b, f.labels, s.values, "", "")
				fmt.Fprintf(&b, " %d\n", s.count)
			}
			s.mu.Unlock()
		}
	}
	n, err := io.WriteString(w, b.String())
	return int64(n), err
}

func writeLabels(b *strings.Builder, names, values []string, extraName, extraValue string) {
	if len(names) == 0 && extraName == "" {
		return
	}
	b.WriteByte('{')
	first := true
	for i, n := range names {
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(n)
		b.WriteString(`="`)
		b.WriteString(escapeLabel(values[i]))
		b.WriteByte('"')
	}
	if extraName != "" {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(extraName)
		b.WriteString(`="`)
		b.WriteString(extraValue)
		b.WriteByte('"')
	}
	b.WriteByte('}')
}

func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

func fmtFloat(x float64) string {
	switch {
	case math.IsInf(x, 1):
		return "+Inf"
	case math.IsInf(x, -1):
		return "-Inf"
	case math.IsNaN(x):
		return "NaN"
	}
	return strconv.FormatFloat(x, 'g', -1, 64)
}

// ContentType is the media type of the text exposition format.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Handler serves the registry on GET, for Prometheus to scrape.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", ContentType)
		if req.Method == http.MethodHead {
			return
		}
		r.WriteTo(w)
	})
}

// String renders the registry, for tests and for writing a textfile.
func (r *Registry) String() string {
	var b strings.Builder
	r.WriteTo(&b)
	return b.String()
}
