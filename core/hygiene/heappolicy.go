package hygiene

import (
	"bytes"
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
)

// Locking memory changes what the Go heap costs.
//
// After mlockall(MCL_FUTURE) every page the runtime maps is pinned, and the
// pages the collector later frees cannot be handed back: madvise on locked
// memory fails, the runtime carries on, and the heap's high-water mark
// becomes the process's permanent footprint. The default pacer lets the heap
// reach twice the live set before it collects, and between collections a
// batch load allocates far faster than one cycle drains, so what the runtime
// reports as a 3.6 GB heap is a 12 GB process. Measured on a daily load
// against a vault holding a 2.2 GB resolve index, three concurrent streams of
// 5,000-value encrypt batches: under the default pacer the vault was
// OOM-killed at a 12 GB cgroup limit in four runs out of five, in under three
// seconds each; at GOGC=10 the same load held at 2.7 GB in three out of three.
//
// So a memory-locked process runs a tighter collector than the default, and a
// soft memory limit besides. GOGC and GOMEMLIMIT in the environment are
// honoured as the operator's word; otherwise lockedGCPercent applies, and the
// cgroup's limit, scaled back by heapLimitFraction to leave room for the
// runtime's own structures and locked off-heap pages, becomes the limit.
const (
	lockedGCPercent   = 10
	heapLimitFraction = 0.75
)

// cgroupLimitFiles are read in order; the first that names a limit wins.
// cgroup v2 writes "max" when there is none, v1 writes a number near 2^63.
var cgroupLimitFiles = []string{
	"/sys/fs/cgroup/memory.max",
	"/sys/fs/cgroup/memory/memory.limit_in_bytes",
}

// unlimited is the threshold above which a v1 limit means "none".
const unlimited = int64(1) << 62

// HeapPolicy is what ApplyHeapPolicy decided and why. Each source names where
// the value came from — "GOMEMLIMIT", "GOGC", the cgroup file, "locked", or
// "none" — because an operator reading the startup log needs to know whether
// the value they set is the one that applied.
type HeapPolicy struct {
	// Limit is the soft memory limit now in force in bytes, or 0 when none
	// could be found.
	Limit       int64
	LimitSource string

	// GCPercent is the collector's target, or 0 when the runtime default was
	// left alone because memory is not locked.
	GCPercent       int
	GCPercentSource string
}

func (h HeapPolicy) String() string {
	var limit, gc string
	if h.Limit == 0 {
		limit = "no memory limit — the runtime cannot return locked pages; " +
			"set GOMEMLIMIT or run under a cgroup memory limit"
	} else {
		limit = fmt.Sprintf("memory limit %d MiB from %s", h.Limit>>20, h.LimitSource)
	}
	if h.GCPercent == 0 {
		gc = "GOGC left at the runtime default"
	} else {
		gc = fmt.Sprintf("GOGC=%d from %s", h.GCPercent, h.GCPercentSource)
	}
	return "heap policy: " + limit + "; " + gc
}

// Locked reports whether the process's memory is pinned, which is what makes
// the heap policy necessary.
func (r Report) Locked() bool {
	for _, a := range r.Applied {
		if len(a) >= 8 && a[:8] == "mlockall" {
			return true
		}
	}
	return false
}

// ApplyHeapPolicy caps and paces the Go heap for a memory-locked process. On
// a platform where nothing was locked it changes nothing and only reports.
func ApplyHeapPolicy(locked bool) HeapPolicy {
	h := heapPolicy(locked, os.Getenv, readFile)
	if h.Limit > 0 && h.LimitSource != "GOMEMLIMIT" {
		debug.SetMemoryLimit(h.Limit)
	}
	if h.GCPercent > 0 && h.GCPercentSource != "GOGC" {
		debug.SetGCPercent(h.GCPercent)
	}
	return h
}

func readFile(name string) ([]byte, error) { return os.ReadFile(name) } // #nosec G304 -- called only with the fixed cgroup memory-limit paths in cgroupLimitFiles

// heapPolicy is ApplyHeapPolicy without the side effects, for tests.
func heapPolicy(locked bool, getenv func(string) string, read func(string) ([]byte, error)) HeapPolicy {
	h := HeapPolicy{LimitSource: "none"}
	if env := getenv("GOMEMLIMIT"); env != "" {
		// The runtime parsed it at startup; report rather than second-guess.
		h.LimitSource = "GOMEMLIMIT"
		if n, ok := parseGoMemLimit(env); ok {
			h.Limit = n
		} else {
			h.Limit = debug.SetMemoryLimit(-1)
		}
	} else {
		for _, f := range cgroupLimitFiles {
			raw, err := read(f)
			if err != nil {
				continue
			}
			n, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 64)
			if err != nil || n <= 0 || n >= unlimited {
				continue
			}
			h.Limit, h.LimitSource = int64(float64(n)*heapLimitFraction), f
			break
		}
	}
	if !locked {
		return h
	}
	if env := getenv("GOGC"); env != "" {
		h.GCPercentSource = "GOGC"
		if n, err := strconv.Atoi(env); err == nil {
			h.GCPercent = n
		} else {
			h.GCPercent = -1 // "off" or unparseable: report, leave alone
		}
		return h
	}
	h.GCPercent, h.GCPercentSource = lockedGCPercent, "locked"
	return h
}

// parseGoMemLimit reads the runtime's own syntax: an integer with an optional
// binary suffix, B, KiB, MiB, GiB or TiB.
func parseGoMemLimit(s string) (int64, bool) {
	// Longest suffix first: "MiB" ends in "B" too.
	units := []struct {
		suffix string
		mult   int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40}, {"B", 1}}
	for _, u := range units {
		if len(s) > len(u.suffix) && s[len(s)-len(u.suffix):] == u.suffix {
			n, err := strconv.ParseInt(s[:len(s)-len(u.suffix)], 10, 64)
			if err != nil {
				return 0, false
			}
			return n * u.mult, true
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}
