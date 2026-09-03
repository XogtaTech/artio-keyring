// Package health serves liveness and readiness.
//
// The two answer different questions and must not be one endpoint. Liveness
// asks "should this process be restarted", and the only honest answer a
// process can give is "I am running", so it is cheap and never consults a
// dependency: a service whose database is down is not helped by being
// restarted, and a liveness probe that fails when the database does turns
// one outage into a restart storm. Readiness asks "should traffic be sent
// here", and that does depend on the things the service needs to serve,
// so it checks each and says which one is the problem.
package health

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Check reports whether one component is usable. It must respect ctx.
type Check func(ctx context.Context) error

// Checker holds named component checks.
type Checker struct {
	// Timeout bounds one readiness evaluation; default 5s.
	Timeout time.Duration

	mu     sync.RWMutex
	checks map[string]Check
	names  []string
}

// New returns an empty checker.
func New() *Checker {
	return &Checker{checks: map[string]Check{}}
}

// Add registers a component. Adding a name twice replaces the check.
func (c *Checker) Add(name string, check Check) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.checks[name]; !ok {
		c.names = append(c.names, name)
		sort.Strings(c.names)
	}
	c.checks[name] = check
}

// Component is one check's outcome.
type Component struct {
	OK        bool    `json:"ok"`
	Error     string  `json:"error,omitempty"`
	LatencyMS float64 `json:"latency_ms"`
}

// Report is a readiness evaluation.
type Report struct {
	Ready      bool                 `json:"ready"`
	Components map[string]Component `json:"components"`
	// NotReadyBecause names the failing components, so the reason is on
	// the first line of the body rather than buried in a map.
	NotReadyBecause []string `json:"not_ready_because,omitempty"`
}

// Run evaluates every check concurrently.
func (c *Checker) Run(ctx context.Context) Report {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	c.mu.RLock()
	names := append([]string(nil), c.names...)
	checks := make(map[string]Check, len(names))
	for _, n := range names {
		checks[n] = c.checks[n]
	}
	c.mu.RUnlock()

	rep := Report{Ready: true, Components: make(map[string]Component, len(names))}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func(n string, chk Check) {
			defer wg.Done()
			start := time.Now()
			err := chk(ctx)
			comp := Component{OK: err == nil, LatencyMS: float64(time.Since(start).Microseconds()) / 1000}
			if err != nil {
				comp.Error = err.Error()
			}
			mu.Lock()
			rep.Components[n] = comp
			mu.Unlock()
		}(n, checks[n])
	}
	wg.Wait()
	for _, n := range names {
		if !rep.Components[n].OK {
			rep.Ready = false
			rep.NotReadyBecause = append(rep.NotReadyBecause, n)
		}
	}
	return rep
}

// Live always answers 200. It checks nothing, on purpose.
func Live() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(`{"status":"alive"}` + "\n"))
	})
}

// Ready answers 200 with the report when every component is usable, and 503
// with the same report when one is not.
func (c *Checker) Ready() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep := c.Run(r.Context())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !rep.Ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
	})
}
