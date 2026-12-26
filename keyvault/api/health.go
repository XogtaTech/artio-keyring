package api

import (
	"net/http"
	"sort"
	"time"
)

// Liveness and readiness, which answer different questions and must not be
// wired to the same check.
//
// Liveness asks whether this process should be restarted. Readiness asks
// whether it should be sent work. Conflating them is how a vault that cannot
// serve gets killed and restarted into the same state, and how one that is
// merely warming up gets taken out of rotation permanently.

// live reports that the process is running and its HTTP server is answering.
//
// Deliberately shallow. A liveness probe that checked the database would
// restart the vault every time Postgres hiccupped, which fixes nothing and
// loses the in-memory index — the one thing a restart is expensive for.
func (s *server) live(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "alive"})
}

type readiness struct {
	Ready       bool   `json:"ready"`
	Index       bool   `json:"index_loaded"`
	Database    bool   `json:"database_reachable"`
	Replication string `json:"replication"`
	KEKVersion  int    `json:"current_kek_version"`
	Unopenable  []int  `json:"unopenable_versions,omitempty"`
	// Retirable names prior KEK versions this vault holds that nothing live
	// is sealed under. They are not a fault — the vault serves fine with them
	// — but each one is time an erasure can be undone by restoring a database
	// from before the rotation that made it retirable, so they are reported
	// rather than left to accumulate silently. See ADR 0002.
	//
	// They are of the operational KEK. The restricted one, under which copies are retained
	// past an erasure, has versions of its own; a number is named here only when nothing of
	// either kind is under it, as whoever reads it may hold both KEKs by that number.
	Retirable           []int    `json:"retirable_kek_versions,omitempty"`
	RetirableRestricted []int    `json:"retirable_restricted_kek_versions,omitempty"`
	Warnings            []string `json:"warnings,omitempty"`
	// IndexOutside is how many of a hundred people are not in the index file, and IndexBuilt when that
	// was built. The numbers of people are in the metrics, as anyone may read this.
	IndexOutside int      `json:"index_outside_percent"`
	IndexBuilt   string   `json:"index_built_at,omitempty"`
	Reasons      []string `json:"not_ready_because,omitempty"`
}

// ready reports whether this vault should be sent work.
//
// Four things, and the last is the one worth having. A vault can be running,
// connected and replicated, and still be unable to open rows it holds: if the
// estate has keys under a KEK version this process was not given, every request
// touching them fails. That is a configuration mistake — a missing entry in
// ARTIO_KEYRING_KEK_PRIOR — and it is invisible until a request happens to name one
// of those subjects. Checking it here turns a scattered, intermittent failure
// into one that keeps the vault out of rotation until somebody supplies the key.
func (s *server) ready(w http.ResponseWriter, r *http.Request) {
	out := readiness{
		Index:      s.store.IndexLoaded(),
		KEKVersion: s.store.CurrentKEKVersion(),
	}
	if !out.Index {
		out.Reasons = append(out.Reasons, "the resolve index has not loaded")
	}

	people := s.store.IndexPeople()
	out.IndexOutside = people.OutsidePercent()
	if !people.Built.IsZero() {
		out.IndexBuilt = people.Built.Format(time.RFC3339)
	}
	if w := people.Warning(); w != "" && out.Index {
		out.Warnings = append(out.Warnings, w)
	}

	// Two cheap reads, because a probe runs every few seconds on every box:
	// the database is asked SELECT 1, and the KEK coverage is the snapshot a
	// background loop refreshes, never a scan of the subject table.
	err := s.store.Ping(r.Context())
	out.Database = err == nil
	if err != nil {
		out.Reasons = append(out.Reasons, "the database is not answering")
	} else if coverage, cerr := s.store.CachedCoverage(r.Context()); cerr != nil {
		out.Reasons = append(out.Reasons, "the KEK coverage could not be read")
	} else {
		// Anyone may read this answer, so it says that something needs a KEK, and not what.
		for _, v := range s.store.RetirableFrom(coverage) {
			switch {
			case s.store.HoldsRestrictedKEK() && coverage.Retained == nil:
				out.Warnings = append(out.Warnings, "whether anything still needs a KEK of version "+itoa(v)+" is not known yet, so it is not named as retirable")
			case coverage.Retained[v]:
				out.Warnings = append(out.Warnings, "a KEK of version "+itoa(v)+" is still needed, so it is not named as retirable: see `artio-keyring rotation`")
			default:
				out.Retirable = append(out.Retirable, v)
			}
		}
		for _, v := range coverage.Unknown {
			out.Warnings = append(out.Warnings, "whether anything still needs a KEK of version "+itoa(v)+" is not known yet, so it is not named as retirable")
		}
		if coverage.LacksUnknown || len(s.store.KEKsUnchecked()) > 0 {
			out.Warnings = append(out.Warnings, "not every KEK is checked against the rows yet, or whether one is missing: see the log")
		}
		if len(s.store.KEKsWrong()) > 0 {
			out.Warnings = append(out.Warnings, "a KEK does not open the rows under it: see the log")
		}
		out.RetirableRestricted = s.store.RetirableRestrictedFrom(coverage)
		// The vault serves all it can, so this does not make it unready.
		if len(s.store.UnopenableRestrictedFrom(coverage)) > 0 {
			out.Warnings = append(out.Warnings, "a KEK is missing: see the log")
		}
		held := map[int]bool{}
		for _, version := range s.store.UnwrappableVersions() {
			held[version] = true
		}
		for version := range coverage.Versions {
			if !held[version] {
				out.Unopenable = append(out.Unopenable, version)
			}
		}
		sort.Ints(out.Unopenable)
		if len(out.Unopenable) > 0 {
			out.Reasons = append(out.Reasons,
				"keys exist under a KEK version this vault was not given")
		}
	}

	if status, err := s.store.ReplicationStatus(r.Context()); err == nil {
		out.Replication = status.SynchronousCommit
		if len(status.SyncStandbys) == 0 && !status.InRecovery {
			// Not a reason to refuse traffic: keys that already exist still
			// resolve; only minting and the other gated writes are paused. Reported so an operator
			// sees it without the vault taking itself out of service for
			// something half its work is unaffected by.
			out.Replication = status.SynchronousCommit + " (no synchronous standby)"
		}
	}

	out.Ready = len(out.Reasons) == 0
	code := http.StatusOK
	if !out.Ready {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, out)
}
