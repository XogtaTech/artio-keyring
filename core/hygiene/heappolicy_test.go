package hygiene

import (
	"errors"
	"strings"
	"testing"
)

func files(m map[string]string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		if v, ok := m[name]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("no such file")
	}
}

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestHeapPolicyFromCgroupV2WhenLocked(t *testing.T) {
	h := heapPolicy(true, env(nil), files(map[string]string{"/sys/fs/cgroup/memory.max": "12884901888\n"}))
	if h.Limit != int64(float64(12884901888)*heapLimitFraction) || h.LimitSource != "/sys/fs/cgroup/memory.max" {
		t.Fatalf("limit: %+v", h)
	}
	if h.GCPercent != lockedGCPercent || h.GCPercentSource != "locked" {
		t.Fatalf("gc: %+v", h)
	}
}

func TestHeapPolicyLeavesGCAloneWhenNotLocked(t *testing.T) {
	h := heapPolicy(false, env(nil), files(map[string]string{"/sys/fs/cgroup/memory.max": "4294967296\n"}))
	if h.GCPercent != 0 || h.GCPercentSource != "" {
		t.Fatalf("gc should be untouched: %+v", h)
	}
	if h.Limit != 3221225472 {
		t.Fatalf("limit still applies: %+v", h)
	}
}

func TestHeapPolicyFallsThroughToV1AndTreatsSentinelAsNone(t *testing.T) {
	h := heapPolicy(true, env(nil), files(map[string]string{
		"/sys/fs/cgroup/memory.max":                   "max\n",
		"/sys/fs/cgroup/memory/memory.limit_in_bytes": "4294967296\n",
	}))
	if h.Limit != 3221225472 || h.LimitSource != "/sys/fs/cgroup/memory/memory.limit_in_bytes" {
		t.Fatalf("got %+v", h)
	}
	h = heapPolicy(true, env(nil), files(map[string]string{
		"/sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n",
	}))
	if h.Limit != 0 || h.LimitSource != "none" {
		t.Fatalf("got %+v", h)
	}
}

func TestHeapPolicyHonoursEnvironment(t *testing.T) {
	h := heapPolicy(true, env(map[string]string{"GOMEMLIMIT": "6GiB", "GOGC": "50"}),
		files(map[string]string{"/sys/fs/cgroup/memory.max": "12884901888\n"}))
	if h.Limit != 6<<30 || h.LimitSource != "GOMEMLIMIT" {
		t.Fatalf("limit: %+v", h)
	}
	if h.GCPercent != 50 || h.GCPercentSource != "GOGC" {
		t.Fatalf("gc: %+v", h)
	}
	if n, ok := parseGoMemLimit("1500MiB"); !ok || n != 1500<<20 {
		t.Fatalf("parse: %d %v", n, ok)
	}
	if _, ok := parseGoMemLimit("lots"); ok {
		t.Fatal("parsed nonsense")
	}
}

func TestReportLocked(t *testing.T) {
	if (Report{Applied: []string{"RLIMIT_CORE=0"}}).Locked() {
		t.Fatal("no mlockall, yet locked")
	}
	if !(Report{Applied: []string{"RLIMIT_CORE=0", "mlockall(MCL_CURRENT|MCL_FUTURE)"}}).Locked() {
		t.Fatal("mlockall applied, yet not locked")
	}
}

func TestHeapPolicyString(t *testing.T) {
	s := (HeapPolicy{LimitSource: "none"}).String()
	if !strings.Contains(s, "no memory limit") || !strings.Contains(s, "runtime default") {
		t.Fatalf("got %q", s)
	}
	s = (HeapPolicy{Limit: 3 << 30, LimitSource: "GOMEMLIMIT", GCPercent: 10, GCPercentSource: "locked"}).String()
	if s != "heap policy: memory limit 3072 MiB from GOMEMLIMIT; GOGC=10 from locked" {
		t.Fatalf("got %q", s)
	}
}
