package pgstore

import (
	"math"
	"os"
	"path"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// People who are not in the index file cost memory, some 320 bytes each, and all of it is locked: it
// cannot go to swap, and a daemon that takes too much is killed, at each start again. So only as
// many are held as there is room for. The others are asked of the database, which is slower and as
// right: not to be in the index means "ask", and never "new" (Index.Lookup).
//
// The room is looked at again and again while it fills, and not worked out beforehand: other
// daemons on the host fill theirs at the same moment, and what a person costs depends on their
// name and datasets. A wrong guess leaves people out.
type room struct {
	max    atomic.Int64 // people, when the operator says so; 0 is as many as there is memory for
	full   atomic.Bool
	looked atomic.Int64 // when, in Unix nanoseconds

	memory func() memory // tests give their own
}

// memory is what a process may take in bytes, and what it has. total is zero where nobody says.
type memory struct {
	total, free uint64 // of the host, or of the narrowest limit on this process
	heap        uint64 // of this process
}

const (
	lookEvery = time.Second
	// roomForAny is what the process may have though little is free, and no more than a quarter of the
	// memory: enough for a small vault on a host that is short of it for other reasons. So much, or
	// an eighth, has to be free all the same. The index file is locked too, and is counted as used.
	roomForAny = 128 << 20
)

// has is whether another entry may be kept, when there are so many. now is for a load, which adds
// more in a second than there may be room for.
func (r *room) has(people int, now bool) bool {
	if m := r.max.Load(); m > 0 && int64(people) >= m {
		return false
	}
	t := time.Now().UnixNano()
	if last := r.looked.Load(); now || t-last > int64(lookEvery) {
		if r.looked.CompareAndSwap(last, t) {
			r.full.Store(r.isFull())
		}
	}
	return !r.full.Load()
}

// isFull is that the index has a quarter of the memory, or that no more than a quarter is free. The
// rest is for Postgres, which takes much of its own only when it is used, and for whoever else
// is on the host.
func (r *room) isFull() bool {
	m := r.read()
	switch {
	case m.total == 0:
		return false
	case m.free < min(roomForAny, m.total/8):
		return true // the next bit can be the one too much, and what is held is not what took the rest
	case m.heap < min(roomForAny, m.total/4):
		return false
	}
	return m.heap > m.total/4 || m.free < m.total/4
}

func (r *room) read() memory {
	if r.memory != nil {
		return r.memory()
	}
	return readMemory()
}

// hint is for how many people place is made before the first is read. An empty place is locked
// memory too.
func (r *room) hint() int {
	most := 1 << 18
	if m := r.read(); m.total > 0 {
		most = min(most, int(m.total/4/1024)) // #nosec G115 -- a share of a machine's memory
	}
	if m := r.max.Load(); m > 0 {
		most = min(most, int(m))
	}
	return most
}

func readMemory() memory {
	return memoryFrom(func(name string) string {
		raw, _ := os.ReadFile(name) // #nosec G304 -- names in /proc and /sys, made below
		return string(raw)
	}, heapNow(), debug.SetMemoryLimit(-1))
}

func heapNow() uint64 {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64() - s[1].Value.Uint64()
}

// memoryFrom takes the least of all there is: of the host, of each control group that this process
// is in, of what it may lock, and of Go's own limit. Swap is no room, as locked memory does not
// go there.
func memoryFrom(read func(string) string, heap uint64, goLimit int64) memory {
	m := memory{heap: heap}
	host := fields(read("/proc/meminfo"))
	if host["MemTotal:"] == 0 {
		return m // not Linux: a development machine
	}
	m.total, m.free = host["MemTotal:"]*1024, host["MemAvailable:"]*1024
	narrow := func(limit, used uint64) {
		m.total = min(m.total, limit)
		m.free = min(m.free, limit-min(limit, used))
	}
	for _, line := range strings.Split(read("/proc/self/cgroup"), "\n") {
		part := strings.SplitN(line, ":", 3)
		if len(part) != 3 {
			continue
		}
		root, limits, usage := "/sys/fs/cgroup", []string{"memory.max", "memory.high"}, "memory.current"
		if part[0] != "0" { // the older kind
			if !strings.Contains(","+part[1]+",", ",memory,") {
				continue
			}
			root, limits, usage = "/sys/fs/cgroup/memory", []string{"memory.limit_in_bytes"}, "memory.usage_in_bytes"
		}
		for dir := path.Clean("/" + part[2]); ; dir = path.Dir(dir) {
			at := path.Join(root, dir)
			used, _ := strconv.ParseUint(strings.TrimSpace(read(path.Join(at, usage))), 10, 64)
			stat := fields(read(path.Join(at, "memory.stat")))
			used -= min(used, stat["inactive_file"]+stat["active_file"]) // which the kernel gives back
			for _, l := range limits {
				if limit, err := strconv.ParseUint(strings.TrimSpace(read(path.Join(at, l))), 10, 64); err == nil {
					narrow(limit, used)
				}
			}
			if dir == "/" {
				break
			}
		}
	}
	// What may be locked, unless this process may lock anything (CAP_IPC_LOCK).
	status := read("/proc/self/status")
	if caps, _ := strconv.ParseUint(word(status, "CapEff:", 0), 16, 64); caps&(1<<14) == 0 {
		if limit, err := strconv.ParseUint(word(read("/proc/self/limits"), "Max locked memory", 0), 10, 64); err == nil {
			if locked := fields(status)["VmLck:"] * 1024; locked > 0 {
				narrow(limit, locked)
			}
		}
	}
	if goLimit > 0 && goLimit < math.MaxInt64 {
		narrow(uint64(goLimit), heap)
	}
	return m
}

// fields is a file of "name number" lines.
func fields(text string) map[string]uint64 {
	out := map[string]uint64{}
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			if n, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				out[f[0]] = n
			}
		}
	}
	return out
}

// word is the n-th word after a name at the beginning of a line.
func word(text, name string, n int) string {
	for _, line := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(line, name); ok {
			if f := strings.Fields(rest); len(f) > n {
				return f[n]
			}
		}
	}
	return ""
}
