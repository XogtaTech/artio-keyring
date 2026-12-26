package pgstore

import (
	"bytes"
	"context"
	"math"
	"testing"
)

// What a process may take is the least of all there is.
func TestHowMuchRoomThereIs(t *testing.T) {
	const gb = 1 << 30
	host := map[string]string{"/proc/meminfo": "MemTotal:        8388608 kB\nMemFree: 1 kB\nMemAvailable:    6291456 kB\nSwapFree: 99999999 kB\n", "/proc/self/status": "VmLck:\t 1048576 kB\nCapEff:\t0000000000004000\n",
		"/proc/self/limits": "Max locked memory         8388608              8388608              bytes     \n"}
	with := func(more map[string]string) func(string) string {
		return func(name string) string {
			if v, ok := more[name]; ok {
				return v
			}
			return host[name]
		}
	}
	v2 := "0::/system.slice/keyring.service\n"
	for name, c := range map[string]struct {
		files       map[string]string
		goLimit     int64
		total, free uint64
	}{
		"the host, and no swap":     {nil, math.MaxInt64, 8 * gb, 6 * gb},
		"a limit on the unit":       {map[string]string{"/proc/self/cgroup": v2, "/sys/fs/cgroup/system.slice/keyring.service/memory.max": "2147483648\n", "/sys/fs/cgroup/system.slice/keyring.service/memory.current": "1610612736\n", "/sys/fs/cgroup/system.slice/keyring.service/memory.stat": "anon 1\ninactive_file 268435456\nactive_file 268435456\nunevictable 5\n"}, math.MaxInt64, 2 * gb, gb},
		"one on what it is part of": {map[string]string{"/proc/self/cgroup": v2, "/sys/fs/cgroup/system.slice/keyring.service/memory.max": "max\n", "/sys/fs/cgroup/system.slice/memory.max": "3221225472\n", "/sys/fs/cgroup/system.slice/memory.current": "1073741824\n"}, math.MaxInt64, 3 * gb, 2 * gb},
		"a container":               {map[string]string{"/proc/self/cgroup": "0::/\n", "/sys/fs/cgroup/memory.max": "1073741824\n", "/sys/fs/cgroup/memory.current": "1073741824\n"}, math.MaxInt64, gb, 0},
		"a soft limit":              {map[string]string{"/proc/self/cgroup": "0::/\n", "/sys/fs/cgroup/memory.max": "max\n", "/sys/fs/cgroup/memory.high": "1073741824\n", "/sys/fs/cgroup/memory.current": "0\n"}, math.MaxInt64, gb, gb},
		"the older kind":            {map[string]string{"/proc/self/cgroup": "5:cpu:/x\n4:memory:/docker/7\n", "/sys/fs/cgroup/memory/memory.limit_in_bytes": "1073741824\n", "/sys/fs/cgroup/memory/memory.usage_in_bytes": "536870912\n"}, math.MaxInt64, gb, gb / 2},
		"what may be locked":        {map[string]string{"/proc/self/status": "VmLck:\t 1048576 kB\nCapEff:\t0000000000000000\n", "/proc/self/limits": "Max locked memory         4294967296           unlimited            bytes     \n"}, math.MaxInt64, 4 * gb, 3 * gb},
		"anything may be locked":    {map[string]string{"/proc/self/status": "VmLck:\t 1048576 kB\nCapEff:\t0000000000000000\n", "/proc/self/limits": "Max locked memory         unlimited            unlimited            bytes     \n"}, math.MaxInt64, 8 * gb, 6 * gb},
		"Go's own":                  {nil, 2 * gb, 2 * gb, 2*gb - 100},
		"no Linux":                  {map[string]string{"/proc/meminfo": ""}, 2 * gb, 0, 0},
	} {
		if m := memoryFrom(with(c.files), 100, c.goLimit); m.total != c.total || m.free != c.free || m.heap != 100 {
			t.Errorf("%s: %+v, want %d and %d", name, m, c.total, c.free)
		}
	}
	for name, c := range map[string]struct {
		m    memory
		full bool
	}{
		"nobody says":                  {memory{0, 0, 9 * gb}, false},
		"plenty":                       {memory{8 * gb, 6 * gb, gb}, false},
		"a quarter is the index's":     {memory{8 * gb, 6 * gb, 2*gb + 1}, true},
		"others took theirs":           {memory{8 * gb, 2*gb - 1, gb}, true},
		"a small vault on a full host": {memory{8 * gb, 0, 100 << 20}, false},
	} {
		r := room{memory: func() memory { return c.m }}
		if r.has(5, true) == c.full {
			t.Errorf("%s: full is not %v", name, c.full)
		}
	}
}

// A vault with no room for most of its people serves all of them, with the keys that they have, and
// says so. Nobody gets a second key.
func TestPeopleForWhomThereIsNoRoom(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	subs := subjectsN(9000)
	want, err := s.Keys(ctx, "orders", subs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Shred(ctx, subs[8999], "DSR"); err != nil {
		t.Fatal(err)
	}
	keys := func() (n, sum int) {
		if err := pool.QueryRow(ctx, `SELECT count(*), sum(hashtext(key_id || encode(dek_ct, 'hex'))) FROM subject WHERE dek_ct IS NOT NULL`).Scan(&n, &sum); err != nil {
			t.Fatal(err)
		}
		return n, sum
	}
	n0, sum0 := keys()
	for name, limit := range map[string]func(*Store){
		"no memory from the beginning": func(r *Store) { r.index.room.memory = func() memory { return memory{8 << 30, 0, 1 << 30} } },
		"it runs out on the way": func(r *Store) {
			looks := 0
			r.index.room.memory = func() memory {
				if looks++; looks < 2 {
					return memory{8 << 30, 6 << 30, 1 << 30}
				}
				return memory{8 << 30, 0, 1 << 30}
			}
		},
		"it runs out for a moment": func(r *Store) {
			looks := 0
			r.index.room.memory = func() memory {
				if looks++; looks == 2 {
					r.index.room.looked.Store(0) // as if a second went by
					return memory{8 << 30, 0, 1 << 30}
				}
				return memory{8 << 30, 6 << 30, 1 << 30}
			}
		},
		"a number": func(r *Store) { r.LimitIndexMemory(100) },
	} {
		r := secondStore(t, s)
		limit(r)
		if err := r.LoadIndex(ctx); err != nil {
			t.Fatal(err)
		}
		if keys, _ := r.IndexHeld(); keys != r.IndexPeople().Memory {
			t.Errorf("%s: %d keys are held, and %d people are said to be", name, keys, r.IndexPeople().Memory)
		}
		p := r.IndexPeople()
		if p.Memory+p.Database != 8999 || p.Database < 4000 || p.Warning() == "" || p.OutsidePercent() != 100 {
			t.Errorf("%s: %+v, %q", name, p, p.Warning())
		}
		for _, from := range []int{0, 8000} {
			got, err := r.Keys(ctx, "orders", subs[from:from+900])
			if err != nil {
				t.Fatal(err)
			}
			for id, k := range got {
				if !bytes.Equal(k.DEK, want[from+id].DEK) {
					t.Fatalf("%s: person %d got another key", name, from+id)
				}
			}
		}
		if _, err := r.Keys(ctx, "orders", subs[8999:]); err == nil {
			t.Errorf("%s: an erased person got a key", name)
		}
		if n, sum := keys(); n != n0 || sum != sum0 {
			t.Fatalf("%s: the table has %d keys, and had %d, or others", name, n, n0)
		}
		// A new one is served too, and told apart from the others by the database alone.
		before := r.IndexPeople()
		if _, err := r.Keys(ctx, "orders", []string{"new:" + name}); err != nil {
			t.Fatal(err)
		}
		if p := r.IndexPeople(); p.Memory+p.Database != before.Memory+before.Database+1 {
			t.Errorf("%s: a new person makes %+v of %+v", name, p, before)
		}
		do(t, pool, `DELETE FROM dataset_sighting WHERE subject_id LIKE 'new:%'`)
		do(t, pool, `DELETE FROM subject WHERE subject_id LIKE 'new:%'`)
	}
}
