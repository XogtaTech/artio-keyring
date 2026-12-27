package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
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
		"a quarter of little":          {memory{gb / 4, gb / 8, 65 << 20}, true},
		"little, and all of it used":   {memory{gb / 4, 0, 60 << 20}, false},
	} {
		r := room{memory: func() memory { return c.m }}
		if r.has(5, true) == c.full {
			t.Errorf("%s: full is not %v", name, c.full)
		}
	}
}

// Place for people who may never come is not made out of more than the index may have.
func TestPlaceIsMadeForNoMoreThanFit(t *testing.T) {
	for name, c := range map[string]struct {
		total uint64
		max   int64
		want  int
	}{"plenty": {64 << 30, 0, 1 << 18}, "little": {256 << 20, 0, 1 << 16}, "a number": {64 << 30, 100, 100}, "nobody says": {0, 0, 1 << 18}} {
		r := room{memory: func() memory { return memory{total: c.total} }}
		r.max.Store(c.max)
		if n := r.hint(); n != c.want {
			t.Errorf("%s: %d", name, n)
		}
	}
}

// Whoever was asked of the database for want of room is not counted there any more once they are held,
// so the warning ends when there is nothing to warn of.
func TestTheCountOfTheOthersGoesDown(t *testing.T) {
	t.Run("without a file", func(t *testing.T) { countOfTheOthers(t, 0) })
	t.Run("with one", func(t *testing.T) { countOfTheOthers(t, 1000) })
}

func countOfTheOthers(t *testing.T, file int) {
	s, _ := testStore(t)
	ctx := context.Background()
	subs := subjectsN(1000)
	ask := func(r *Store, ids []string) {
		t.Helper()
		for len(ids) > 0 {
			n := min(100, len(ids))
			if _, err := r.Keys(ctx, "orders", ids[:n]); err != nil {
				t.Fatal(err)
			}
			ids = ids[n:]
		}
	}
	ask(s, subs)
	path := filepath.Join(t.TempDir(), "resolve.idx")
	var more []string
	if file > 0 {
		if _, err := s.BuildIndex(ctx, path); err != nil {
			t.Fatal(err)
		}
		for i := range 500 {
			more = append(more, fmt.Sprintf("later:%d", i))
		}
		ask(s, more)
	} else {
		more = subs
	}
	full := true
	r := secondStore(t, s)
	r.UseMappedIndex(path)
	r.index.room.memory = func() memory {
		if full {
			return memory{8 << 30, 0, 1 << 30}
		}
		return memory{8 << 30, 6 << 30, 1 << 30}
	}
	if err := r.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	is := func(what string, memory, database int) {
		t.Helper()
		p := r.IndexPeople()
		if p.File != file || p.Memory != memory || p.Database != database || (p.Warning() != "") != (database > 0) || int(r.index.held.Load()) != memory {
			t.Errorf("%d in the file, %s: %+v, held %d, %q; want %d and %d", file, what, p, r.index.held.Load(), p.Warning(), memory, database)
		}
	}
	all := len(more)
	is("no room", 0, all)
	ask(r, more[:200])
	is("they were asked for, and there is no room yet", 0, all)
	full = false
	r.index.room.looked.Store(0)
	ask(r, more[:200])
	ask(r, more[:200])
	is("there is room", 200, all-200)
	if file > 0 {
		ask(r, subs[:200])
		is("others were asked for, who are in the file", 200, all-200)
		r.index.DropKey(subs[3])
		ask(r, subs[3:4])
		is("one of the file's, whose record is doubted", 201, all-200)
		r.index.Forget(subs[3:4])
		is("and is forgotten", 200, all-200)
	}
	r.index.DropKey(more[5])
	is("a key was dropped", 200, all-200)
	ask(r, more[5:6])
	is("and read again", 200, all-200)
	r.index.Forget(more[6:8])
	is("two were forgotten", 198, all-198)
	if _, err := r.Shred(ctx, more[7], "DSR"); err != nil {
		t.Fatal(err)
	}
	is("one of them was erased", 198, all-199)
	if _, err := r.Shred(ctx, more[8], "DSR"); err != nil {
		t.Fatal(err)
	}
	is("and one who was held", 197, all-199)
	ask(r, append([]string{fmt.Sprintf("new:%d", file)}, more[6]))
	is("somebody new, and one again", 199, all-200)
	ask(r, more[9:])
	is("everybody", all-1, 0)
	// Whom another daemon minted was never counted here.
	ask(s, []string{"other:1"})
	ask(r, []string{"other:1"})
	is("one of another daemon's", all, 0)
}

// Millions can have been erased or linked since the file was built. A start that is short of memory
// remembers none of them whom the file cannot answer for, and refuses the erased all the same.
func TestTheErasedAndTheLinkedNeedNoMemory(t *testing.T) {
	s, pool := testStore(t)
	ctx := context.Background()
	subs := subjectsN(600)
	want, err := s.Keys(ctx, "orders", subs)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		if _, err := s.Shred(ctx, subs[i], "DSR"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Link(ctx, subs[100+i], subs[200+i], "mdm", "ref"); err != nil {
			t.Fatal(err)
		}
	}
	// All but the last ten were erased an hour ago.
	if _, err := pool.Exec(ctx, `UPDATE subject SET shredded_at = shredded_at - interval '1 hour' WHERE shredded_at IS NOT NULL AND subject_id <> ALL($1)`, subs[90:100]); err != nil {
		t.Fatal(err)
	}
	count := func(r *Store) (erased, stale int) {
		set := r.index.set.Load()
		for n := range set {
			erased += len(set[n].erased)
			stale += len(set[n].stale)
		}
		return erased, stale
	}
	for _, c := range []struct {
		name          string
		mode          os.FileMode
		full          bool
		erased, stale int
	}{
		// First the file that cannot be written: in it are all of them still.
		{"no room and a file that cannot be written", 0o400, true, 100, 200},
		{"no room", 0o600, true, 10, 0},
		{"room", 0o600, false, 100, 0},
		{"no room, once more", 0o600, true, 10, 0},
	} {
		if c.mode == 0o400 && os.Geteuid() == 0 {
			continue // root can write it
		}
		if err := os.Chmod(path, c.mode); err != nil {
			t.Fatal(err)
		}
		r := secondStore(t, s)
		r.UseMappedIndex(path)
		if c.full {
			r.index.room.memory = func() memory { return memory{8 << 30, 0, 1 << 30} }
		}
		if err := r.LoadIndex(ctx); err != nil {
			t.Fatal(err)
		}
		if erased, stale := count(r); erased != c.erased || stale != c.stale {
			t.Errorf("%s: %d erased and %d linked are held, want %d and %d", c.name, erased, stale, c.erased, c.stale)
		}
		// With room, the masters of the linked are held: the start before this one zeroed their records.
		if p := r.IndexPeople(); p.File != 600 || p.Memory != map[bool]int{false: 100}[c.full] || p.Database != 0 {
			t.Errorf("%s: %+v, and all were there when the file was built", c.name, p)
		}
		// The first look hears of all the links again. The file has nothing of them any more.
		if at, n, err := r.resync(ctx, r.index.SyncedTo()); err != nil || n != 0 {
			t.Errorf("%s: the first look says that %d erasures were missed (%v, %v)", c.name, n, at, err)
		}
		if erased, stale := count(r); erased != c.erased || stale != c.stale {
			t.Errorf("%s: after the first look %d erased and %d linked are held, want %d and %d", c.name, erased, stale, c.erased, c.stale)
		}
		for i, id := range subs[:400] {
			k, _, ok, _ := r.index.ResolveKey(id)
			if i < 200 && ok {
				t.Errorf("%s: %s is answered from memory with %s", c.name, id, k.keyID)
			}
			got, err := r.Keys(ctx, "orders", []string{id})
			var was *ErrShredded
			switch {
			case i < 100:
				if !errors.As(err, &was) {
					t.Errorf("%s: %s is erased and got %v, %v", c.name, id, got, err)
				}
				if back, err := r.Resolve(ctx, []string{id}, nil); !errors.As(err, &was) {
					t.Errorf("%s: %s is erased and resolves to %v, %v", c.name, id, back, err)
				}
			case err != nil:
				t.Errorf("%s: %s: %v", c.name, id, err)
			case i < 200 && !bytes.Equal(got[0].DEK, want[i+100].DEK), i >= 200 && !bytes.Equal(got[0].DEK, want[i].DEK):
				t.Errorf("%s: %s got another key", c.name, id)
			}
		}
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM subject`).Scan(&n); err != nil || n != 600 {
		t.Errorf("%d people, and there were 600 (%v)", n, err)
	}
}

// Whoever is linked or erased by another daemon after a start has read them, and before it is ready, is
// not answered with what it read.
func TestWhoChangesWhileAStartReads(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.Keys(ctx, "orders", subjectsN(4)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	later := []string{"later:1", "later:2", "later:3"}
	want, err := s.Keys(ctx, "orders", later)
	if err != nil {
		t.Fatal(err)
	}
	r := secondStore(t, s)
	r.UseMappedIndex(path)
	var once sync.Once
	r.index.room.memory = func() memory {
		// The first row is here, so the query has its snapshot.
		once.Do(func() {
			if _, err := s.Link(ctx, "later:1", "later:2", "mdm", "ref"); err != nil {
				t.Error(err)
			}
			if _, err := s.Shred(ctx, "later:3", "DSR"); err != nil {
				t.Error(err)
			}
		})
		return memory{8 << 30, 6 << 30, 1 << 30}
	}
	if err := r.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"later:1", "later:3"} {
		if k, _, ok, _ := r.index.ResolveKey(id); ok {
			t.Errorf("%s is answered from memory with %s", id, k.keyID)
		}
	}
	if p := r.IndexPeople(); p.Memory != 2 || int(r.index.held.Load()) != 2 {
		t.Errorf("%+v, held %d; two are left", p, r.index.held.Load())
	}
	if got, err := r.Keys(ctx, "orders", later[:1]); err != nil || !bytes.Equal(got[0].DEK, want[1].DEK) {
		t.Errorf("later:1 is not given the key of later:2 (%v)", err)
	}
	var was *ErrShredded
	if _, err := r.Keys(ctx, "orders", later[2:]); !errors.As(err, &was) {
		t.Errorf("later:3 is erased, and the answer is %v", err)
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
