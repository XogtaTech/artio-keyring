package shardidx

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"
)

// Reader answers subject lookups from a mapped index.
//
// What is resident: the sparse hashes, and whatever pages the kernel has
// decided to keep. Not the entries, and not the wrapped keys.
type Reader struct {
	f         *os.File
	data      []byte
	version   byte
	writable  bool
	copied    bool // data is a heap copy, not a mapping
	closeOnce sync.Once
	closeErr  error

	// keyed is the version 2 keyed section; nil for a version 1 file.
	keyed *keyedView
	// wmu serialises in-place writes. Reads take nothing.
	wmu sync.Mutex

	count     int
	blobOff   uint64
	vaultID   [16]byte
	watermark int64

	// sparse holds every SparseStride-th hash, in RAM. Searching it costs no
	// page fault and narrows the mapped search to one stride.
	sparse []sparseKey
}

type sparseKey struct {
	hash  [HashLen]byte
	index int
}

// Open maps an index file read-only. Version 1 and version 2 files both open.
func Open(path string) (*Reader, error) { return open(path, false) }

// OpenRW maps an index file for reading and opens it read-write so that Erase
// and Rewrap can update records in place. The mapping itself stays read-only.
func OpenRW(path string) (*Reader, error) { return open(path, true) }

func open(path string, rw bool) (*Reader, error) {
	flag := os.O_RDONLY
	if rw {
		flag = os.O_RDWR
	}
	var f *os.File
	for try := 0; ; try++ {
		var err error
		f, err = os.OpenFile(path, flag, 0) // #nosec G304 -- the path is artio-keyringd's -index flag (UseMappedIndex), the file it built with BuildIndex
		if err != nil {
			return nil, fmt.Errorf("shardidx: open: %w", err)
		}
		if share(f) {
			break
		}
		// It lost its name to a new one just now, and is being overwritten.
		f.Close()
		if try == 100 {
			return nil, fmt.Errorf("shardidx: %s is being overwritten", path)
		}
		time.Sleep(20 * time.Millisecond)
	}
	data, err := mapFile(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	if len(data) < HeaderLen || !bytes.Equal(data[:7], magicPrefix[:]) ||
		(data[7] != 1 && data[7] != FormatVersion) {
		unmapFile(data)
		f.Close()
		return nil, fmt.Errorf("shardidx: %s is not an index of this format", path)
	}
	r := &Reader{f: f, data: data, version: data[7], writable: rw, copied: mapCopies}
	count := binary.LittleEndian.Uint64(data[8:16])
	r.blobOff = binary.LittleEndian.Uint64(data[16:24])
	copy(r.vaultID[:], data[24:40])
	r.watermark = int64(binary.LittleEndian.Uint64(data[40:48])) // #nosec G115 -- the writer stored an int64 as its two's-complement bits; this reverses it

	if !entriesFit(count, r.blobOff, uint64(len(data))) {
		unmapFile(data)
		f.Close()
		return nil, fmt.Errorf("shardidx: %s is truncated", path)
	}
	r.count = int(count) // #nosec G115 -- entriesFit bounds count by len(data)/EntryLen
	if r.version >= 2 {
		if err := r.openKeyed(); err != nil {
			unmapFile(data)
			f.Close()
			return nil, fmt.Errorf("%w: %s", err, path)
		}
	}
	r.buildSparse()
	return r, nil
}

// entriesFit reports whether a header's entry count and blob offset describe
// a file of size bytes: the entries end at or before the blobs, and the blobs
// start inside the file. The count comes from the file, so it is checked by
// division and never multiplied first: a crafted count must not wrap the sum
// past the check.
func entriesFit(count, blobOff, size uint64) bool {
	if size < HeaderLen || count > (size-HeaderLen)/EntryLen {
		return false
	}
	need := HeaderLen + count*EntryLen // cannot overflow: at most size
	return blobOff >= need && blobOff <= size
}

// buildSparse copies every stride-th hash into RAM. At 50M subjects this is
// about 1.2 MB, which is the whole resident cost of the structure.
func (r *Reader) buildSparse() {
	if r.count == 0 {
		return
	}
	n := (r.count + SparseStride - 1) / SparseStride
	r.sparse = make([]sparseKey, 0, n+1)
	for i := 0; i < r.count; i += SparseStride {
		var k sparseKey
		copy(k.hash[:], r.entryAt(i))
		k.index = i
		r.sparse = append(r.sparse, k)
	}
}

func (r *Reader) entryAt(i int) []byte {
	off := HeaderLen + i*EntryLen
	return r.data[off : off+EntryLen]
}

// Count is how many subjects the index holds.
func (r *Reader) Count() int { return r.count }

// VaultID is the database this index was built from.
func (r *Reader) VaultID() [16]byte { return r.vaultID }

// Watermark is where this file stops. Everything created after it belongs to
// the delta the caller consults alongside it.
func (r *Reader) Watermark() int64 { return r.watermark }

// Lookup answers a subject, or reports that this index does not hold it.
//
// Not-found here is not the same claim as "no such subject": the index covers
// everything up to the build, and anything minted since lives in the delta the
// caller consults alongside it.
func (r *Reader) Lookup(subject string) (Entry, bool) {
	defer runtime.KeepAlive(r)
	if e, ok := r.lookupIdentifier(subject); ok {
		return e, true
	}
	// A key-bearing subject is its own canonical.
	if _, st := r.LookupKeyed(subject); st == KeyedLive {
		return Entry{Subject: subject, Canonical: subject}, true
	}
	return Entry{}, false
}

func (r *Reader) lookupIdentifier(subject string) (Entry, bool) {
	if r.count == 0 {
		return Entry{}, false
	}
	want := hashOf(subject)

	// The sparse search, in RAM: find the last stride whose first hash is not
	// greater than the target.
	lo := 0
	if len(r.sparse) > 0 {
		j := sort.Search(len(r.sparse), func(i int) bool {
			return lessHash(want, r.sparse[i].hash)
		})
		if j == 0 {
			// Before the first key in the file.
			if !bytes.Equal(r.entryAt(0)[:HashLen], want[:]) {
				return Entry{}, false
			}
		} else {
			lo = r.sparse[j-1].index
		}
	}
	hi := lo + SparseStride
	if hi > r.count {
		hi = r.count
	}

	// The mapped search, over one stride.
	k := sort.Search(hi-lo, func(i int) bool {
		var h [HashLen]byte
		copy(h[:], r.entryAt(lo+i))
		return !lessHash(h, want)
	})
	idx := lo + k
	if idx >= r.count {
		return Entry{}, false
	}
	e := r.entryAt(idx)
	if !bytes.Equal(e[:HashLen], want[:]) {
		return Entry{}, false
	}

	got, ok := r.blobAt(binary.LittleEndian.Uint64(e[HashLen:]))
	if !ok {
		return Entry{}, false
	}
	// A truncated hash could in principle collide. The blob carries the full
	// subject id, so a collision is detected rather than answered wrongly.
	if got.Subject != subject {
		return Entry{}, false
	}
	return got, true
}

func (r *Reader) blobAt(off uint64) (Entry, bool) {
	if off >= uint64(len(r.data)) {
		return Entry{}, false
	}
	b := r.data[off:]
	field := func() ([]byte, bool) {
		n, used := binary.Uvarint(b)
		if used <= 0 || uint64(used)+n > uint64(len(b)) {
			return nil, false
		}
		v := b[used : uint64(used)+n]
		b = b[uint64(used)+n:]
		return v, true
	}
	subject, ok := field()
	if !ok {
		return Entry{}, false
	}
	canonical, ok := field()
	if !ok {
		return Entry{}, false
	}
	// Copied out of the mapping rather than returned as views into it: a caller
	// holding one would keep a page resident, and would see whatever the file
	// said if the index were rebuilt underneath it.
	return Entry{Subject: string(subject), Canonical: string(canonical)}, true
}

// Close unmaps and closes.
//
// Safe to call twice, and from a finalizer: a caller that swaps readers cannot
// know when the last in-flight lookup on the old one finishes, so it lets the
// collector decide and the unmap happens once nothing can reach the reader.
func (r *Reader) Close() error {
	r.closeOnce.Do(func() {
		if err := unmapFile(r.data); err != nil {
			r.f.Close()
			r.closeErr = err
			return
		}
		r.data = nil
		r.closeErr = r.f.Close()
	})
	return r.closeErr
}

// Version is the file's format version.
func (r *Reader) Version() int { return int(r.version) }
