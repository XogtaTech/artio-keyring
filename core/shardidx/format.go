// Package shardidx is the vault's resolve index as a sorted, memory-mapped
// file rather than a map in the heap.
//
// The structure is Custody's, adapted for a variable-length record. Custody's
// shards hold a fixed 20 bytes per row and can address them arithmetically;
// a subject id and the canonical id of its group are both variable. So the
// layout splits in two: a sorted array of fixed-width entries that can be
// binary searched, and a blob region the entries point into.
//
// # It holds identifiers, not keys
//
// The index answers two questions — does this subject exist, and whose key
// opens its data — and nothing else. The wrapped DEK is not here. Nobody looks
// a subject up by its key: a caller sends a subject id and the data, and the
// key is fetched by that id in the same batched query that reads the row.
// Keeping key material out means the file is not a secret. It needs no
// locking, no special handling on backup, and a copy of it discloses which
// identifiers a vault has seen and nothing more.
//
//	header      64 bytes
//	entries     count × EntryLen, sorted by subject hash
//	blob        length-prefixed fields, one run per entry
//
// # Why not a map
//
// The map version held every subject in the Go heap, which made the vault's
// memory O(estate) and — once the process locks its pages, which a process
// holding key material must — unpageable. A 10M-subject mint reached 4.57 GiB
// resident and was killed at 10 GB across several sources, where Custody's
// tokenize service serves its whole index in 41 MiB because the kernel owns
// residency.
//
// Three things follow from mmap, and the third is the one that is easy to miss:
// the kernel decides what stays resident, restart is instant rather than a
// multi-second load, and Go's collector never walks the structure. At 50M
// subjects the heap version would hand the GC several gigabytes to scan on
// every cycle.
//
// # The sparse index is what keeps lookups off the disk
//
// Binary searching 50M entries directly would fault a page per probe. Every
// SparseStride-th hash is copied into RAM instead — 1.2 MB at 50M subjects —
// and searched there, which narrows the mapped search to a span of a few
// kilobytes.
package shardidx

import "encoding/binary"

// HashLen is how much of the subject digest an entry carries. Truncating to 16
// bytes makes a collision a theoretical rather than practical event, and the
// blob holds the full subject id so a collision is detected rather than
// mis-answered.
const HashLen = 16

// EntryLen is one entry: the subject hash, then the offset of its blob run.
const EntryLen = HashLen + 8

// HeaderLen is the fixed header. The entries region starts here.
const HeaderLen = 64

// SparseStride is how often a hash is copied into the in-RAM sparse index.
// Custody uses 1024 for the same reason: it keeps the resident structure small
// enough to search without faulting while narrowing the mapped search to a few
// pages.
const SparseStride = 1024

// FormatVersion is bumped when the layout changes. The index is derived from
// Postgres and rebuildable, so a bump is a rebuild rather than a migration.
const FormatVersion = 1

var magic = [8]byte{'K', 'R', 'S', 'H', 'R', 'D', 0x00, FormatVersion}

// header is the fixed prefix.
type header struct {
	Count      uint64 // entries
	BlobOffset uint64 // where the blob region begins
	VaultID    [16]byte

	// Watermark is the instant the build read the database, in Unix
	// nanoseconds. Everything created at or before it is in this file;
	// everything after must come from the delta. Without it a reader cannot
	// know what it is missing, and a lookup that answers "absent" for a
	// subject minted since the build would mint a second key for someone who
	// already has one.
	Watermark int64
}

func (h header) marshal() []byte {
	b := make([]byte, HeaderLen)
	copy(b[0:8], magic[:])
	binary.LittleEndian.PutUint64(b[8:16], h.Count)
	binary.LittleEndian.PutUint64(b[16:24], h.BlobOffset)
	copy(b[24:40], h.VaultID[:])
	binary.LittleEndian.PutUint64(b[40:48], uint64(h.Watermark))
	return b
}
