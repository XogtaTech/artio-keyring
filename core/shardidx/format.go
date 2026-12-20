// Package shardidx is the vault's resolve index as a sorted, memory-mapped
// file rather than a map in the heap.
//
// The structure is Artio Custody's, adapted for a variable-length record. Artio Custody's
// shards hold a fixed 20 bytes per row and can address them arithmetically;
// a subject id and the canonical id of its group are both variable. So the
// layout splits in two: a sorted array of fixed-width entries that can be
// binary searched, and a blob region the entries point into.
//
// # Version 1 held identifiers; version 2 also holds wrapped keys
//
// Version 1 answered two questions — does this subject exist, and whose key
// opens its data — and nothing else. The wrapped DEK was not there, on the
// reasoning that the key is fetched by subject id in the same batched query
// that reads the row. That kept the file from being a secret.
//
// It also meant every resolve needed either a query or a copy of every wrapped
// key in the Go heap. Measured on ten boxes against 259M subjects the heap copy
// cost 540-625 bytes a subject, took twelve minutes to load, and — because a
// new subject had to be inserted into those maps under locks — capped minting
// near 100k rows a second whatever the box count. Version 2 moves the wrapped
// keys into the mapped file, as Artio Custody's shards do: load becomes an mmap,
// residency is the kernel's, and a mint writes only to a small delta kept by
// the caller.
//
// Version 2 is a version 1 file with a keyed section appended. The identifier
// entries and blob are unchanged and now hold only subjects that are not
// key-bearing (an identifier that resolves to another identity, a subject that
// has no key of its own yet, a key id not in the derived form). The keyed
// section holds one fixed-width record per live subject that is its own
// canonical and holds a key. A version 1 file still opens; it simply has no
// keyed section, and the caller loads its keys elsewhere.
//
// # Where key material now exists
//
// A subject's wrapped DEK exists in three places: the database row, the
// database's WAL and backups, and — from version 2 — this file. All three hold
// the same ciphertext under the same KEK, never a plaintext DEK, and all three
// are cleared by the same event: an erasure nulls the row, zeroes the record
// here (see Reader.Erase), and the WAL and backups age out on the existing
// 30-day shred schedule. The file therefore needs the handling of the backups,
// not of a plaintext key: it is useless without the KEK, and it is mode 0600.
//
//	header      64 bytes
//	entries     count × EntryLen, sorted by subject hash
//	blob        length-prefixed fields, one run per entry
//	keyed       header, dataset table, sparse prefixes, then fixed records
//
// # The keyed record
//
// KeyedRecordLen bytes, sorted by the same truncated SHA-256 the entries use:
//
//	0   16  subject hash (HashLen)
//	16   8  sighting bitmap over the dataset table in the keyed header
//	24   9  key id, the 9 digest bytes KeyID base64-encodes
//	33   1  length of the wrapped DEK
//	34  60  the wrapped DEK (nonce 12 + DEK 32 + tag 16 = 60 today)
//	94   1  dek_version
//	95   1  flags: 1 live, 2 erased
//	96   4  CRC-32C of bytes 16..96
//
// The subject is not stored: a record is its own canonical, so there is no
// second identifier to keep, and the key is bound to the subject by its AAD, so
// the 2^-128 chance of two subjects sharing a truncated hash would surface as
// an unwrap failure and a re-read of the row rather than a wrong key.
// Key ids are per-DEK (a digest of the first wrap), not per KEK version, so
// they are stored inline instead of through a table.
//
// # Checksums
//
// A checksum over the whole records region cannot survive zeroing a record in
// place, and verifying 25 GB at open would put the load time back. So the
// integrity scheme is per record: every record carries its own CRC, checked on
// each read, and an erase rewrites a record together with its CRC. A header CRC
// covers the fixed header, the dataset table and the sparse prefixes, and is
// verified at open. VerifyKeyed scans every record for use by the builder's
// tests and an operator who wants the full check.
//
// A record that fails its CRC is treated as absent, which sends the caller to
// the database: correct, and a corrupt page costs a query rather than a key.
//
// # Why not a map
//
// The map version held every subject in the Go heap, which made the vault's
// memory O(estate) and — once the process locks its pages, which a process
// holding key material must — unpageable. A 10M-subject mint reached 4.57 GiB
// resident and was killed at 10 GB across several sources, where Artio Custody's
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
// Artio Custody uses 1024 for the same reason: it keeps the resident structure small
// enough to search without faulting while narrowing the mapped search to a few
// pages.
const SparseStride = 1024

// FormatVersion is the version this package writes. The index is derived from
// Postgres and rebuildable, so a bump is a rebuild rather than a migration; the
// reader nevertheless still opens version 1 so a vault upgraded in place keeps
// starting from the file it has.
const FormatVersion = 2

const magicLen = 8

var magicPrefix = [7]byte{'K', 'R', 'S', 'H', 'R', 'D', 0x00}

// Keyed record geometry. See the package comment for the layout.
const (
	KeyedRecordLen = 100

	// MaxWrappedLen is the room for a wrapped DEK: a 12-byte nonce, a 32-byte
	// DEK and a 16-byte tag. The length byte means a shorter future wrap fits.
	MaxWrappedLen = 60

	// MaxDatasets is how many datasets the sighting bitmap can name. A vault
	// with more records the first 64 it sees; sightings for the rest are not in
	// the file and are answered by the caller's delta and the database.
	MaxDatasets = 64

	// MaxDatasetName is the longest dataset name, in bytes, the dataset table
	// can hold: each name is stored after a 16-bit length.
	MaxDatasetName = 1<<16 - 1

	// KeyedSparseStride is how many records one sparse prefix spans. Smaller
	// than SparseStride because a record is four times wider, and because the
	// sparse prefixes live in the file rather than the heap: 8 bytes per 256
	// records is 0.03 bytes a subject.
	KeyedSparseStride = 256

	keyedHeaderLen = 24
	keyIDRawLen    = 9
)

const (
	flagLive   = 1
	flagErased = 2
)

func magicFor(version byte) [magicLen]byte {
	var m [magicLen]byte
	copy(m[:], magicPrefix[:])
	m[7] = version
	return m
}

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

	// KeyedOffset is where the keyed section begins; zero when there is none.
	KeyedOffset uint64
	// CRC is the checksum of the fixed header and the keyed section's tables.
	CRC uint32
}

func (h header) marshal() []byte {
	b := make([]byte, HeaderLen)
	m := magicFor(FormatVersion)
	copy(b[0:8], m[:])
	binary.LittleEndian.PutUint64(b[8:16], h.Count)
	binary.LittleEndian.PutUint64(b[16:24], h.BlobOffset)
	copy(b[24:40], h.VaultID[:])
	binary.LittleEndian.PutUint64(b[40:48], uint64(h.Watermark)) // #nosec G115 -- reinterprets the same 64 bits as the format defines (two's complement)
	binary.LittleEndian.PutUint64(b[48:56], h.KeyedOffset)
	binary.LittleEndian.PutUint32(b[56:60], h.CRC)
	return b
}
