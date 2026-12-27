package shardidx

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"runtime"
	"sort"
	"time"
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Byte offsets inside one keyed record.
const (
	recBitmap  = HashLen
	recKeyID   = recBitmap + 8
	recCTLen   = recKeyID + keyIDRawLen
	recCT      = recCTLen + 1
	recVersion = recCT + MaxWrappedLen
	recFlags   = recVersion + 1
	recCRC     = recFlags + 1
)

// KeyedRecord is one key-bearing subject as the file holds it. The subject is
// the record's own canonical, so there is no second identifier.
type KeyedRecord struct {
	Subject string
	KeyID   string
	Version int
	CT      []byte
	// Sighted has bit i set when the subject has been seen in dataset i of the
	// file's dataset table.
	Sighted uint64
}

// KeyedState is what a keyed lookup found.
type KeyedState int

const (
	// KeyedAbsent: the file has no usable record. Not a claim that the subject
	// does not exist; a record that fails its checksum reads this way too.
	KeyedAbsent KeyedState = iota
	// KeyedLive: a record, checksum good.
	KeyedLive
	// KeyedErased: the record was zeroed by an erasure.
	KeyedErased
)

// ErrNotKeyable means a record cannot be held in fixed width: a key id that is
// not the derived form, a version above 255, or a wrap longer than
// MaxWrappedLen. The caller keeps such a subject in the identifier section or
// the database instead of refusing it.
var ErrNotKeyable = errors.New("shardidx: record does not fit the fixed-width form")

const keyIDPrefix = "dek-"

// encodeKeyID turns "dek-" plus 12 base64url characters into the 9 digest
// bytes they spell.
func encodeKeyID(id string) ([keyIDRawLen]byte, bool) {
	var out [keyIDRawLen]byte
	if len(id) != len(keyIDPrefix)+12 || id[:len(keyIDPrefix)] != keyIDPrefix {
		return out, false
	}
	n, err := base64.RawURLEncoding.Decode(out[:], []byte(id[len(keyIDPrefix):]))
	if err != nil || n != keyIDRawLen {
		return out, false
	}
	// Reject a non-canonical spelling, which would decode and then re-encode
	// to a different string than the row holds.
	if keyIDPrefix+base64.RawURLEncoding.EncodeToString(out[:]) != id {
		return out, false
	}
	return out, true
}

func decodeKeyID(b []byte) string {
	return keyIDPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// Keyable reports whether a key-bearing row can be held as a keyed record.
func Keyable(keyID string, version int, ct []byte) bool {
	_, ok := encodeKeyID(keyID)
	return ok && version >= 0 && version <= 255 && len(ct) > 0 && len(ct) <= MaxWrappedLen
}

func encodeRecord(dst []byte, hash [HashLen]byte, r KeyedRecord) error {
	kid, ok := encodeKeyID(r.KeyID)
	if !ok || r.Version < 0 || r.Version > 255 || len(r.CT) == 0 || len(r.CT) > MaxWrappedLen {
		return ErrNotKeyable
	}
	for i := range dst[:KeyedRecordLen] {
		dst[i] = 0
	}
	copy(dst[:HashLen], hash[:])
	binary.LittleEndian.PutUint64(dst[recBitmap:], r.Sighted)
	copy(dst[recKeyID:], kid[:])
	dst[recCTLen] = byte(len(r.CT)) // #nosec G115 -- encodeRecord refuses a CT longer than MaxWrappedLen (60 bytes) just above
	copy(dst[recCT:], r.CT)
	dst[recVersion] = byte(r.Version)
	dst[recFlags] = flagLive
	sealRecord(dst)
	return nil
}

func sealRecord(rec []byte) {
	binary.LittleEndian.PutUint32(rec[recCRC:], crc32.Checksum(rec[recBitmap:recCRC], castagnoli))
}

// ---- writer side ----

// SetDatasets names the datasets the sighting bitmap indexes, in bit order. At
// most MaxDatasets, each name at most MaxDatasetName bytes. Must be called
// before any AddKeyed that sets a bit.
func (w *Writer) SetDatasets(names []string) error {
	if len(names) > MaxDatasets {
		return fmt.Errorf("shardidx: %d datasets, the bitmap holds %d", len(names), MaxDatasets)
	}
	for i, name := range names {
		if len(name) > MaxDatasetName {
			return fmt.Errorf("shardidx: dataset %d's name is %d bytes, the table holds %d", i, len(name), MaxDatasetName)
		}
	}
	w.datasets = append([]string(nil), names...)
	return nil
}

// AddKeyed appends one key-bearing record. Records may arrive in any order.
//
// The record goes to one of 256 spool files chosen by the first byte of its
// hash, so Close can sort each in memory and write the whole in order without
// ever holding the estate: at 259M subjects a spool is about 100 MB. The
// caller must keep a subject out of Add as well; the builder's query splits
// the two so they are disjoint by construction, and a repeat within the keyed
// records is caught when its spool is sorted.
func (w *Writer) AddKeyed(r KeyedRecord) error {
	h := hashOf(r.Subject)
	var rec [KeyedRecordLen]byte
	if err := encodeRecord(rec[:], h, r); err != nil {
		return fmt.Errorf("%w: %q", err, r.Subject)
	}
	b := &w.spool[h[0]]
	if b.f == nil {
		f, err := os.CreateTemp(dirOf(w.path), ".shardidx-keyed-*")
		if err != nil {
			return fmt.Errorf("shardidx: spool: %w", err)
		}
		share(f)
		b.f = f
		b.w = newSpoolWriter(f)
	}
	if _, err := b.w.Write(rec[:]); err != nil {
		return fmt.Errorf("shardidx: spooling %q: %w", r.Subject, err)
	}
	b.n++
	w.keyed++
	return nil
}

type spool struct {
	f *os.File
	w interface {
		io.Writer
		Flush() error
	}
	n int
}

// writeKeyed appends the keyed section to out, which is positioned at pos, and
// returns the offset it began at and the CRC of its tables. out must support
// WriteAt and ReadAt for the two small back-patches.
func (w *Writer) writeKeyed(out *os.File, bw io.Writer, pos uint64, hdr []byte) (keyedOff uint64, err error) {
	// Align so records and the sparse prefixes are 8-byte aligned.
	pad := (8 - pos%8) % 8
	if _, err := bw.Write(make([]byte, pad)); err != nil {
		return 0, err
	}
	keyedOff = pos + pad

	var tables bytes.Buffer
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], uint16(len(w.datasets))) // #nosec G115 -- SetDatasets allows at most MaxDatasets (64) names
	tables.Write(u16[:])
	for _, d := range w.datasets {
		binary.LittleEndian.PutUint16(u16[:], uint16(len(d))) // #nosec G115 -- SetDatasets refuses a name longer than MaxDatasetName (65535 bytes)
		tables.Write(u16[:])
		tables.WriteString(d)
	}
	for tables.Len()%8 != 0 {
		tables.WriteByte(0)
	}

	nSparse := (w.keyed + KeyedSparseStride - 1) / KeyedSparseStride
	sparseOff := keyedOff + keyedHeaderLen + uint64(tables.Len()) // #nosec G115 -- a bytes.Buffer length is never negative
	recordsOff := sparseOff + uint64(nSparse)*8                   // #nosec G115 -- nSparse is derived from w.keyed, a non-negative record count

	kh := make([]byte, keyedHeaderLen)
	binary.LittleEndian.PutUint64(kh[0:8], uint64(w.keyed)) // #nosec G115 -- w.keyed is a non-negative count of records added
	binary.LittleEndian.PutUint64(kh[8:16], recordsOff)
	binary.LittleEndian.PutUint32(kh[16:20], uint32(tables.Len())) // #nosec G115 -- the table is at most 2 + 64*(2+65535) bytes plus padding (SetDatasets bounds both), far below 2^32
	bw.Write(kh)
	bw.Write(tables.Bytes())
	// Sparse prefixes are not known until the records are sorted; reserve them
	// and patch afterwards.
	if _, err := bw.Write(make([]byte, nSparse*8)); err != nil {
		return 0, err
	}

	sparse := make([]byte, 0, nSparse*8)
	idx := 0
	for i := range w.spool {
		b := &w.spool[i]
		if b.f == nil {
			continue
		}
		if err := b.w.Flush(); err != nil {
			return 0, err
		}
		buf := make([]byte, b.n*KeyedRecordLen)
		if _, err := b.f.ReadAt(buf, 0); err != nil {
			return 0, fmt.Errorf("shardidx: reading spool: %w", err)
		}
		order := make([]int, b.n)
		for j := range order {
			order[j] = j
		}
		rec := func(j int) []byte { return buf[j*KeyedRecordLen : (j+1)*KeyedRecordLen] }
		sort.Slice(order, func(x, y int) bool {
			return bytes.Compare(rec(order[x])[:HashLen], rec(order[y])[:HashLen]) < 0
		})
		for k, j := range order {
			if k > 0 && bytes.Equal(rec(order[k-1])[:HashLen], rec(j)[:HashLen]) {
				return 0, errors.New("shardidx: a subject appears twice among the keyed records")
			}
			if idx%KeyedSparseStride == 0 {
				sparse = append(sparse, rec(j)[:8]...)
			}
			idx++
			if _, err := bw.Write(rec(j)); err != nil {
				return 0, err
			}
		}
	}
	if flusher, ok := bw.(interface{ Flush() error }); ok {
		if err := flusher.Flush(); err != nil {
			return 0, err
		}
	}
	if _, err := out.WriteAt(sparse, int64(sparseOff)); err != nil { // #nosec G115 -- the records after sparseOff were already written to out through bw, so it is an existing file position, below the int64 limit on file offsets
		return 0, fmt.Errorf("shardidx: sparse: %w", err)
	}
	// The header CRC: the fixed header up to the CRC field, then everything
	// from the keyed header to the first record.
	region := make([]byte, recordsOff-keyedOff)
	if _, err := out.ReadAt(region, int64(keyedOff)); err != nil { // #nosec G115 -- keyedOff is a position out has already been written past, below the int64 limit on file offsets
		return 0, fmt.Errorf("shardidx: reading back tables: %w", err)
	}
	binary.LittleEndian.PutUint64(hdr[48:56], keyedOff)
	crc := headerCRC(hdr[:56], region)
	binary.LittleEndian.PutUint32(hdr[56:60], crc)
	if _, err := out.WriteAt(hdr[48:60], 48); err != nil {
		return 0, fmt.Errorf("shardidx: patching header: %w", err)
	}
	return keyedOff, nil
}

func headerCRC(fixed, keyedTables []byte) uint32 {
	c := crc32.Update(0, castagnoli, fixed)
	return crc32.Update(c, castagnoli, keyedTables)
}

// ---- reader side ----

type keyedView struct {
	off      uint64 // start of the keyed header
	count    int
	records  uint64 // offset of the first record
	sparse   uint64 // offset of the sparse prefixes
	nSparse  int
	datasets []string
	bit      map[string]int
}

// openKeyed parses and checks the keyed section of a version 2 file.
func (r *Reader) openKeyed() error {
	d := r.data
	off := binary.LittleEndian.Uint64(d[48:56])
	if off == 0 {
		return errors.New("shardidx: version 2 file with no keyed section")
	}
	size := uint64(len(d))
	// Every value below comes from the file, so each bound is checked by
	// subtraction or division against size: a crafted offset or count must
	// not wrap a sum past the check and panic on the slice that follows.
	if off > size || size-off < keyedHeaderLen {
		return errors.New("shardidx: keyed section is truncated")
	}
	k := &keyedView{off: off}
	count := binary.LittleEndian.Uint64(d[off : off+8])
	k.records = binary.LittleEndian.Uint64(d[off+8 : off+16])
	tablesLen := uint64(binary.LittleEndian.Uint32(d[off+16 : off+20]))
	if tablesLen > size-off-keyedHeaderLen {
		return errors.New("shardidx: keyed section is truncated or inconsistent")
	}
	k.sparse = off + keyedHeaderLen + tablesLen // at most size
	if k.records < k.sparse || k.records > size || count > (size-k.records)/KeyedRecordLen {
		return errors.New("shardidx: keyed section is truncated or inconsistent")
	}
	k.count = int(count) // #nosec G115 -- bounded by size/KeyedRecordLen above
	k.nSparse = (k.count + KeyedSparseStride - 1) / KeyedSparseStride
	if k.sparse+uint64(k.nSparse)*8 != k.records { // #nosec G115 -- nSparse is non-negative and at most count
		return errors.New("shardidx: keyed section is truncated or inconsistent")
	}
	want := binary.LittleEndian.Uint32(d[56:60])
	if got := headerCRC(d[:56], d[off:k.records]); got != want {
		return errors.New("shardidx: header checksum mismatch")
	}
	t := d[off+keyedHeaderLen : off+keyedHeaderLen+tablesLen]
	if len(t) < 2 {
		return errors.New("shardidx: dataset table is truncated")
	}
	n := int(binary.LittleEndian.Uint16(t))
	t = t[2:]
	k.bit = make(map[string]int, n)
	for i := 0; i < n; i++ {
		if len(t) < 2 {
			return errors.New("shardidx: dataset table is truncated")
		}
		l := int(binary.LittleEndian.Uint16(t))
		if len(t) < 2+l {
			return errors.New("shardidx: dataset table is truncated")
		}
		name := string(t[2 : 2+l])
		k.datasets = append(k.datasets, name)
		k.bit[name] = i
		t = t[2+l:]
	}
	r.keyed = k
	return nil
}

func (r *Reader) recordAt(i int) []byte {
	off := r.keyed.records + uint64(i)*KeyedRecordLen // #nosec G115 -- callers pass 0 <= i < keyed.count, and openKeyed bounded count so every record lies inside the mapped file
	return r.data[off : off+KeyedRecordLen]
}

// findKeyed returns the position of a subject's record, or -1. Only the hash is
// compared; the record itself is validated by the caller.
func (r *Reader) findKeyed(subject string) (int, [HashLen]byte) {
	want := hashOf(subject)
	k := r.keyed
	if k == nil || k.count == 0 {
		return -1, want
	}
	wp := binary.BigEndian.Uint64(want[:8])
	prefix := func(i int) uint64 {
		return binary.BigEndian.Uint64(r.data[k.sparse+uint64(i)*8:]) // #nosec G115 -- sort.Search passes 0 <= i < nSparse, and openKeyed checked the sparse table lies inside the mapped file
	}
	// jLow: first stride whose first prefix is >= wp; j: first strictly > wp.
	jLow := sort.Search(k.nSparse, func(i int) bool { return prefix(i) >= wp })
	j := jLow + sort.Search(k.nSparse-jLow, func(i int) bool { return prefix(jLow+i) > wp })
	lo := 0
	if jLow > 0 {
		lo = (jLow - 1) * KeyedSparseStride
	}
	hi := k.count
	if j < k.nSparse {
		hi = j * KeyedSparseStride
	}
	i := lo + sort.Search(hi-lo, func(n int) bool {
		return bytes.Compare(r.recordAt(lo + n)[:HashLen], want[:]) >= 0
	})
	if i >= k.count || !bytes.Equal(r.recordAt(i)[:HashLen], want[:]) {
		return -1, want
	}
	return i, want
}

func recordValid(rec []byte) bool {
	return binary.LittleEndian.Uint32(rec[recCRC:]) == crc32.Checksum(rec[recBitmap:recCRC], castagnoli)
}

// LookupKeyed reads a subject's record. Takes no lock: the file is mapped, a
// record is read once, and a read that races an in-place erase or rewrap sees
// either the old record, the new one, or a torn one that fails its checksum
// and reads as absent.
func (r *Reader) LookupKeyed(subject string) (KeyedRecord, KeyedState) {
	// The record is a slice into the mapping; the reader must outlive the read
	// even if its owner has already replaced it and let go.
	defer runtime.KeepAlive(r)
	i, _ := r.findKeyed(subject)
	if i < 0 {
		return KeyedRecord{}, KeyedAbsent
	}
	rec := r.recordAt(i)
	switch rec[recFlags] {
	case flagErased:
		// Torn between the zeroing and its checksum is not a concern here:
		// an erased record carries a zero checksum and no key material.
		return KeyedRecord{}, KeyedErased
	case flagLive:
	default:
		return KeyedRecord{}, KeyedAbsent
	}
	if !recordValid(rec) {
		return KeyedRecord{}, KeyedAbsent
	}
	n := int(rec[recCTLen])
	if n == 0 || n > MaxWrappedLen {
		return KeyedRecord{}, KeyedAbsent
	}
	out := KeyedRecord{
		Subject: subject,
		KeyID:   decodeKeyID(rec[recKeyID : recKeyID+keyIDRawLen]),
		Version: int(rec[recVersion]),
		CT:      append([]byte(nil), rec[recCT:recCT+n]...),
		Sighted: binary.LittleEndian.Uint64(rec[recBitmap:]),
	}
	return out, KeyedLive
}

// Has is whether the file has a subject: an identifier, or a record that is not zeroed. One that is
// just being written counts.
func (r *Reader) Has(subject string) bool {
	defer runtime.KeepAlive(r)
	if i, _ := r.findKeyed(subject); i >= 0 && r.recordAt(i)[recFlags] != flagErased {
		return true
	}
	_, ok := r.lookupIdentifier(subject)
	return ok
}

// Erased is whether the file has a record of a subject that is zeroed: Has says no of that one, as of
// somebody of whom there never was any.
func (r *Reader) Erased(subject string) bool {
	defer runtime.KeepAlive(r)
	i, _ := r.findKeyed(subject)
	return i >= 0 && r.recordAt(i)[recFlags] == flagErased
}

// Erase zeroes a subject's record in place, keeping only its hash so the file
// stays searchable, and reports whether a record was there to zero.
//
// Written with a positional write rather than through the mapping: the mapping
// is read-only, so a stray write elsewhere in the process cannot alter keys,
// and the kernel keeps a shared mapping coherent with the write. The caller
// owns the file read-write (OpenRW); on a read-only reader this errors, and
// the caller's tombstone is what refuses the subject until the next build.
func (r *Reader) Erase(subject string) (bool, error) {
	if !r.writable {
		return false, errors.New("shardidx: file is not open for writing")
	}
	i, _ := r.findKeyed(subject)
	if i < 0 {
		return false, nil
	}
	r.wmu.Lock()
	defer r.wmu.Unlock()
	was := r.recordAt(i)[recFlags]
	rec := make([]byte, KeyedRecordLen-HashLen)
	rec[recFlags-HashLen] = flagErased
	if err := r.patch(i, HashLen, rec); err != nil {
		return true, err
	}
	if was != flagErased {
		r.zeroed++
	}
	return true, nil
}

// Rewrap replaces a record's ciphertext and version in place, following a
// rotation, and reports whether a live record was there. The key id is
// unchanged: a re-wrap gives the same DEK a new envelope, not a new identity.
func (r *Reader) Rewrap(subject string, version int, ct []byte) (bool, error) {
	if !r.writable {
		return false, errors.New("shardidx: file is not open for writing")
	}
	if version < 0 || version > 255 || len(ct) == 0 || len(ct) > MaxWrappedLen {
		return false, ErrNotKeyable
	}
	i, _ := r.findKeyed(subject)
	if i < 0 {
		return false, nil
	}
	r.wmu.Lock()
	defer r.wmu.Unlock()
	cur := append([]byte(nil), r.recordAt(i)...)
	if cur[recFlags] != flagLive || !recordValid(cur) {
		return false, nil
	}
	for j := recCT; j < recCT+MaxWrappedLen; j++ {
		cur[j] = 0
	}
	cur[recCTLen] = byte(len(ct)) // #nosec G115 -- Rewrap refuses a CT longer than MaxWrappedLen (60 bytes) above
	copy(cur[recCT:], ct)
	cur[recVersion] = byte(version)
	sealRecord(cur)
	return true, r.patch(i, HashLen, cur[HashLen:])
}

func (r *Reader) patch(i, from int, b []byte) error {
	off := int64(r.keyed.records) + int64(i)*KeyedRecordLen + int64(from) // #nosec G115 -- records, i < count and from < KeyedRecordLen all lie within the mapped file, whose size fits an int64
	if _, err := r.f.WriteAt(b, off); err != nil {
		return fmt.Errorf("shardidx: writing record: %w", err)
	}
	if r.copied {
		// No mmap on this platform: the mapping is a private copy and has to
		// be told.
		copy(r.data[off:], b)
	}
	return nil
}

// VerifyKeyed checks every record's checksum and returns the first failure.
// A full read of the keyed section, so for builds and operators, not for Open.
func (r *Reader) VerifyKeyed() error {
	if r.keyed == nil {
		return nil
	}
	for i := 0; i < r.keyed.count; i++ {
		rec := r.recordAt(i)
		switch rec[recFlags] {
		case flagErased:
		case flagLive:
			if !recordValid(rec) {
				return fmt.Errorf("shardidx: record %d fails its checksum", i)
			}
		default:
			return fmt.Errorf("shardidx: record %d has flags %d", i, rec[recFlags])
		}
	}
	return nil
}

// Datasets is the dataset table, in bit order.
func (r *Reader) Datasets() []string {
	if r.keyed == nil {
		return nil
	}
	return append([]string(nil), r.keyed.datasets...)
}

// DatasetBit is the bitmap position of a dataset, or -1 if the file's table
// does not name it.
func (r *Reader) DatasetBit(name string) int {
	if r.keyed == nil {
		return -1
	}
	if b, ok := r.keyed.bit[name]; ok {
		return b
	}
	return -1
}

// KeyedCount is how many keyed records the file holds, erased ones included.
func (r *Reader) KeyedCount() int {
	if r.keyed == nil {
		return 0
	}
	return r.keyed.count
}

// Total is every subject the file covers: identifier entries and keyed records.
func (r *Reader) Total() int { return r.count + r.KeyedCount() }

// Zeroed is how many of the keyed records are zeroed. All of them are looked at once, and again after
// ten minutes, as another process can zero some in the same file.
func (r *Reader) Zeroed() int {
	defer runtime.KeepAlive(r)
	r.wmu.Lock()
	defer r.wmu.Unlock()
	if now := time.Now(); r.countedAt.IsZero() || now.Sub(r.countedAt) > countAgain {
		n := 0
		for i := range r.KeyedCount() {
			if r.recordAt(i)[recFlags] == flagErased {
				n++
			}
		}
		r.zeroed, r.countedAt = n, now
	}
	return r.zeroed
}

const countAgain = 10 * time.Minute

// HasKeys says whether this is a version 2 file with a keyed section, so a
// caller knows whether it must load keys from elsewhere.
func (r *Reader) HasKeys() bool { return r.keyed != nil }

// Writable says whether Erase and Rewrap will work.
func (r *Reader) Writable() bool { return r.writable }

// SightedIn reports whether a live record has the dataset's bit set. A lighter
// read than LookupKeyed for the sighting check, which runs on every batch and
// has no use for the ciphertext.
func (r *Reader) SightedIn(subject string, bit int) bool {
	defer runtime.KeepAlive(r)
	if bit < 0 || bit >= MaxDatasets {
		return false
	}
	i, _ := r.findKeyed(subject)
	if i < 0 {
		return false
	}
	rec := r.recordAt(i)
	if rec[recFlags] != flagLive || !recordValid(rec) {
		return false
	}
	return binary.LittleEndian.Uint64(rec[recBitmap:])>>uint(bit)&1 == 1
}
