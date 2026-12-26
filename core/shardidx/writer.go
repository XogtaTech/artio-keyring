package shardidx

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
)

// Entry is one subject's row in the index: who it is, and which group's key
// opens its data.
//
// An Entry is the identifier-only form, kept for subjects that are not
// key-bearing: an identifier that resolves to another, or a subject with no key
// of its own. Key-bearing subjects are KeyedRecords (see AddKeyed), and the
// package comment says where that puts key material and how it is cleared.
type Entry struct {
	Subject   string
	Canonical string
}

// hashOf is the sort key. SHA-256 truncated, so the order is arbitrary but
// stable and uniform — uniform matters, because it is what makes a sparse index
// over the hashes narrow the search evenly rather than in clumps.
func hashOf(subject string) [HashLen]byte {
	sum := sha256.Sum256([]byte(subject))
	var h [HashLen]byte
	copy(h[:], sum[:HashLen])
	return h
}

type placed struct {
	hash   [HashLen]byte
	offset uint64
}

// Writer builds an index file.
//
// Blob runs are streamed to a temporary file as they arrive, so the build holds
// only the sort keys: 24 bytes an entry, about 1.2 GB at 50M subjects, and only
// for the length of a rebuild. The alternative — buffering every wrapped DEK in
// memory to sort them — is the thing this package exists to avoid.
type Writer struct {
	path      string
	tmp       *os.File
	buf       *bufio.Writer
	placed    []placed
	offset    uint64
	vaultID   [16]byte
	watermark int64
	seen      map[[HashLen]byte]bool
	owner     *[2]int

	// datasets is the sighting bitmap's table, and spool and keyed are the
	// keyed records awaiting Close. See AddKeyed.
	datasets []string
	spool    [256]spool
	keyed    int
}

// Create starts an index at path.
//
// vaultID binds the file to the database it was built from, so an index left
// behind by a replaced vault is refused rather than served. watermark is the
// instant the build read that database: everything after it belongs to the
// delta, and a reader that does not know where the file stops cannot know what
// it is missing.
func Create(path string, vaultID [16]byte, watermark int64) (*Writer, error) {
	tmp, err := os.CreateTemp(dirOf(path), ".shardidx-blob-*")
	if err != nil {
		return nil, fmt.Errorf("shardidx: temp: %w", err)
	}
	share(tmp)
	return &Writer{
		path: path, tmp: tmp, buf: bufio.NewWriterSize(tmp, 1<<20),
		vaultID: vaultID, watermark: watermark, seen: map[[HashLen]byte]bool{},
	}, nil
}

// GiveTo has the file belong to another account, from before there is anything in it.
func (w *Writer) GiveTo(uid, gid int) { w.owner = &[2]int{uid, gid} }

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[:i]
		}
	}
	return "."
}

// Add appends one entry. Entries may arrive in any order; Close sorts them.
func (w *Writer) Add(e Entry) error {
	h := hashOf(e.Subject)
	if w.seen[h] {
		return fmt.Errorf("shardidx: %q appears twice", e.Subject)
	}
	w.seen[h] = true

	var scratch [binary.MaxVarintLen64]byte
	put := func(b []byte) error {
		n := binary.PutUvarint(scratch[:], uint64(len(b)))
		if _, err := w.buf.Write(scratch[:n]); err != nil {
			return err
		}
		_, err := w.buf.Write(b)
		w.offset += uint64(n + len(b)) // #nosec G115 -- n and len(b) are non-negative lengths
		return err
	}
	start := w.offset
	for _, field := range [][]byte{[]byte(e.Subject), []byte(e.Canonical)} {
		if err := put(field); err != nil {
			return fmt.Errorf("shardidx: writing %q: %w", e.Subject, err)
		}
	}
	w.placed = append(w.placed, placed{hash: h, offset: start})
	return nil
}

// Discard overwrites and removes the files that the writer made on the way, which have everybody's
// wrapped key. Close does so too; this is for whoever does not get that far. One that it cannot
// overwrite stays, for the next one who looks.
func (w *Writer) Discard() {
	files := []*os.File{w.tmp}
	for i := range w.spool {
		files, w.spool[i].f = append(files, w.spool[i].f), nil
	}
	w.tmp = nil
	for _, f := range files {
		if f != nil {
			f.Close()
			_ = Remove(f.Name())
		}
	}
}

// Close sorts the entries and writes the file.
func (w *Writer) Close() error {
	defer w.Discard()
	if err := w.buf.Flush(); err != nil {
		return fmt.Errorf("shardidx: flushing blob: %w", err)
	}
	sort.Slice(w.placed, func(i, j int) bool {
		return lessHash(w.placed[i].hash, w.placed[j].hash)
	})

	// A new file, and never one that is there under that name (OpenPlain).
	out, err := os.OpenFile(w.path, os.O_RDWR|os.O_CREATE|os.O_EXCL|plain, 0o600)
	if err != nil {
		return fmt.Errorf("shardidx: create: %w", err)
	}
	defer out.Close()
	if w.owner != nil {
		if err := out.Chown(w.owner[0], w.owner[1]); err != nil {
			return fmt.Errorf("shardidx: giving the file to its account: %w", err)
		}
	}
	bw := bufio.NewWriterSize(out, 1<<20)

	blobStart := uint64(HeaderLen + len(w.placed)*EntryLen)
	h := header{
		Count: uint64(len(w.placed)), BlobOffset: blobStart,
		VaultID: w.vaultID, Watermark: w.watermark,
	}
	hdr := h.marshal()
	if _, err := bw.Write(hdr); err != nil {
		return fmt.Errorf("shardidx: header: %w", err)
	}
	entry := make([]byte, EntryLen)
	for _, p := range w.placed {
		copy(entry[:HashLen], p.hash[:])
		binary.LittleEndian.PutUint64(entry[HashLen:], blobStart+p.offset)
		if _, err := bw.Write(entry); err != nil {
			return fmt.Errorf("shardidx: entry: %w", err)
		}
	}
	if _, err := w.tmp.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("shardidx: rewind: %w", err)
	}
	if _, err := io.Copy(bw, w.tmp); err != nil {
		return fmt.Errorf("shardidx: blob: %w", err)
	}
	blobLen, err := w.tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return fmt.Errorf("shardidx: blob length: %w", err)
	}
	if _, err := w.writeKeyed(out, bw, blobStart+uint64(blobLen), hdr); err != nil { // #nosec G115 -- blobLen is the temp file's position from Seek, non-negative when err is nil
		return fmt.Errorf("shardidx: keyed section: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("shardidx: flush: %w", err)
	}
	if err := w.tmp.Close(); err != nil {
		return fmt.Errorf("shardidx: temp close: %w", err)
	}
	// Durable before it is served: an index that survives a crash half-written
	// would answer confidently from a truncated file.
	if err := out.Sync(); err != nil {
		return fmt.Errorf("shardidx: sync: %w", err)
	}
	return nil
}

func newSpoolWriter(f *os.File) interface {
	io.Writer
	Flush() error
} {
	return bufio.NewWriterSize(f, 64<<10)
}

func lessHash(a, b [HashLen]byte) bool {
	for i := 0; i < HashLen; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}
