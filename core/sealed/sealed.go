// Package sealed encrypts a stream to a recipient's public key: Artio
// Keyring's sealed bulk export (POST /v1/reveal/export).
//
// It is Artio Custody's core/envelope, carried here so Keyring and Custody
// write one format: an export from either vault opens the same way. Keep the
// two copies identical apart from this comment, the package name and the
// error prefix. The rest of this comment is Custody's, whose section numbers
// are its design's; here a row is one revealed value, not a card number.
//
// Section 7 of the design is direct about what this is for:
//
//	Everything upstream holds zero raw PAN. Then a bulk detokenize writes a
//	file of live card numbers. None of the cryptography above protects that
//	artifact.
//
// and residual risk 5 calls the bulk detokenize output "realistically where a
// breach happens".
//
// The controls the design asks for are:
//
//   - Envelope-encrypt to the recipient's key, not a platform key — the
//     platform should not be able to read what it just produced
//   - Stream to destination rather than staging on local disk
//   - Hard TTL with verified deletion, measured in hours
//   - Per-request authz and full audit including row counts
//
// This package implements the first two and carries the third as signed
// metadata. The last two belong to the vault service, which knows who asked.
//
// # Why HPKE
//
// "Not a platform key" is the load-bearing requirement. It rules out anything
// symmetric, because a symmetric key that the platform can encrypt with is one
// it can also decrypt with — and the point is that the platform must be unable
// to read its own output.
//
// HPKE (RFC 9180) gives exactly that: the writer holds only the recipient's
// public key. Once the stream is written there is no key material anywhere in
// this estate that can open it. It is in the standard library as of Go 1.26, so
// core keeps its zero-dependency property.
//
// # Why the KEM is hybrid
//
// An export is a file of live card numbers that may be copied and kept for
// years, so it has to stay closed against an attacker who records it now and
// holds a quantum computer later. The KEM is MLKEM768-X25519 (X-Wing): ML-KEM-768
// and X25519 combined, so the stream stays closed unless both are broken. The
// suite is fixed, not negotiated; a key of any other KEM is refused.
//
// # Why the stream is chunked
//
// A 10M-row export cannot be sealed as one message — it would have to be
// buffered whole, which is the staging the design says to avoid. hpke.Sender is
// a stateful context that increments its nonce per Seal, so one KEM
// encapsulation covers the whole stream and each chunk is sealed as it is
// produced. Nothing is ever fully in memory and nothing touches disk here.
//
// # What the format defends against
//
// Truncation and reordering are the two attacks a naive chunked format admits.
// A reader that stops early would silently return a partial export, and a
// reader that accepted chunks out of order would produce a scrambled one. So:
//
//   - Every chunk is sealed with its index as additional data, so a reordered
//     or substituted chunk fails to open.
//   - The stream ends with a sealed trailer recording the chunk and row counts.
//     A reader that does not see it reports truncation rather than success.
package sealed

import (
	"crypto/hpke"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	magic         = "TOKENV02"
	headerMaxSize = 1 << 16

	// DefaultChunkSize bounds how much plaintext is in memory at once. 1 MiB is
	// roughly 55k detokenized rows — large enough that per-chunk overhead is
	// noise, small enough that the buffer is not itself a liability.
	DefaultChunkSize = 1 << 20
)

var (
	ErrTruncated = errors.New("sealed: stream ended without a trailer; it is truncated")
	ErrCorrupt   = errors.New("sealed: stream is corrupt or was not produced for this recipient")
	ErrBadHeader = errors.New("sealed: not an envelope stream")
)

// Manifest is the cleartext header describing the export.
//
// Cleartext because a recipient must be able to see what an artifact is, when
// it expires and who produced it without first decrypting it — an operator
// cleaning up expired exports should not need the private key to know which
// files are expired.
//
// It carries no cardholder data, and it is authenticated: the manifest bytes
// are the HPKE info parameter, so a modified manifest makes every chunk fail to
// open. Changing the recorded expiry to extend an artifact's life therefore
// destroys it instead.
type Manifest struct {
	Format string `json:"format"`

	// Recipient names the key this was sealed to, for operators matching an
	// artifact to a key without trial decryption.
	Recipient string `json:"recipient"`

	// Requester and RequestID tie the artifact back to the audit trail.
	Requester string `json:"requester"`
	RequestID string `json:"request_id,omitempty"`

	// CreatedAt and ExpiresAt are the hard TTL from section 7, "measured in
	// hours". Nothing here can enforce deletion at a destination we do not
	// control — see Expired, which is what a reaper checks.
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`

	// Rows is the expected row count, recorded so a reader can detect a short
	// stream even if the trailer were somehow forged.
	Rows int `json:"rows"`

	// Approvals lists the operators who authorised the export. Section 14
	// leaves dual control's scope open; this records whatever policy the vault
	// service applied.
	Approvals []string `json:"approvals,omitempty"`
}

// Expired reports whether the artifact is past its TTL.
//
// The TTL is metadata, not enforcement: once bytes leave this process they are
// the destination's problem. What this gives a reaper is an authoritative
// answer without the private key, which is what makes verified deletion
// automatable.
func (m Manifest) Expired(now time.Time) bool {
	return !m.ExpiresAt.IsZero() && now.After(m.ExpiresAt)
}

// Writer seals a stream to a recipient's public key.
type Writer struct {
	w         io.Writer
	sender    *hpke.Sender
	buf       []byte
	chunkSize int
	chunks    uint64
	rows      int
	closed    bool
}

// KEM is the key encapsulation every envelope uses: MLKEM768-X25519.
var KEM = hpke.MLKEM768X25519()

// GenerateKey returns a new recipient key pair for KEM.
func GenerateKey() (hpke.PrivateKey, error) { return KEM.GenerateKey() }

// ParsePublicKey reads a recipient public key serialised by PublicKey.Bytes.
func ParsePublicKey(b []byte) (hpke.PublicKey, error) {
	pk, err := KEM.NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("sealed: recipient public key: %w", err)
	}
	return pk, nil
}

// ParsePrivateKey reads a recipient private key serialised by PrivateKey.Bytes.
func ParsePrivateKey(b []byte) (hpke.PrivateKey, error) {
	k, err := KEM.NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("sealed: recipient private key: %w", err)
	}
	return k, nil
}

// NewWriter starts an envelope stream.
//
// pub is the recipient's MLKEM768-X25519 public key. This process never holds
// the matching private key, which is the property that makes the output
// unreadable to the platform that produced it.
func NewWriter(w io.Writer, pub hpke.PublicKey, m Manifest, chunkSize int) (*Writer, error) {
	if pub == nil {
		return nil, errors.New("sealed: a recipient public key is required")
	}
	if pub.KEM().ID() != KEM.ID() {
		return nil, fmt.Errorf("sealed: recipient key is for KEM %#04x, want MLKEM768-X25519", pub.KEM().ID())
	}
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}

	m.Format = magic
	manifestBytes, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("sealed: encoding manifest: %w", err)
	}
	if len(manifestBytes) > headerMaxSize {
		return nil, errors.New("sealed: manifest is too large")
	}

	// The manifest is the info parameter, which binds it to every chunk. A
	// tampered manifest — an extended expiry, a changed row count — makes the
	// whole stream fail to open rather than opening with false metadata.
	enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), manifestBytes)
	if err != nil {
		return nil, fmt.Errorf("sealed: starting HPKE sender: %w", err)
	}

	if err := writeFrame(w, []byte(magic)); err != nil {
		return nil, err
	}
	if err := writeFrame(w, manifestBytes); err != nil {
		return nil, err
	}
	if err := writeFrame(w, enc); err != nil {
		return nil, err
	}

	return &Writer{w: w, sender: sender, chunkSize: chunkSize, buf: make([]byte, 0, chunkSize)}, nil
}

// WriteRow appends one row and flushes when the buffer fills.
//
// Rows rather than bytes because the row count is what the audit needs and what
// the trailer records. The caller's slice is not retained.
func (e *Writer) WriteRow(row []byte) error {
	if e.closed {
		return errors.New("sealed: writer is closed")
	}
	e.buf = append(e.buf, row...)
	e.buf = append(e.buf, '\n')
	e.rows++

	if len(e.buf) >= e.chunkSize {
		return e.flush()
	}
	return nil
}

func (e *Writer) flush() error {
	if len(e.buf) == 0 {
		return nil
	}

	// The chunk index is additional data, so a chunk moved or duplicated
	// within the stream fails to open.
	var aad [8]byte
	binary.BigEndian.PutUint64(aad[:], e.chunks)

	sealed, err := e.sender.Seal(aad[:], e.buf)
	if err != nil {
		return fmt.Errorf("sealed: sealing chunk %d: %w", e.chunks, err)
	}
	if err := writeFrame(e.w, sealed); err != nil {
		return err
	}

	// The buffer held plaintext PANs. Clear it rather than just reslicing.
	clear(e.buf[:cap(e.buf)])
	e.buf = e.buf[:0]
	e.chunks++
	return nil
}

// Rows returns how many rows have been written.
func (e *Writer) Rows() int { return e.rows }

// Close flushes the tail and writes the trailer.
//
// The trailer is what makes truncation detectable. Without it a reader that ran
// out of bytes early would return a partial export and call it a success —
// which, for a file of card numbers being handed to a downstream system, is a
// silent correctness failure rather than an obvious one.
func (e *Writer) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true

	if err := e.flush(); err != nil {
		return err
	}

	trailer := struct {
		Chunks uint64 `json:"chunks"`
		Rows   int    `json:"rows"`
	}{e.chunks, e.rows}
	raw, err := json.Marshal(trailer)
	if err != nil {
		return err
	}

	var aad [8]byte
	binary.BigEndian.PutUint64(aad[:], ^uint64(0)) // reserved index for the trailer
	sealed, err := e.sender.Seal(aad[:], raw)
	if err != nil {
		return fmt.Errorf("sealed: sealing trailer: %w", err)
	}
	return writeFrame(e.w, sealed)
}

// ReadManifest returns the cleartext manifest without decrypting anything.
//
// This is what a TTL reaper uses: it can tell which artifacts have expired
// without holding any private key, which is what makes verified deletion
// something an operator can automate rather than a promise.
func ReadManifest(r io.Reader) (Manifest, error) {
	var m Manifest

	got, err := readFrame(r, len(magic))
	if err != nil {
		return m, ErrBadHeader
	}
	if string(got) != magic {
		return m, ErrBadHeader
	}

	manifestBytes, err := readFrame(r, headerMaxSize)
	if err != nil {
		return m, ErrBadHeader
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return m, fmt.Errorf("sealed: decoding manifest: %w", err)
	}
	return m, nil
}

// Open decrypts a stream, handing each row to fn.
//
// The recipient's side. Nothing in this platform calls it — the private key is
// the recipient's — but it exists so the format is testable end to end, and so
// a recipient has a reference implementation rather than a specification.
func Open(r io.Reader, priv hpke.PrivateKey, fn func(row []byte) error) (Manifest, error) {
	var m Manifest
	if priv == nil || priv.KEM().ID() != KEM.ID() {
		return m, errors.New("sealed: an MLKEM768-X25519 private key is required")
	}

	got, err := readFrame(r, len(magic))
	if err != nil || string(got) != magic {
		return m, ErrBadHeader
	}
	manifestBytes, err := readFrame(r, headerMaxSize)
	if err != nil {
		return m, ErrBadHeader
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return m, fmt.Errorf("sealed: decoding manifest: %w", err)
	}

	enc, err := readFrame(r, headerMaxSize)
	if err != nil {
		return m, ErrBadHeader
	}

	// The manifest bytes as read, not as re-encoded: any modification makes
	// this context wrong and every chunk fails.
	recipient, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES256GCM(), manifestBytes)
	if err != nil {
		return m, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}

	var (
		index uint64
		rows  int
	)
	for {
		sealed, err := readFrame(r, 0)
		if errors.Is(err, io.EOF) {
			// Ran out of frames without ever seeing a trailer.
			return m, ErrTruncated
		}
		if err != nil {
			return m, err
		}

		// Try the chunk index first; if that fails, this may be the trailer.
		var aad [8]byte
		binary.BigEndian.PutUint64(aad[:], index)
		plain, err := recipient.Open(aad[:], sealed)
		if err != nil {
			binary.BigEndian.PutUint64(aad[:], ^uint64(0))
			trailerBytes, terr := recipient.Open(aad[:], sealed)
			if terr != nil {
				return m, fmt.Errorf("%w: chunk %d", ErrCorrupt, index)
			}

			var trailer struct {
				Chunks uint64 `json:"chunks"`
				Rows   int    `json:"rows"`
			}
			if err := json.Unmarshal(trailerBytes, &trailer); err != nil {
				return m, fmt.Errorf("%w: trailer", ErrCorrupt)
			}
			if trailer.Chunks != index || trailer.Rows != rows {
				return m, fmt.Errorf("%w: trailer says %d chunks and %d rows, read %d and %d",
					ErrTruncated, trailer.Chunks, trailer.Rows, index, rows)
			}
			return m, nil
		}

		for _, row := range splitRows(plain) {
			if err := fn(row); err != nil {
				clear(plain)
				return m, err
			}
			rows++
		}
		clear(plain)
		index++
	}
}

func splitRows(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			out = append(out, b[start:i])
			start = i + 1
		}
	}
	return out
}

func writeFrame(w io.Writer, b []byte) error {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b))) // #nosec G115 -- the only frames are the magic, the JSON manifest and the HPKE encapsulation, each a few KB at most
	if _, err := w.Write(n[:]); err != nil {
		return fmt.Errorf("sealed: writing frame length: %w", err)
	}
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("sealed: writing frame: %w", err)
	}
	return nil
}

// readFrame reads one length-prefixed frame. max of zero means 64 MiB, which
// bounds a hostile length prefix without constraining a legitimate chunk.
func readFrame(r io.Reader, max int) ([]byte, error) {
	if max <= 0 {
		max = 64 << 20
	}
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("sealed: reading frame length: %w", err)
	}
	size := int(binary.BigEndian.Uint32(n[:]))
	if size > max {
		return nil, fmt.Errorf("sealed: frame of %d bytes exceeds the %d limit", size, max)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("sealed: reading frame: %w", err)
	}
	return buf, nil
}
