// Package remains finds and removes what is left of an erased key in Postgres's own files.
//
// Setting a column to NULL writes a new version of the row. The old one, with the wrapped
// key in it, stays in the table's file and in the log until something is written over it, and
// a VACUUM does not do that. See docs/adr/0005-an-erased-key-leaves-postgres.md.
package remains

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
)

// stretch is how many bytes of a wrapped key a mark is of. 96 bits cannot be guessed.
const stretch = 12

// scrap is the shortest piece of a wrapped key that has a whole stretch in it wherever it is
// from. A shorter one is not found, and is no key: at most 22 of its 60 bytes, in one piece.
const scrap = 2*stretch - 1

// Marks are one-way fingerprints of a wrapped key's separate stretches: of nonce, ciphertext
// and tag, 60 bytes, five of them. Whatever is left of the key in one piece of 23 bytes or
// more has a whole stretch in it. They do not overlap: with a mark for each place that a
// stretch can begin, whoever has ten bytes would guess the next one, look at the next mark,
// and have them all.
func Marks(wrapped []byte) []int64 {
	var out []int64
	m := newMarker()
	for i := 0; i+stretch <= len(wrapped); i += stretch {
		out = append(out, int64(m.mark(wrapped[i:]))) // #nosec G115 -- the same 64 bits, as Postgres has no unsigned type
	}
	return out
}

// marker makes marks: a block cipher under a key that everybody knows, with the plaintext
// added to what comes out, which nobody can run backwards. It is this and not a hash because
// a search makes one for every byte of a database.
type marker struct {
	block cipher.Block
	buf   [2 * aes.BlockSize]byte
}

func newMarker() *marker {
	block, err := aes.NewCipher([]byte("artio remains v1"))
	if err != nil {
		panic(err) // the key has 16 bytes
	}
	return &marker{block: block}
}

func (m *marker) mark(p []byte) uint64 {
	copy(m.buf[:stretch], p[:stretch])
	m.block.Encrypt(m.buf[aes.BlockSize:], m.buf[:aes.BlockSize])
	return binary.LittleEndian.Uint64(m.buf[aes.BlockSize:]) ^ binary.LittleEndian.Uint64(m.buf[:8])
}

// markSet is the marks of all the notes of a run.
type markSet struct {
	bits []uint64 // a first look, by the lowest 26 bits
	all  map[uint64]struct{}
}

const markBits = 26

func newMarkSet(marks []int64) *markSet {
	s := &markSet{bits: make([]uint64, 1<<(markBits-6)), all: make(map[uint64]struct{}, len(marks))}
	for _, v := range marks {
		m := uint64(v) // #nosec G115 -- as in Marks
		s.all[m] = struct{}{}
		s.bits[m&(1<<markBits-1)>>6] |= 1 << (m & 63)
	}
	return s
}

func (s *markSet) has(m uint64) bool {
	if s.bits[m&(1<<markBits-1)>>6]&(1<<(m&63)) == 0 {
		return false
	}
	_, ok := s.all[m]
	return ok
}
