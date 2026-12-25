package cloudfake

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// RFC 3394, section 4.6: 256 bits of key data with a 256-bit KEK.
func TestAESKeyWrapKnownAnswer(t *testing.T) {
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	kek := h("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	key := h("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
	want := h("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21")
	got := wrapAES(kek, key)
	if !bytes.Equal(got, want) {
		t.Fatalf("wrapped to %X", got)
	}
	if back, err := unwrapAES(kek, got); err != nil || !bytes.Equal(back, key) {
		t.Fatalf("%X, %v", back, err)
	}
	got[3] ^= 1
	if _, err := unwrapAES(kek, got); err == nil {
		t.Error("unwrapped a damaged key")
	}
}
