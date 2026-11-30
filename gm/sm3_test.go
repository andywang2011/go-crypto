package gm_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/andywang2011/go-crypto/gm"
)

func TestSumSM3(t *testing.T) {
	// GB/T 32905-2016 empty message vector (abbreviated check: known online vector).
	sum := gm.SumSM3([]byte("abc"))
	got := hex.EncodeToString(sum[:])
	const want = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
	if got != want {
		t.Fatalf("SM3(abc)=\n got %s\nwant %s", got, want)
	}
}

func TestHMACSM3RoundTrip(t *testing.T) {
	key := []byte("secret-key")
	data := []byte("payload")
	mac1 := gm.SumHMACSM3(key, data)
	h := gm.NewHMACSM3(key)
	_, _ = h.Write(data)
	mac2 := h.Sum(nil)
	if !bytes.Equal(mac1, mac2) {
		t.Fatal("hmac mismatch")
	}
	if len(mac1) != gm.SM3Size {
		t.Fatalf("len=%d", len(mac1))
	}
}
