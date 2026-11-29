package aead_test

import (
	"bytes"
	"testing"

	"github.com/andywang2011/go-crypto/aead"
)

func TestBuiltinRoundTrip(t *testing.T) {
	for _, id := range []string{aead.IDAES256GCM, aead.IDChaCha20Poly1305} {
		alg, err := aead.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		key := bytes.Repeat([]byte{0x42}, alg.KeySize())
		aeadInst, err := alg.New(key)
		if err != nil {
			t.Fatal(err)
		}
		nonce := bytes.Repeat([]byte{1}, aeadInst.NonceSize())
		plain := []byte("hello-aead")
		ct := aeadInst.Seal(nil, nonce, plain, nil)
		got, err := aeadInst.Open(nil, nonce, ct, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("%s: got %q", id, got)
		}
	}
}

func TestUnknown(t *testing.T) {
	if _, err := aead.Get("nosuch"); err == nil {
		t.Fatal("expected error")
	}
}

func TestBadKeySize(t *testing.T) {
	alg := aead.MustGet(aead.IDAES256GCM)
	if _, err := alg.New([]byte("short")); err == nil {
		t.Fatal("expected error")
	}
}
