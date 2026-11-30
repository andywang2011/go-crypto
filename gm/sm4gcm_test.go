package gm_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/andywang2011/go-crypto/aead"
	"github.com/andywang2011/go-crypto/gm"
	"github.com/andywang2011/go-crypto/suite"
)

func TestSM4GCMRoundTrip(t *testing.T) {
	key := make([]byte, gm.SM4KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	aeadInst, err := gm.NewSM4GCM(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aeadInst.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	plain := []byte("hello gm sm4-gcm")
	aad := []byte("aad")
	ct := aeadInst.Seal(nil, nonce, plain, aad)
	pt, err := aeadInst.Open(nil, nonce, ct, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, plain) {
		t.Fatalf("got %q want %q", pt, plain)
	}
}

func TestSM4GCMRegisteredAndSuite(t *testing.T) {
	alg, err := aead.Get(gm.IDSM4GCM)
	if err != nil {
		t.Fatal(err)
	}
	if alg.KeySize() != gm.SM4KeySize {
		t.Fatal(alg.KeySize())
	}
	s, err := suite.Get(suite.GM)
	if err != nil {
		t.Fatal(err)
	}
	if s.FieldAEAD() != gm.IDSM4GCM {
		t.Fatal(s.FieldAEAD())
	}
}
