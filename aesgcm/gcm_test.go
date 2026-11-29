package aesgcm_test

import (
	"bytes"
	"testing"

	"github.com/andywang2011/go-crypto/aesgcm"
)

func TestRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 32)
	ct, err := aesgcm.Encrypt(key, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := aesgcm.Decrypt(key, ct)
	if err != nil || string(pt) != "hi" {
		t.Fatalf("%q %v", pt, err)
	}
	s, err := aesgcm.EncryptString(key, "str")
	if err != nil {
		t.Fatal(err)
	}
	got, err := aesgcm.DecryptString(key, s)
	if err != nil || got != "str" {
		t.Fatal(got, err)
	}
}
