package gm_test

import (
	"crypto/rand"
	"testing"

	"github.com/andywang2011/go-crypto/field"
	"github.com/andywang2011/go-crypto/suite"
)

func TestGMSuiteFieldEnv2WithLocalKEK(t *testing.T) {
	s, err := suite.Get(suite.GM)
	if err != nil {
		t.Fatal(err)
	}
	kek := make([]byte, 32)
	bidx := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(bidx); err != nil {
		t.Fatal(err)
	}
	kp, err := field.NewLocalKEKProvider(kek)
	if err != nil {
		t.Fatal(err)
	}
	c, err := field.New(field.Config{BlindIndexKey: bidx, KeyProvider: kp, Algorithm: s.FieldAEAD()})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.Encrypt([]byte("13800138000"), "test.column")
	if err != nil {
		t.Fatalf("GM field Encrypt: %v", err)
	}
	plain, err := c.Decrypt(enc, "test.column")
	if err != nil || string(plain) != "13800138000" {
		t.Fatalf("GM field Decrypt: %q err=%v", plain, err)
	}
}
