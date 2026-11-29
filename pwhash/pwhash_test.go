package pwhash_test

import (
	"testing"

	"github.com/andywang2011/go-crypto/pwhash"
)

func TestArgon2RoundTrip(t *testing.T) {
	h, err := pwhash.Hash("correct-horse")
	if err != nil {
		t.Fatal(err)
	}
	ok, up, err := pwhash.VerifyContext(t.Context(), "correct-horse", h, "")
	if err != nil || !ok || up {
		t.Fatalf("ok=%v up=%v err=%v", ok, up, err)
	}
	ok, _, _ = pwhash.VerifyContext(t.Context(), "wrong", h, "")
	if ok {
		t.Fatal("expected fail")
	}
}

func TestGoldenFixedSalt(t *testing.T) {
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	const want = "$argon2id$v=19$m=65536,t=1,p=4$AQIDBAUGBwgJCgsMDQ4PEA$7iPsHEIxAiTtfqammjUj679qWwo0G9tEmAtfTRKuDKo"
	h, err := pwhash.HashWithSalt("password", salt)
	if err != nil {
		t.Fatal(err)
	}
	if h != want {
		t.Fatalf("golden hash changed:\n got %s\nwant %s", h, want)
	}
	ok, _, err := pwhash.VerifyContext(t.Context(), "password", h, "")
	if err != nil || !ok {
		t.Fatal(err)
	}
}

func TestLegacySHA256(t *testing.T) {
	legacy := pwhash.LegacySHA256("secret", "salt1")
	ok, up := pwhash.Verify("secret", legacy, "salt1")
	if !ok || !up {
		t.Fatalf("ok=%v up=%v", ok, up)
	}
}
