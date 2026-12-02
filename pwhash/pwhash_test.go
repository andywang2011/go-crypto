package pwhash_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/andywang2011/go-crypto/pwhash"
)

func TestArgon2RoundTrip(t *testing.T) {
	h, err := pwhash.Hash("correct-horse")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h, ",t=2,") {
		t.Fatalf("expected default t=2 in %s", h)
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
	const want = "$argon2id$v=19$m=65536,t=2,p=4$AQIDBAUGBwgJCgsMDQ4PEA$SM8w3IyHeqJeTZ/ceYZVX0UGPdFKFTHSikG0vwhZa+A"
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
	ok, up, err := pwhash.Verify("secret", legacy, "salt1")
	if err != nil || !ok || !up {
		t.Fatalf("ok=%v up=%v err=%v", ok, up, err)
	}
}

func TestNewHasherCustomParams(t *testing.T) {
	h := pwhash.NewHasher(pwhash.Config{Time: 1, Memory: 32 * 1024, Threads: 2, MaxConcurrent: 1, WaitTimeout: time.Second})
	encoded, err := h.Hash("custom")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(encoded, "m=32768,t=1,p=2") {
		t.Fatalf("unexpected params: %s", encoded)
	}
	ok, _, err := h.VerifyContext(context.Background(), "custom", encoded, "")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

func TestNewHasherBusy(t *testing.T) {
	h := pwhash.NewHasher(pwhash.Config{
		MaxConcurrent: 1,
		WaitTimeout:   30 * time.Millisecond,
		Time:          3,
		Memory:        64 * 1024,
		Threads:       4,
	})
	block := make(chan struct{})
	started := make(chan struct{})
	go func() {
		close(started)
		_, _ = h.HashContext(context.Background(), "hold-the-slot-with-heavy-argon")
		close(block)
	}()
	<-started
	// Give the first hash time to acquire the semaphore.
	time.Sleep(10 * time.Millisecond)
	_, err := h.HashContext(context.Background(), "second")
	<-block
	if err != pwhash.ErrBusy {
		t.Fatalf("want ErrBusy, got %v", err)
	}
}

func TestVerifyStillAcceptsT1Hashes(t *testing.T) {
	// Legacy t=1 hashes must still verify.
	const legacyT1 = "$argon2id$v=19$m=65536,t=1,p=4$AQIDBAUGBwgJCgsMDQ4PEA$7iPsHEIxAiTtfqammjUj679qWwo0G9tEmAtfTRKuDKo"
	ok, _, err := pwhash.VerifyContext(t.Context(), "password", legacyT1, "")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}
