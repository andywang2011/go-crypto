package pwhash

import (
	"errors"
	"strings"
	"testing"
)

func TestOversizedStoredHashIsMalformed(t *testing.T) {
	h := NewHasher(Config{})
	enc := "$argon2id$v=19$m=65536,t=2,p=4$" + strings.Repeat("A", 1<<20) + "$" + strings.Repeat("A", 43)
	if _, _, err := h.Verify("pw", enc); !errors.Is(err, ErrMalformedHash) {
		t.Fatalf("err = %v", err)
	}
}

func TestConfigAboveVerifyLimitsIsRejectedOrClamped(t *testing.T) {
	big := Config{Memory: maxArgonMemory + 1, Time: 1, Threads: 1}
	if err := big.Validate(); !errors.Is(err, ErrParamsTooLarge) {
		t.Fatalf("Validate = %v", err)
	}
	if err := (Config{}).Validate(); err != nil {
		t.Fatal(err)
	}
	h := NewHasher(Config{Time: 1, Memory: 8, Threads: 255})
	if h.cfg.Threads != maxArgonThreads {
		t.Fatalf("threads = %d: a hash it cannot verify would be produced", h.cfg.Threads)
	}
	enc, err := h.Hash("pw")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := h.Verify("pw", enc); err != nil || !ok {
		t.Fatalf("own hash does not verify: %v %v", ok, err)
	}
}
