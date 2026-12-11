package field

import (
	"encoding/hex"
	"strings"
	"testing"
)

func strongKey() []byte {
	return []byte{
		0xa3, 0x1f, 0x6c, 0x90, 0xd4, 0x27, 0xbb, 0x58,
		0x0e, 0x73, 0xc1, 0x4a, 0x96, 0xe2, 0x15, 0x8d,
		0x3b, 0xf7, 0x62, 0x09, 0xce, 0x41, 0x7a, 0xd8,
		0x54, 0xab, 0x19, 0x6e, 0x83, 0x2c, 0xf0, 0x5d,
	}
}

// strongBlindKey is independent of strongKey (the two may not be equal).
func strongBlindKey() []byte {
	k := strongKey()
	k[0] ^= 0xff
	return k
}

func cfgWith(env string, allow bool, key []byte) Config {
	return Config{
		Keys:                 map[string][]byte{"v1": key},
		ActiveKey:            "v1",
		BlindIndexKey:        strongBlindKey(),
		Env:                  env,
		AllowInsecureDevKeys: allow,
	}
}

func TestRejectWeakKeyWhenEnvEmpty(t *testing.T) {
	weak := []byte(strings.Repeat("A", 32))
	if _, err := New(cfgWith("", false, weak)); err == nil {
		t.Fatal("zero-value Env accepted an all-'A' key")
	}
}

func TestAllowInsecureDevKeysIgnoredOutsideDevTestLocal(t *testing.T) {
	weak := bytesRepeat(0, 32)
	for _, env := range []string{"prod", "production", "staging", "development"} {
		if _, err := New(cfgWith(env, true, weak)); err == nil {
			t.Fatalf("AllowInsecureDevKeys accepted a weak key in %q", env)
		}
	}
	if _, err := New(cfgWith("dev", true, weak)); err != nil {
		t.Fatalf("dev + AllowInsecureDevKeys rejected a weak key: %v", err)
	}
	if _, err := New(cfgWith("test", true, weak)); err != nil {
		t.Fatalf("test + AllowInsecureDevKeys rejected a weak key: %v", err)
	}
	if _, err := New(cfgWith("local", true, weak)); err != nil {
		t.Fatalf("local + AllowInsecureDevKeys rejected a weak key: %v", err)
	}
}

func TestRejectLowEntropyKey(t *testing.T) {
	published, err := hex.DecodeString(strings.Repeat("0123456789abcdef", 4))
	if err != nil {
		t.Fatal(err)
	}
	ascii := []byte(strings.Repeat("password", 4))
	for _, key := range [][]byte{published, ascii, []byte(strings.Repeat("0123456789abcdef", 2))} {
		if _, err := New(cfgWith("production", false, key)); err == nil {
			t.Fatalf("production accepted low-entropy key %x", key)
		}
	}
	if _, err := New(cfgWith("production", false, strongKey())); err != nil {
		t.Fatalf("production rejected a high-entropy key: %v", err)
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
