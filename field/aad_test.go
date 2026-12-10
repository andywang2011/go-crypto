package field

import (
	"errors"
	"strings"
	"testing"
)

func aadCiphers(t *testing.T) map[string]Cipher {
	t.Helper()
	kek, err := NewLocalKEKProvider(strongKey())
	if err != nil {
		t.Fatal(err)
	}
	plainCfg := cfgWith("production", false, strongKey())
	return map[string]Cipher{
		"vN":   mustNew(t, plainCfg),
		"env1": mustNew(t, Config{BlindIndexKey: strongBlindKey(), KeyProvider: kek}),
		"env2": mustNew(t, Config{BlindIndexKey: strongBlindKey(), KeyProvider: kek, Algorithm: "aes256gcm"}),
	}
}

// SEC-009: a ciphertext only decrypts under the context it was written with.
func TestCiphertextIsBoundToItsContext(t *testing.T) {
	for name, c := range aadCiphers(t) {
		enc, err := c.Encrypt([]byte("13800138000"), "member.phone")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, err := c.Decrypt(enc, "member.phone"); err != nil || string(got) != "13800138000" {
			t.Fatalf("%s: round trip %q %v", name, got, err)
		}
		if got, err := c.Decrypt(enc, "member.email"); err == nil {
			t.Fatalf("%s: moved ciphertext decrypted to %q", name, got)
		}
		if _, err := c.Decrypt(enc, ""); !errors.Is(err, ErrMissingAAD) {
			t.Fatalf("%s: empty aad on Decrypt: %v", name, err)
		}
		if _, err := c.Encrypt([]byte("x"), ""); !errors.Is(err, ErrMissingAAD) {
			t.Fatalf("%s: empty aad on Encrypt: %v", name, err)
		}
	}
}

// The key label is authenticated too: relabelling to another version that holds
// the same key material must not decrypt.
func TestKeyLabelIsAuthenticated(t *testing.T) {
	c := mustNew(t, Config{Keys: map[string][]byte{"v1": strongKey(), "v2": strongKey()}, ActiveKey: "v1", BlindIndexKey: strongBlindKey()})
	enc, err := c.Encrypt([]byte("x"), "t.c")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Decrypt("v2"+strings.TrimPrefix(enc, "v1"), "t.c"); err == nil {
		t.Fatal("relabelled ciphertext decrypted")
	}
}

func TestContextIsUnambiguous(t *testing.T) {
	if Context("a:b", "c") == Context("a", "b:c") || Context("ab", "") == Context("a", "b") {
		t.Fatal("Context collides")
	}
}
