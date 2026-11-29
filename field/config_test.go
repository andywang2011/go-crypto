package field

import (
	"bytes"
	"strings"
	"testing"
)

func testKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func mustNew(t *testing.T, cfg Config) Cipher {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewValidation(t *testing.T) {
	base := Config{
		Keys:          map[string][]byte{"v1": testKey(1)},
		ActiveKey:     "v1",
		BlindIndexKey: testKey(9),
	}
	if _, err := New(Config{}); err == nil {
		t.Error("expected error for empty config")
	}
	shortKey := make([]byte, 16)
	cfg := base
	cfg.Keys = map[string][]byte{"v1": shortKey}
	if _, err := New(cfg); err == nil {
		t.Error("expected error for short encryption key")
	}
	cfg = base
	cfg.BlindIndexKey = shortKey
	if _, err := New(cfg); err == nil {
		t.Error("expected error for short blind index key")
	}
	cfg = base
	cfg.ActiveKey = "v99"
	if _, err := New(cfg); err == nil {
		t.Error("expected error for missing ActiveKey in Keys")
	}
}

func TestFailClosedWeakKeys(t *testing.T) {
	weak := bytes.Repeat([]byte{0}, 32)
	cfg := Config{
		Keys:          map[string][]byte{"v1": weak},
		ActiveKey:     "v1",
		BlindIndexKey: testKey(9),
		Env:           "prod",
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("expected reject weak key in prod")
	}
	cfg.AllowInsecureDevKeys = true
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
	// empty Env: permissive (legacy)
	cfg.Env = ""
	cfg.AllowInsecureDevKeys = false
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptDecryptRoundtrip(t *testing.T) {
	c := mustNew(t, Config{
		Keys:          map[string][]byte{"v1": testKey(1)},
		ActiveKey:     "v1",
		BlindIndexKey: testKey(9),
	})
	plain := []byte("sensitive-user-data-123")
	enc, err := c.Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "v1:") {
		t.Fatalf("ciphertext prefix = %q", enc[:3])
	}
	got, err := c.Decrypt(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("roundtrip = %q want %q", got, plain)
	}
}

func TestEnvelopeAndEnv2(t *testing.T) {
	kek, err := NewLocalKEKProvider(testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	c := mustNew(t, Config{
		BlindIndexKey: testKey(9),
		KeyProvider:   kek,
		Keys:          map[string][]byte{"v1": testKey(1)},
		ActiveKey:     "v1",
	})
	enc, err := c.Encrypt([]byte("super-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "env1:") {
		t.Fatalf("want env1, got %q", enc)
	}
	plain, err := c.Decrypt(enc)
	if err != nil || string(plain) != "super-secret" {
		t.Fatalf("env1 roundtrip: %q %v", plain, err)
	}

	c2 := mustNew(t, Config{
		BlindIndexKey: testKey(9),
		KeyProvider:   kek,
		Keys:          map[string][]byte{"v1": testKey(1)},
		ActiveKey:     "v1",
		Algorithm:     "aes256gcm",
	})
	enc2, err := c2.Encrypt([]byte("env2-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc2, "env2:") {
		t.Fatalf("want env2, got %q", enc2)
	}
	plain2, err := c2.Decrypt(enc2)
	if err != nil || string(plain2) != "env2-secret" {
		t.Fatalf("env2: %q %v", plain2, err)
	}
	// env1 still decrypts on env2-capable cipher
	if _, err := c2.Decrypt(enc); err != nil {
		t.Fatal(err)
	}
}

func TestBlindIndexDeterministic(t *testing.T) {
	c := mustNew(t, Config{
		Keys:          map[string][]byte{"v1": testKey(1)},
		ActiveKey:     "v1",
		BlindIndexKey: testKey(9),
	})
	norm := NormalizeEmail("  User@Example.COM ")
	a := c.BlindIndex(norm)
	b := c.BlindIndex(norm)
	if a != b || len(a) != 64 {
		t.Fatalf("blind = %q", a)
	}
}
