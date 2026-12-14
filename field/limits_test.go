package field

import (
	"errors"
	"strings"
	"testing"
)

func TestFieldSizeLimits(t *testing.T) {
	c, err := New(Config{
		Env:                  "dev",
		AllowInsecureDevKeys: true,
		Keys:                 map[string][]byte{"v1": []byte("0123456789abcdef0123456789abcdef")},
		ActiveKey:            "v1",
		BlindIndexKey:        []byte("fedcba9876543210fedcba9876543210"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Encrypt(make([]byte, MaxPlaintextBytes+1), "aad"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := c.Decrypt("v1:"+strings.Repeat("A", maxCiphertextChars), "aad"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("decrypt: %v", err)
	}
	enc, err := c.Encrypt([]byte("ok"), "aad")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Decrypt(enc, "aad"); err != nil || string(got) != "ok" {
		t.Fatalf("round trip: %q %v", got, err)
	}
}
