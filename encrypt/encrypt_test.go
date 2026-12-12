package encrypt_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/andywang2011/go-crypto/encrypt"
)

const testKey = "0123456789abcdef0123456789abcdef"

func TestRoundTrip(t *testing.T) {
	svc, err := encrypt.NewFromConfig(encrypt.Config{Key: testKey})
	if err != nil {
		t.Fatal(err)
	}
	ct, err := svc.Encrypt("13800000000")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ct, "13800000000") {
		t.Fatalf("ciphertext leaks plaintext: %q", ct)
	}
	pt, err := svc.Decrypt(ct)
	if err != nil || pt != "13800000000" {
		t.Fatalf("pt=%q err=%v", pt, err)
	}
	if out, err := svc.Encrypt(""); out != "" || err != nil {
		t.Fatalf("empty: %q %v", out, err)
	}
}

func TestInvalidKeySize(t *testing.T) {
	if _, err := encrypt.NewFromConfig(encrypt.Config{Key: "short"}); err != encrypt.ErrInvalidKeySize {
		t.Fatalf("err=%v", err)
	}
	var nilSvc *encrypt.Service
	if _, err := nilSvc.Encrypt("x"); err != encrypt.ErrInvalidKeySize {
		t.Fatalf("nil service err=%v", err)
	}
}

func TestWrongKeyAndTamper(t *testing.T) {
	a, _ := encrypt.NewFromConfig(encrypt.Config{Key: testKey})
	b, _ := encrypt.NewFromConfig(encrypt.Config{Key: strings.Repeat("k", 32)})
	ct, _ := a.Encrypt("secret")
	if _, err := b.Decrypt(ct); err == nil {
		t.Fatal("wrong key decrypted")
	}
	if _, err := a.Decrypt(ct[:len(ct)-4] + "AAAA"); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestKeyNotPrinted(t *testing.T) {
	svc, _ := encrypt.NewFromConfig(encrypt.Config{Key: testKey})
	for _, s := range []string{fmt.Sprintf("%v", svc), fmt.Sprintf("%+v", svc), fmt.Sprintf("%#v", svc)} {
		if strings.Contains(s, testKey) {
			t.Fatalf("key leaked: %s", s)
		}
	}
}
