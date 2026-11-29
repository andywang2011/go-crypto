package sign_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/andywang2011/go-crypto/sign"
)

func TestHMACAndCanonical(t *testing.T) {
	if got := sign.CanonicalString(map[string]string{"b": "2", "a": "1", "c": ""}); got != "a=1&b=2" {
		t.Fatalf("canonical = %q", got)
	}
	h := sign.HMACSHA256{Key: []byte("secret-key-32-bytes-pad!!!!!!!")}
	msg := []byte(sign.CanonicalString(map[string]string{"ts": "1", "body": "x"}))
	sig, err := h.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
}

func TestEd25519AndRSA(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello")
	sig, err := (sign.Ed25519Signer{Private: priv}).Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := (sign.Ed25519Verifier{Public: pub}).Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsig, err := (sign.RSASigner{Private: key, Mode: sign.RSAPSS}).Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := (sign.RSAVerifier{Public: &key.PublicKey, Mode: sign.RSAPSS}).Verify(msg, rsig); err != nil {
		t.Fatal(err)
	}
}
