package sign

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
)

func TestHMAC_EmptyKeyNeverVerifies(t *testing.T) {
	if _, err := (HMACSHA256{}).Sign([]byte("m")); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("Sign err = %v", err)
	}
	// A tag computed with an empty key (anyone can do it) must not verify.
	forged := []byte{0x6d, 0x6d}
	if err := (HMACSHA256{}).Verify([]byte("m"), forged); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("Verify err = %v", err)
	}
}

func TestEd25519_BadKeyLengthsReturnErrorsInsteadOfPanicking(t *testing.T) {
	if _, err := (Ed25519Signer{Private: ed25519.PrivateKey{1}}).Sign([]byte("m")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Sign err = %v", err)
	}
	if err := (Ed25519Verifier{Public: ed25519.PublicKey{1, 2, 3}}).Verify([]byte("m"), make([]byte, 64)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Verify err = %v", err)
	}
	if err := (Ed25519Verifier{}).Verify([]byte("m"), nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("nil key err = %v", err)
	}
}

func TestNilKeysReturnErrInvalidKey(t *testing.T) {
	if _, err := (ECDSASigner{}).Sign([]byte("m")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ecdsa sign: %v", err)
	}
	if err := (ECDSAVerifier{}).Verify([]byte("m"), []byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ecdsa verify: %v", err)
	}
	if _, err := (RSASigner{}).Sign([]byte("m")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("rsa sign: %v", err)
	}
	if err := (RSAVerifier{}).Verify([]byte("m"), []byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("rsa verify: %v", err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sig, err := ECDSASigner{Private: key}.Sign([]byte("m"))
	if err != nil || (ECDSAVerifier{Public: &key.PublicKey}).Verify([]byte("m"), sig) != nil {
		t.Fatalf("valid ecdsa must still work: %v", err)
	}
}

func TestRSA_RejectsShortKeysAndUnknownMode(t *testing.T) {
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Skipf("go refuses to generate 1024-bit keys: %v", err)
	}
	if _, err := (RSASigner{Private: short}).Sign([]byte("m")); !errors.Is(err, ErrWeakKey) {
		t.Fatalf("sign with 1024-bit key: %v", err)
	}
	if err := (RSAVerifier{Public: &short.PublicKey}).Verify([]byte("m"), []byte{1}); !errors.Is(err, ErrWeakKey) {
		t.Fatalf("verify with 1024-bit key: %v", err)
	}
}

func TestRSA_UnknownModeIsRejected(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (RSASigner{Private: key, Mode: RSAMode(9)}).Sign([]byte("m")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("sign: %v", err)
	}
	if err := (RSAVerifier{Public: &key.PublicKey, Mode: RSAMode(9)}).Verify([]byte("m"), []byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("verify: %v", err)
	}
}
