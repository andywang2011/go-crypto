package sign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
)

func TestECDSARefusesCurvesBelowP256(t *testing.T) {
	weak, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (ECDSASigner{Private: weak}).Sign([]byte("m")); !errors.Is(err, ErrWeakKey) {
		t.Fatalf("sign: %v", err)
	}
	if err := (ECDSAVerifier{Public: &weak.PublicKey}).Verify([]byte("m"), []byte("s")); !errors.Is(err, ErrWeakKey) {
		t.Fatalf("verify: %v", err)
	}
	strong, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sig, err := (ECDSASigner{Private: strong}).Sign([]byte("m"))
	if err != nil || (ECDSAVerifier{Public: &strong.PublicKey}).Verify([]byte("m"), sig) != nil {
		t.Fatalf("P-256 round trip failed: %v", err)
	}
}
