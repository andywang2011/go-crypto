package sign

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// ECDSASigner signs SHA-256 digests with ECDSA (ASN.1).
type ECDSASigner struct {
	Private *ecdsa.PrivateKey
}

// Sign returns the ASN.1 ECDSA signature over the SHA-256 digest of message.
func (s ECDSASigner) Sign(message []byte) ([]byte, error) {
	if s.Private == nil || s.Private.Curve == nil {
		return nil, ErrInvalidKey
	}
	if s.Private.Curve.Params().BitSize < MinECDSABits {
		return nil, ErrWeakKey
	}
	sum := sha256.Sum256(message)
	return ecdsa.SignASN1(rand.Reader, s.Private, sum[:])
}

// ECDSAVerifier verifies ECDSA ASN.1 signatures over SHA-256.
type ECDSAVerifier struct {
	Public *ecdsa.PublicKey
}

// Verify checks an ASN.1 ECDSA signature over the SHA-256 digest of message.
func (v ECDSAVerifier) Verify(message, signature []byte) error {
	if v.Public == nil || v.Public.Curve == nil {
		return ErrInvalidKey
	}
	if v.Public.Curve.Params().BitSize < MinECDSABits {
		return ErrWeakKey
	}
	sum := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(v.Public, sum[:], signature) {
		return errors.New("sign: ecdsa verify failed")
	}
	return nil
}
