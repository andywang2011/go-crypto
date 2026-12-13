package sign

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

// RSAMode selects PKCS1v15 or PSS. The zero value is RSAPKCS1v15 for wire
// compatibility with providers that only speak it; prefer RSAPSS for new
// protocols.
type RSAMode int

const (
	// RSAPKCS1v15 selects RSASSA-PKCS1-v1_5 signatures.
	RSAPKCS1v15 RSAMode = iota
	// RSAPSS selects RSASSA-PSS signatures.
	RSAPSS
)

// RSASigner signs with RSA.
type RSASigner struct {
	Private *rsa.PrivateKey
	Mode    RSAMode
}

// Sign returns the RSA signature over the SHA-256 digest of message using the configured mode.
func (s RSASigner) Sign(message []byte) ([]byte, error) {
	if s.Private == nil || s.Private.N == nil {
		return nil, ErrInvalidKey
	}
	if s.Private.N.BitLen() < MinRSABits {
		return nil, ErrWeakKey
	}
	sum := sha256.Sum256(message)
	switch s.Mode {
	case RSAPSS:
		return rsa.SignPSS(rand.Reader, s.Private, crypto.SHA256, sum[:], nil)
	case RSAPKCS1v15:
		return rsa.SignPKCS1v15(rand.Reader, s.Private, crypto.SHA256, sum[:])
	default:
		return nil, ErrInvalidKey
	}
}

// RSAVerifier verifies RSA signatures.
type RSAVerifier struct {
	Public *rsa.PublicKey
	Mode   RSAMode
}

// Verify checks an RSA signature over the SHA-256 digest of message using the configured mode.
func (v RSAVerifier) Verify(message, signature []byte) error {
	if v.Public == nil || v.Public.N == nil {
		return ErrInvalidKey
	}
	if v.Public.N.BitLen() < MinRSABits {
		return ErrWeakKey
	}
	sum := sha256.Sum256(message)
	switch v.Mode {
	case RSAPSS:
		return rsa.VerifyPSS(v.Public, crypto.SHA256, sum[:], signature, nil)
	case RSAPKCS1v15:
		return rsa.VerifyPKCS1v15(v.Public, crypto.SHA256, sum[:], signature)
	default:
		return ErrInvalidKey
	}
}
