package sign

import (
	"encoding/base64"
	"errors"
	"fmt"
)

var (
	// ErrEmptyKey is returned when an HMAC key is empty. HMAC with an empty key is
	// a valid MAC that anyone can compute, so it must never verify anything.
	ErrEmptyKey = errors.New("sign: empty key")
	// ErrInvalidKey is returned for a nil key, a key of the wrong length or an unknown mode.
	ErrInvalidKey = errors.New("sign: invalid key")
	// ErrWeakKey is returned for an RSA key shorter than MinRSABits or an ECDSA curve smaller than P-256.
	ErrWeakKey = errors.New("sign: RSA key too short")
)

// MinRSABits is the smallest RSA modulus Sign and Verify accept (NIST SP 800-131A).
const MinRSABits = 2048

// MinECDSABits is the smallest curve (P-256) the ECDSA signer and verifier accept.
const MinECDSABits = 256

// Signer produces a signature over a message.
type Signer interface {
	Sign(message []byte) (signature []byte, err error)
}

// Verifier verifies a signature over a message.
type Verifier interface {
	Verify(message, signature []byte) error
}

// EncodeBase64 returns StdEncoding base64 of signature bytes.
func EncodeBase64(sig []byte) string {
	return base64.StdEncoding.EncodeToString(sig)
}

// DecodeBase64 decodes a StdEncoding base64 signature.
func DecodeBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("sign: base64: %w", err)
	}
	return b, nil
}
