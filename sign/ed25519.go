package sign

import (
	"crypto/ed25519"
	"errors"
)

// Ed25519Signer signs with an Ed25519 private key.
type Ed25519Signer struct {
	Private ed25519.PrivateKey
}

// Sign returns the Ed25519 signature of message.
func (s Ed25519Signer) Sign(message []byte) ([]byte, error) {
	if len(s.Private) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey // ed25519.Sign panics on a wrong length
	}
	return ed25519.Sign(s.Private, message), nil
}

// Ed25519Verifier verifies Ed25519 signatures.
type Ed25519Verifier struct {
	Public ed25519.PublicKey
}

// Verify checks an Ed25519 signature.
func (v Ed25519Verifier) Verify(message, signature []byte) error {
	if len(v.Public) != ed25519.PublicKeySize {
		return ErrInvalidKey // ed25519.Verify panics on a wrong length
	}
	if !ed25519.Verify(v.Public, message, signature) {
		return errors.New("sign: ed25519 verify failed")
	}
	return nil
}
