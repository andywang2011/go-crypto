// Package keys provides KEK/DEK wrapping and versioned keyrings.
//
// Design constraints: caller injects key material; no viper; LocalKEKProvider
// is for development / tests only.
package keys

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const (
	aesKeySize = 32
	nonceSize  = 12
)

// KeyProvider wraps and unwraps data-encryption keys (DEK) for envelope encryption.
// Production implementations call a KMS/HSM; LocalKEKProvider is for development.
//
// The Wrap/Unwrap methods match go-app-kit/fieldcrypt for API compatibility.
type KeyProvider interface {
	// Wrap encrypts dek and returns an opaque edek blob.
	Wrap(dek []byte) (edek []byte, err error)
	// Unwrap decrypts edek and returns the DEK.
	Unwrap(edek []byte) (dek []byte, err error)
}

// ContextKeyProvider is the preferred context-aware wrapping interface.
type ContextKeyProvider interface {
	WrapDEK(ctx context.Context, dek []byte) (wrapped []byte, keyID string, err error)
	UnwrapDEK(ctx context.Context, wrapped []byte, keyID string) ([]byte, error)
}

// Adapt wraps a legacy KeyProvider as a ContextKeyProvider with a fixed keyID.
func Adapt(p KeyProvider, keyID string) ContextKeyProvider {
	return contextAdapter{p: p, keyID: keyID}
}

type contextAdapter struct {
	p     KeyProvider
	keyID string
}

func (a contextAdapter) WrapDEK(ctx context.Context, dek []byte) ([]byte, string, error) {
	_ = ctx
	edek, err := a.p.Wrap(dek)
	return edek, a.keyID, err
}

func (a contextAdapter) UnwrapDEK(ctx context.Context, wrapped []byte, keyID string) ([]byte, error) {
	_ = ctx
	_ = keyID
	return a.p.Unwrap(wrapped)
}

// LocalKEKProvider wraps DEKs with AES-256-GCM using a locally held KEK.
type LocalKEKProvider struct {
	kek []byte
}

// NewLocalKEKProvider validates a 32-byte KEK and returns a KeyProvider.
func NewLocalKEKProvider(kek []byte) (*LocalKEKProvider, error) {
	if len(kek) != aesKeySize {
		return nil, fmt.Errorf("keys: local KEK must be %d bytes", aesKeySize)
	}
	out := make([]byte, aesKeySize)
	copy(out, kek)
	return &LocalKEKProvider{kek: out}, nil
}

// validDEKSize allows AES-256 keys and the 16-byte keys of sm4gcm.
func validDEKSize(n int) bool { return n == 16 || n == aesKeySize }

// Wrap implements KeyProvider.
func (p *LocalKEKProvider) Wrap(dek []byte) ([]byte, error) {
	if !validDEKSize(len(dek)) {
		return nil, fmt.Errorf("keys: DEK must be 16 or %d bytes", aesKeySize)
	}
	block, err := aes.NewCipher(p.kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, dek, nil)
	out := make([]byte, 0, nonceSize+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// Unwrap implements KeyProvider.
func (p *LocalKEKProvider) Unwrap(edek []byte) ([]byte, error) {
	if len(edek) < nonceSize+1 {
		return nil, errors.New("keys: edek too short")
	}
	block, err := aes.NewCipher(p.kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := edek[:nonceSize]
	ct := edek[nonceSize:]
	dek, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("keys: unwrap DEK: %w", err)
	}
	if !validDEKSize(len(dek)) {
		return nil, errors.New("keys: unwrapped DEK has invalid length")
	}
	return dek, nil
}
