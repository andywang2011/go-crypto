// Package keys holds key providers (local KEK, keyring) for envelope encryption.
package keys

import (
	"context"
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
