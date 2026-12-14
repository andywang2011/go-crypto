package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

// LocalKEKProvider wraps DEKs with AES-256-GCM using a locally held KEK.
//
// Every wrap uses a fresh random 96-bit nonce under the same KEK, so rotate the
// KEK well before 2^32 wraps (with field envelope encryption that is one wrap per
// stored value); for volume or compliance use a KMS-backed KeyProvider.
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

// KEKEquals reports, in constant time, whether other is this provider's KEK.
// field.New uses it to refuse a blind-index key that equals the KEK.
func (p *LocalKEKProvider) KEKEquals(other []byte) bool {
	return subtle.ConstantTimeCompare(p.kek, other) == 1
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
