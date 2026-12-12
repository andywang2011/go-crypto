package field

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// LocalKEKProvider wraps 16- or 32-byte DEKs with AES-256-GCM using a locally held KEK.
// The KEK must come from an environment variable or secret injector — never from
// committed YAML in production.
type LocalKEKProvider struct {
	kek []byte
}

// NewLocalKEKProvider validates a 32-byte KEK and returns a KeyProvider.
func NewLocalKEKProvider(kek []byte) (*LocalKEKProvider, error) {
	if len(kek) != aesKeySize {
		return nil, fmt.Errorf("field: local KEK must be %d bytes", aesKeySize)
	}
	out := make([]byte, aesKeySize)
	copy(out, kek)
	return &LocalKEKProvider{kek: out}, nil
}

// validDEKSize reports whether n is a DEK length used by registered field
// algorithms: 16 (sm4gcm) or 32 (aes256gcm, chacha20poly1305). The KEK itself
// stays AES-256; callers still check the unwrapped length against the algorithm.
func validDEKSize(n int) bool {
	return n == 16 || n == aesKeySize
}

// Wrap implements KeyProvider. dek must be 16 or 32 bytes.
func (p *LocalKEKProvider) Wrap(dek []byte) ([]byte, error) {
	if !validDEKSize(len(dek)) {
		return nil, fmt.Errorf("field: DEK must be 16 or %d bytes", aesKeySize)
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
		return nil, errors.New("field: edek too short")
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
		return nil, fmt.Errorf("field: unwrap DEK: %w", err)
	}
	if !validDEKSize(len(dek)) {
		return nil, errors.New("field: unwrapped DEK has invalid length")
	}
	return dek, nil
}

// encodeEnvelopePayload packs edek + nonce + ciphertext for the env1 blob body.
func encodeEnvelopePayload(edek, nonce, ciphertext []byte) []byte {
	buf := make([]byte, 2+len(edek)+len(nonce)+len(ciphertext))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(edek))) //nolint:gosec // G115: callers reject an edek longer than MaxUint16
	off := 2
	copy(buf[off:], edek)
	off += len(edek)
	copy(buf[off:], nonce)
	off += len(nonce)
	copy(buf[off:], ciphertext)
	return buf
}

// decodeEnvelopePayload unpacks an env1 blob body.
func decodeEnvelopePayload(payload []byte) (edek, nonce, ciphertext []byte, err error) {
	if len(payload) < 2+nonceSize+1 {
		return nil, nil, nil, errors.New("field: env1 payload too short")
	}
	edekLen := int(binary.BigEndian.Uint16(payload[:2]))
	if edekLen <= 0 || 2+edekLen+nonceSize >= len(payload) {
		return nil, nil, nil, errors.New("field: invalid edek length")
	}
	off := 2
	edek = payload[off : off+edekLen]
	off += edekLen
	nonce = payload[off : off+nonceSize]
	off += nonceSize
	ciphertext = payload[off:]
	if len(ciphertext) == 0 {
		return nil, nil, nil, errors.New("field: env1 ciphertext empty")
	}
	return edek, nonce, ciphertext, nil
}
