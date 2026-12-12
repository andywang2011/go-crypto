// Package fake provides an in-memory KMS for tests.
package fake

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Client is an in-memory AES-GCM KMS keyed by keyID.
type Client struct {
	mu   sync.Mutex
	keks map[string][]byte
}

// New returns an empty fake KMS.
func New() *Client {
	return &Client{keks: map[string][]byte{}}
}

// PutKEK registers a 32-byte KEK under keyID.
func (c *Client) PutKEK(keyID string, kek []byte) error {
	if len(kek) != 32 {
		return fmt.Errorf("fakekms: KEK must be 32 bytes")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]byte, 32)
	copy(out, kek)
	c.keks[keyID] = out
	return nil
}

// Wrap implements kms.Client.
func (c *Client) Wrap(ctx context.Context, dek []byte, keyID string) ([]byte, error) {
	_ = ctx
	c.mu.Lock()
	kek, ok := c.keks[keyID]
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("fakekms: unknown key %q", keyID)
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, dek, nil)
	out := make([]byte, 2+len(nonce)+len(ct))
	binary.BigEndian.PutUint16(out[:2], uint16(len(nonce))) //nolint:gosec // G115: a GCM nonce is 12 bytes
	copy(out[2:], nonce)
	copy(out[2+len(nonce):], ct)
	return out, nil
}

// Unwrap implements kms.Client.
func (c *Client) Unwrap(ctx context.Context, edek []byte, keyID string) ([]byte, error) {
	_ = ctx
	if len(edek) < 2 {
		return nil, errors.New("fakekms: edek too short")
	}
	c.mu.Lock()
	kek, ok := c.keks[keyID]
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("fakekms: unknown key %q", keyID)
	}
	ns := int(binary.BigEndian.Uint16(edek[:2]))
	if 2+ns >= len(edek) {
		return nil, errors.New("fakekms: bad nonce length")
	}
	nonce, ct := edek[2:2+ns], edek[2+ns:]
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, nil)
}
