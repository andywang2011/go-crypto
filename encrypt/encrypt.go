// Package encrypt provides a DI-friendly AES-256-GCM string encryption service
// compatible with go-libs/encrypt (mobile transport obfuscation — not a security boundary).
package encrypt

import (
	"errors"

	"github.com/andywang2011/go-crypto/aesgcm"
)

// KeySize is the required key length in bytes (AES-256).
const KeySize = 32

// ErrInvalidKeySize is returned when EncryptConfig.Key is not exactly KeySize bytes.
var ErrInvalidKeySize = errors.New("encrypt: key must be 32 bytes (AES-256)")

// Config holds AES-256-GCM encryption settings.
type Config struct {
	// Key is the raw AES-256 key; it must be exactly 32 bytes.
	Key string
}

// Service performs AES-256-GCM encrypt/decrypt with an injected key.
type Service struct {
	Key string
}

// New copies the key from an existing service.
func New(e *Service) *Service {
	return &Service{Key: e.Key}
}

// NewFromConfig constructs a service from config.
func NewFromConfig(cfg Config) (*Service, error) {
	if len(cfg.Key) != KeySize {
		return nil, ErrInvalidKeySize
	}
	return &Service{Key: cfg.Key}, nil
}

func (e *Service) key() ([]byte, error) {
	if len(e.Key) != KeySize {
		return nil, ErrInvalidKeySize
	}
	return []byte(e.Key), nil
}

// Encrypt returns base64(nonce || ciphertext || tag); empty input yields empty output.
func (e *Service) Encrypt(plainText string) (string, error) {
	if len(plainText) == 0 {
		return "", nil
	}
	key, err := e.key()
	if err != nil {
		return "", err
	}
	return aesgcm.EncryptString(key, plainText)
}

// Decrypt reverses Encrypt; empty input yields empty output.
func (e *Service) Decrypt(cipherText string) (string, error) {
	if len(cipherText) == 0 {
		return "", nil
	}
	key, err := e.key()
	if err != nil {
		return "", err
	}
	return aesgcm.DecryptString(key, cipherText)
}
