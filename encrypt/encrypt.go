// Package encrypt provides a DI-friendly AES-256-GCM string encryption service
// with an injected key. Output is base64(nonce || ciphertext || tag).
//
// Random 96-bit nonces limit one key to roughly 2^32 messages; rotate the key
// well before that. For field-level encryption with key rotation use the field
// subpackage instead.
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
	key []byte
}

// String and GoString never reveal the key.
func (*Service) String() string { return "encrypt.Service{key:***}" }

// GoString never reveals the key.
func (*Service) GoString() string { return "encrypt.Service{key:***}" }

// NewFromConfig constructs a service from config.
func NewFromConfig(cfg Config) (*Service, error) {
	if len(cfg.Key) != KeySize {
		return nil, ErrInvalidKeySize
	}
	return &Service{key: []byte(cfg.Key)}, nil
}

func (e *Service) aesKey() ([]byte, error) {
	if e == nil || len(e.key) != KeySize {
		return nil, ErrInvalidKeySize
	}
	return e.key, nil
}

// Encrypt returns base64(nonce || ciphertext || tag); empty input yields empty output.
func (e *Service) Encrypt(plainText string) (string, error) {
	if len(plainText) == 0 {
		return "", nil
	}
	key, err := e.aesKey()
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
	key, err := e.aesKey()
	if err != nil {
		return "", err
	}
	return aesgcm.DecryptString(key, cipherText)
}
