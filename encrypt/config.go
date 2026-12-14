// Package encrypt is an AES-256-GCM string encrypt/decrypt service around an injected key.
package encrypt

import (
	"errors"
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
