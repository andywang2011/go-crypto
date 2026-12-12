package aead

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

// IDAES256GCM is the registry ID of the AES-256-GCM algorithm.
const IDAES256GCM = "aes256gcm"

type aes256gcm struct{}

func (aes256gcm) ID() string   { return IDAES256GCM }
func (aes256gcm) KeySize() int { return 32 }

func (aes256gcm) New(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("aead: aes256gcm key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func init() {
	Register(aes256gcm{})
}
