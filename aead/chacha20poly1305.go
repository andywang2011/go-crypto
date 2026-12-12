package aead

import (
	"crypto/cipher"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// IDChaCha20Poly1305 is the registry ID of the ChaCha20-Poly1305 algorithm.
const IDChaCha20Poly1305 = "chacha20poly1305"

type chachaAlg struct{}

func (chachaAlg) ID() string   { return IDChaCha20Poly1305 }
func (chachaAlg) KeySize() int { return chacha20poly1305.KeySize }

func (chachaAlg) New(key []byte) (cipher.AEAD, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("aead: chacha20poly1305 key must be %d bytes", chacha20poly1305.KeySize)
	}
	return chacha20poly1305.New(key)
}

func init() {
	Register(chachaAlg{})
}
