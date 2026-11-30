package gm

import (
	"crypto/cipher"
	"fmt"

	"github.com/andywang2011/go-crypto/aead"
	"github.com/emmansun/gmsm/sm4"
)

// IDSM4GCM is the aead.Algorithm ID for SM4-GCM.
const IDSM4GCM = "sm4gcm"

// SM4KeySize is the SM4 key length in bytes.
const SM4KeySize = 16

type sm4gcm struct{}

func (sm4gcm) ID() string   { return IDSM4GCM }
func (sm4gcm) KeySize() int { return SM4KeySize }

func (sm4gcm) New(key []byte) (cipher.AEAD, error) {
	if len(key) != SM4KeySize {
		return nil, fmt.Errorf("gm: sm4gcm key must be %d bytes", SM4KeySize)
	}
	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// NewSM4GCM builds an SM4-GCM AEAD from a 16-byte key.
func NewSM4GCM(key []byte) (cipher.AEAD, error) {
	return sm4gcm{}.New(key)
}

func init() {
	aead.Register(sm4gcm{})
}
