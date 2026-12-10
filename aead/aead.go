// Package aead registers AEAD algorithms by stable ID.
//
// Design constraints: no viper, no package-level clients, Register/Get only.
package aead

import (
	"crypto/cipher"
	"fmt"
	"sync"
)

// Algorithm constructs a cipher.AEAD from raw key material.
type Algorithm interface {
	// ID returns the stable algorithm identifier (e.g. "aes256gcm").
	ID() string
	// KeySize returns the required key length in bytes.
	KeySize() int
	// New builds an AEAD from key. Key length must equal KeySize().
	New(key []byte) (cipher.AEAD, error)
}

var (
	mu   sync.RWMutex
	algs = map[string]Algorithm{}
)

// Register adds an algorithm. It panics on a nil algorithm or a duplicate ID, so
// a later import cannot replace the cipher behind existing ciphertexts.
func Register(a Algorithm) {
	if a == nil {
		panic("aead: Register nil")
	}
	mu.Lock()
	defer mu.Unlock()
	if _, ok := algs[a.ID()]; ok {
		panic("aead: duplicate algorithm " + a.ID())
	}
	algs[a.ID()] = a
}

// Get returns a registered algorithm by ID.
func Get(id string) (Algorithm, error) {
	mu.RLock()
	defer mu.RUnlock()
	a, ok := algs[id]
	if !ok {
		return nil, fmt.Errorf("aead: unknown algorithm %q", id)
	}
	return a, nil
}

// MustGet is like Get but panics on missing ID (for tests / suite wiring).
func MustGet(id string) Algorithm {
	a, err := Get(id)
	if err != nil {
		panic(err)
	}
	return a
}
