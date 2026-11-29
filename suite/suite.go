// Package suite selects algorithm families (global default; gm reserved).
//
// Design constraints: gm is intentionally empty until a licensed SM2/SM3/SM4
// implementation is evaluated (see docs/ADD_CRYPTO_ALGORITHM.md).
package suite

import (
	"fmt"

	"github.com/andywang2011/go-crypto/aead"
)

// ID identifies an algorithm suite.
type ID string

const (
	// Global is the default international suite (AES-256-GCM / ChaCha20-Poly1305).
	Global ID = "global"
	// GM is reserved for Chinese commercial cryptography (SM*). Not implemented.
	GM ID = "gm"
)

// Suite exposes preferred algorithm IDs for a compliance profile.
type Suite interface {
	ID() ID
	// FieldAEAD returns the aead algorithm ID for field encryption.
	FieldAEAD() string
}

type globalSuite struct{}

func (globalSuite) ID() ID            { return Global }
func (globalSuite) FieldAEAD() string { return aead.IDAES256GCM }

// Get returns a suite by ID.
func Get(id ID) (Suite, error) {
	switch id {
	case Global, "":
		return globalSuite{}, nil
	case GM:
		return nil, fmt.Errorf("suite: gm not implemented yet")
	default:
		return nil, fmt.Errorf("suite: unknown %q", id)
	}
}
