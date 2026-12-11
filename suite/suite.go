// Package suite selects algorithm families (global default; gm via blank import).
//
// Design constraints: register suites with Register; import
// _ "github.com/andywang2011/go-crypto/gm" to enable the GM suite.
package suite

import (
	"errors"
	"fmt"
	"sync"

	"github.com/andywang2011/go-crypto/aead"
)

// ID identifies an algorithm suite.
type ID string

const (
	// Global is the default international suite (AES-256-GCM / ChaCha20-Poly1305).
	Global ID = "global"
	// GM is Chinese commercial cryptography (SM*). Requires blank-import of go-crypto/gm.
	GM ID = "gm"
)

// ErrNotAvailable is returned when a suite ID is known but not registered
// (e.g. GM without importing go-crypto/gm).
var ErrNotAvailable = errors.New("suite: not available")

// Suite exposes preferred algorithm IDs for a compliance profile.
type Suite interface {
	ID() ID
	// FieldAEAD returns the aead algorithm ID for field encryption.
	FieldAEAD() string
}

type globalSuite struct{}

func (globalSuite) ID() ID            { return Global }
func (globalSuite) FieldAEAD() string { return aead.IDAES256GCM }

var (
	mu     sync.RWMutex
	suites = map[ID]Suite{}
)

// Register adds a suite. It panics on a nil suite or a duplicate ID, so a later
// import cannot replace the algorithms behind existing data.
func Register(s Suite) {
	if s == nil {
		panic("suite: Register nil")
	}
	mu.Lock()
	defer mu.Unlock()
	if _, ok := suites[s.ID()]; ok {
		panic("suite: duplicate suite " + string(s.ID()))
	}
	suites[s.ID()] = s
}

// Get returns a suite by ID. Empty ID resolves to Global.
func Get(id ID) (Suite, error) {
	if id == "" {
		id = Global
	}
	mu.RLock()
	s, ok := suites[id]
	mu.RUnlock()
	if ok {
		return s, nil
	}
	if id == GM {
		return nil, fmt.Errorf("%w: import _ %q to enable", ErrNotAvailable, "github.com/andywang2011/go-crypto/gm")
	}
	return nil, fmt.Errorf("suite: unknown %q", id)
}

func init() {
	Register(globalSuite{})
}
