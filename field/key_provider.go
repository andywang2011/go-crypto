package field

import (
	"github.com/andywang2011/go-crypto/keys"
)

// LocalKEKProvider wraps 16- or 32-byte DEKs with AES-256-GCM using a locally
// held KEK. It is the same type as keys.LocalKEKProvider, so field.New's
// "BlindIndexKey must differ from the KEK" check covers both spellings.
// The KEK must come from an environment variable or secret injector, never from
// committed YAML in production.
type LocalKEKProvider = keys.LocalKEKProvider

// NewLocalKEKProvider validates a 32-byte KEK and returns a KeyProvider.
func NewLocalKEKProvider(kek []byte) (*LocalKEKProvider, error) {
	return keys.NewLocalKEKProvider(kek)
}
