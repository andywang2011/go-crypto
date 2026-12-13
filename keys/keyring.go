package keys

import (
	"fmt"
	"sort"
	"sync"
)

// Keyring holds versioned key material with one active version for encryption.
// Old versions remain available for decryption only.
type Keyring struct {
	mu     sync.RWMutex
	keys   map[string][]byte
	active string
}

// NewKeyring copies keys and sets the active version used for new encryption.
func NewKeyring(keys map[string][]byte, active string) (*Keyring, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("keys: Keyring requires at least one key")
	}
	if active == "" {
		return nil, fmt.Errorf("keys: active version is required")
	}
	copied := make(map[string][]byte, len(keys))
	for ver, key := range keys {
		if len(key) != aesKeySize {
			return nil, fmt.Errorf("keys: key %q must be %d bytes", ver, aesKeySize)
		}
		k := make([]byte, aesKeySize)
		copy(k, key)
		copied[ver] = k
	}
	if _, ok := copied[active]; !ok {
		return nil, fmt.Errorf("keys: active version %q not found", active)
	}
	return &Keyring{keys: copied, active: active}, nil
}

// Active returns the version label used for encryption.
func (r *Keyring) Active() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.active
}

// Get returns a copy of the key for version, or an error if unknown.
func (r *Keyring) Get(version string) ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	key, ok := r.keys[version]
	if !ok {
		return nil, fmt.Errorf("keys: unknown version %q", version)
	}
	out := make([]byte, len(key))
	copy(out, key)
	return out, nil
}

// Activate switches the encryption version; the version must already exist.
func (r *Keyring) Activate(version string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.keys[version]; !ok {
		return fmt.Errorf("keys: unknown version %q", version)
	}
	r.active = version
	return nil
}

// Add registers a read-only decryption key without changing the active version.
func (r *Keyring) Add(version string, key []byte) error {
	if len(key) != aesKeySize {
		return fmt.Errorf("keys: key must be %d bytes", aesKeySize)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.keys[version]; exists {
		return fmt.Errorf("keys: version %q already exists", version)
	}
	k := make([]byte, aesKeySize)
	copy(k, key)
	r.keys[version] = k
	return nil
}

// Versions returns all known version labels in sorted order.
func (r *Keyring) Versions() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.keys))
	for v := range r.keys {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
