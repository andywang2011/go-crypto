package keys

import (
	"bytes"
	"testing"
)

// S-102: a local KEK wraps the 16-byte data keys of the GM suite (sm4gcm).
func TestS102_LocalKEKProviderWrapsSixteenByteDEK(t *testing.T) {
	p, err := NewLocalKEKProvider(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{16, 32} {
		dek := bytes.Repeat([]byte{2}, size)
		wrapped, err := p.Wrap(dek)
		if err != nil {
			t.Fatalf("Wrap %d bytes: %v", size, err)
		}
		got, err := p.Unwrap(wrapped)
		if err != nil || !bytes.Equal(got, dek) {
			t.Fatalf("Unwrap %d bytes: %v", size, err)
		}
	}
	for _, size := range []int{0, 15, 24, 33} {
		if _, err := p.Wrap(make([]byte, size)); err == nil {
			t.Errorf("Wrap accepted a %d-byte DEK", size)
		}
	}
}
