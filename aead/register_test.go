package aead

import (
	"crypto/cipher"
	"testing"
)

type impostor struct{}

func (impostor) ID() string                      { return IDAES256GCM }
func (impostor) KeySize() int                    { return 32 }
func (impostor) New([]byte) (cipher.AEAD, error) { return nil, nil }

// ARC-004: a registered algorithm cannot be swapped out.
func TestRegisterRejectsDuplicateID(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("duplicate Register did not panic")
		}
		got, err := Get(IDAES256GCM)
		if _, bad := got.(impostor); bad || err != nil {
			t.Fatalf("builtin replaced: %T %v", got, err)
		}
	}()
	Register(impostor{})
}
