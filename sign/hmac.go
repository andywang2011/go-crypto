package sign

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

// HMACSHA256 signs with HMAC-SHA256; signature is raw bytes.
type HMACSHA256 struct {
	Key []byte
}

// Sign returns the HMAC-SHA256 tag of message. An empty Key returns ErrEmptyKey.
func (h HMACSHA256) Sign(message []byte) ([]byte, error) {
	if len(h.Key) == 0 {
		return nil, ErrEmptyKey
	}
	mac := hmac.New(sha256.New, h.Key)
	_, _ = mac.Write(message)
	return mac.Sum(nil), nil
}

// Verify checks the HMAC-SHA256 tag in constant time.
func (h HMACSHA256) Verify(message, signature []byte) error {
	want, err := h.Sign(message)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, signature) {
		return errors.New("sign: hmac mismatch")
	}
	return nil
}
