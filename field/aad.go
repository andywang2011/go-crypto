package field

import (
	"errors"
	"strconv"
	"strings"
)

// ErrMissingAAD is returned when Encrypt or Decrypt gets an empty context.
var ErrMissingAAD = errors.New("field: aad is required")

// ErrTooLarge is returned when a value to encrypt exceeds MaxPlaintextBytes or a
// ciphertext to decrypt is longer than any value this package produces.
var ErrTooLarge = errors.New("field: value too large")

const (
	// MaxPlaintextBytes bounds one field value. Fields are columns, not files;
	// use a streaming scheme for large payloads.
	MaxPlaintextBytes = 1 << 20
	// maxCiphertextChars bounds a ciphertext string: base64 of the plaintext cap
	// plus the envelope header, with margin.
	maxCiphertextChars = MaxPlaintextBytes*4/3 + 4096
)

// Context joins parts into an unambiguous aad string: each part is length
// prefixed, so ("a:b", "c") and ("a", "b:c") differ.
func Context(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteByte(':')
		b.WriteString(p)
	}
	return b.String()
}

// additionalData authenticates the caller's context together with the
// ciphertext header (format and key label or algorithm ID).
func additionalData(format, header, aad string) []byte {
	return []byte(Context("field", format, header, aad))
}
