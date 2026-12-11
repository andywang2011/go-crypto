package field

import (
	"errors"
	"strconv"
	"strings"
)

// ErrMissingAAD is returned when Encrypt or Decrypt gets an empty context.
var ErrMissingAAD = errors.New("field: aad is required")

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
