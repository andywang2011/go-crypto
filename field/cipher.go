package field

// Cipher provides field encryption, decryption, and blind indexing.
type Cipher interface {
	// Encrypt encodes plaintext as a version-prefixed Base64 string bound to
	// aad. aad says where the value lives (for example "member.phone", or a
	// [Context] with the owning row's identity) and must not be empty.
	Encrypt(plain []byte, aad string) (string, error)
	// Decrypt decodes a string produced by Encrypt with the same aad.
	Decrypt(enc, aad string) ([]byte, error)
	// BlindIndex returns an HMAC-SHA256 hex blind index for a normalized value.
	BlindIndex(normalized string) string
}

// KeyProvider wraps and unwraps data-encryption keys (DEK) for envelope encryption.
// Production implementations call a KMS/HSM; LocalKEKProvider is for development.
type KeyProvider interface {
	// Wrap encrypts dek and returns an opaque edek blob.
	Wrap(dek []byte) (edek []byte, err error)
	// Unwrap decrypts edek and returns the DEK.
	Unwrap(edek []byte) (dek []byte, err error)
}
