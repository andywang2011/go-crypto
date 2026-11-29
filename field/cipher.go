package field

// Cipher provides field encryption, decryption, and blind indexing.
type Cipher interface {
	// Encrypt encodes plaintext as a version-prefixed Base64 string.
	Encrypt(plain []byte) (string, error)
	// Decrypt decodes a string produced by Encrypt.
	Decrypt(enc string) ([]byte, error)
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
