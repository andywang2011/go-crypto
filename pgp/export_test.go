package pgp

// SetMaxDecryptedForTest lowers the plaintext cap and returns a restore func.
func SetMaxDecryptedForTest(n int64) (restore func()) {
	old := maxDecrypted
	maxDecrypted = n
	return func() { maxDecrypted = old }
}
