package gm

import (
	"crypto/hmac"
	"hash"

	"github.com/emmansun/gmsm/sm3"
)

// SM3Size is the SM3 digest length in bytes.
const SM3Size = sm3.Size

// NewSM3 returns a new hash.Hash computing SM3.
func NewSM3() hash.Hash {
	return sm3.New()
}

// SumSM3 returns the SM3 checksum of data.
func SumSM3(data []byte) [SM3Size]byte {
	return sm3.Sum(data)
}

// NewHMACSM3 returns an HMAC keyed with key using SM3 as the underlying hash.
func NewHMACSM3(key []byte) hash.Hash {
	return hmac.New(sm3.New, key)
}

// SumHMACSM3 computes HMAC-SM3(key, data).
func SumHMACSM3(key, data []byte) []byte {
	mac := NewHMACSM3(key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}
