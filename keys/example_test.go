package keys_test

import (
	"fmt"

	"github.com/andywang2011/go-crypto/keys"
)

// Envelope encryption stores a per-value data key next to the value, wrapped
// by a key-encryption key that never leaves the KMS. Rotating the KEK then
// means rewrapping the small data keys instead of re-encrypting every row.
//
// LocalKEKProvider holds the KEK in process, which suits development and
// tests; in production pass a KMS-backed KeyProvider instead.
func ExampleNewLocalKEKProvider() {
	kek := []byte{
		0xa3, 0x1f, 0x6c, 0x90, 0xd4, 0x27, 0xbb, 0x58,
		0x0e, 0x73, 0xc1, 0x4a, 0x96, 0xe2, 0x15, 0x8d,
		0x3b, 0xf7, 0x62, 0x09, 0xce, 0x41, 0x7a, 0xd8,
		0x54, 0xab, 0x19, 0x6e, 0x83, 0x2c, 0xf0, 0x5d,
	}

	p, err := keys.NewLocalKEKProvider(kek)
	if err != nil {
		panic(err)
	}

	// A data key, generated per value by whatever does the encrypting.
	dek := []byte("32-byte-data-encryption-key-0001")

	edek, err := p.Wrap(dek)
	if err != nil {
		panic(err)
	}
	// Store edek beside the ciphertext. It is useless without the KEK.
	fmt.Println("wrapped key is longer than the key itself:", len(edek) > len(dek))

	back, err := p.Unwrap(edek)
	if err != nil {
		panic(err)
	}
	fmt.Println("unwrapped:", string(back))

	// Every wrap uses a fresh nonce, so the same DEK never produces the same
	// blob twice. A stored edek therefore reveals nothing by repetition.
	again, err := p.Wrap(dek)
	if err != nil {
		panic(err)
	}
	fmt.Println("wrapping twice gives different blobs:", string(edek) != string(again))

	// Output:
	// wrapped key is longer than the key itself: true
	// unwrapped: 32-byte-data-encryption-key-0001
	// wrapping twice gives different blobs: true
}
