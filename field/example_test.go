package field_test

import (
	"fmt"

	"github.com/andywang2011/go-crypto/field"
)

// A blind index lets an encrypted column still answer an exact-match query.
// The ciphertext is randomised and differs on every write, so WHERE on it
// would never match; the index is a deterministic HMAC, so it does.
func ExampleCipher_BlindIndex() {
	c := newCipher()

	// Normalise before indexing, or "Alice@Example.COM " and
	// "alice@example.com" produce different indexes for the same person.
	normalized := field.NormalizeEmail("  Alice@Example.COM ")
	fmt.Println("normalized:", normalized)

	first := c.BlindIndex(normalized)
	second := c.BlindIndex(normalized)
	fmt.Println("index is stable:", first == second)

	other := c.BlindIndex(field.NormalizeEmail("bob@example.com"))
	fmt.Println("different value, different index:", first != other)

	// Output:
	// normalized: alice@example.com
	// index is stable: true
	// different value, different index: true
}

// Context builds the aad that binds a ciphertext to where it lives. Each part
// is length prefixed, so no two different field paths can collide.
func ExampleContext() {
	c := newCipher()

	aad := field.Context("member", "42", "phone")
	enc, err := c.Encrypt([]byte("+14155550123"), aad)
	if err != nil {
		panic(err)
	}

	// The same row, the same column: decrypts.
	plain, err := c.Decrypt(enc, field.Context("member", "42", "phone"))
	if err != nil {
		panic(err)
	}
	fmt.Println("same context:", string(plain))

	// Another row's phone column: refuses, so a value copied between rows
	// cannot be read, even though the key is the same.
	if _, err := c.Decrypt(enc, field.Context("member", "43", "phone")); err != nil {
		fmt.Println("other row: rejected")
	}

	// Length prefixing stops ("a:b","c") from colliding with ("a","b:c").
	fmt.Println("no collision:", field.Context("a:b", "c") != field.Context("a", "b:c"))

	// Output:
	// same context: +14155550123
	// other row: rejected
	// no collision: true
}

// Masked values are what a log line, a support screen or an audit trail should
// carry, so that reading them never discloses the underlying value.
func ExampleMaskEmail() {
	fmt.Println(field.MaskEmail("alice@example.com"))
	fmt.Println(field.MaskPhone("+14155550123"))
	// Output:
	// a***@example.com
	// +*******0123
}

func newCipher() field.Cipher {
	// Independent, non-placeholder keys; the library rejects weak ones.
	dataKey := []byte{
		0xa3, 0x1f, 0x6c, 0x90, 0xd4, 0x27, 0xbb, 0x58,
		0x0e, 0x73, 0xc1, 0x4a, 0x96, 0xe2, 0x15, 0x8d,
		0x3b, 0xf7, 0x62, 0x09, 0xce, 0x41, 0x7a, 0xd8,
		0x54, 0xab, 0x19, 0x6e, 0x83, 0x2c, 0xf0, 0x5d,
	}
	blindKey := []byte{
		0x7e, 0x02, 0xd9, 0x45, 0x61, 0xbc, 0x38, 0xaf,
		0x14, 0x8b, 0x50, 0xe7, 0x2d, 0xc6, 0x93, 0x0a,
		0xf1, 0x6d, 0x24, 0xb8, 0x59, 0x07, 0xea, 0x3c,
		0x82, 0x4f, 0xd1, 0x96, 0x0b, 0x75, 0xae, 0x31,
	}
	c, err := field.New(field.Config{
		Keys:          map[string][]byte{"v1": dataKey},
		ActiveKey:     "v1",
		BlindIndexKey: blindKey,
	})
	if err != nil {
		panic(err)
	}
	return c
}
