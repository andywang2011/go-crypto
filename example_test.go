package gocrypto_test

import (
	"bytes"
	"fmt"

	"github.com/andywang2011/go-crypto/field"
)

func Example() {
	key := []byte{
		0xa3, 0x1f, 0x6c, 0x90, 0xd4, 0x27, 0xbb, 0x58,
		0x0e, 0x73, 0xc1, 0x4a, 0x96, 0xe2, 0x15, 0x8d,
		0x3b, 0xf7, 0x62, 0x09, 0xce, 0x41, 0x7a, 0xd8,
		0x54, 0xab, 0x19, 0x6e, 0x83, 0x2c, 0xf0, 0x5d,
	}
	// Load both keys from your secret store; they must be independent.
	blindKey := bytes.Clone(key)
	blindKey[0] ^= 0xff
	c, err := field.New(field.Config{
		Keys:          map[string][]byte{"v1": key},
		ActiveKey:     "v1",
		BlindIndexKey: blindKey,
	})
	if err != nil {
		panic(err)
	}
	enc, err := c.Encrypt([]byte("hello"), "test.column")
	if err != nil {
		panic(err)
	}
	plain, err := c.Decrypt(enc, "test.column")
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plain))
	// Output: hello
}
