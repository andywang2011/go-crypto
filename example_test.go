package gocrypto_test

import (
	"fmt"

	"github.com/andywang2011/go-crypto/field"
)

func Example() {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	c, err := field.New(field.Config{
		Keys:          map[string][]byte{"v1": key},
		ActiveKey:     "v1",
		BlindIndexKey: key,
	})
	if err != nil {
		panic(err)
	}
	enc, err := c.Encrypt([]byte("hello"))
	if err != nil {
		panic(err)
	}
	plain, err := c.Decrypt(enc)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plain))
	// Output: hello
}
