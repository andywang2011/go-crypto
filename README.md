# go-crypto

Cryptographic primitives: AEAD registry, key wrapping, and field encryption.

[![Go Reference](https://pkg.go.dev/badge/github.com/andywang2011/go-crypto.svg)](https://pkg.go.dev/github.com/andywang2011/go-crypto)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Install

```bash
go get github.com/andywang2011/go-crypto@v0.1.0
```

## Quick start

```go
package main

import (
	"fmt"

	"github.com/andywang2011/go-crypto/field"
)

func main() {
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
}
```

## Examples

See package docs and `*_test.go` / `Example*` functions.

```bash
go test ./...
```

## License

[MIT](LICENSE)
