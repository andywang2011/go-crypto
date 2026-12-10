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
	"encoding/hex"
	"fmt"
	"os"

	"github.com/andywang2011/go-crypto/field"
)

func main() {
	// Two independent 32-byte keys from your secret store (openssl rand -hex 32).
	key, blindKey := loadKey("FIELD_KEY"), loadKey("BLIND_INDEX_KEY")
	c, err := field.New(field.Config{
		Keys:          map[string][]byte{"v1": key},
		ActiveKey:     "v1",
		BlindIndexKey: blindKey,
	})
	if err != nil {
		panic(err)
	}
	enc, err := c.Encrypt([]byte("hello"), "member.nickname") // aad: where the value lives
	if err != nil {
		panic(err)
	}
	plain, err := c.Decrypt(enc, "member.nickname")
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plain))
}

func loadKey(name string) []byte {
	key, err := hex.DecodeString(os.Getenv(name))
	if err != nil {
		panic(err)
	}
	return key
}
```

## Examples

See package docs and `*_test.go` / `Example*` functions.

```bash
go test ./...
```

## License

[MIT](LICENSE)
