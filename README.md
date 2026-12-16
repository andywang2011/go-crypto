# go-crypto

Cryptographic primitives: AEAD registry, key wrapping, and field encryption.

[![Go Reference](https://pkg.go.dev/badge/github.com/andywang2011/go-crypto.svg)](https://pkg.go.dev/github.com/andywang2011/go-crypto)
[![test](https://github.com/andywang2011/go-crypto/actions/workflows/test.yml/badge.svg)](https://github.com/andywang2011/go-crypto/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Install

```bash
go get github.com/andywang2011/go-crypto@latest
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

Each directory under [`examples/`](examples) is a standalone program:

| Example | What it shows |
|---|---|
| [`fieldcrypto/`](examples/fieldcrypto) | the lifecycle of an encrypted column: encrypt on write, look up by blind index, decrypt on read, and rotate the key without re-encrypting every row |

```bash
cd examples && go run ./fieldcrypto
```

`example_test.go` additionally carries the compiled examples that render on pkg.go.dev.

## License

[MIT](LICENSE)
