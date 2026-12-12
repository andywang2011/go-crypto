// Package gm provides Chinese commercial cryptography (GM/T national standards) helpers and
// registers the "gm" algorithm suite into go-crypto/suite.
//
// Design constraints:
//   - Blank-import this package to enable suite.Get(suite.GM):
//     import _ "github.com/andywang2011/go-crypto/gm"
//   - Uses github.com/emmansun/gmsm (MIT) for SM3 and SM4.
//   - No viper, no package-level clients beyond suite/aead registration.
//
// Capabilities: SM3 digest, HMAC-SM3, SM4-GCM AEAD (registered as "sm4gcm").
package gm
