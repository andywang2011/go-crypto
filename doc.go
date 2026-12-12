// Package gocrypto is the root module for cryptographic primitives.
//
// Design constraints:
//   - Caller builds and passes Config; no viper, no env reads inside packages
//     (except secret/ref resolvers that explicitly resolve env:/file: refs).
//   - New* constructors return interfaces; no package-level singletons.
//   - No business logging orchestration; return error to the caller.
//   - Does not import gin, go-app-kit, or any demo-* package.
//
// Subpackages: aead, keys, field, pwhash, sign, pgp, secret, suite, aesgcm, encrypt.
// Optional GM (GM/T Chinese national standards): import _ "github.com/andywang2011/go-crypto/gm".
package gocrypto
