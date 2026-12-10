// Package field provides versioned field encryption, envelope encryption, and
// blind indexes. It is the canonical home for the former go-app-kit/fieldcrypt API.
//
// Design constraints:
//   - Caller injects Config; no viper / env reads inside this package.
//   - New returns a Cipher interface; no package-level singletons.
//   - Ciphertext formats vN: and env1: are the default write path; env2: is
//     opt-in via Config.Algorithm.
//   - Every ciphertext is bound to a caller-supplied aad that says where the
//     value lives, so it cannot be moved to another column or owner. Bind to
//     the owning row where its identity is known before the write.
package field
