// Package field provides versioned field encryption, envelope encryption, and
// blind indexes. It is the canonical home for the former go-app-kit/fieldcrypt API.
//
// Design constraints:
//   - Caller injects Config; no viper / env reads inside this package.
//   - New returns a Cipher interface; no package-level singletons.
//   - Ciphertext formats vN: and env1: remain the default write path for
//     rolling-upgrade compatibility; env2: is opt-in via Config.Algorithm.
package field
