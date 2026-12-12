# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-12

### Security

- `secret`: `ref:file:` paths must now be absolute, contain no `..`, name a regular file and be at most `MaxFileBytes` (64 KiB). New `ResolveWith` and `Options.FileRoot` confine file references to one directory using `os.Root`, so neither `..` nor symlinks can escape it. Behaviour change: relative `ref:file:` paths are rejected.
- `pgp`: `DecryptBytes` caps the plaintext at `MaxDecryptedBytes` (64 MiB) and returns `ErrTooLarge`, closing a decompression-bomb path.

## [0.4.0] - 2026-12-12

### Removed (BREAKING)

- `pwhash`: the legacy `sha256(password+salt)` verification path and `LegacySHA256` are gone. `Verify`, `VerifyContext` and `Hasher.Verify*` lose their `legacySalt` argument; an unrecognized hash format now simply does not verify. argon2id and bcrypt are still accepted (bcrypt matches report `needsUpgrade`).
- `encrypt.New` (copy constructor) and the exported `Service.Key` field.
- `CODE_OF_CONDUCT.md` and `CONTRIBUTING.md` from the repository.

### Security

- `encrypt.Service` keeps its key unexported and never prints it via `%v`, `%+v` or `%#v`; a nil service returns `ErrInvalidKeySize` instead of panicking.
- `aesgcm` / `encrypt` docs state the random-nonce message limit (about 2^32 per key).

### Added

- Tests for the `encrypt` package (round trip, wrong key, tampering, key redaction).

### Changed

- `go` directive raised to 1.27.5 (including the `gm` module); `suite/review_p2_test.go` renamed `duplicate_registration_test.go`; stale references to go-libs removed.

## [0.3.0] - 2026-12-11

### Changed (breaking)

- `suite.Register` panics on a duplicate ID, like `aead.Register` (P2 B28).
- Removed `cmd/recrypt`. It never re-encrypted anything and its dry run printed the normalized plaintext (P2 B94).

### Security

- **Breaking:** `aead.Register` panics on a duplicate ID instead of replacing the algorithm (ARC-004).
- `sign.CanonicalString` percent-encodes `%`, `&`, `=` (SEC-011).
- `field.NormalizePhoneE164` / `NormalizeEmail` fold full-width characters and non-ASCII digits (I18-001). Blind indexes of values stored in those forms change.
- **Breaking:** `field.Cipher.Encrypt` and `Decrypt` take a required `aad` string (SEC-009). It is authenticated together with the format and key label / algorithm ID, so a ciphertext only decrypts where it was written. Empty `aad` returns `ErrMissingAAD`; `field.Context` builds unambiguous multi-part values. Ciphertexts written without an aad no longer decrypt: re-create or re-encrypt them. Blind indexes are unchanged.
- **Breaking:** `field.New` rejects a `BlindIndexKey` that equals any entry in `Keys` or the `LocalKEKProvider` KEK, in every environment (ADV-005).
- `pwhash` argon2id verification no longer trusts the stored hash shape (S-016). The hash segment must be exactly 32 bytes; the KDF output length is fixed at 32 instead of being taken from storage, so an empty segment no longer panics and a truncated segment can no longer shrink the comparison. Non-positive or unparsable `m`/`t`/`p`, bad base64, wrong segment count, or an unsupported version return the new `ErrMalformedHash` (previously `false, nil`).
- `field.New` rejects weak keys when `Env` is empty or not exactly `dev`, `test`, or `local` (S-022). `AllowInsecureDevKeys` is ignored for every other label, including production. Weak keys include identical bytes, arithmetic sequences, repeated blocks, Shannon entropy below 3.5 bits, and keys whose bytes are all printable ASCII.

### Fixed

- S-102: `keys.LocalKEKProvider` wraps 16-byte DEKs too, like `field.LocalKEKProvider`.
- `field.LocalKEKProvider` now wraps and unwraps 16-byte DEKs as well as 32-byte ones, so env2 field encryption with the GM suite (`sm4gcm`) works with a local KEK (S-102). Other sizes are still rejected. After unwrapping, env1 requires a 32-byte DEK and env2 requires the length declared by the algorithm. The KEK stays AES-256-GCM. Cloud KMS adapters are unchanged.

### Changed

- **Breaking:** `pwhash.Verify` and `(*Hasher).Verify` now return `(ok, needsUpgrade bool, err error)` instead of silently dropping `ErrBusy`, `ErrParamsTooLarge`, and `ErrMalformedHash` (S-016).
- Removed the `go-libs` requirement from `go.mod` (S-084). The only import was in `pgp/pgp_test.go`; the test now uses this module's `pgp` package. `go-crypto` no longer depends on any other `go-*` module, which removes the `go-crypto` <-> `go-libs` module cycle. Tag `go-crypto` before `go-libs`.

## [0.2.1] - 2026-11-30


### Added

- Nested module `go-crypto/gm` (GM/T Chinese national standards): SM3, HMAC-SM3, SM4-GCM via `github.com/emmansun/gmsm`; blank-import registers `suite.GM` and AEAD `sm4gcm`.
- `suite.Register` / `suite.ErrNotAvailable` when GM is not imported.
- `pwhash.NewHasher(cfg)` with instance-scoped semaphore and configurable argon2id `Time`/`Memory`/`Threads`.

### Changed

- Default argon2id time parameter `t` raised from 1 to 2; package-level `Hash`/`Verify` still use `DefaultConfig`. Legacy `t=1` hashes continue to verify.


## [0.2.0] - 2026-11-29

### Added

- `secret` ref: resolver (env/file; kms/vault via Resolver)
- `keys/kms` port + `keys/kms/fake`
- `field.BlindIndexer` (versioned bN: indexes; Cipher.BlindIndex unchanged)
- `cmd/recrypt` dry-run/batch/cursor CLI skeleton
- `pwhash` argon2id + legacy sha256 + bcrypt verify
- `sign` HMAC/Ed25519/ECDSA/RSA + CanonicalString
- `pgp` (from go-libs/cryptox/pgp), `aesgcm`, `encrypt`, `suite` (global; gm reserved)


## [0.1.0] - 2026-11-29

### Added

- Initial release: `aead` (aes256gcm, chacha20poly1305), `keys` (LocalKEKProvider, Keyring), `field` (migrated from go-app-kit/fieldcrypt with golden-vector compatibility).
- Optional `env2:` ciphertext when `field.Config.Algorithm` is set; default write path stays `vN:` / `env1:`.
- Fail-closed weak-key rejection when `Config.Env` is non-empty (empty Env keeps legacy permissive behavior).
