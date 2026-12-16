# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.2] - 2026-12-16

### Documentation

- Added runnable `Example*` coverage for the entry points an application actually calls: `pwhash` (hash and verify, `DummyVerify` for account enumeration, `NewHasher` concurrency bounds), `field` (blind-index lookup, `Context` aad binding, masking), `sign` (`CanonicalV2` as the cross-language signing specification, constant-time verify) and `keys` (envelope wrap/unwrap). One example grew to nine; each asserts its output, so they run as tests.
- Added `examples/fieldcrypto`, a standalone program covering a scenario the README cannot show in one snippet. It is a separate module with a `replace` onto this checkout, and CI builds and vets it, so it cannot go stale.
- `README.md` carries the standard badge row (pkg.go.dev, the `test` workflow, the licence), so the published repository states its build and licence status up front.
- The `Examples` section now states where runnable examples are, rather than asking the reader to go looking in the test files.
- The AI agent-context files (`CLAUDE.md` / `AGENTS.md`, `.claude/skills/*/SKILL.md`, `.cursor/rules/*.mdc`) are now in English, so a consumer's coding agent can read the architecture rules it is expected to follow. `scripts/check_no_han.py` no longer exempts them, and now also covers `.mdc` and `.sql`, so this cannot regress.
- Agent-context files (`CLAUDE.md` / `AGENTS.md`, `.claude/skills/*/SKILL.md`, `.cursor/rules/*.mdc`) no longer link to monorepo files that are not published with this repository; those references are now plain text. The `.cursor/rules` glob matches this repository's own files instead of a path that only exists in the monorepo.

## [0.6.1] - 2026-12-15

### Security

- `golang.org/x/crypto` v0.58.0 → v0.61.0: clears GO-2026-5932 from the module graph (govulncheck found it unreachable from this module's code).

## [0.6.0] - 2026-12-14

### Security

- `sign`: ECDSA signer and verifier refuse curves below P-256 (`ErrWeakKey`).
- `field`: `Encrypt` refuses values above `MaxPlaintextBytes` (1 MiB) and `Decrypt` refuses ciphertexts above the matching length (`ErrTooLarge`).
- `pwhash`: a stored hash longer than 512 bytes is `ErrMalformedHash` without being split or decoded; `NewHasher` clamps cost parameters to the limits `Verify` enforces (it could produce hashes it then refused), and `Config.Validate` reports such a config.
- `pgp`: `ErrBlockTypeInvalid` message is now `pgp: armor block type mismatch`.
- `keys`: documented the KEK wrap-count limit of random 96-bit nonces.

### Security

- `sign.HMACSHA256` with an empty `Key` now returns `ErrEmptyKey` from `Sign` and `Verify`. HMAC with an empty key is a valid MAC that anyone can compute, so a missing secret used to accept forged signatures.
- `sign.Ed25519Signer` / `Ed25519Verifier` return `ErrInvalidKey` for a key of the wrong length (the standard library panics), and the ECDSA and RSA signers and verifiers return it for a nil key instead of dereferencing it.
- `sign.RSASigner` / `RSAVerifier` reject RSA keys shorter than `MinRSABits` (2048) with `ErrWeakKey`, and an unknown `RSAMode` with `ErrInvalidKey` instead of silently using PKCS#1 v1.5. **Behaviour change.**
- `field.BlindIndexer.Index` rejects a key that is not 32 bytes, and `Candidates` skips such keys. An empty key made the blind index an unkeyed hash that can be enumerated for phone numbers and emails.
- `field.New` now also refuses a `BlindIndexKey` equal to the KEK of a `keys.LocalKEKProvider`; before, only the `field` copy of the type was checked.
- `pwhash.Hash` rejects passwords longer than `MaxPasswordBytes` (1024) with `ErrPasswordTooLong`; `Verify` reports such a password as not matching. **Behaviour change.**

### Added

- `pwhash.Verify` sets `needsUpgrade` for a matching argon2id hash made with a lower memory or time cost than the Hasher's `Config`, not only for bcrypt, so stored hashes follow a cost increase.
- `pwhash.DummyVerify` / `Hasher.DummyVerify`: spends the cost of one verification, for the "no such user" branch of a login, so response time does not reveal which accounts exist.
- `keys.LocalKEKProvider.KEKEquals`.
- `sign.ErrEmptyKey`, `sign.ErrInvalidKey`, `sign.ErrWeakKey`, `sign.MinRSABits`.

### Changed

- `field.KeyProvider` and `field.LocalKEKProvider` are now aliases of `keys.KeyProvider` and `keys.LocalKEKProvider` (the two copies were identical). Existing code keeps compiling and the wrapped-key format is unchanged; error messages from the KEK provider now start with `keys:` instead of `field:`.
- `keys.Keyring.Versions` returns the versions sorted instead of in map order.

### Internal

- Files regrouped by responsibility: `field/config.go` (478 lines) is split into `config.go`, `aes_cipher.go`, `envelope.go` and `weakkey.go`; `sign` has one file per algorithm; `pwhash`, `encrypt` and `secret` keep their configuration in `config.go`; `keys/local.go` holds the local KEK provider. No behaviour change from the moves.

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
