# Changelog

## [Unreleased]

## [0.1.4] - 2026-12-15

Requires go-crypto v0.6.1.

### Changed

- `github.com/emmansun/gmsm` v0.45.4 → v0.45.5; indirect `golang.org/x/crypto` v0.61.0.

## [0.1.3] - 2026-12-14

## [0.1.1] - 2026-12-11

### Changed
- Requires go-crypto@v0.3.0.

## [0.1.0] - 2026-11-30

### Added

- Initial nested module: SM3 / HMAC-SM3 / SM4-GCM (via `github.com/emmansun/gmsm`).
- `init` registers AEAD `sm4gcm` and `suite.GM` into parent `go-crypto`.

