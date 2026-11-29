# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-11-29

### Added

- Initial release: `aead` (aes256gcm, chacha20poly1305), `keys` (LocalKEKProvider, Keyring), `field` (migrated from go-app-kit/fieldcrypt with golden-vector compatibility).
- Optional `env2:` ciphertext when `field.Config.Algorithm` is set; default write path stays `vN:` / `env1:`.
- Fail-closed weak-key rejection when `Config.Env` is non-empty (empty Env keeps legacy permissive behavior).
