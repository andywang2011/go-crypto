# go-crypto AI development context

> Single source of truth. `AGENTS.md` is a symlink to this file.
> This repository is self-contained: every rule that binds a change to it is in
> this file, in [CONTRIBUTING.md](CONTRIBUTING.md) and in [doc.go](doc.go). The
> monorepo this library is developed in holds a wider authoring standard and a
> module index, but neither is published here and nothing here depends on them.

## Scope

- Root module `github.com/andywang2011/go-crypto`: cryptographic primitives — `aead`, `aesgcm`, `encrypt`, `keys` (with `keys/kms`), `field`, `pwhash`, `sign`, `pgp`, `secret`, `suite`.
- Nested module `gm/`: the Chinese national algorithms SM3 and SM4-GCM (no SM2), registered with `import _ ".../gm"`. It carries its own dependencies, so pull it in only when it is needed.
- Consumers: go-app-kit (field encryption), go-auth-kit (passwords and tokens), and demo-*.

## Commands

```bash
go build ./... && go test -race ./...
(cd gm && go test -race ./...)
go doc ./pwhash
```

## Design constraints (doc.go is the source of truth)

- The caller builds and passes `Config`. No environment reads — the one exception is `secret`, whose `env:` and `file:` reference resolver reads explicitly, by reference. No viper, no package-level singletons, and no imports of gin, go-app-kit or demo-*.
- Keys and passphrases never reach a log, a `String()`, a `%#v` or an error message (`encrypt`'s Key is unexported and redacted).
- All comparisons are constant time. `pwhash` accepts only current formats such as bcrypt and argon2; there is no legacy sha256 compatibility.
- Registering a suite twice must fail (`suite`). `modgraph_test.go` constrains the dependency graph.

## Rules for changing this library

- File boundaries (one file, one job): each subpackage's `config.go` holds only Config, options and constants; implementations are split by feature — one algorithm per file in `sign`, and separate files in `field` for the envelope, weak-key detection and the cipher implementation. Request and response types do not get a shared file of their own.
- A change to a ciphertext or hash format, or to verification semantics, is breaking → CHANGELOG plus a major version. A behaviour change → CHANGELOG, then ask the maintainer to tag.
- The root module and `gm` are tagged separately (`vX.Y.Z` and `gm/vX.Y.Z`). Do not touch the application side's `go.mod` and do not add a `replace`.
- Ask before adding an algorithm. Never implement a low-level primitive here — use the standard library or `x/crypto`.
- `examples/` is a separate module with a `replace` onto this checkout, and CI builds and vets it. A change to the API used by `examples/fieldcrypto` must update that program in the same commit, or CI fails. Verify with `cd examples && go vet ./... && go run ./fieldcrypto`.

## Document index

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · example_test.go · [CONTRIBUTING.md](CONTRIBUTING.md)
