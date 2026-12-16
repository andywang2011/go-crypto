---
name: go-crypto-dev
description: >-
  Modify, extend, or fix the go-crypto library (aead, encrypt, keys, field,
  pwhash, sign, pgp, secret, suite, gm). Use when the user asks to change
  go-crypto itself or a crypto defect traces back to it. Not for demo-* code that merely calls it.
---

# Working on the go-crypto library

[CLAUDE.md](../../../CLAUDE.md) is the single source of truth; the
contributor rules are in [CONTRIBUTING.md](../../../CONTRIBUTING.md).

## Hard rules

- No environment reads (the `secret` reference resolver is the exception) and no singletons. Keys never reach a log, a `String()` or an error.
- Comparisons are constant time. Never implement a primitive here. Ask before adding an algorithm.
- A format change is breaking: CHANGELOG, then ask the maintainer to tag. Do not touch the application side's `go.mod`.

## Procedure

1. Read `doc.go` and `go doc ./<subpackage>`.
2. Implement, with tests — including known-answer vectors and tampering cases.
3. Keep `doc.go`, `example_test.go` and `CHANGELOG.md` in step.
4. Run `go build ./... && go test -race ./...`, then the same inside `gm/`.
