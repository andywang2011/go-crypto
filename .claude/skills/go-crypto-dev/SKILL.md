---
name: go-crypto-dev
description: >-
  Modify, extend, or fix the go-crypto library (aead, encrypt, keys, field,
  pwhash, sign, pgp, secret, suite, gm). Use when the user asks to change
  go-crypto itself or a crypto defect traces back to it. Not for demo-* code that merely calls it.
---

# go-crypto 库开发

事实以 [CLAUDE.md](../../../CLAUDE.md) 为单一事实源；通用规范见 [docs/GO_LIBS.md](../../../../docs/GO_LIBS.md)。

## Hard rules

- 不读 env（secret 引用除外）、无单例；密钥不进日志/`String()`/错误。
- 常量时间比较；不自实现原语；新算法先问人。
- 格式变更 = 破坏性：CHANGELOG + 提醒人打 tag；不碰应用侧 go.mod。

## 流程

1. 读 doc.go + `go doc ./<sub>`。
2. 实现 + 测试（含已知答案和篡改用例）。
3. 同步 doc.go / example_test.go / CHANGELOG.md。
4. `go build ./... && go test -race ./...`，再测 `gm/`。
