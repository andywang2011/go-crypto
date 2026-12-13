# go-crypto AI 开发上下文

> 单一事实源（中文）。`AGENTS.md` 是指向本文件的符号链接。
> monorepo 规则见 [../AGENTS.md](../AGENTS.md)；建库/发布规范见 [../docs/GO_LIBS.md](../docs/GO_LIBS.md)；职责索引见 [../GO_MODULES.md](../GO_MODULES.md)。

## 定位

- 根 module `github.com/andywang2011/go-crypto`：密码学原语（aead / aesgcm / encrypt / keys / field / pwhash / sign / pgp / secret / suite）。
- 嵌套 module `gm/`（国密 SM3/SM4-GCM（无 SM2），`import _ ".../gm"` 注册）：带自己的依赖，需要才引入。
- 消费方：go-app-kit（字段加密）、go-auth-kit（密码/令牌）、demo-*。

## Commands

```bash
go build ./... && go test -race ./...
(cd gm && go test -race ./...)
go doc ./pwhash
```

## 设计约束（doc.go 为事实源）

- 调用方构造并传入 Config；不读 env（仅 `secret` 的 `env:` / `file:` 引用解析器按引用显式读取）；无 viper / 无包级单例 / 不 import gin、go-app-kit、demo-*。
- 密钥与口令不进日志、`String()`、`%#v`、错误信息（`encrypt` 的 Key 已私有并脱敏）。
- 比较一律常量时间；`pwhash` 只接受 bcrypt/argon2 等现行格式，无历史 sha256 兼容。
- 套件重复注册必须报错（`suite`）；`modgraph_test.go` 约束依赖图。

## 改库规则

- 文件边界（详见 [../docs/GO_LIBS.md](../docs/GO_LIBS.md) “File boundaries”）：各子包 `config.go` 只放 Config/选项/常量；实现按功能分文件（`sign` 一个算法一个文件，`field` 的 envelope、弱密钥检测、cipher 实现各自成文件）；入参/出参类型不另建公共文件。

- 密文/哈希格式、校验语义变更 = 破坏性 → CHANGELOG + major；行为变更 → CHANGELOG + 提醒人打 tag。
- 根 module 与 `gm` 分开打 tag（`vX.Y.Z` / `gm/vX.Y.Z`）；不碰应用侧 go.mod、不加 replace。
- 新算法先问人；不自实现底层原语，用标准库 / x/crypto。

## 文档索引

[doc.go](doc.go) · [README.md](README.md) · [CHANGELOG.md](CHANGELOG.md) · example_test.go · [../docs/GO_LIBS.md](../docs/GO_LIBS.md)
