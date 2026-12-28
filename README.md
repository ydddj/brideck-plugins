# brideck-plugins

**BriDeck（舰桥）Tier 2 外部隔离插件官方生态仓**。

本仓库承载所有运行在 BriDeck 核心控制面之外的隔离插件（`runtime: "http"` Sidecar 服务与 `runtime: "command"` 降权单次命令插件）。与 Core 仓（`brideck`）保持严格的物理隔离与安全边界隔离。

---

## 核心安全红线

1. **零 `docker.sock` 访问**：本仓任何插件严禁直接打开、挂载或依赖 `/var/run/docker.sock`，严禁要求 `root` 或 `docker` 组权限。
2. **Scoped Token 最小权限回调**：插件仅允许通过 `BRIDECK_PLUGIN_API` + 每插件独立的 `BRIDECK_PLUGIN_TOKEN`（`Authorization: Bearer <token>`）调用 Core 开放的 `/api/plugin/*` 接口，严格受限于管理员授予的 `granted_scopes`，**严禁申请内建专用高危 scope（如 `docker:prune_safe`）**。
3. **声明式配置、零前端代码**：插件通过 `plugin.json` 的 `config_schema` 声明配置表单（仅使用 `string` / `secret` / `bool` / `number` / `select`），由 BriDeck Core 管理页（`#plugins`）统一渲染。
4. **零凭据泄露**：所有日志、错误堆栈与监控摘要强制脱敏，绝不输出 token、密码、私钥或带鉴权信息的 URL。
5. **Release 编译加固**：Go 插件二进制发布构建强制启用 `CGO_ENABLED=0`、`-trimpath`、`-ldflags "-s -w"`（剥离符号表与 DWARF 调试信息），产出 `SHA256SUMS` 校验和文件，并兼容 `cosign` 签名流程。

---

## 仓库目录结构

```text
brideck-plugins/
├── .gitignore
├── Makefile                  # 统一 vet / test / 加固静态构建 / JSON 清单校验
├── PLUGIN_CONTRACT.md        # BriDeck M10-B 外部插件完整契约规范（api_version: 1）
├── README.md
└── plugins/
    └── cert-expiry-watch/    # 首个官方外部隔离插件：HTTPS/TLS 证书链与到期监控
        ├── README.md
        ├── plugin.json           # 默认 HTTP Sidecar 清单
        ├── plugin.command.json   # Command 隔离单次执行清单样例
        ├── go.mod                # 纯 Go 标准库，零第三方依赖
        ├── cmd/cert-expiry-watch/
        └── internal/
```

---

## 本地验证与加固构建

所有验证与打包均在本地执行（不依赖远端 CI）：

```bash
# 1. 静态检查（go vet）
make vet

# 2. 全量单元测试与竞态检测（go test -race）
make test

# 3. 校验全部插件清单 JSON 合法性与契约字段
make verify-json

# 4. Release 加固静态构建（产出至 dist/ 并生成 SHA256SUMS，不污染 Git 工作区）
make build

# 5. 清理本地构建产物
make clean
```

---

## 契约与插件开发规范

新增或维护外部插件前，请完整阅读 [`PLUGIN_CONTRACT.md`](./PLUGIN_CONTRACT.md)。
