# brideck-plugins

**BriDeck（舰桥）Tier 2 外部隔离插件官方生态仓**。

本仓库承载所有运行在 BriDeck 核心控制面之外的隔离插件（`runtime: "http"` Sidecar 服务与 `runtime: "command"` 降权单次命令插件）。与 Core 仓（`brideck`）保持严格的物理隔离与安全边界隔离。

---

## 核心安全红线

1. **零 `docker.sock` 访问**：本仓任何插件严禁直接打开、挂载或依赖 `/var/run/docker.sock`，严禁要求 `root` 或 `docker` 组权限。
2. **Scoped Token 最小权限回调**：插件仅允许通过 `BRIDECK_PLUGIN_API` + 每插件独立的 `BRIDECK_PLUGIN_TOKEN`（`Authorization: Bearer <token>`）调用 Core 开放的 `/api/plugin/*` 接口，严格受限于管理员授予的 `granted_scopes`，**严禁申请内建专用高危 scope（如 `docker:prune_safe`）**。
3. **声明式配置、零前端代码**：插件通过 `plugin.json` 的 `config_schema` 声明配置表单（仅使用 `string` / `secret` / `bool` / `number` / `select`），由 BriDeck Core 管理页（`#plugins`）统一渲染。
4. **零凭据泄露**：所有日志、错误堆栈与监控摘要强制脱敏，绝不输出 token、密码、私钥、敏感查询参数或带鉴权信息的 URL。
5. **Release 编译加固与归档安全**：Go 插件二进制发布构建强制启用 `CGO_ENABLED=0`、`-trimpath`、`-ldflags "-s -w"`（剥离符号表与 DWARF 调试信息），打为无绝对路径、无 `..`、无符号/硬链接的安全 `.tar.gz` 归档，产出 `SHA256SUMS` 与 `catalog.json` v1 索引，并兼容 `cosign` 签名流程。

---

## 官方插件列表

| 插件 ID | 名称 | HTTP Sidecar 默认端点 | Command 入口 | 核心能力 |
| :--- | :--- | :--- | :--- | :--- |
| [`cert-expiry-watch`](./plugins/cert-expiry-watch) | HTTPS/TLS 证书到期监控 | `http://127.0.0.1:19180/run` | `bin/cert-expiry-watch` | TLS 证书链校验与到期天数分级预警、SSRF 防护、KV 冷却去重与恢复通知 |
| [`dns-resolver-watch`](./plugins/dns-resolver-watch) | DNS 解析健康与延迟巡检 | `http://127.0.0.1:19181/run` | `bin/dns-resolver-watch` | 指定 DNS 解析器（A/AAAA/BOTH）可用性与响应延迟巡检、SSRF 硬拦截与恢复通知 |
| [`http-endpoint-probe`](./plugins/http-endpoint-probe) | HTTP/HTTPS 服务探活与状态监控 | `http://127.0.0.1:19182/run` | `bin/http-endpoint-probe` | HTTP/HTTPS GET 状态码与延迟探活、受控 3 跳重定向、64 KiB 响应截断、零查询参数凭据约束与 SSRF 硬拦截 |
| [`pve-nag-guard`](./plugins/pve-nag-guard) | PVE / PBS 去订阅弹窗与自动维护 | `http://127.0.0.1:19183/run` | `bin/pve-nag-guard` | 消费 M19 统一凭据库以受控 SSH 连接 Proxmox VE/PBS，默认只读 `check_only`，支持强制入站鉴权与可信出站绑定、TOFU/显式指纹防 MITM、`flock`+版本元数据绑定去弹窗/还原、写后回滚与结构化审计 |
| [`pve-node-health`](./plugins/pve-node-health) | Proxmox VE 节点、存储与备份健康巡检 | `http://127.0.0.1:19184/run` | `bin/pve-node-health` | 严格只读消费 M19 `pve_token` 凭据，通过 HTTPS GET 巡检 PVE 节点在线与 CPU/内存负载、存储池容量阈值及 `vzdump` 备份任务成败与时效，禁用重定向与明文 HTTP、内置 SSRF 防护与 KV 告警去重 |
| [`host-disk-smart`](./plugins/host-disk-smart) | 宿主机磁盘容量与 SMART 健康巡检 | `http://127.0.0.1:19185/run` | `bin/host-disk-smart` | 严格只读消费 M19 `ssh_key` / `ssh_password` 凭据，通过纯 Go SSH + TOFU/显式指纹校验巡检宿主机文件系统容量（`df`）与白名单块设备 SMART 健康状态、温度及错误计数，支持 `smartctl` 缺失优雅降级与受控并发隔离 |

---

## 仓库目录结构

```text
brideck-plugins/
├── .gitignore
├── Makefile                     # 统一 vet / test / verify-json / package / clean
├── PLUGIN_CONTRACT.md           # BriDeck M10-B 外部插件与 catalog.json v1 契约规范
├── README.md
├── scripts/
│   └── package-catalog.sh       # 跨架构加固构建、安全 .tar.gz 打包、SHA256SUMS 与 catalog.json v1 生成及核验
└── plugins/
    ├── cert-expiry-watch/       # HTTPS/TLS 证书链与到期监控
    ├── dns-resolver-watch/      # DNS 解析健康与延迟巡检
    ├── http-endpoint-probe/     # HTTP/HTTPS 服务探活与状态监控
    ├── pve-nag-guard/           # PVE / PBS 去订阅弹窗与自动维护（M19 凭据库）
    ├── pve-node-health/         # Proxmox VE 节点、存储与备份健康巡检（M19 pve_token 只读）
    └── host-disk-smart/         # 宿主机磁盘容量与 SMART 健康巡检（M19 SSH 只读）
```

---

## 本地验证与 `catalog.json` v1 打包

所有验证与打包均在本地执行（不依赖远端 CI）：

```bash
# 1. 静态检查（全部 6 款插件 go vet）
make vet

# 2. 全量单元测试与竞态检测（全部 6 款插件 go test -race）
make test

# 3. 校验全部插件 plugin.json 与 plugin.command.json 契约合法性与一致性
make verify-json

# 4. 多架构加固打包（默认 linux/amd64 + linux/arm64），产出至 dist/ 并自动核验：
#    - dist/<id>_<version>_<os>_<arch>.tar.gz
#    - dist/SHA256SUMS
#    - dist/catalog.json (schema_version: 1)
make package

# 可选：自定义 Release 下载基地址或单架构快速验证
bash scripts/package-catalog.sh \
  --base-url https://github.com/ydddj/brideck-plugins/releases/download/v1.0.0 \
  --out-dir dist \
  --arches linux/amd64

# 5. 清理本地构建产物，保持工作区洁净
make clean
```

---

## 契约与插件开发规范

新增或维护外部插件前，请完整阅读 [`PLUGIN_CONTRACT.md`](./PLUGIN_CONTRACT.md)。
