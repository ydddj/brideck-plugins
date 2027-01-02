# pve-nag-guard — PVE / PBS 去订阅弹窗与自动维护

**BriDeck（舰桥）Tier 2 外部隔离插件（`api_version: 1`）**，通过 BriDeck **M19 统一凭据库**（`credentials:read`）以受控 SSH 连接 Proxmox VE（7/8/9）与 Proxmox Backup Server（2/3/4）节点，实现订阅弹窗的安全检测、幂等去除、apt 升级后自动自愈及从自动备份原子还原。

---

## 核心特性

1. **消费 M19 统一凭据库，零凭据落盘泄露**：
   - 运行时仅通过 `GET $BRIDECK_PLUGIN_API/credentials/{credential_id}`（`Authorization: Bearer <token>`）按需拉取管理员显式授权的 `ssh_key`（支持无口令或带 `passphrase` 的 OpenSSH/PEM 私钥）或 `ssh_password` 凭据；
   - `secret`、`passphrase` 与 `plugin_token` 仅驻留内存并在构造 `ssh.AuthMethod` 后立即清空引用，严禁输出至 `stdout`/`stderr`/`RunResult`/KV/`notify`/`monitors`。
2. **严格 SSH 主机指纹校验与防 MITM（绝不使用 `InsecureIgnoreHostKey`）**：
   - 优先常量时间比对 `known_host_fingerprints` 显式 SHA256 指纹白名单；
   - 未配置显式指纹且开启 `tofu_trust_on_first_use` 时，首次连接将公钥 SHA256 指纹持久化至插件 KV（键 `hk_<sha256(host:port)[:16]>`），后续强制比对，指纹变化立即 **Fail-Closed** 拒绝连接并触发 `hostkey_mismatch` 告警；
   - 关闭 TOFU 且无显式指纹时直接 **Fail-Closed** 拒绝连接（`hostkey_untrusted`）。
3. **纯 Go 内存 JS 精准补丁引擎（抗 apt 升级自愈、幂等、可逆、零 shell 注入）**：
   - 目标文件路径代码硬编码白名单：`/usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js`（零用户输入拼接进远端命令）；
   - 读取原文到插件 Go 内存（上限 2 MiB），校验 `checked_command`、`gettext('No valid subscription')` 锚点及配对 `else { ... orig_cmd() ... }` 分支；已含幂等标记 `/* brideck:pve-nag-guard */` 或已被外部去除时幂等跳过；无法匹配预期结构时 **Fail-Closed** 返回 `pattern_unmatched`，绝不盲改破坏 WebUI；
   - 写入阶段采用「`flock` 节点级串行锁 -> 持锁复核原文件 SHA-256 防 `apt upgrade` 并发漂移 -> `mktemp` 唯一临时文件原子备份 `.brideck.bak` 与伴生版本元数据 `.brideck.meta` -> 原子 `mv` 替换 -> `flock` 锁内原子回读工具包版本与内容复核」流程；若回读发现 `proxmox-widget-toolkit` 版本变化或已换入合法新版 `proxmoxlib.js`，严禁触发旧备份回滚并完整保留新文件；仅当版本未变且文件确为损坏时才触发持锁三重校验回滚并严格核验原摘要；
   - 写模式（`patch` / `restore` 且 `dry_run=false`）强制要求在插件配置 `targets` 中显式指定目标节点（非 22 端口须写 `host:port`，未写端口固定为 `22`），严禁隐式回退可变的 M19 凭据 `target_hint` 或 `port`（`check_only` 与 `dry_run` 只读预检保留回退便利）；
   - `restore` 模式严格校验 `.brideck.meta` 中的 `package_version` 与当前已安装 `proxmox-widget-toolkit` 版本完全一致，版本不匹配或元数据缺失立即 Fail-Closed 拒绝还原；定时触发（`trigger=schedule`）严禁执行 `restore` 模式。
4. **严格 `dry_run` 零副作用与 SSRF 防线**：
   - `dry_run: true` 仅执行只读探测与补丁预演判定，**严禁修改远端文件、严禁重启服务、严禁写入 KV（含 TOFU 键）、严禁发送通知**；
   - 支持 RFC1918 私网与内网域名（典型 Homelab PVE/PBS 部署），无条件硬拦截 `0.0.0.0`/`::`、链路本地（`169.254.0.0/16`、`fe80::/10`）、云元数据地址（`169.254.169.254`、`169.254.170.2`、`100.100.100.200`、`fd00:ec2::254`）、广播与组播地址。

---

## 配置项说明（`config_schema`）

| 字段 Key | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `credential_id` | `string` (`format: credential_ref`) | 必填 | BriDeck M19 凭据 ID（`cred_<16hex>`，须为 `ssh_key` 或 `ssh_password` 且已授权本插件） |
| `targets` | `string` | 空 | 逗号/换行分隔的 `host` 或 `host:port`（含 `[::1]:22`），上限 16 个；写模式（`patch`/`restore` 非 `dry_run`）必须显式填写且未写端口固定按 `22` 连接（非 22 端口须写 `host:port`），严禁回退凭据 `target_hint`/`port`；仅 `check_only` 或 `dry_run` 留空时回退凭据 `target_hint`/`port` |
| `mode` | `select` | `check_only` | `check_only`（默认，仅巡检告警不写远端）/ `patch`（检测并自动去弹窗）/ `restore`（从 `.brideck.bak` 还原，仅限手动二次确认触发，严禁 `schedule` 定时执行） |
| `reload_proxy` | `bool` | `true` | 补丁写入或还原后自动执行 `systemctl reload-or-restart pveproxy` / `proxmox-backup-proxy` |
| `known_host_fingerprints` | `string` | 空 | 可选显式指纹白名单（`host:port=SHA256:...` 或 `host=SHA256:...`，逗号/换行分隔） |
| `tofu_trust_on_first_use` | `bool` | `true` | 无显式指纹时首次信任并锁定公钥 SHA256 指纹到插件 KV，后续强校验防 MITM |
| `timeout_seconds` | `number` | `8` | 单目标 SSH 握手与文件操作超时秒数（`2`–`15`） |
| `cooldown_minutes` | `number` | `60` | 同目标同异常状态告警冷却分钟数（`0`–`10080`） |
| `notify_on_change` | `bool` | `true` | 补丁/还原生效、检测到未补丁或主机指纹/连接异常时经 BriDeck 门铃发送通知 |
| `plugin_token` | `secret` | 空 | Core 令牌交接字段（`http` 注入 `X-BriDeck-Plugin-Token`，`command` 注入 `BRIDECK_PLUGIN_TOKEN`） |

---

## 运行方式

### 1. Command 隔离单次执行模式（默认，推荐）

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/pve-nag-guard ./cmd/pve-nag-guard
```

搭配 `plugin.command.json` 注册到 BriDeck Core，由 Core 以非 root 降权子进程执行（总超时预算 27s，受 Core 30s 硬上限约束），支持 `dry_run` 预演与定时巡检自愈。

### 2. HTTP Sidecar 常驻模式

```bash
BRIDECK_PLUGIN_API="http://127.0.0.1:8080/api/plugin" \
BRIDECK_PLUGIN_TOKEN="<core-scoped-token>" \
PVE_NAG_GUARD_TOKEN="<inbound-shared-token>" \
  ./bin/pve-nag-guard --mode http --listen 127.0.0.1:19183
```

- **强制入站鉴权（Fail-Closed）**：必须通过 `--token` 或环境变量 `PVE_NAG_GUARD_TOKEN` 配置非空入站共享令牌；令牌缺失时进程拒绝启动（直接调用 `/run` 返回 `503 Service Unavailable`），令牌不匹配返回 `401 Unauthorized`。
- **可信出站回调绑定（Fail-Closed）**：出站 Core 回调严格绑定部署注入的 `BRIDECK_PLUGIN_API` 与 `BRIDECK_PLUGIN_TOKEN`，严禁 HTTP 请求体中的 `api_url` / `api_token` 覆盖部署级回调目标或将部署级令牌外发至未授权端点。
- 健康检查：`GET http://127.0.0.1:19183/healthz`
- 执行入口：`POST http://127.0.0.1:19183/run`（请求头携带 `X-BriDeck-Plugin-Token`）

---

## 申请的最小权限 Scopes

- `credentials:read`：按 `credential_id` 读取管理员显式授权的 SSH 凭据
- `kv:read` / `kv:write`：保存 TOFU 主机指纹（`hk_<hash>`）与告警冷却状态（`alert_state`）
- `notify:send`：推送变更维护通知、故障告警与恢复通知
- `monitors:report`：上报脱敏后的节点维护状态摘要

> 严禁且绝不访问 `/var/run/docker.sock`，绝不申请 `docker:prune_safe`。
