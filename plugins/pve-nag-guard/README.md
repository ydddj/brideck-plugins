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
   - 写入阶段采用「先原子备份 `.brideck.bak` -> stdin 管道写 `.brideck.tmp` -> 字节数与权限核对 -> 原子 `mv` 替换 -> 回读 SHA-256 与标记校验」流程，并在 `reload_proxy: true` 时平滑重载检测到的 `pveproxy` / `proxmox-backup-proxy`。
4. **严格 `dry_run` 零副作用与 SSRF 防线**：
   - `dry_run: true` 仅执行只读探测与补丁预演判定，**严禁修改远端文件、严禁重启服务、严禁写入 KV（含 TOFU 键）、严禁发送通知**；
   - 支持 RFC1918 私网与内网域名（典型 Homelab PVE/PBS 部署），无条件硬拦截 `0.0.0.0`/`::`、链路本地（`169.254.0.0/16`、`fe80::/10`）、云元数据地址（`169.254.169.254`、`169.254.170.2`、`100.100.100.200`、`fd00:ec2::254`）、广播与组播地址。

---

## 配置项说明（`config_schema`）

| 字段 Key | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `credential_id` | `string` (`format: credential_ref`) | 必填 | BriDeck M19 凭据 ID（`cred_<16hex>`，须为 `ssh_key` 或 `ssh_password` 且已授权本插件） |
| `targets` | `string` | 空 | 逗号/换行分隔的 `host` 或 `host:port`（含 `[::1]:22`），上限 16 个；留空时自动回退使用凭据 `target_hint` |
| `mode` | `select` | `patch` | `patch`（检测并自动去弹窗）/ `check_only`（仅巡检告警不写远端）/ `restore`（从 `.brideck.bak` 还原） |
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
./bin/pve-nag-guard --mode http --listen 127.0.0.1:19183 --token "<shared-token>"
```

- 健康检查：`GET http://127.0.0.1:19183/healthz`
- 执行入口：`POST http://127.0.0.1:19183/run`（请求头携带 `X-BriDeck-Plugin-Token`）

---

## 申请的最小权限 Scopes

- `credentials:read`：按 `credential_id` 读取管理员显式授权的 SSH 凭据
- `kv:read` / `kv:write`：保存 TOFU 主机指纹（`hk_<hash>`）与告警冷却状态（`alert_state`）
- `notify:send`：推送变更维护通知、故障告警与恢复通知
- `monitors:report`：上报脱敏后的节点维护状态摘要

> 严禁且绝不访问 `/var/run/docker.sock`，绝不申请 `docker:prune_safe`。
