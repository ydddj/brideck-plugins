# pve-node-health

**BriDeck（舰桥）Tier 2 外部隔离官方插件 — PVE 节点与存储/备份健康巡检（严格只读）**。

本插件完全运行于 BriDeck 核心控制面之外（零 `/var/run/docker.sock`、零宿主机写操作），通过 BriDeck **M19 统一凭据库** 消费只读 `pve_token` 凭据，仅使用 HTTPS `GET` 巡检 Proxmox VE 集群节点、存储池与 `vzdump` 备份任务健康状态。

---

## 核心能力与安全红线

1. **严格只读 HTTPS `GET` 巡检**：
   - `GET /api2/json/nodes`：检测各节点在线状态、CPU 使用率、内存使用率与运行时间；
   - `GET /api2/json/cluster/resources?type=storage`：检测各存储池可用性（`status == "available"`）与使用率阈值（`storage_warn_pct` 默认 85%，`storage_crit_pct` 默认 95%）；
   - `GET /api2/json/cluster/tasks`：过滤 `type=vzdump` 备份任务，检测最近一次备份成败、近期失败数与距今时效（`backup_max_age_hours` 默认 48 小时，设为 `0` 关闭陈旧检查）。
2. **M19 `pve_token` 强类型鉴权与零泄露**：
   - 强校验所选凭据类型为 `pve_token` 且 `username`（tokenID）与 `secret` 均非空；
   - 仅在内存构造 `Authorization: PVEAPIToken=<tokenID>=<secret>`，严禁写入日志、错误堆栈、KV、monitors 或通知；
   - 禁止所有 HTTP 重定向（防止跨源泄露 `Authorization` 头），单响应上限 `2 MiB`。
3. **SSRF 与端点防线**：
   - `base_url` 留空时回退凭据 `target_hint`（自动补全 `https://` 与 `:8006`）；
   - 严禁明文 `http://`、userinfo（`@`）、查询参数（`?`）、片段（`#`）与自定义路径注入；
   - 无条件硬拦截 `0.0.0.0/::`、云元数据（`169.254.169.254` / `169.254.170.2` / `100.100.100.200` / `fd00:ec2::254`）、广播、link-local 与组播地址，并固定解析后 IP 拨号防 DNS 重绑定；
   - `tls_insecure_skip_verify` 默认 `false`（严格校验 TLS 1.2+ 证书）。
4. **Tier 2 四阶段回调与防告警风暴**：
   - `GetKV` → 阶段一 `PutKV` 落盘核心健康态 → 阶段二 `monitors:report` → 阶段三独立限时子 context 串行 `notify:send`（仅状态变更、超出冷却或恢复时触发）→ 阶段四送达后回写冷却/恢复 KV；`dry_run=true` 零副作用。

---

## 配置参数（`config_schema`）

| 字段 Key | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `credential_id` | `string` (`format: credential_ref`) | 必填 | BriDeck M19 `pve_token` 只读凭据 ID（`cred_<16hex>`） |
| `base_url` | `string` | 空 | 可选 HTTPS 端点（支持 `https://host:8006` 或 `host[:port]`）；留空回退凭据 `target_hint` |
| `tls_insecure_skip_verify` | `bool` | `false` | 自签证书场景按需开启，默认严格校验 |
| `storage_warn_pct` | `number` | `85` | 存储池使用率预警阈值（1–99） |
| `storage_crit_pct` | `number` | `95` | 存储池使用率严重阈值（2–100，须大于预警阈值） |
| `backup_max_age_hours` | `number` | `48` | 最近一次成功 `vzdump` 备份最大间隔（小时），`0` 关闭陈旧检查 |
| `timeout_seconds` | `number` | `8` | 单次 HTTPS GET 超时（2–15 秒） |
| `cooldown_minutes` | `number` | `60` | 同状态告警冷却时间（0–10080 分钟） |
| `notify_on_change` | `bool` | `true` | 仅状态变更/严重异常/恢复时推送通知 |
| `plugin_token` | `secret` | 空 | Core 令牌交接字段 |

---

## 运行模式

```bash
# Command 模式（stdin JSON -> stdout JSON，默认总超时 27s）
BRIDECK_PLUGIN_API="http://127.0.0.1:8080/api/plugin" \
BRIDECK_PLUGIN_TOKEN="<scoped-token>" \
./bin/pve-node-health --mode command < request.json

# HTTP Sidecar 模式（强制非空入站鉴权令牌，监听 127.0.0.1:19184）
BRIDECK_PLUGIN_API="http://127.0.0.1:8080/api/plugin" \
BRIDECK_PLUGIN_TOKEN="<scoped-token>" \
PVE_NODE_HEALTH_TOKEN="<inbound-shared-token>" \
./bin/pve-node-health --mode http --listen 127.0.0.1:19184
```
