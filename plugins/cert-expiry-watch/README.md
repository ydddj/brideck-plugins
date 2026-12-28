# cert-expiry-watch

BriDeck（舰桥）首个官方 Tier 2 外部隔离插件：**HTTPS/TLS 证书链与到期监控**。

- **纯 Go 标准库实现**：零第三方依赖、零 shell 拼接、零 `/var/run/docker.sock` 访问。
- **SSRF 与 DNS Rebinding 防护**：在 `DialContext` 中解析并校验真实目标 IP，默认拦截回环与 RFC1918 私网；即使开启 `allow_private_targets`，仍**始终硬拦截** `169.254.0.0/16`、`fe80::/10`、unspecified 与 multicast 地址。
- **双模式运行**：支持 `http` Sidecar 常驻服务与 `command` 隔离单次命令执行，完整兼容 BriDeck `api_version: 1` 插件契约。
- **Dry-Run 零副作用**：`dry_run: true` 时执行只读证书探测并返回完整报告，不写 KV、不发通知、不上报状态。

---

## 配置项（`config_schema`）

| 配置键 | 类型 | 默认值 | 范围/校验 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `targets` | `string` | （必填） | 逗号或换行分隔 | 支持 `example.com`、`example.com:8443` 或 `https://example.com`；禁止 userinfo 凭据与非法字符 |
| `warn_days` | `number` | `14` | `1..180` | 剩余天数 ≤ 该值判定为 `warn` |
| `critical_days` | `number` | `7` | `1..90` | 剩余天数 ≤ 该值判定为 `critical`，且必须 `<= warn_days` |
| `timeout_seconds` | `number` | `8` | `1..15` | 单目标 TCP/TLS 探测超时（秒） |
| `cooldown_minutes` | `number` | `360` | `0..10080` | 同目标同级告警冷却时间（分钟），`0` 表示不冷却 |
| `notify_on_alert` | `bool` | `true` | — | 异常告警与恢复时是否经 `/api/plugin/notify` 推送通知 |
| `allow_private_targets` | `bool` | `false` | — | 是否允许探测 RFC1918/回环地址（link-local / 云元数据始终硬拦截） |
| `plugin_token` | `secret` | `""` | 可选 | Core 双模式令牌交接字段：`http` 模式注入 `X-BriDeck-Plugin-Token` 请求头，`command` 模式注入 `BRIDECK_PLUGIN_TOKEN` 环境变量；绝不写入日志或返回详情 |

---

## 本地构建（加固静态二进制）

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/cert-expiry-watch ./cmd/cert-expiry-watch
```

---

## 运行方式

### 1. HTTP Sidecar 模式（`plugin.json`，推荐默认）

以无特权用户启动监听本机回环的 Sidecar 服务：

```bash
export CERT_WATCH_TOKEN="<与 BriDeck Core 约定的随机鉴权令牌>"
export BRIDECK_PLUGIN_API="http://127.0.0.1:8080/api/plugin"
export BRIDECK_PLUGIN_TOKEN="<BriDeck Core 颁发的 Scoped Token>"

./bin/cert-expiry-watch --mode=http --listen=127.0.0.1:19180
```

- 健康检查：`GET http://127.0.0.1:19180/healthz`
- 触发巡检：`POST http://127.0.0.1:19180/run`（`plugin.json` 中 `endpoint_url` 须配置为完整 `POST` 端点 URL `http://127.0.0.1:19180/run`，Core 从 `plugin_token` 读取令牌并注入 `X-BriDeck-Plugin-Token` 请求头）

将 `plugin.json` 放置于 `{DATA_DIR}/plugins/cert-expiry-watch/plugin.json` 并在 BriDeck 管理页 `#plugins` 启用。

### 2. Command 隔离单次执行模式（`plugin.command.json`）

将 `plugin.command.json` 重命名为 `plugin.json`，并将编译好的二进制放置于 `{DATA_DIR}/plugins/cert-expiry-watch/bin/cert-expiry-watch`（确保 `nobody` 可读可执行）。

本地手动测试：

```bash
echo '{"trigger":"dry_run","dry_run":true,"config":{"targets":"example.com","warn_days":14,"critical_days":7}}' \
  | ./bin/cert-expiry-watch --mode=command
```
