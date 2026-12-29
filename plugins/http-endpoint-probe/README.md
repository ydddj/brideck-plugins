# http-endpoint-probe

BriDeck（舰桥）官方 Tier 2 外部隔离插件：**HTTP/HTTPS 服务探活与状态监控**。

- **纯 Go 标准库实现**：零第三方依赖、零 shell 拼接、零 `/var/run/docker.sock` 访问。
- **SSRF 与 DNS 重绑定防护**：禁用系统环境变量代理，自定义 `DialContext` 在建连前解析并校验全部目标 IP；默认拦截回环与 RFC1918 私网，即使开启 `allow_private_targets`，仍**始终硬拦截** `169.254.0.0/16`、`fe80::/10`、unspecified 与 multicast 地址。
- **受控重定向与响应体截断**：默认禁止重定向；开启 `follow_redirects` 时最多 3 跳且每跳复核协议与 SSRF 边界；响应体最多读取 `64 KiB` 即丢弃，防止大响应 OOM。
- **全链路脱敏与 Dry-Run 零副作用**：拒绝 URL userinfo，自动脱敏敏感查询参数；`dry_run: true` 时严禁写 KV、发通知或上报状态。

---

## 配置项（`config_schema`）

| 配置键 | 类型 | 默认值 | 范围/校验 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `targets` | `string` | （必填） | 逗号或换行分隔 | HTTP/HTTPS URL 列表，禁止 userinfo；日志自动脱敏敏感查询参数 |
| `expected_status` | `number` | `200` | `100..599` | 期望响应 HTTP 状态码 |
| `warn_latency_ms` | `number` | `1500` | `50..15000` | 状态码正常但延迟超过此值时判定为 `warn` |
| `timeout_seconds` | `number` | `8` | `1..15` | 单目标请求超时（秒） |
| `follow_redirects` | `bool` | `false` | — | 开启后最多跟随 3 跳并逐跳校验协议与 SSRF |
| `cooldown_minutes` | `number` | `30` | `0..10080` | 同目标同级告警冷却时间（分钟），`0` 表示不冷却 |
| `notify_on_alert` | `bool` | `true` | — | 异常告警与恢复时是否经 `/api/plugin/notify` 推送通知 |
| `allow_private_targets` | `bool` | `false` | — | 是否允许探测 RFC1918/回环地址（link-local 与云元数据始终硬拦截） |
| `plugin_token` | `secret` | `""` | 可选 | Core 令牌交接字段：`http` 模式注入 `X-BriDeck-Plugin-Token`，`command` 模式注入 `BRIDECK_PLUGIN_TOKEN` |

---

## 本地构建（加固静态二进制）

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/http-endpoint-probe ./cmd/http-endpoint-probe
```

---

## 运行方式

### 1. HTTP Sidecar 模式（`plugin.json`）

```bash
export HTTP_PROBE_TOKEN="<与 BriDeck Core 约定的随机鉴权令牌>"
export BRIDECK_PLUGIN_API="http://127.0.0.1:8080/api/plugin"
export BRIDECK_PLUGIN_TOKEN="<BriDeck Core 颁发的 Scoped Token>"

./bin/http-endpoint-probe --mode=http --listen=127.0.0.1:19182
```

- 健康检查：`GET http://127.0.0.1:19182/healthz`
- 触发巡检：`POST http://127.0.0.1:19182/run`

### 2. Command 隔离单次执行模式（`plugin.command.json`）

```bash
echo '{"trigger":"dry_run","dry_run":true,"config":{"targets":"https://example.com","expected_status":200}}' \
  | ./bin/http-endpoint-probe --mode=command
```
