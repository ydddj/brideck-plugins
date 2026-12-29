# dns-resolver-watch

BriDeck（舰桥）官方 Tier 2 外部隔离插件：**DNS 解析健康与延迟巡检**。

- **纯 Go 标准库实现**：零第三方依赖、零 shell 拼接、零 `/var/run/docker.sock` 访问。
- **SSRF 与 DNS 重绑定防护**：每次连接 DNS 解析器前校验全部解析器 IP，默认拦截回环与 RFC1918 私网；即使开启 `allow_private_resolvers` 以巡检内网 AGH/smartdns，仍**始终硬拦截**云元数据地址（`fd00:ec2::254`、`169.254.169.254`、`169.254.170.2`、`100.100.100.200` 及 IPv4-mapped IPv6）、link-local（`169.254.0.0/16`、`fe80::/10`）、unspecified、广播与组播地址。
- **探测与回调预算隔离**：当请求带截止时间时，自动为 KV 持久化、`notify:send` 与 `monitors:report` 预留收尾预算，避免慢/超时批次拖死告警与状态上报。
- **双模式运行**：支持 `http` Sidecar（`plugin.json`）与 `command` 隔离单次执行（`plugin.command.json`），严格遵循 BriDeck `api_version: 1` 契约。
- **Dry-Run 零副作用**：`dry_run: true` 时执行只读 DNS 探测并返回完整报告，严禁写 KV、发通知或上报状态。

---

## 配置项（`config_schema`）

| 配置键 | 类型 | 默认值 | 范围/校验 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `resolvers` | `string` | （必填） | 逗号或换行分隔 | 支持 `10.1.1.2`、`10.1.1.2:53`、`[fd00::1]:53` 等；禁止 userinfo 与非法格式 |
| `domains` | `string` | （必填） | 逗号或换行分隔 | 待验证域名列表（如 `example.com, github.com`） |
| `record_type` | `select` | `"A"` | `A` / `AAAA` / `BOTH` | 查询记录类型 |
| `warn_latency_ms` | `number` | `300` | `10..10000` | 解析成功但延迟超过此值时判定为 `warn` |
| `timeout_seconds` | `number` | `5` | `1..15` | 每组 `(resolver, domain)` 查询超时（秒） |
| `cooldown_minutes` | `number` | `30` | `0..10080` | 同目标同级告警冷却时间（分钟），`0` 表示不冷却 |
| `notify_on_alert` | `bool` | `true` | — | 解析异常、慢响应或恢复时经 `/api/plugin/notify` 推送通知 |
| `allow_private_resolvers` | `bool` | `false` | — | 是否允许探测 RFC1918/回环内网 DNS（link-local 与云元数据始终硬拦截） |
| `plugin_token` | `secret` | `""` | 可选 | Core 令牌交接字段：`http` 模式注入 `X-BriDeck-Plugin-Token`，`command` 模式注入 `BRIDECK_PLUGIN_TOKEN` |

---

## 本地构建（加固静态二进制）

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/dns-resolver-watch ./cmd/dns-resolver-watch
```

---

## 运行方式

### 1. HTTP Sidecar 模式（`plugin.json`）

```bash
export DNS_WATCH_TOKEN="<与 BriDeck Core 约定的随机鉴权令牌>"
export BRIDECK_PLUGIN_API="http://127.0.0.1:8080/api/plugin"
export BRIDECK_PLUGIN_TOKEN="<BriDeck Core 颁发的 Scoped Token>"

./bin/dns-resolver-watch --mode=http --listen=127.0.0.1:19181
```

- 健康检查：`GET http://127.0.0.1:19181/healthz`
- 触发巡检：`POST http://127.0.0.1:19181/run`

### 2. Command 隔离单次执行模式（`plugin.command.json`）

```bash
echo '{"trigger":"dry_run","dry_run":true,"config":{"resolvers":"1.1.1.1:53","domains":"example.com","record_type":"A"}}' \
  | ./bin/dns-resolver-watch --mode=command
```
