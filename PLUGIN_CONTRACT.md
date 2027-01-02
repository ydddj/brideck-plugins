# BriDeck 外部隔离插件契约规范（`api_version: 1`）

> 适用范围：BriDeck（舰桥）M10-B Tier 2 外部隔离插件（`runtime: "http"` 与 `runtime: "command"`）。
> 对齐基准：BriDeck Core `docs/PLUGIN_ARCHITECTURE.md` 与 `internal/plugin/types.go`。

---

## 一、隔离原则与安全边界

BriDeck 宿主持有 `/var/run/docker.sock`（等同宿主机 root 权限）及按需 `host`/`NET_ADMIN` 能力。所有外部插件必须遵守以下不可逾越的隔离约束：

1. **绝不触碰 `docker.sock`**：外部插件不得打开、挂载或间接调用 `/var/run/docker.sock`，不得依赖 `root` 或 `docker` 组权限。
2. **最小权限 Scope**：外部插件只能申请契约允许的只读/受限写入 scope，**禁止申请 `docker:prune_safe` 等内建专用高危 scope**。
3. **强制资源与超时上限**：
   - `http` Sidecar 模式：单次调用硬超时 **15 秒**，请求/响应体上限 **2 MiB**，禁止跟随不安全重定向。
   - `command` 隔离命令模式：单次执行硬超时 **30 秒**，stdin/stdout/stderr 上限 **2 MiB**，必须以非 root 且无 `docker` 组权限运行（例如 `nobody` UID/GID `65534`），超时必须清理整个进程组防止僵尸进程。
4. **全链路脱敏**：任何 token、密码、私钥、cookie 或带 userinfo 的 URL 严禁出现在日志、stdout、监控摘要或错误信息中。

---

## 二、`plugin.json` 清单契约（`api_version: 1`）

每个外部插件在其根目录提供 `plugin.json`（若同时支持 `command` 模式，可额外提供 `plugin.command.json` 作为清单样例）：

### 2.1 顶层字段

| 字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | `string` | 是 | 唯一插件标识，严格匹配 `^[a-z0-9][a-z0-9-]{1,31}$`，禁止路径穿越与保留字 |
| `name` | `string` | 是 | 插件展示名称 |
| `version` | `string` | 是 | 语义化版本号（如 `"1.0.0"`） |
| `api_version` | `integer` | 是 | 契约版本号，当前固定为 `1` |
| `description` | `string` | 是 | 简明功能说明 |
| `runtime` | `string` | 是 | 运行形态：`"http"` 或 `"command"` |
| `entrypoint` | `string` | `command` 必填 | 相对插件目录的可执行文件路径（如 `"bin/cert-expiry-watch"`），禁止绝对路径与 `..` |
| `endpoint_url` | `string` | `http` 必填 | 受控回环或内网 Sidecar 完整 `POST` 执行端点 URL（如 `"http://127.0.0.1:19180/run"`），Core 将直接向该 URL 发起 `POST` 请求；严禁含 userinfo |
| `capabilities` | `string[]` | 是 | 声明能力集合，如 `["schedule", "readonly"]`（可选：`schedule`、`action`、`readonly`） |
| `requested_scopes` | `string[]` | 是 | 插件申请的最小权限 scope 列表，需由管理员在 Core 显式授予 |
| `default_enabled` | `boolean` | 否 | 首次注册时是否默认启用（推荐 `false`） |
| `requires_confirm` | `boolean` | 否 | 非 Dry-Run 手动执行是否强制二次确认（只读巡查类一般为 `false`） |
| `config_schema` | `ConfigField[]` | 是 | 声明式配置项列表，由 BriDeck Core 管理页统一渲染 |

### 2.2 `config_schema` 字段定义

仅允许以下 5 种基础字段类型（`type`）：

- `string`：普通文本输入
- `secret`：敏感凭据输入（API 返回统一掩码 `"<redacted>"`，提交留空或 `"<redacted>"` 时保留原密文不覆盖）
- `bool`：布尔开关
- `number`：数值输入（支持 `min` / `max` 范围限制）
- `select`：下拉单选（通过 `options: [{"value": "...", "label": "..."}]` 定义选项）

每个 `ConfigField` 支持属性：`key`、`label`、`type`、`format`（可选）、`default`、`required`、`min`、`max`、`options`、`placeholder`、`help`。

其中可选语义校验标记 `format` 当前约定以下两项：

- `credential_ref`（仅用于 `type: "string"`）：绑定 BriDeck M19 统一凭据库中的凭据 ID（格式 `^cred_[0-9a-f]{16}$`），由 Core 管理页渲染凭据下拉选择器并做写入前鉴权校验；声明该字段的插件必须在 `requested_scopes` 中包含 `"credentials:read"`。
- `pure_http_url_list`（仅用于 `type: "string"`）：纯 `http://`/`https://` 目标列表，严格禁止查询参数（`?`）、片段（`#`）与 `userinfo`。

---

## 三、`http` Sidecar 运行时协议

当 `runtime: "http"` 时，外部插件作为独立常驻进程监听在受控回环或内网地址（推荐默认 `127.0.0.1`）：

### 3.1 健康检查：`GET /healthz`

- 响应状态码：`200 OK`
- 响应体（`Content-Type: application/json`）：

```json
{
  "ok": true,
  "plugin": "cert-expiry-watch",
  "version": "1.0.0"
}
```

### 3.2 触发执行：`POST <endpoint_url>`（如 `POST /run`）

- Core 直接向 `plugin.json` 中声明的完整 `endpoint_url`（例如 `http://127.0.0.1:19180/run`）发起 `POST` 请求；
- **令牌交接约定**：Core 从 `config_schema` 中声明为 `"type": "secret"` 的 `plugin_token`（或 `auth_token` / `token`）配置字段读取令牌，在 `http` 模式下注入 `X-BriDeck-Plugin-Token` 请求头；
- **请求头**：
  - `Content-Type: application/json`
  - `X-BriDeck-Plugin-Token: <shared-secret>`（若插件启用鉴权，必须使用常量时间比对校验，不通过返回 `401 Unauthorized`）
  - `X-BriDeck-Request-Id: <trace-id>`（用于链路追踪）
- **请求体**（上限 **2 MiB**，超出返回 `413 Payload Too Large`）：

```json
{
  "trigger": "schedule",
  "dry_run": false,
  "config": {
    "targets": "example.com"
  },
  "trace_id": "req-12345",
  "api_url": "http://127.0.0.1:8080/api/plugin",
  "api_token": "<scoped-token>"
}
```

> 注：对于消费 `credentials:read` 等高权限回调或涉及远端写操作的 `http` Sidecar 插件（如 `pve-nag-guard`），**必须**配置非空入站令牌（如 `--token` / `PVE_NAG_GUARD_TOKEN`，缺失时拒绝启动且 `/run` Fail-Closed 返回 `503`），并且出站回调**必须**严格绑定进程部署环境注入的可信 `BRIDECK_PLUGIN_API` 与 `BRIDECK_PLUGIN_TOKEN`，严禁将部署级令牌发送至请求载荷中任意或不一致的 `api_url`，严禁允许请求体覆盖部署级回调目标或凭据；严禁写入任何日志。

- **超时与上限**：Core 调用硬超时 **15 秒**，响应体上限 **2 MiB**。
- **响应体**：返回单个合法 JSON `RunResult`（见第五节）。

---

## 四、`command` 隔离单次执行协议

当 `runtime: "command"` 时，Core 为每次运行启动独立降权子进程（`nobody` 65534，无 `docker` 组权限）：

### 4.1 最小环境变量白名单

Core 清空所有继承环境变量（彻底剥离 `DOCKER_*`、`HOME`、宿主机密钥等），仅注入以下白名单变量：

| 环境变量 | 说明 |
| :--- | :--- |
| `PATH` | 最小安全路径（如 `/usr/local/bin:/usr/bin:/bin`） |
| `BRIDECK_PLUGIN_ID` | 当前插件 ID |
| `BRIDECK_PLUGIN_API` | Core 内部回调基地址（如 `http://127.0.0.1:<port>/api/plugin`） |
| `BRIDECK_PLUGIN_TOKEN` | 当前插件专属 Scoped Token（由 Core 从 `config_schema` 的 `secret` 字段 `plugin_token` 读取并注入） |
| `BRIDECK_PLUGIN_DATA_DIR` | 插件专属只读/临时数据目录 |
| `BRIDECK_PLUGIN_TRIGGER` | 触发来源：`manual` \| `schedule` \| `dry_run` |
| `BRIDECK_PLUGIN_DRY_RUN` | 是否只读预演：`"true"` \| `"false"` |

### 4.2 输入与输出约定

- **stdin**：Core 传入单个 JSON 执行载荷（上限 **2 MiB**），结构与 `POST /run` 请求体一致（`trigger`、`dry_run`、`config`、`trace_id`）。
- **stdout**：插件必须且仅能输出**单个合法 JSON `RunResult`**（上限 **2 MiB**）；严禁向 stdout 打印调试日志。
- **stderr**：仅输出脱敏后的结构化诊断日志（由 Core 经 `internal/redact` 过滤并写入轮转日志）。
- **超时**：单次执行硬超时 **30 秒**。

---

## 五、统一返回结构：`RunResult`

无论 `http` 或 `command` 模式，均返回统一的 `RunResult` JSON（对齐 Core `internal/plugin/types.go`）：

```json
{
  "status": "ok",
  "summary": "共巡检 2 个目标：正常 1，预警 1，高危 0，过期 0，异常 0",
  "detail": {
    "overall_health": "warn",
    "dry_run": false,
    "checked_at": "2026-12-29T05:30:00Z"
  }
}
```

- `status`：`"ok"` \| `"error"` \| `"skipped"`
  - `"ok"` 表示插件巡检/动作执行完成（具体业务健康度、告警计数置于 `summary` 与 `detail`）；
  - `"error"` 表示配置非法或执行发生致命错误；
  - `"skipped"` 表示满足跳过条件未执行。
- `summary`：单行人类可读中文摘要，用于插件卡片展示与审计摘要。
- `detail`：可选结构化脱敏对象，严禁包含任何凭据或敏感头信息。

---

## 六、`/api/plugin/*` Scoped Token 回调约定

插件调用 Core 回调接口时，必须在请求头携带：

```http
Authorization: Bearer <BRIDECK_PLUGIN_TOKEN>
```

Core 对 Token 做常量时间 SHA-256 比对并逐项校验 `granted_scopes`：

| Scope | 对应回调接口 | 权限说明 |
| :--- | :--- | :--- |
| `credentials:read` | `GET /api/plugin/credentials/{id}` | 按需读取管理员显式授权给本插件的 M19 统一凭据（`id` 须匹配 `^cred_[0-9a-f]{16}$`）；返回扁平 JSON `{"id","name","kind","target_hint","username","port","secret","passphrase"}`；未授权/禁用返回 `403`、限流返回 `429`、审计失败 Fail-Closed 返回 `503`；`secret`/`passphrase` 仅允许驻留内存，严禁落盘、打印或写入 `RunResult`/KV/通知/监控 |
| `kv:read` | `GET /api/plugin/kv/{key}` | 读取本插件命名空间下的 KV 值（不存在返回 `404`；`key` 须满足 `^[A-Za-z0-9._:-]{1,128}$` 且不含 `..`） |
| `kv:write` | `PUT /api/plugin/kv/{key}` | 写入本插件命名空间下的 KV 值（单 key 上限 64 KiB，请求体 `{"value":"..."}`；`key` 须满足 `^[A-Za-z0-9._:-]{1,128}$` 且不含 `..`） |
| `notify:send` | `POST /api/plugin/notify` | 经 BriDeck 门铃通道发送分级告警/恢复通知，载荷为 `{"title":"必填<=200字节","summary":"必填<=2000字节","severity":"info\|warn\|error","event_type":"可选<=64字节","metadata":{"k":"v"}}` |
| `monitors:report` | `POST /api/plugin/monitors/report` | 上报本插件脱敏只读摘要，供管理页与只读汇总展示 |
| `summary:read` | `GET /api/plugin/summary` | 只读查询宿主机汇总信息 |
| `containers:read` | `GET /api/plugin/containers` | 只读查询容器列表 |
| `macvlan:read` | `GET /api/plugin/macvlan` | 只读查询 macvlan 网络与 IP 台账 |
| `shim:read` | `GET /api/plugin/shim` | 只读查询宿主机 shim 与路由状态 |

> **硬性禁区**：`docker:prune_safe` 为 Tier 1 内建官方插件专用白名单 scope；任何外部隔离插件**严禁申请或依赖**该 scope，Core 将直接拒绝注册或鉴权。
> **Dry-Run 纪律**：当 `dry_run: true` 时，插件可执行只读探测并产出完整 `RunResult`，但**严禁写入 KV、严禁发送通知**。

---

## 七、发布归档、`SHA256SUMS` 与 `catalog.json` v1 契约

为了支持 BriDeck Core 对 Tier 2 外部隔离插件的离线/在线索引、完整性校验与安全解包安装，本仓统一采用 `scripts/package-catalog.sh` 生成标准化发布制品（默认覆盖 `linux/amd64` 与 `linux/arm64`）。

### 7.1 二进制编译加固与归档安全约束

1. **静态 stripped 编译**：每个插件二进制强制采用 `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w"` 构建，确保无本地路径泄露、静态链接且已剥离符号表与 DWARF 调试信息。
2. **归档命名**：`<id>_<version>_<os>_<arch>.tar.gz`（例如 `dns-resolver-watch_1.0.0_linux_amd64.tar.gz`）。
3. **归档成员与权限白名单**：
   - `plugin.json`（权限 `0644`）：由 `plugin.command.json` 生成，强制要求 `runtime: "command"`、`entrypoint: "bin/<id>"`、`default_enabled: false`；
   - `bin/<id>`（权限 `0755`）：对应架构的加固静态二进制；
   - `README.md`（权限 `0644`）：插件说明文档。
4. **严格防路径穿越与链接攻击**：归档中仅允许普通文件（`REGTYPE`），**严禁**出现绝对路径（`/` 开头）、`..` 路径段、符号链接、硬链接或设备节点；打包脚本自动执行 `tar -tzf` 与成员元数据审计。

### 7.2 `SHA256SUMS` 校验和文件

`dist/SHA256SUMS` 按文件名升序收录全部 `.tar.gz` 归档的 64 位小写 SHA-256 摘要（`<sha256>  <filename>`），支持 `sha256sum -c SHA256SUMS` 一键核验，并与 `catalog.json` 中每个制品的 `sha256` 字段保持完全一致。

### 7.3 `catalog.json` v1 Schema

`dist/catalog.json` 面向 BriDeck Core 插件目录消费，结构固定如下：

```json
{
  "schema_version": 1,
  "generated_at": "2026-12-30T00:45:00Z",
  "plugins": [
    {
      "id": "dns-resolver-watch",
      "name": "DNS 解析健康与延迟巡检",
      "version": "1.0.0",
      "api_version": 1,
      "description": "定期巡检指定 DNS 解析器的域名解析可用性与响应延迟，支持分级告警、冷却去重与只读监控摘要上报",
      "runtime": "command",
      "capabilities": ["schedule", "readonly"],
      "requested_scopes": ["kv:read", "kv:write", "notify:send", "monitors:report"],
      "homepage": "https://github.com/ydddj/brideck-plugins/tree/main/plugins/dns-resolver-watch",
      "artifacts": {
        "linux/amd64": {
          "url": "https://github.com/ydddj/brideck-plugins/releases/download/v1.0.0/dns-resolver-watch_1.0.0_linux_amd64.tar.gz",
          "sha256": "<64-char-lowercase-hex>",
          "size_bytes": 1234567
        },
        "linux/arm64": {
          "url": "https://github.com/ydddj/brideck-plugins/releases/download/v1.0.0/dns-resolver-watch_1.0.0_linux_arm64.tar.gz",
          "sha256": "<64-char-lowercase-hex>",
          "size_bytes": 1234567
        }
      }
    }
  ]
}
```

### 7.4 本地打包与核验命令

```bash
make vet && make test && make verify-json && make package
# 核验完毕后清理 dist/ 保持工作区洁净
make clean
```
