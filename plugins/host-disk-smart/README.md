# host-disk-smart

BriDeck（舰桥）官方 Tier 2 外部隔离只读插件：通过纯 Go SSH（`golang.org/x/crypto/ssh`）复用 BriDeck M19 凭据库，对目标宿主机执行严格只读的磁盘文件系统容量（`df`）与块设备 SMART 健康巡检（`smartctl`）。

## 安全边界与特性

- **零 `docker.sock`、零写操作、零 shell 拼接**：远端仅执行固定只读命令 `df -P -k -T`、`smartctl --scan-open` 及经严格白名单正则 `^/dev/(sd[a-z]+|nvme[0-9]+n[0-9]+|hd[a-z]+|vd[a-z]+)$` 校验后的 `smartctl -H -A -j <dev>`（单机最多 32 块盘）。
- **M19 凭据严格隔离**：仅接受 `ssh_key`（含加密私钥 passphrase）与 `ssh_password` 凭据类型，拒绝 `pve_token` 等不匹配类型；认证对象仅存在于内存，使用后立即清除，日志/KV/monitors/通知零凭据泄露。
- **强制主机指纹校验防 MITM**：支持 `expected_host_keys`（`host[:port]=SHA256:...`）显式白名单与 KV 持久化的 TOFU（Trust On First Use）；主机指纹变化立即 Fail-Closed 拦截（`hostkey_mismatch`）。
- **SSRF 与目标防护**：最多 16 个目标，严禁 userinfo/路径/控制字符，DNS 解析后硬拦截云元数据（`169.254.169.254` / `169.254.170.2` / `100.100.100.200` / `fd00:ec2::254`）、link-local、broadcast、multicast 与未指定地址。
- **优雅降级**：目标主机未安装 `smartctl` 或无 SMART 权限时优雅标记 `smart_unavailable`，继续正常输出 `df` 文件系统巡检结果，绝不崩溃。
- **受控并发与四阶段回调**：多目标受控并发（最多 4 并发）且单目标错误隔离；回调严格按 `GetKV -> 阶段一核心状态 PutKV -> monitors:report -> 独立限时 notify:send -> 阶段四冷却回写` 执行；`dry_run` 模式零 KV/TOFU/通知/监控副作用。

## 运行模式

### 1. Command 模式（推荐，BriDeck 插件市场一键安装默认模式）

```bash
BRIDECK_PLUGIN_API="http://127.0.0.1:8080/api/plugin" \
BRIDECK_PLUGIN_TOKEN="<scoped-token>" \
./bin/host-disk-smart --mode command <<'EOF'
{"trigger":"action","dry_run":true,"config":{"credential_id":"cred_0123456789abcdef"}}
EOF
```

### 2. HTTP Sidecar 模式（默认端口 `19185`）

```bash
BRIDECK_PLUGIN_API="http://127.0.0.1:8080/api/plugin" \
BRIDECK_PLUGIN_TOKEN="<scoped-token>" \
HOST_DISK_SMART_TOKEN="<sidecar-inbound-token>" \
./bin/host-disk-smart --mode http --listen 127.0.0.1:19185
```

- 未配置 `--token` 或 `HOST_DISK_SMART_TOKEN` 时以退出码 `2` Fail-Closed 拒绝启动。
- 健康检查：`GET http://127.0.0.1:19185/healthz`
- 执行入口：`POST http://127.0.0.1:19185/run`（请求头 `X-BriDeck-Plugin-Token`）
