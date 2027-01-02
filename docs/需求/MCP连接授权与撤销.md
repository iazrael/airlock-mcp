# MCP 连接授权与撤销
> 基准：a84eeee / 2026-12-27

部署者对每条客户端连接能做什么：授权时决定连接能活多久、事后单独断开、随时对账谁动了什么。内部机制见 [系统架构与安全机制](../架构/系统架构与安全机制.md)。

## 授权分级

- 默认仅本次使用：30 分钟短期 `access_token`，不签发 `refresh_token`，到期重新授权。
- 「记住此连接」（后台续期）须同时满足：客户端注册声明支持 `refresh_token`、部署者通过身份校验、同意页显式勾选（默认不勾选，展示最迟重授权日期）。
- 开启后台续期后，单次 `access_token` 有效期为 8 小时，刷新时保留前驱 `refresh_token` 直到新令牌真正被消费后才作废（防止响应丢包导致新旧失步掉线），并受双上限约束：连续闲置 30 天自动过期；首次授权后最长 90 天，续期只推后闲置到期，绝不延长最长到期，也不扩大 `scope`。

## 部署者身份校验（同意页准入）

- 可选 6 位 TOTP（`ADMIN_TOTP_SECRET`，`npm run airlock -- totp-init` 生成，单时间步持久防重放）。
- 免配置的一次性批准码：`npm run airlock -- approve-code`，5 分钟有效、单次消费、仅存哈希。未配置 TOTP 时，勾选「记住此连接」必须提供批准码。
- 配置 `REQUIRE_DEPLOYER_AUTH=1` 后，连 30 分钟临时连接也必须通过部署者验证。
- 验证失败按 10 分钟 5 次持久化限流（429）；本机高熵批准码不受限流自锁。

## 本机 CLI 管理

通过 `npm run airlock -- <子命令>` 免重启管理运行中的服务（经 `<DATA_DIR>/admin.sock`，`0600`，仅本机当前用户可连）：

| 命令 | 用途 | 关键输出字段 |
| :--- | :--- | :--- |
| `grants list [--all] [--json]` | 查看已授权连接（默认只看活跃，`--all` 含已撤销/过期） | `grantId`、客户端（自报名 + `clientId` 前 8 位）、`redirect_uri` 主机、模式（临时/后台续期）、`scope`、活跃会话数、最近使用、闲置到期、最长到期、状态 |
| `grants show <grantId> [--json]` | 查看单条授权详情 | 上述全量字段 + 完整 `redirectUri`、续期批准方式、创建时间、撤销时间 |
| `grants revoke <grantId>` | 撤销单条授权并立即断开关联会话（含 SSE 长连接）与刷新宽限窗 | 撤销结果、已关闭的活跃会话数 |
| `clients list [--json]` | 查看已通过 DCR 注册的客户端 | `clientId`、自报 `clientName`、`redirectUris`、`authMethod`、`grantTypes`、注册时间、关联活跃授权数 |
| `audit [--grant <id>] [--client <nameOrId>] [--limit 50]` | 从 `data/audit.log` 过滤最近审计记录 | 时间、事件/方法、`grantId`、客户端、工具、项目、访问来源（`src`，仅经隧道访问的请求有） |

注：列表与详情中的客户端 `client_name` 均标示为自报名称，不视为已验证身份。

## 审计日志

- 每次 MCP 请求落一行 JSONL 到 `data/audit.log`（`0600`）：客户端、method、工具、项目、`grantId`、短 `sessionId`；经 Cloudflare Tunnel 访问的请求额外记 `src`（`CF-Connecting-IP` / `CF-IPCountry` / `CF-Ray`），直连请求无 `src`。
- OAuth 与鉴权事件（`oauth.register` / `oauth.grant_created` / `oauth.token_refreshed`（含 `replayed` 标记）/ `oauth.token_failed` / `oauth.authz_denied` / `oauth.grant_revoked` / `mcp.auth_failed` / `admin.approve_code_issued`）以 `event` 字段与 MCP 调用行区分。
- 隐私红线：`audit.log` 与 CLI 输出一律不记录、不打印 `access_token`、`refresh_token`、`authorization_code`、`client_secret`、`code_verifier`、`MCP_PATH_SECRET`。

字段与常量以 [src/app.ts](../../src/app.ts)、[src/auth/oauth21.ts](../../src/auth/oauth21.ts) 与 [scripts/airlock.ts](../../scripts/airlock.ts) 为准。
