# MCP 授权分级与撤销
> 状态：已落地 · 基准：a1fe97a / 2026-12-22

对应 [GitHub Issue #1](https://github.com/iazrael/airlock-mcp/issues/1)。

## 目标与范围

让部署者在授权时清楚这次连接能用多久、是否允许后台续期，并且能够随时单独断开某一条连接而不影响其他连接、不重启服务；同时补齐本机只读查看与审计追踪能力。

本方案聚焦 Airlock 自身的产品策略与 OAuth/会话改造：
- 不把 Gemini 等外部客户端的实测作为合入前置条件（客户端对 `refresh_token` 和 `offline_access` 的实际兼容表现按标准 OAuth 2.1 / MCP 规范处理，后续按实际使用反馈微调）。
- 不在本方案内实现公网部署入口的登录/身份认证系统（单独设计，不用刷新令牌策略代替准入控制）。

---

## 核心设计

### 1. 引入 Grant 作为授权主记录

在 `src/auth/oauth21.ts` 的持久化存储 `data/oauth_store.json` 中新增 `grants` 表，以独立 `grantId` 串起一次授权产出的全部凭证与会话：

- **Grant 字段**：
  - `grantId`：随机不可预测 ID
  - `clientId`、`resource`
  - `scope`：仅记录资源权限（缺省 `bridge:mcp`），与续期开关解耦
  - `offlineAllowed`：布尔值，表示该条授权是否允许后台续期
  - `offlineApprovedBy`：记录续期同意来源（`consent_page` / `local_admin`）
  - `createdAt`、`lastUsedAt`
  - `idleExpiresAt`：连续闲置到期时间（默认起点：`+30 天`）
  - `maxExpiresAt`：首次授权后的绝对最长到期时间（默认起点：`+90 天`）
  - `revokedAt?`：撤销时间戳
- **凭证归属**：`authCodes`、`accessTokens`、`refreshTokens` 均绑定 `grantId`。
- **期限与续期规则**：
  - 临时连接（`offlineAllowed = false`）：只签发短期 `access_token`（30 分钟），不签发 `refresh_token`，到期需重新授权。
  - 允许后台续期（`offlineAllowed = true`）：签发 `access_token`（30 分钟）+ `refresh_token`。
  - 每次 `refresh_token` 轮换只推后 `idleExpiresAt = min(now + 30 天, maxExpiresAt)`，**绝不延长 `maxExpiresAt`**，也不扩大 `scope`。
  - 新签发的 `access_token` 和 `refresh_token` 到期时间均不得超过 `min(idleExpiresAt, maxExpiresAt)`。
  - 保留既有 120 秒 `rotationGrace` 重放宽限窗，但 `grant` 一旦被撤销或超期，宽限窗立即失效，防止并发刷新复活已撤销授权。
  - 每次 `verifyAccessToken` 或 `refresh_token` 成功时更新 `lastUsedAt`（节流落盘或按刷新/撤销落盘，避免每次高频 RPC 写盘抖动）。

### 2. Scope 与 `grant_types` 校验

- **客户端注册（`/oauth/register`）**：记录客户端声明的 `grant_types`（校验须为服务端支持集合 `["authorization_code", "refresh_token"]` 的非空子集；未传时按 RFC 7591 默认 `["authorization_code"]`），记录允许的 `scope`（缺省 `bridge:mcp`）。
- **授权请求（`/oauth/authorize`）**：
  - 请求未传 `scope` 时缺省为 `bridge:mcp`（不再默认附带 `offline_access`）。
  - 请求 `scope` 必须落在 `服务端允许集合 ∩ 客户端注册允许范围` 内，超出返回 `invalid_scope`。
  - 资源权限与续期同意分开判定：客户端请求 `offline_access` **不等于**已同意续期；部署者勾选允许续期也不自动给资源 `scope` 补写 `offline_access` 或扩大权限。
- **签发刷新令牌的条件**（三者同时满足）：
  1. 客户端注册时声明支持 `refresh_token`；
  2. 服务端策略允许；
  3. 当前这条授权有明确的部署者续期同意（`offlineAllowed = true`）。

### 3. 同意页与 OAuth 2.1 时序约束

OAuth 2.1 中 `refresh_token` 在 `/oauth/token`（授权码换令牌）时决定是否签发。如果先完成网页授权回调换走不含 `refresh_token` 的短期令牌，事后再通过本机 CLI 给该 `grant` 开启续期，客户端手里并没有 `refresh_token`，无法生效。

因此续期开关必须在签发 `code` 前确定：
- **Phase 1（当前无独立登录系统）**：同意页清晰展示客户端自报名称（标注为未验证自报值）、`redirect_uri`、资源与 `scope`、本次访问有效期（30 分钟），提供默认**不勾选**的「记住此连接（允许后台续期，最迟重授权日期：YYYY-MM-DD）」选项；仅当客户端支持 `refresh_token` 时显示该选项。
- **Phase 2（接入部署入口身份校验后）**：将同意页勾选「记住此连接」收紧为仅已验证部署者可用；未验证时仅允许临时连接，或通过本机管理员批准挂起的授权请求 / 一次性确认码开启。

### 4. 会话绑定与即时撤销

```mermaid
flowchart LR
  CLI["本机 CLI\n(airlock grants / clients / audit)"] -->|Unix Socket 0600| Admin["Admin Handler\nsrc/app.ts"]
  Admin --> OAuth["OAuthServer.revokeGrant()\n标记 revokedAt + 清令牌 + 写盘"]
  Admin --> Sessions["遍历 sessions\n匹配 grantId 立即 transport.close()"]
  Admin --> Audit["写入 audit.log\noauth.grant_revoked"]
```

- `src/app.ts` 的 `SessionEntry` 新增 `grantId`（在 `initialize` 建立会话时从 `tokenRec.grantId` 绑定）。
- 后续 `POST` / `GET` / `DELETE` 处理 MCP 请求时，除校验 `verifyAccessToken(token)` 外，额外校验 `tokenRec.grantId === entry.grantId`，防止跨授权复用 `mcp-session-id`。
- 撤销某个 `grantId` 时，在运行中进程内同步完成：
  1. 标记 `grant.revokedAt = now`；
  2. 删除该 `grantId` 关联的全部 `authCodes`、`accessTokens`、`refreshTokens`（含 `rotationGrace`）；
  3. 持久化到 `data/oauth_store.json`；
  4. 关闭并删除 `sessions` 中所有绑定该 `grantId` 的活跃 MCP 会话（含 `GET` SSE 长连接）；
  5. 写入审计日志。不回滚已经完成的工具操作。

---

## 本机管理 CLI 与审计增强

### 1. 本机通信通道

运行中进程把 `store` 缓存在内存，CLI 直接改写 `data/oauth_store.json` 会被进程覆盖且无法断开活跃会话。因此由运行中服务在 `DATA_DIR` 下监听 Unix Domain Socket：

- 路径：`<DATA_DIR>/admin.sock`（权限 `0600`，启动前清理残留死 socket，退出时移除）。
- 仅当前宿主机用户进程可连，不监听 TCP 端口，不会经 Cloudflare Tunnel 暴露。
- 复用进程内 `OAuthServer` 与 `sessions` 状态，撤销立即生效、无需重启。

### 2. CLI 子命令设计

通过独立脚本入口（如 `scripts/airlock.ts`，在 `package.json` 暴露 `npm run grants` 或 `npm run airlock -- <subcommand>`）提供：

| 命令 | 用途 | 关键输出字段 |
| :--- | :--- | :--- |
| `grants list [--all] [--json]` | 查看已授权连接（默认只看活跃，含 `--all` 显示已撤销/过期） | `grantId`、客户端（自报名 + `clientId` 前 8 位）、`redirect_uri` 主机、模式（临时/后台续期）、`scope`、活跃会话数、最近使用、闲置到期、最长到期、状态 |
| `grants show <grantId> [--json]` | 查看单条授权详情 | 上述全量字段 + 完整 `redirectUri`、续期批准方式、创建时间、撤销时间 |
| `grants revoke <grantId>` | 撤销单条授权并立即断开关联会话 | 撤销结果、已关闭的活跃会话数 |
| `clients list [--json]` | 查看已通过 DCR 注册的客户端 | `clientId`、自报 `clientName`、`redirectUris`、`authMethod`、`grantTypes`、注册时间、关联活跃授权数 |
| `audit [--grant <id>] [--client <nameOrId>] [--limit 50]` | 从 `data/audit.log` 过滤最近审计记录 | 时间、事件/方法、`grantId`、客户端、工具、项目 |

注：列表与详情中对客户端 `client_name` 明确标示为客户端自报名称，不视为已验证身份。

### 3. 审计日志增强（`data/audit.log`）

保留现有 JSONL 格式与 200 字符截断规则，做两项增量：

1. **MCP 调用记录补 `grantId`**：每行增加 `grantId`（以及可选短 `sessionId`），定位到可疑调用后可直接拿 `grantId` 执行 `grants revoke`。
2. **补记 OAuth 生命周期事件**（通过 `event` 字段与现有 MCP `method` 区分）：
   - `oauth.register`：`clientId`、自报 `clientName`、`redirectUris`、`grantTypes`
   - `oauth.grant_created`：`grantId`、`client`、`mode`（`ephemeral` / `offline`）、`approvedBy`、`scope`、`maxExpiresAt`
   - `oauth.token_refreshed`：`grantId`、`client`、`idleExpiresAt`
   - `oauth.grant_revoked`：`grantId`、`client`、`actor`（`local_admin`）、`closedSessions`

**隐私红线**：`audit.log` 与 CLI 输出一律不记录、不打印 `access_token`、`refresh_token`、`authorization_code`、`client_secret`、`code_verifier`、`MCP_PATH_SECRET`。

---

## 旧数据迁移与兼容

加载旧版 `data/oauth_store.json`（无 `grants` 字段或旧条目无 `grantId`）时：
- **保留全部已注册 `clients`**：缺失 `grantTypes` 的旧客户端记录按兼容策略补为 `["authorization_code", "refresh_token"]`，避免升级后强制重新注册。
- **不替用户补签离线同意**：无 `grantId` 或无 `offlineAllowed` 记录的旧 `refreshTokens` 在刷新时返回 `invalid_grant`，引导用户重新走一次授权并明确选择是否记住连接。
- **旧 `accessTokens` 平滑过渡**：未撤销的旧 `accessTokens` 允许继续使用到原有 `expiresAt`（最长 30 分钟），到期后自然失效。
- 迁移逻辑、新的续期策略与本机撤销 CLI 在同一版本发布。

---

## 分阶段实施顺序

### Phase 1（优先落地）
1. `src/auth/oauth21.ts`：落地 `Grant` 模型、30 天闲置 / 90 天最长上限、`grant_types` 与 `scope` 交集校验、同意页展示有效期与默认不勾选的「记住此连接」、旧数据兼容加载。
2. `src/app.ts`：会话绑定 `grantId`、跨 grant 防复用校验、撤销时关闭活跃会话、`audit.log` 补 `grantId` 与 OAuth 生命周期事件、启动 `<DATA_DIR>/admin.sock` 管理通道。
3. 本机 CLI：实现 `grants list/show/revoke`、`clients list`、`audit`，接入 `package.json` 脚本。
4. 测试与文档：补齐可控时钟与并发撤销回归测试，同步更新 `docs/架构/系统架构与安全机制.md`、`README.md` 与 `package.json` 版本号。

### Phase 2（后续按需接入）
- 待公网部署入口身份校验单独设计完成后，将同意页勾选「记住此连接」收紧至已验证部署者，或补充本机 CLI 批准挂起授权请求的交互。

---

## 验收与回退

### 验收要点
- **可控时钟测试**：覆盖临时访问 30 分钟到期、允许续期自动轮换、30 天闲置到期、90 天最长到期、续期不能延长 `maxExpiresAt`；重启（重新实例化 `OAuthServer` 读取同一 `oauth_store.json`）不重置任何到期时间。
- **逐条撤销与隔离**：同一客户端建立两条独立授权，撤销一条后，该条并发 `refresh_token`（含 120 秒宽限窗）和既有 MCP 会话（含长连接）全部立即失效，另一条授权与会话不受影响。
- **Scope 与续期解耦**：覆盖客户端请求与未请求 `offline_access` 两条路径——请求本身不开启续期；支持 `refresh_token` 但未请求 `offline_access` 的客户端经同意页勾选后可正常续期且资源 `scope` 不变；不支持 `refresh_token` 或未勾选时只发短期访问令牌。
- **升级与 CLI**：用旧格式 `oauth_store.json` 验证升级不丢注册、旧 refresh 引导重授权、旧 access 可用到原到期时间；通过 `admin.sock` 验证 `grants list/show/revoke`、`clients list`、`audit` 免重启生效，且输出与日志不含敏感凭据。
- **全量校验**：`npm test`、`npm run build`、`git diff --check`。

### 风险与回退
- **主要风险**：客户端若不按 RFC 7591 传 `grant_types`（期望服务端默认放行 `refresh_token`），可能导致部分客户端无法勾选续期；可在 Phase 1 观察实际注册记录后再决定是否放宽缺失 `grant_types` 时的默认值。
- **回退方式**：回退本次代码提交并重启服务；因新版本保留了 `clients` 与原 token 表结构，回退后已有客户端注册不会丢失，仅需重新授权获取新令牌。

---

## 进度与缺口

- Phase 1 已实现：`Grant` 生命周期、30 分钟临时 / 30 天闲置 / 90 天最长上限、`grant_types` 与 `scope` 交集校验、同意页默认不勾选「记住此连接」、会话绑定与 `admin.sock` 即时撤销、本机 CLI（`grants list/show/revoke`、`clients list`、`audit`）及 `audit.log` 增强。
- `register()` 省略 `grant_types` 时已按 RFC 7591 默认为 `["authorization_code"]`；旧版已落盘的客户端记录在加载时保留兼容 `["authorization_code", "refresh_token"]`。
- **Gemini 线上实测结果（2026-12-22）**：Gemini 注册时声明 `grant_types: ["authorization_code", "refresh_token"]`、`authMethod: "client_secret_post"`、`client_name: "Google"` 且省略 `scope`，随后在 `/oauth/authorize` 请求 `bridge:mcp offline_access`。已修复注册省略 `scope` 时的默认范围，实测完成首次授权（勾选记住此连接）、`initialize` / `tools/list` 调用及免重启 `grants revoke`（即时关闭 2 个活跃会话并写入完整审计链路）。
- **Phase 2 已落地（v1.5.0）**：引入 RFC 6238 TOTP（`ADMIN_TOTP_SECRET`，`npm run airlock -- totp-init`）、本机一次性批准码（`npm run airlock -- approve-code`，5 分钟有效单次消费）、持久化防爆破限流（10 分钟 5 次失败返回 429，本机高熵批准码不受自锁）与可选严格准入开关 `REQUIRE_DEPLOYER_AUTH=1`。未验证部署者身份时同意页禁止直接开启「记住此连接」。
