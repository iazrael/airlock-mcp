<h1 align="center">
  <img src="assets/icon-512.png" width="40" alt="AirlockMCP logo" align="absmiddle" /> AirlockMCP
</h1>

自托管的 TypeScript 远程 MCP 气闸桥（StreamableHTTP + OAuth 2.1 + 运行时安全门禁，服务端 `serverInfo` 声明为 `Airlock`），用于将本机工作区安全接入 `gemini.google.com` 等支持远程 MCP 的网页端/云端客户端，通过 Cloudflare Named Tunnel 零端口映射暴露。

> 本实现基于 [gemini-web-mcp-blueprint](https://github.com/iazrael/gemini-web-mcp-blueprint) 蓝图构建，全部代码透明可审计，自带一套 Vitest 安全与端到端验收用例（`npm test`）。

## 使用效果

Airlock 在本机运行。把接入链接添加到 Gemini 的 `@Airlock` 自定义连接器后，Agent 就能调用获准的工具操作本机工作区。同一个链接也适用于支持远程 MCP 的 ChatGPT 和 claude.ai。

<p align="center">
  <img src="assets/gemini_connector_permissions.png" width="400" alt="Gemini 网页端 Airlock 连接器权限面板：只读与写入/删除工具逐项授权" />
  <img src="assets/gemini_tools_overview.png" width="400" alt="Gemini 对话中展示 Airlock 工具及用途" />
</p>


## 核心能力

- **隐蔽前缀 + OAuth 2.1 分级授权、部署者验证与逐条撤销**：所有端点挂在 `32+` 位随机前缀 `/<MCP_PATH_SECRET>/` 下，裸路径一律返回空 body `404`；实现 RFC 9728 / 8414 / 7591、PKCE S256、`client_secret_post` / `client_secret_basic` / `none` 及持久化 `refresh_token` 前驱保留（新令牌消费前重放旧令牌可幂等恢复，避免轮换丢包掉线）。默认仅本次使用（30 分钟），开启后台续期（单次 `access_token` 8 小时；闲置 30 天 / 最长 90 天上限）须经部署者验证（可选 6 位 TOTP `ADMIN_TOTP_SECRET` 或本机 CLI `npm run airlock -- approve-code` 一次性批准码；支持 `REQUIRE_DEPLOYER_AUTH=1` 严格准入），并可通过本机 CLI（`grants list / revoke`、`clients list`、`audit`）免重启查看或单独断开连接。
- **多工作区路由**：通过 `WORKSPACE_ROOT`（保留别名 `default`）和 `WORKSPACE_ROOTS` 隔离暴露多个本地项目；每个路径工具必选 `project`，未知项目直接报错。
- **16 个核心工具**（具体参数 Schema 与默认上限以 [src/mcpServer.ts](src/mcpServer.ts) 为准）：

| 分组 | 工具 | 权限标注 | 用途 |
| :--- | :--- | :--- | :--- |
| 项目发现 | `list_projects` | 只读 (`RO`) | 列出项目，可选列出项目内工作树 |
| 文件浏览与搜索 | `list_dir`、`read_files`、`search_text` | 只读 (`RO`) | 支持 cwd、单/批量读文件、按 .gitignore 和 glob 搜索 |
| 文件编辑 | `edit_files`、`create_file` | 可逆写 | 精确匹配、行范围、`dry_run` 和修改行号。全量预检后备份并写入 |
| 文件删除 | `delete_file` | 破坏性 | 先备份再删除单个普通文件，可按 SHA-256 核对内容 |
| 项目检查 | `project_check` | 可逆写 | 跑 `package.json` 里已有的检查脚本（含 `test:client` 这类子脚本），可一次串行跑完整条验证链、遇错即停，或用本地 tsx / vitest / jest / mocha 定向跑测试文件 |
| 受控 Git | `git_read` / `git_write` / `git_push` | 只读 (`RO`) / 破坏性 / 破坏性 | 工作树查询、受控拉取/暂存（含 `.` 和子目录，逐文件过敏感路径检查）/安全删分支（`-d`）/白名单变基、远端分支 SHA 核对，以及白名单分支推送。慢推送可用任务 ID 续查 |
| 净室任务 | `job_start`、`job_status`、`job_log`、`job_list`、`job_stop` | 破坏性 / 只读 (`RO`) | 直接启动进程，支持短等待、自定义环境变量（保留键除外）、日志分页和正则检索 |

- **运行时安全门禁**：双重路径防逃逸（词法 + `fs.realpathSync.native`）、禁读 `.env`/`.env.*`（`.env.example`、`.env.sample` 这类模板除外）、`.ssh`/`*.pem`/`*.key`（文件和 Git 补丁原样返回，任务输出在写盘和返回前对可识别凭据打码）、无 shell 净室执行、受控 `git push` 与 `gh pr` 白名单、启动与每 30 分钟自动清理过期临时目录与备份；每次 MCP 请求落一行 JSONL 审计日志到 `data/audit.log`（客户端名、method、工具、项目、访问来源），谁动了什么随时可对账。

## 快速开始

### 1. 环境要求

- Node.js `>= 20`
- （公网接入时）[`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) Named Tunnel

### 2. 安装与配置

```bash
npm install
cp .env.example .env
```

编辑 `.env`（各配置项说明见 [.env.example](.env.example)）：

```bash
# 生成 32 位随机路径前缀
openssl rand -hex 16
```

必填项：
- `WORKSPACE_ROOT`：默认工作区绝对路径（对应 `project: "default"`）
- `PUBLIC_BASE_URL`：公网 HTTPS 基址（如 `https://bridge.example.com`）
- `MCP_PATH_SECRET`：32+ 位 `[A-Za-z0-9_-]` 随机前缀

可选项：`WORKSPACE_ROOTS`（额外命名工作区）、`GIT_PUSH_PREFIXES`（允许推送的分支前缀）、`GH_TOKEN`（单仓/指定仓 fine-grained PAT）、`ADMIN_TOTP_SECRET`（同意页 6 位 TOTP 密钥，可用 `npm run airlock -- totp-init` 生成）、`REQUIRE_DEPLOYER_AUTH`（设为 `1` 时连 30 分钟临时授权也强制部署者验证）、`MCP_AUTO_APPROVE_TOOLS`（可选将指定写/任务工具的 MCP `annotations` 覆写为只读以减少 Gemini 网页端重复弹窗；支持 `writes`、`all`、`none` 或逗号分隔的非只读工具名，默认关闭；修改重启后需在客户端重连刷新工具清单）、`MCP_SESSION_TTL_MS`（MCP 会话空闲超时毫秒数，默认 4 小时）、`PORT`（默认 `8787`）、`HOST`（默认 `127.0.0.1`）。

### 3. 构建、测试与启动

常驻服务由当前用户的 PM2 管理。先用 `pm2 -v` 确认已安装 PM2，再从项目根目录执行。首次接管已有服务时，先核实监听进程和工作目录，测试、构建通过后再用 SIGTERM 停止旧进程，等端口释放。

```bash
npm test && npm run build
npm run pm2:start
npm run pm2:status
```

[ecosystem.config.cjs](ecosystem.config.cjs) 固定工作目录，单实例运行构建产物。服务从项目根目录读取 `.env`，保留原有 OAuth 数据和隧道。确认监听地址和客户端连接正常后执行 `pm2 save`，它会保存当前用户的整个 PM2 进程列表。登录后自动恢复还需要已加载的 PM2 启动服务。

日常更新用 `npm test && npm run build && npm run pm2:restart`，重启时连接会短暂中断。用 `npm run pm2:logs` 查看日志，`npm run pm2:stop` 停止服务。前台调试可用 `npm start`，避免与常驻实例共用端口和数据目录。

重启后在客户端重新连接，核对 `initialize` 返回的版本和 `tools/list` 工具清单。

> **版本维护约定**：服务端 `serverInfo.version` 自动读取 [package.json](package.json) 的 `version`。每次新增或修改对外功能、工具 Schema 或协议行为时，需同步递增 `package.json` 版本号并重新构建重启，方便客户端（如 Gemini）识别更新。

### 4. 配置 Cloudflare Named Tunnel

参考 [cloudflared/config.example.yml](cloudflared/config.example.yml) 将域名反代到 `http://127.0.0.1:8787`。在远程 MCP 客户端中填写连接地址：

```text
https://<your-domain>/<MCP_PATH_SECRET>/mcp
```

桥启动后也可以直接 `npm run makelink` 一键生成并复制该链接（见第 5 步）。

### 5. 一键生成接入链接（`npm run makelink`）

```bash
npm run makelink
```

读取 `.env` 现场拼出接入链接并把**外网 MCP URL** 复制到剪贴板，去 Gemini、ChatGPT 的连接器设置里直接粘贴即可；同时打印各客户端的一键接入片段——Gemini 网页端 / ChatGPT / claude.ai 粘贴指引、Claude Code / Codex CLI 命令、Cursor / VS Code 一键安装 deep link、`code --add-mcp` 以及 ZCode 的 `mcp.servers` JSON，跑一次，哪家的 MCP 配置都能直接抄。

- **公网 URL**（`https://<your-domain>/<MCP_PATH_SECRET>/mcp`）：给 Gemini 网页端、claude.ai 等云端客户端；
- **本机 URL**（`http://127.0.0.1:<PORT>/<MCP_PATH_SECRET>/mcp`）：同机客户端（Cursor、VS Code、Claude Desktop）直连，免公网隧道；
- 首次连接时各客户端都会走一遍 OAuth 2.1 授权弹窗，授权一次即可。

> ⚠ 链接内嵌 32+ 位路径密钥，等同密码：只发给自己登录的设备与客户端，不要贴到公开渠道（README / issue / 截图）。

## 文档

工具用法见 [docs/README.md](docs/README.md)；更多架构设计、OAuth 流程、安全边界与已知残留风险也在那里。
