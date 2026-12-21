# Airlock MCP

- 这是本地工作区的 MCP 桥。工具 Schema 在 `src/mcpServer.ts`，路径检查在 `src/security/pathGuard.ts`，任务和 Git 分别在 `src/jobs/`、`src/tools/gitTools.ts`。
- 文件和 Git 操作要保留 `project` 与 `cwd` 边界。改工具时检查路径越界、敏感内容脱敏、批量编辑预检和 Git 白名单等适用约束。
- 凭据只从环境或安全配置读取。`.env`、OAuth 数据、审计日志和桥接日志不进提交，也不贴进输出。
- 修复先复现。工具行为变更走 MCP 入口补回归，交付前运行 `npm test`、`npm run build` 和 `git diff --check`。
- 对外行为或 Schema 有变化时，同步工具描述、[文档](docs/README.md)、`package.json` 和锁文件。部署按 [README](README.md) 操作，重启后核对 MCP 版本。
