# Airlock MCP

- 这是本地工作区的 MCP 桥。工具 Schema 在 `src/mcpServer.ts`，路径检查在 `src/security/pathGuard.ts`，任务和 Git 分别在 `src/jobs/`、`src/tools/gitTools.ts`。
- 文件和 Git 操作要保留 `project` 与 `cwd` 边界。改工具时检查路径越界、敏感路径拦截（内容不打码，只拦文件）、批量编辑预检和 Git 白名单等适用约束。
- 凭据只从环境或安全配置读取。`.env`、OAuth 数据、审计日志和桥接日志不进提交，也不贴进输出。
- 修复先复现。工具行为变更走 MCP 入口补回归，交付前运行 `npm test`、`npm run build` 和 `git diff --check`。
- MCP 工具新增或对外行为、Schema 变化时，必须同步更新 `src/mcpServer.ts` 中的工具主描述（`description`）和相关参数说明（`.describe()`），核对 `annotations`。主描述要让客户端直接看到新增能力、关键参数和安全限制，不能只写在参数说明或文档里。
- 在 `tests/bridge.test.ts` 通过 MCP `tools/list` 验证受影响工具的主描述、参数说明和操作标注。交付时说明验证结果，区分本地构建与已部署服务。
- 对外行为或 Schema 有变化时，同步[文档](docs/README.md)、`package.json` 和锁文件。部署按 [README](README.md) 操作，重启后核对 MCP 版本。
- 常驻实例统一由 PM2 管理。先用 `npm run pm2:status` 检查，按 README 启动或更新，不用 nohup 或后台命令另起实例。临时测试使用独立端口和数据目录，结束后清理。
