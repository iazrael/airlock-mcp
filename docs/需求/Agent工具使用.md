# Agent 工具使用
> 基准：5d6a75b / 2026-12-21

## 在指定工作树修改文件

先调用 `list_projects`，传 `{"include_worktrees":true}`。取目标项目下的工作树相对路径填到文件、Git 和任务工具的 `cwd` 中。主仓用 `.`。文件工具按 cwd 解释和返回路径，不要重复拼工作树前缀。目录不存在或文件越界时应收到错误。

用 `search_text` 定位实现，默认应用嵌套的 .gitignore，主仓遍历跳过常见工作树目录。glob 使用 Git 忽略模式语法，排除优先。已忽略文件不会因 glob 包含而重新出现。

```json
{"project":"cloudcli","cwd":".worktrees/bot-memory","query":"finishRun","glob":["*.ts","!*.test.ts"]}
```

用 `read_files` 一次获取多段源码。按请求顺序检查每项的内容或错误码。遇到 `OUTPUT_LIMIT` 时缩小行范围或减少文件数。编辑时去掉行号，不能回写打码占位符。

```json
{"project":"cloudcli","cwd":".worktrees/bot-memory","files":[{"path":"src/schema.ts","start_line":20,"end_line":80},{"path":"src/bots.db.ts"}]}
```

## 找到长日志中间的错误

当 `job_status` 的尾部日志不够时，用原任务 ID 调用 `job_log`。按字面量区分大小写检索，省略 query 可顺序浏览。把返回的 next_line 传给下一次的 from_line，直到 next_line 为空。clipped 表示单行展示被截断，log_cap_reached 表示采集已到上限，后续未保存的日志无法补读。

```json
{"job_id":"替换为任务 ID","query":"Error","context_lines":3,"limit":50}
```

参数和限制以 [MCP 工具注册](../../src/mcpServer.ts) 为准。
