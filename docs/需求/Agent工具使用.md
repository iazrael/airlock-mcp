# Agent 工具使用
> 基准：db5b8cd / 2026-12-21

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

精确匹配数不符时，`edit_file` 和 `edit_files` 返回命中的起始行号。行号从 1 开始，同一行有多个匹配时可以重复。最多显示前 20 处。批量编辑按前序编辑后的内容计算行号，预检失败时整批不写入。可传 `start_line` 或 `end_line` 限制匹配范围，首尾都算在范围内。

## 预览修改及定位结果

给 `edit_file` 或 `edit_files` 传顶层的 `dry_run: true`。工具会按正常顺序执行预检，返回替换数、前后行范围和打码后的替换片段，文件和备份都不会写入。预览通过后，可用同一请求去掉 `dry_run` 再执行。正式执行会重新预检。

单文件从 `changes` 取行范围。批量从 `edit_results` 按请求顺序取每一步的 `changes`。同一文件的每一步按该步前后的内容计算，后来步骤可能继续改变行号。行号从 1 开始，包含首尾。删除的 `after` 指向删除位置。每步最多报告 20 处，超出时 `changes_truncated` 为真。预览中的替换前后片段各最多 512 字符。

```json
{"project":"cloudcli","cwd":".worktrees/bot-memory","path":"src/schema.ts","old_text":"limit = 10","new_text":"limit = 20","start_line":20,"end_line":80,"dry_run":true}
```

## 找到长日志中间的错误

当 `job_status` 的尾部日志不够时，用原任务 ID 调用 `job_log`。默认按字面量区分大小写检索。可用 `is_regex: true` 匹配每行前 4096 个字符、用 `case_sensitive: false` 忽略大小写。省略 query 可顺序浏览。把返回的 next_line 传给下一次的 from_line，直到 next_line 为空。clipped 表示单行展示被截断，log_cap_reached 表示采集已到上限，后续未保存的日志无法补读。

```json
{"job_id":"替换为任务 ID","query":"✖|FAIL|error TS","is_regex":true,"case_sensitive":false,"context_lines":2,"limit":50}
```

## 推送较慢的分支

`git_push` 默认最多等 20 秒。较快完成的推送仍返回 `stdout` 和 `stderr`，还在运行时会返回 `status: "running"` 和 `job_id`。用该 ID 调用 `job_status` 或 `job_log` 续查同一次推送。显式传 `wait_seconds` 会等指定秒数，并始终返回任务格式，传 0 可立即返回。等待时间和推送总超时分别计算。确认远端接收时，用 `git_read(action="remote_head", branch="feat/example")` 比较本地分支和 `origin` 实际推送目标的 SHA。多个目标须全部一致才会返回 `matches: true`。分支不存在或各目标 SHA 不一致时，`remote_sha` 为 `null`，可查看按目标顺序返回的 `remote_shas`。

## 传入任务环境变量和删除单个文件

`job_start.env` 只接受 `NODE_ENV`、`TZ`、`CI`、`NO_COLOR` 和 `FORCE_COLOR`。

`delete_file` 先备份再删除单个不超过 5 MiB 的普通文件，返回 `backup_path`。可以传小写 `expected_sha256`，在删除前核对文件内容。

参数和限制以 [MCP 工具注册](../../src/mcpServer.ts) 为准。
