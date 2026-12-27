# Agent 工具使用
> 基准：c4e0623 / 2026-12-27

## 在指定工作树修改文件

先调用 `list_projects`，传 `{"include_worktrees":true}`。取目标项目下的工作树相对路径填到文件、Git 和任务工具的 `cwd` 中。主仓用 `.`。文件工具按 cwd 解释和返回路径，不要重复拼工作树前缀。目录不存在或文件越界时应收到错误。

用 `search_text` 定位实现，默认应用嵌套的 .gitignore，主仓遍历跳过常见工作树目录。glob 使用 Git 忽略模式语法，排除优先。已忽略文件不会因 glob 包含而重新出现。命中行超过 300 字符会被截断（以 `...` 结尾），完整内容用 `read_files` 看。

```json
{"project":"cloudcli","cwd":".worktrees/bot-memory","query":"finishRun","glob":["*.ts","!*.test.ts"]}
```

文件读取、搜索、编辑预览、Git 补丁保留原文，包括配置文件里的凭据，不做打码。`.env`、`.env.local` 这类环境文件、`.ssh`、`*.pem`、`*.key` 按路径直接拒绝读取；`.env.example`、`.env.sample`、`.env.template`、`.env.dist` 是模板，照常读写。不要把凭据提交进仓库，也别让任务把密钥打进日志。搜索返回 `SEARCH_TIMEOUT` 时缩小目录或简化正则。

用 `read_files` 一次获取多段源码。按请求顺序检查每项的内容或错误码。遇到 `OUTPUT_LIMIT` 时缩小行范围或减少文件数。编辑时去掉行号。

```json
{"project":"cloudcli","cwd":".worktrees/bot-memory","files":[{"path":"src/schema.ts","start_line":20,"end_line":80},{"path":"src/bots.db.ts"}]}
```

精确匹配数不符时，`edit_files` 返回命中的起始行号。行号从 1 开始，同一行有多个匹配时可以重复。最多显示前 20 处。批量编辑按前序编辑后的内容计算行号，预检失败时整批不写入。可传 `start_line` 或 `end_line` 限制匹配范围，首尾都算在范围内。

## 预览修改及定位结果

给 `edit_files` 传顶层的 `dry_run: true`。工具会按正常顺序执行预检，返回替换数、前后行范围和替换片段，文件和备份都不会写入。预览通过后，可用同一请求去掉 `dry_run` 再执行。正式执行会重新预检。

从 `edit_results` 按请求顺序取每一步的 `changes`。同一文件的每一步按该步前后的内容计算，后来步骤可能继续改变行号。行号从 1 开始，包含首尾。删除的 `after` 指向删除位置。每步最多报告 20 处，超出时 `changes_truncated` 为真。预览中的替换前后片段各最多 512 字符。

```json
{"project":"cloudcli","cwd":".worktrees/bot-memory","dry_run":true,"edits":[{"path":"src/schema.ts","old_text":"limit = 10","new_text":"limit = 20","start_line":20,"end_line":80}]}
```

## 运行项目检查

用 `project_check` 运行指定 `project` 和 `cwd` 中已有的 npm 脚本：`test`、`build`、`lint`、`typecheck`，以及它们用冒号命名的子脚本，如 `test:client`、`build:desktop`。脚本必须定义在该目录的 `package.json` 中。`pretest` 这类生命周期脚本和 `deploy` 等其他脚本不在此列，用 `job_start`。允许的脚本被 `npm run` 执行时，它自己的 `pre`/`post` 钩子（如 `pretest:client`）照常随 npm 触发。测试类脚本（`test` 或 `test:<名字>`）可以传 `files`。省略 `runner` 时，文件参数跟在 `--` 后交给该脚本。执行较久时，用返回的 `job_id` 查询状态或日志。

```json
{"project":"default","cwd":".","action":"test","files":["tests/bridge.test.ts"],"wait_seconds":20}
```

```json
{"project":"default","cwd":".","action":"test:client","files":["src/ui/login.test.ts"],"wait_seconds":55}
```

要把整条验证链一次跑完，用 `actions` 代替 `action`。脚本按顺序执行，前一个失败就停，后面跳过。整条链只有一个 `job_id`，`log_tail` 里每步以 `[i/n] npm run <脚本>` 开头，退出码是第一个失败步骤的退出码。`actions` 不能和 `action`、`runner`、`files`、`tsconfig` 同用，所有脚本都会先校验存在，缺一个就不启动。`wait_seconds` 上限 55 秒，更长的链等返回后用 `job_status` 续查。

```json
{"project":"default","cwd":".","actions":["typecheck","lint","test","build"],"wait_seconds":55}
```

定向测试可以选 `runner: "tsx"`、`"vitest"`、`"jest"` 或 `"mocha"`（此时 `action` 必须是 `test`），并传至少一个相对于 `cwd` 的现有测试文件。Airlock 分别执行本地的 `tsx --test`、`vitest run`、`jest <files>` 或 `mocha <files>`，从该目录的 `node_modules/.bin` 查找执行器，缺依赖直接报错。选 `tsx` 时可传相对于 `cwd` 的 `tsconfig`，省略时由 tsx 查找配置。Vitest、jest 和 mocha 按自己的规则将路径用作测试过滤条件。

```json
{"project":"cloudcli","action":"test","runner":"tsx","tsconfig":"server/tsconfig.json","files":["server/shared/tests/stable-node-exec-path.test.ts"]}
```

```json
{"project":"cloudcli","action":"test","runner":"vitest","files":["src/modules/file-tree/tests/buildSearchTree.test.ts"]}
```

客户端支持按工具设「始终允许」时，可以单独为 `project_check` 设置。测试代码、执行器配置和 npm 生命周期脚本仍以宿主用户权限运行，可能写文件和联网。只在信任工作区代码时开启，切换到不信任的项目或分支前撤销。通用命令继续使用 `job_start` 并逐次确认。

## 找到长日志中间的错误

任务输出写入 `job.log` 或返回客户端前，会把能识别的凭据替换成 `[已打码]`。这也适用于 `git_push` 直接返回的输出。按脱敏后的文本搜索。规则可能漏掉未知格式，也可能误判普通文本，别让脚本打印密钥。

`project_check`、`job_start`、`job_status` 和 `git_push` 的 `wait_seconds` 上限统一为 55 秒（`0..55`，留在 60 秒客户端/代理超时之内）。普通任务的 `os.homedir()` 指向隔离目录，查不到宿主用户目录里的 CLI。任务默认不输出颜色码（`NO_COLOR=1`、`FORCE_COLOR=0`），npm 不提示升级；返回的 `log_tail` 和 `job_log` 内容已按行去掉 ANSI 转义。

给 `job_status` 传 `only_failures: true`，可从已采集日志开头找出含 ✖、FAIL、Error 等标记的前 `tail_lines` 行。结果在 `log_tail`，可能误报或漏报，任务成败看退出码。

当 `job_status` 的尾部日志不够时，用原任务 ID 调用 `job_log`。默认按字面量区分大小写检索。可用 `is_regex: true` 匹配每行前 4096 个字符、用 `case_sensitive: false` 忽略大小写。省略 query 可顺序浏览。把返回的 next_line 传给下一次的 from_line，直到 next_line 为空。clipped 表示单行展示被截断，log_cap_reached 表示采集已到上限，后续未保存的日志无法补读。

```json
{"job_id":"替换为任务 ID","query":"✖|FAIL|error TS","is_regex":true,"case_sensitive":false,"context_lines":2,"limit":50}
```

## 更新远端引用、暂存和修改 PR

- `git_read(action="diff", cwd=".", check=true)` 运行 `git diff --check` 检查尾随空白和冲突标记，返回 `ok` 与原文输出，不能与 `stat_only` 同时传。
- `git_read(action="log", paths=["src/"])` 只列触碰这些路径的提交，`paths` 可以是文件或目录，同样走凭据路径拦截。`status` 和 `show` 也接受 `paths`（`show` 只看这些文件的改动）；`log` 加 `stat_only: true` 会附上每个提交改动的文件。`git_read` 和 `git_write` 的每个 action 只接受自己用到的参数，传了别的直接报 `GIT_BLOCKED`，不会被静默忽略。
- `git_write(action="fetch", cwd=".", branch="main")` 只从 origin 更新指定的 main、master 或白名单分支的远端跟踪引用。工作区内容不变。
- `git_write(action="add", cwd=".", update_tracked=true)` 暂存该目录内已跟踪文件的修改和删除。不要同时传 paths。遇到受保护路径整批拒绝。
- `git_write(action="add", cwd=".", paths=["."])` 或传子目录（如 `["src/","docs/"]`），其下所有新增、修改和删除一次进暂存区。暂存前先列出将要进暂存区的每个文件过一遍凭据路径拦截，有 `.env`、`*.pem` 这类文件就整批拒绝，什么都不暂存（`.env.example` 模板不算）。
- `git_write(action="branch_delete", cwd=".", branch="feat/example")` 安全删除已合入的白名单本地分支（仅 `-d`，禁止 `-D` 与 `main`/`master`）。
- `git_write(action="rebase", cwd=".worktrees/example", ref="main")` 在白名单开发分支上非交互变基到 `main`/`master`/`origin/main`/`origin/master` 或白名单分支（严禁在主分支运行）；遇冲突可配合 `edit_files` + `git_write(add)` 后传 `rebase_op="continue"` 续跑，或 `rebase_op="abort"` 回滚。
- 用 `job_start` 执行 `gh`，例如 `["pr","edit","86","--title","新标题","--body","新正文"]`。可省略 PR 编号使用当前分支。只允许直接传标题或正文，禁止从文件读取。

## 推送较慢的分支

要改写白名单开发分支历史，先用 `remote_head` 核实远端提交，确认可覆盖后把完整的 `remote_sha` 作为 `git_push` 的 `force_with_lease` 字符串传入。远端变化导致拒绝时先检查新提交。禁止无条件强推。

`git_push` 默认最多等 20 秒。较快完成的推送仍返回 `stdout` 和 `stderr`，还在运行时会返回 `status: "running"` 和 `job_id`。用该 ID 调用 `job_status` 或 `job_log` 续查同一次推送。显式传 `wait_seconds` 会等指定秒数，并始终返回任务格式，传 0 可立即返回。等待时间和推送总超时分别计算。确认远端接收时，用 `git_read(action="remote_head", branch="feat/example")` 比较本地分支和 `origin` 实际推送目标的 SHA。多个目标须全部一致才会返回 `matches: true`。分支不存在或各目标 SHA 不一致时，`remote_sha` 为 `null`，可查看按目标顺序返回的 `remote_shas`。

## 传入任务环境变量和删除单个文件

`job_start.env` 可以给普通净室任务传自定义环境变量，值最长 256 字符。保留键/前缀（大小写不敏感）传了直接拒绝（`ENV_NOT_ALLOWED`）：`HOME`、`USER`、`LOGNAME`、`SHELL`、`PATH`、`TMPDIR`、`NODE_OPTIONS`、`GH_*`、`GITHUB_*`、`GIT_*`、`LD_*`、`DYLD_*`；携带 `GH_TOKEN` 或真实 `HOME` 的 `gh` 与受控 `git push` 任务仅接受 `NO_COLOR`、`FORCE_COLOR`、`TZ`。不传时默认 `NO_COLOR=1`、`FORCE_COLOR=0`，另固定注入 `NPM_CONFIG_UPDATE_NOTIFIER=false`。`tail_lines` 要和大于 0 的 `wait_seconds` 一起传，单独传会报 `INVALID_JOB_OPTIONS`。

`delete_file` 先备份再删除单个不超过 5 MiB 的普通文件，返回 `backup_path`。可以传小写 `expected_sha256`，在删除前核对文件内容。

参数和限制以 [MCP 工具注册](../../src/mcpServer.ts) 为准。
