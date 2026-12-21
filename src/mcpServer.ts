import fs from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { createFile, editFile, editFiles, listDir, readFile, readFiles, searchText, type FsContext } from "./tools/fsTools.js";
import { DEFAULT_PUSH_PREFIXES, gitPush, gitRead, gitWrite, listWorktrees, validatePushPrefixes } from "./tools/gitTools.js";
import { JobManager } from "./jobs/jobManager.js";
import { BridgeError, resolveSafe } from "./security/pathGuard.js";

export interface McpDeps {
  root: string; // WORKSPACE_ROOT；在 roots 里以保留别名 "default" 暴露
  roots: Record<string, string>; // 命名项目 → 绝对路径（已 realpath），含 "default" 别名
  jobs: JobManager;
  pushPrefixes?: string[];
  backupDir?: string;
  icons?: Array<{ src: string; mimeType?: string; sizes?: string[]; theme?: "light" | "dark" }>;
}

async function wrap(fn: () => unknown | Promise<unknown>) {
  try {
    const out = await fn();
    return { content: [{ type: "text" as const, text: JSON.stringify(out) }] };
  } catch (e) {
    const code = e instanceof BridgeError ? e.code : "INTERNAL_ERROR";
    const message = e instanceof BridgeError ? e.message : `internal error: ${(e as Error).message}`;
    if (!(e instanceof BridgeError)) console.error("tool error:", e);
    return { isError: true, content: [{ type: "text" as const, text: JSON.stringify({ code, message }) }] };
  }
}

const PKG_VERSION: string = (JSON.parse(
  fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"),
) as { version: string }).version;

export function createMcpServer(deps: McpDeps): McpServer {
  const server = new McpServer({
    name: "airlock",
    title: "Airlock",
    version: PKG_VERSION,
    ...(deps.icons?.length ? { icons: deps.icons } : {}),
  });

  const rootFor = (project: string): string => {
    const r = deps.roots[project];
    // typeof 守卫：配合 null 原型 map，任何非字符串值（如恶意构造的原型属性）都按未知项目拒绝
    if (typeof r !== "string") throw new BridgeError("PROJECT_NOT_FOUND", `unknown project "${project}"; call list_projects`);
    return r;
  };
  const fsCtxFor = ({ project, cwd }: { project: string; cwd?: string }): FsContext => {
    const root = rootFor(project);
    if (!cwd || cwd === ".") return { root, backupDir: deps.backupDir };
    const dir = resolveSafe(root, cwd, { write: true });
    if (!fs.statSync(dir.real, { throwIfNoEntry: false })?.isDirectory()) {
      throw new BridgeError("NOT_A_DIR", "cwd must be an existing directory");
    }
    return { root: dir.real, projectRoot: fs.realpathSync.native(root), backupDir: deps.backupDir };
  };
  const projectParam = {
    project: z.string().describe('Workspace name from list_projects (required; use "default" for the primary workspace).'),
  };

  const fileParams = {
    ...projectParam,
    cwd: z.string().min(1).optional().describe('Existing project directory or worktree (default "."). File paths and returned paths are relative to cwd.'),
  };

  const pushPrefixes = deps.pushPrefixes ?? DEFAULT_PUSH_PREFIXES;
  validatePushPrefixes(pushPrefixes);
  const pushPrefixList = pushPrefixes.join("|");

  // MCP annotations: unset hints default to destructiveHint:true, which makes hosts like
  // Gemini re-confirm every call even after "always allow".
  const RO = { readOnlyHint: true, destructiveHint: false } as const;
  const REVERSIBLE_WRITE = { readOnlyHint: false, destructiveHint: false } as const; // edit_* backs up first; create_file refuses existing paths; git_push is prefix-whitelisted & non-force
  // deliberately unannotated: job_start / job_stop / git_write keep the destructive default —
  // per-call consent there is the intended gate for arbitrary execution and git writes.

  server.registerTool("list_projects", {
    annotations: RO,
    description:
      'List all workspace names exposed by this bridge (including "default"). ' +
      "Call this first to discover valid `project` values; all file/git/job paths are relative to the selected workspace root.",
    inputSchema: {
      include_worktrees: z.boolean().optional().describe("Also list accessible worktrees, with project-relative path, branch and HEAD."),
    },
  }, (a) => wrap(async () => {
    const projects = [];
    for (const name of ["default", ...Object.keys(deps.roots).filter((n) => n !== "default").sort()]) {
      const project = { name, is_default: name === "default" };
      if (!a.include_worktrees) {
        projects.push(project);
        continue;
      }
      try {
        projects.push({ ...project, worktrees: await listWorktrees(rootFor(name)) });
      } catch (e) {
        console.error("worktree discovery failed", name, (e as NodeJS.ErrnoException).code);
        projects.push({ ...project, worktrees: [], worktree_error: "GIT_FAILED" });
      }
    }
    return { projects };
  }));

  server.registerTool("list_dir", {
    annotations: RO,
    description:
      "List files and subdirectories under a cwd-relative directory. " +
      "Skips node_modules, .git, dist, .next, .turbo, coverage; does not follow symlinks; capped at 500 entries.",
    inputSchema: {
      ...fileParams,
      path: z.string().optional().describe('Cwd-relative directory path (default "." for cwd; do not pass "/").'),
      max_depth: z.number().int().min(1).max(5).optional().describe("Maximum recursion depth, 1..5 (default 2)."),
      max_entries: z.number().int().min(1).max(500).optional().describe("Maximum entries to return, 1..500 (default 500)."),
    },
  }, (a) => wrap(() => listDir(fsCtxFor(a), a)));

  server.registerTool("read_file", {
    annotations: RO,
    description:
      "Read up to 500 lines of a UTF-8 workspace file (defaults to lines 1..500). " +
      'Returns content prefixed with 1-based line numbers as "<line>|<text>" (strip the "<line>|" prefix when copying into edit_file/edit_files). ' +
      "Secrets are redacted to [已打码]; .env/.ssh/*.pem/*.key and binary files are refused. Max file size 5MiB.",
    inputSchema: {
      ...fileParams,
      path: z.string().describe("Cwd-relative file path (e.g. 'src/index.ts' or '_worktrees/feat/src/index.ts')."),
      start_line: z.number().int().min(1).optional().describe("1-based inclusive start line (default 1)."),
      end_line: z.number().int().min(1).optional().describe("1-based inclusive end line (default start_line + 499; capped at 500 lines per call)."),
    },
  }, (a) => wrap(() => readFile(fsCtxFor(a), a)));

  server.registerTool("read_files", {
    annotations: RO,
    description: "Read multiple files in order with read_file line numbers and redaction. Per-file errors, 256KiB content budget.",
    inputSchema: {
      ...fileParams,
      files: z.array(z.object({
        path: z.string().min(1).max(1024),
        start_line: z.number().int().positive().optional(),
        end_line: z.number().int().positive().optional(),
      })).min(1).max(20).describe("Files relative to cwd, with optional inclusive line ranges (up to 500 lines each)."),
    },
  }, (a) => wrap(() => readFiles(fsCtxFor(a), a)));

  server.registerTool("search_text", {
    annotations: RO,
    description:
      "Search UTF-8 files under a cwd-relative directory or file for a literal string or regex. " +
      "Skips node_modules, .git, dist, .next, .turbo, coverage, symlinks, binary files, and secret files (.env/.ssh/*.pem/*.key); " +
      "matches against redacted content so secrets are never leaked. Prefer this over job_start + rg/grep.",
    inputSchema: {
      ...fileParams,
      query: z.string().min(1).describe("Literal search string, or JavaScript regex pattern when is_regex is true."),
      path: z.string().optional().describe('Cwd-relative subdirectory or file to search (default ".").'),
      is_regex: z.boolean().optional().describe("Treat query as a regular expression (default false)."),
      case_sensitive: z.boolean().optional().describe("Case-sensitive match (default true)."),
      glob: z.array(z.string().min(1).max(256)).max(32).optional().describe("Respects nested .gitignore by default. Git-style patterns relative to cwd, e.g. ['*.ts', '!*.test.ts']. Exclusions win."),
      file_ext: z.array(z.string()).optional().describe('Optional file extension filter, e.g. [".ts", ".md"] or ["ts", "md"].'),
      max_matches: z.number().int().min(1).max(200).optional().describe("Maximum matching lines to return, 1..200 (default 50)."),
    },
  }, (a) => wrap(() => searchText(fsCtxFor(a), a)));

  server.registerTool("edit_file", {
    annotations: REVERSIBLE_WRITE,
    description:
      "Replace exact text in a single existing workspace file. Backs up the original before writing. " +
      'Do NOT include "<line>|" prefixes from read_file in old_text/new_text. Rejects text containing [已打码]. Max 5MiB. ' +
      "For multiple edits in one file or across several files atomically, use edit_files instead.",
    inputSchema: {
      ...fileParams,
      path: z.string().describe("Cwd-relative path to an existing file."),
      old_text: z.string().describe("Exact text to match (must not be empty; must not include read_file line-number prefixes)."),
      new_text: z.string().describe("Replacement text (must not contain [已打码])."),
      expected_replacements: z.number().int().min(1).optional().describe("Expected number of exact matches in the file (default 1; fails if actual count differs)."),
    },
  }, (a) => wrap(() => editFile(fsCtxFor(a), a)));

  server.registerTool("edit_files", {
    annotations: REVERSIBLE_WRITE,
    description:
      "Apply 1..20 exact-text edits atomically across one or more existing files (supports multiple sequential edits to the same file). " +
      "All edits are validated in memory first, each touched file is backed up once, then all are written — any failure rolls back. " +
      'Do NOT include "<line>|" prefixes from read_file in old_text/new_text. Rejects text containing [已打码]. Max 5MiB total.',
    inputSchema: {
      ...fileParams,
      edits: z.array(z.object({
        path: z.string().describe("Cwd-relative path to an existing file."),
        old_text: z.string().describe("Exact text to match (applied sequentially if the same file appears multiple times)."),
        new_text: z.string().describe("Replacement text (must not contain [已打码])."),
        expected_replacements: z.number().int().min(1).optional().describe("Expected match count for this edit (default 1)."),
      })).min(1).max(20).describe("Ordered list of 1..20 edits to validate and apply atomically."),
    },
  }, (a) => wrap(() => editFiles(fsCtxFor(a), a)));

  server.registerTool("create_file", {
    annotations: REVERSIBLE_WRITE,
    description:
      "Create a brand-new workspace file (create-only: fails with FILE_EXISTS if the path already exists; use edit_file/edit_files to modify existing files). " +
      "Missing parent directories are created automatically. Rejects content containing [已打码]. Max 5MiB.",
    inputSchema: {
      ...fileParams,
      path: z.string().describe("Cwd-relative path for the new file (must not already exist)."),
      content: z.string().describe("Full UTF-8 file content (must not contain [已打码]; max 5MiB)."),
    },
  }, (a) => wrap(() => createFile(fsCtxFor(a), a)));

  server.registerTool("git_read", {
    annotations: RO,
    description:
      "Read-only git inspection on any directory or worktree inside the selected project (e.g. main repo, '.worktrees/foo', '_worktrees/bar'). " +
      "Supports status, diff, log, show, and worktree_list. Hooks are disabled and output is redacted and capped at 200KiB. " +
      "Prefer this over job_start for read-only git commands.",
    inputSchema: {
      ...projectParam,
      action: z.enum(["status", "diff", "log", "show", "worktree_list"]).describe("Read-only git operation to run."),
      cwd: z.string().optional().describe('Workspace-relative directory or worktree path (default "."; e.g. ".worktrees/bot-memory" or "_worktrees/feat").'),
      paths: z.array(z.string()).optional().describe("Optional path filters for diff, relative to cwd."),
      ref: z.string().optional().describe('Optional git ref/commit/range for diff, log, or show (default "HEAD" for show; must not start with "-").'),
      staged: z.boolean().optional().describe("For diff only: inspect staged changes (--cached; default false)."),
      stat_only: z.boolean().optional().describe("For diff or show: return only --stat summary instead of full patch (default false)."),
      limit: z.number().int().min(1).max(100).optional().describe("For log only: number of commits to return, 1..100 (default 20)."),
    },
  }, (a) => wrap(() => gitRead(rootFor(a.project), a)));

  server.registerTool("git_write", {
    description:
      "Controlled git write operations on any directory or worktree inside the selected project (e.g. '.worktrees/foo', '_worktrees/bar', or '.'). " +
      "Supports worktree_add, worktree_remove, add, and commit. No push/remote/fetch/pull/config (use git_push for sanctioned git push).",
    inputSchema: {
      ...projectParam,
      action: z.enum(["worktree_add", "worktree_remove", "add", "commit"]).describe("Write git operation to run."),
      cwd: z.string().min(1).describe('Required workspace-relative target directory or worktree path (pass "." for the main repo, or a worktree path like ".worktrees/bot-memory").'),
      branch: z.string().optional().describe('Optional new branch name for action="worktree_add" (defaults to "wt/<basename of cwd>").'),
      paths: z.array(z.string()).optional().describe('Required for action="add": explicit file or subdirectory paths relative to cwd (do NOT pass ".").'),
      message: z.string().optional().describe('Required for action="commit": commit message.'),
      ref: z.string().optional().describe('Optional base ref for action="worktree_add" (defaults to HEAD).'),
    },
  }, (a) => wrap(() => gitWrite(rootFor(a.project), a)));

  server.registerTool("git_push", {
    annotations: REVERSIBLE_WRITE,
    description:
      "Push a whitelisted branch to origin inside the selected project (origin only, no --force, no main/master, hooks disabled, output redacted). " +
      `Allowed branch prefixes: ${pushPrefixList}. Prefer this over job_start for pushing branches.`,
    inputSchema: {
      ...projectParam,
      branch: z.string().describe(`Branch name to push to origin (must match "<prefix>/<name>", allowed prefixes: ${pushPrefixList}; no "..", no refspecs, no flags).`),
      cwd: z.string().optional().describe('Workspace-relative directory or worktree path (default "."; e.g. ".worktrees/bot-memory").'),
      set_upstream: z.boolean().optional().describe("Set upstream tracking reference (-u / --set-upstream; default false)."),
      timeout_seconds: z.number().int().min(1).max(120).optional().describe("Maximum push runtime in seconds, 1..120 (default 60)."),
    },
  }, (a) => wrap(() => gitPush(rootFor(a.project), a, pushPrefixes)));

  server.registerTool("job_start", {
    description:
      "Start a process directly (NO shell: sh/bash/zsh, curl/wget/nc/openssl, ssh/sudo, env/find/xargs/nice/timeout/osascript are blocked; max 3 concurrent jobs). " +
      "Clean-room env keeps only PATH/HOME/USER/LANG/LC_ALL/TZ with HOME and TMPDIR redirected to a private temp dir " +
      "(exception: sanctioned git push keeps real HOME for ssh keys). " +
      `git blocks remote/fetch/pull/config/-c and global flags before the subcommand (use cwd instead); for push, prefer git_push (only "push origin <prefix>/<name>" is allowed; prefixes: ${pushPrefixList}). ` +
      'gh allows only "pr create/view/list/diff/checks" (GH_TOKEN injected from bridge .env; pr create blocks -F/-T/--template/--attach/--body-file/--recover). ' +
      "rg/grep block --hidden/--no-ignore/-u/-. Pass wait_seconds (1..25) for short commands to get exit_code and log_tail in one round-trip.",
    inputSchema: {
      ...projectParam,
      command: z.string().describe('Executable name or path (no shell syntax, e.g. "npm", "npx", "node", "git", "gh").'),
      args: z.array(z.string()).optional().describe('Argument array passed directly to the executable (default []).'),
      cwd: z.string().optional().describe('Workspace-relative working directory (default "."; use "_worktrees/<name>" to run inside a worktree).'),
      timeout_seconds: z.number().int().min(1).max(5400).optional().describe("Maximum runtime in seconds, 1..5400 (default 1800)."),
      wait_seconds: z.number().int().min(0).max(25).optional().describe("Optional short-blocking wait (0..25s, default 0). If >0, waits up to wait_seconds for completion and returns full status + log_tail in one call."),
      tail_lines: z.number().int().min(1).max(500).optional().describe("When wait_seconds > 0, number of trailing log lines to include, 1..500 (default 120)."),
    },
  }, (a) => wrap(() => deps.jobs.start({
    command: a.command,
    args: a.args,
    cwd: a.cwd,
    timeout_seconds: a.timeout_seconds,
    wait_seconds: a.wait_seconds,
    tail_lines: a.tail_lines,
    root: rootFor(a.project),
    project: a.project,
  })));

  server.registerTool("job_status", {
    annotations: RO,
    description:
      "Get job status, exit code, and redacted log tail. " +
      "log_tail_truncated indicates whether the returned tail omitted earlier lines; log_cap_reached indicates whether total captured logs hit the 32MiB cap.",
    inputSchema: {
      job_id: z.string().describe("Job UUID returned by job_start or job_list."),
      wait_seconds: z.number().int().min(0).max(25).optional().describe("Seconds to block waiting for completion, 0..25 (default 0; resolves early when the job ends)."),
      tail_lines: z.number().int().min(1).max(500).optional().describe("Number of trailing log lines to return, 1..500 (default 120)."),
    },
  }, (a) => wrap(() => deps.jobs.status(a)));

  server.registerTool("job_log", {
    annotations: RO,
    description: "Page through the retained redacted log. Continue at next_line with the same query. Long lines are clipped to 4096 characters.",
    inputSchema: {
      job_id: z.string().describe("Job UUID from job_start."),
      query: z.string().min(1).max(256).optional().describe("Case-sensitive literal substring."),
      context_lines: z.number().int().min(0).max(20).optional().describe("Lines before and after each match."),
      from_line: z.number().int().positive().optional().describe("First log line to return (default 1)."),
      limit: z.number().int().min(1).max(500).optional().describe("Maximum returned lines including context (default 120)."),
    },
  }, (a) => wrap(() => deps.jobs.log(a)));

  server.registerTool("job_list", {
    annotations: RO,
    description: "List all jobs started in this bridge process (newest first) along with active concurrency count and max_concurrent (3).",
    inputSchema: {},
  }, () => wrap(() => deps.jobs.list()));

  server.registerTool("job_stop", {
    description: "Stop a running job and its entire process group (SIGTERM then SIGKILL). Returns the job's actual final status.",
    inputSchema: {
      job_id: z.string().describe("Job UUID returned by job_start or job_list."),
    },
  }, (a) => wrap(() => deps.jobs.stop(a)));

  return server;
}
