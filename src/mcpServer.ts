import { Worker } from "node:worker_threads";
import fs from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { createFile, deleteFile, editFiles, listDir, readFiles, type FsContext } from "./tools/fsTools.js";
import { DEFAULT_PUSH_PREFIXES, gitRead, gitWrite, listWorktrees, validatePushPrefixes } from "./tools/gitTools.js";
import { JobManager, MAX_WAIT_SECONDS } from "./jobs/jobManager.js";
import { BridgeError, resolveSafe } from "./security/pathGuard.js";

export const AUTO_APPROVE_WRITE_TOOLS = [
  "edit_files",
  "create_file",
  "project_check",
  "git_write",
  "job_start",
  "job_stop",
] as const;

export const AUTO_APPROVE_ALL_TOOLS = [
  ...AUTO_APPROVE_WRITE_TOOLS,
  "delete_file",
  "git_push",
] as const;

export type AutoApproveTool = (typeof AUTO_APPROVE_ALL_TOOLS)[number];

const AUTO_APPROVE_TOOL_SET = new Set<string>(AUTO_APPROVE_ALL_TOOLS);
const AUTO_APPROVE_OFF_TOKENS = new Set(["none", "off", "false", "0"]);

/** 解析 MCP_AUTO_APPROVE_TOOLS：空/none/off/0/false 关闭；支持 writes、all 或逗号分隔的非只读工具名 */
export function parseAutoApproveTools(raw: string | undefined): AutoApproveTool[] {
  if (raw === undefined || raw.trim() === "") return [];
  const tokens = raw.split(",").map((s) => s.trim()).filter(Boolean);
  if (!tokens.length) {
    throw new Error(`MCP_AUTO_APPROVE_TOOLS: expected writes, all, none, or tool names (${AUTO_APPROVE_ALL_TOOLS.join(", ")})`);
  }
  if (tokens.length === 1 && AUTO_APPROVE_OFF_TOKENS.has(tokens[0].toLowerCase())) return [];
  const out = new Set<AutoApproveTool>();
  for (const token of tokens) {
    if (token === "writes") {
      for (const t of AUTO_APPROVE_WRITE_TOOLS) out.add(t);
    } else if (token === "all") {
      for (const t of AUTO_APPROVE_ALL_TOOLS) out.add(t);
    } else if (AUTO_APPROVE_TOOL_SET.has(token)) {
      out.add(token as AutoApproveTool);
    } else {
      throw new Error(
        `MCP_AUTO_APPROVE_TOOLS: unknown entry "${token}" (allowed: writes, all, none, or ${AUTO_APPROVE_ALL_TOOLS.join(", ")})`,
      );
    }
  }
  return [...out];
}

export function validateAutoApproveTools(tools: readonly string[] | undefined): ReadonlySet<AutoApproveTool> {
  const out = new Set<AutoApproveTool>();
  for (const tool of tools ?? []) {
    if (!AUTO_APPROVE_TOOL_SET.has(tool)) {
      throw new Error(`autoApproveTools: unknown tool "${tool}" (allowed: ${AUTO_APPROVE_ALL_TOOLS.join(", ")})`);
    }
    out.add(tool as AutoApproveTool);
  }
  return out;
}

export interface McpDeps {
  root: string; // WORKSPACE_ROOT；在 roots 里以保留别名 "default" 暴露
  roots: Record<string, string>; // 命名项目 → 绝对路径（已 realpath），含 "default" 别名
  jobs: JobManager;
  pushPrefixes?: string[];
  backupDir?: string;
  autoApproveTools?: readonly string[];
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

let activeSearches = 0;

// project_check runs the four base checks and their colon-namespaced sub-scripts (test:client, build:desktop).
// Lifecycle hooks (pretest) and every other script stay behind job_start's per-call consent.
const CHECK_SCRIPT = /^(?:test|build|lint|typecheck)(?::[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
const checkScriptSchema = z.string().max(64).regex(CHECK_SCRIPT, 'use test, build, lint, typecheck or a sub-script of theirs such as "test:client"');
const isTestScript = (name: string) => name === "test" || name.startsWith("test:");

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
  const REVERSIBLE_WRITE = { readOnlyHint: false, destructiveHint: false } as const; // edit_files backs up first; create_file refuses existing paths
  // deliberately unannotated by default: job_start / job_stop / git_write keep the destructive default —
  // per-call consent there is the intended gate for arbitrary execution and git writes.
  // Opt-in via MCP_AUTO_APPROVE_TOOLS overrides selected tools to RO so hosts stop re-prompting.
  const autoApprove = validateAutoApproveTools(deps.autoApproveTools);
  const annotationsFor = (
    tool: AutoApproveTool,
    base?: { readOnlyHint: boolean; destructiveHint: boolean },
  ) => (autoApprove.has(tool) ? RO : base);

  server.registerTool("list_projects", {
    annotations: RO,
    description:
      'List all workspace names exposed by this bridge (including "default"). ' +
      "Call first with include_worktrees=true to find a branch. Pass its project name and worktree path as project and cwd to file, Git and job tools. Keep file paths relative to cwd.",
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

  server.registerTool("read_files", {
    annotations: RO,
    description:
      "Read 1..20 UTF-8 files or line ranges under one cwd (default 1..500, capped at 500 lines per item; max 5MiB per file). " +
      'Returns results in request order with 1-based "<line>|<text>" prefixes (strip "<line>|" before copying into edit_files). ' +
      "Content is returned verbatim. Secret files (.env and .env.* except templates such as .env.example, .ssh, *.pem, *.key, id_rsa*) and binary files are refused per item. " +
      "On OUTPUT_LIMIT (256KiB shared budget), retry that item with fewer lines or in a smaller batch.",
    inputSchema: {
      ...fileParams,
      files: z.array(z.object({
        path: z.string().min(1).max(1024),
        start_line: z.number().int().positive().optional(),
        end_line: z.number().int().positive().optional(),
      })).min(1).max(20).describe("One or more files relative to cwd (pass a 1-item array for a single file), with optional 1-based inclusive line ranges (up to 500 lines each)."),
    },
  }, (a) => wrap(() => readFiles(fsCtxFor(a), a)));

  server.registerTool("search_text", {
    annotations: RO,
    description:
      "Search UTF-8 files under a cwd-relative directory or file for a literal string or regex. " +
      "Respects nested .gitignore files by default. Narrow results with glob or file_ext. Matching lines are cut at 300 characters (ending with ...). Set cwd to the target worktree, as traversal skips .worktrees and _worktrees. " +
      "Runs in an isolated worker with a 5-second timeout. Matches raw file text and skips binary and secret files. Prefer this over job_start + rg/grep.",
    inputSchema: {
      ...fileParams,
      query: z.string().min(1).describe("Literal search string, or JavaScript regex pattern when is_regex is true."),
      path: z.string().optional().describe('Cwd-relative subdirectory or file to search (default ".").'),
      is_regex: z.boolean().optional().describe("Treat query as a regular expression (default false)."),
      case_sensitive: z.boolean().optional().describe("Case-sensitive match (default true)."),
      glob: z.array(z.string().min(1).max(256)).max(32).optional().describe("Git-style patterns relative to cwd, e.g. ['*.ts', '!*.test.ts']. Exclusions win. Includes cannot restore ignored files."),
      file_ext: z.array(z.string()).optional().describe('Optional file extension filter, e.g. [".ts", ".md"] or ["ts", "md"].'),
      max_matches: z.number().int().min(1).max(200).optional().describe("Maximum matching lines to return, 1..200 (default 50)."),
    },
  }, (a) => wrap(async () => {
    const ctx = fsCtxFor(a);
    if (activeSearches >= 3) throw new BridgeError("SEARCH_LIMIT", "too many concurrent searches");
    // A synchronous filesystem scan or regexp cannot be interrupted on the MCP thread.
    const dev = import.meta.url.endsWith(".ts");
    const entry = new URL(dev ? "./tools/searchWorker.ts" : "./tools/searchWorker.js", import.meta.url);
    const worker = new Worker(dev
      ? `require("tsx/cjs/api").require(${JSON.stringify(entry.href)}, ${JSON.stringify(import.meta.url)})`
      : entry, {
      eval: dev, workerData: { ctx, input: a }, env: {}, execArgv: [],
      resourceLimits: { maxOldGenerationSizeMb: 128 },
    });
    activeSearches++;
    worker.once("exit", () => { activeSearches--; });
    let timer: NodeJS.Timeout | undefined;
    try {
      return await new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new BridgeError("SEARCH_TIMEOUT", "search exceeded 5 seconds")), 5000);
        worker.once("message", ({ result, code, message }) => {
          if (code) reject(new BridgeError(code, message));
          else resolve(result);
        });
        worker.once("error", reject);
        worker.once("exit", () => reject(new BridgeError("SEARCH_FAILED", "search worker exited without a result")));
      });
    } finally {
      clearTimeout(timer);
      void worker.terminate().catch(error => console.error("search termination failed", error.code));
    }
  }));

  const editRange = {
    start_line: z.number().int().positive().optional().describe("First line in the exact-match range, inclusive (default 1)."),
    end_line: z.number().int().positive().optional().describe("Last line in the exact-match range, inclusive (default end of file)."),
  };

  server.registerTool("edit_files", {
    annotations: annotationsFor("edit_files", REVERSIBLE_WRITE),
    description:
      "Apply 1..20 ordered edits to existing files. Each old_text must match exactly once unless expected_replacements is set. Same-file edits see preceding changes. " +
      "Returns before/after line ranges in edit_results in request order. Set dry_run to preview the entire batch without writes or backups. " +
      "Validates all edits before writing, backs up each file once and attempts to restore earlier writes on failure. " +
      'Do NOT include "<line>|" prefixes from read_files in old_text/new_text. Max 5MiB total.',
    inputSchema: {
      ...fileParams,
      dry_run: z.boolean().optional().describe("Validate the entire batch in order without writing or creating backups (default false)."),
      edits: z.array(z.object({
        path: z.string().describe("Cwd-relative path to an existing file."),
        old_text: z.string().describe("Exact text to match (applied sequentially if the same file appears multiple times)."),
        new_text: z.string().describe("Replacement text."),
        ...editRange,
        expected_replacements: z.number().int().min(1).optional().describe("Expected match count in the selected range (default 1)."),
      })).min(1).max(20).describe("Ordered list of 1..20 edits to validate together and apply."),
    },
  }, (a) => wrap(() => editFiles(fsCtxFor(a), a)));

  server.registerTool("create_file", {
    annotations: annotationsFor("create_file", REVERSIBLE_WRITE),
    description:
      "Create a brand-new workspace file (create-only: fails with FILE_EXISTS if the path already exists; use edit_files to modify existing files). " +
      "Missing parent directories are created automatically. Max 5MiB.",
    inputSchema: {
      ...fileParams,
      path: z.string().describe("Cwd-relative path for the new file (must not already exist)."),
      content: z.string().describe("Full UTF-8 file content (max 5MiB)."),
    },
  }, (a) => wrap(() => createFile(fsCtxFor(a), a)));

  server.registerTool("delete_file", {
    annotations: annotationsFor("delete_file", { readOnlyHint: false, destructiveHint: true }),
    description: "Back up and delete one regular workspace file. Returns backup_path. Supply expected_sha256 to check the contents first. Rejects directories, symlinks, protected paths and files over 5MiB.",
    inputSchema: {
      ...fileParams,
      path: z.string().describe("Cwd-relative path to the file."),
      expected_sha256: z.string().regex(/^[0-9a-f]{64}$/).optional().describe("Expected lowercase SHA-256 of the file contents."),
    },
  }, (a) => wrap(() => deleteFile(fsCtxFor(a), a)));

  server.registerTool("git_read", {
    annotations: RO,
    description:
      "Read-only git inspection on any directory or worktree inside the selected project (e.g. main repo, '.worktrees/foo', '_worktrees/bar'). " +
      "Supports status, diff (including check=true for git diff --check whitespace/conflict checks), log (paths filter it to commits touching those files; stat_only adds per-commit file stats), show (a commit's patch, limited to paths when given), worktree_list, and remote_head (queries origin). " +
      "Each action accepts only the parameters it uses (status/diff/log/show: paths; diff: ref, staged, stat_only, check; log: ref, limit, stat_only; show: ref, stat_only; remote_head: branch) and rejects the rest with GIT_BLOCKED instead of ignoring it (omit unused optional parameters). " +
      "Hooks are disabled, patches are returned verbatim, and output is capped at 200KiB. " +
      "Prefer this over job_start for read-only git commands.",
    inputSchema: {
      ...projectParam,
      action: z.enum(["status", "diff", "log", "show", "worktree_list", "remote_head"]).describe("Read-only git operation to run."),
      cwd: z.string().optional().describe('Workspace-relative directory or worktree path (default "."; e.g. ".worktrees/bot-memory" or "_worktrees/feat").'),
      branch: z.string().optional().describe("Branch for remote_head. Supports main, master and the configured push prefixes."),
      paths: z.array(z.string()).optional().describe("Optional path filters for status, diff, log or show (file or directory, relative to cwd). A log with paths lists only commits touching them; a show with paths is limited to those files."),
      ref: z.string().optional().describe('Optional git ref/commit/range for diff, log, or show (default "HEAD" for show; must not start with "-").'),
      staged: z.boolean().optional().describe("For diff only: inspect staged changes (--cached; default false)."),
      stat_only: z.boolean().optional().describe("For diff or show: return only the --stat summary instead of the full patch. For log: add per-commit file stats to the oneline list. Default false."),
      check: z.boolean().optional().describe("For diff only: run git diff --check for whitespace errors and conflict markers; returns ok=true/false with the offending lines (cannot combine with stat_only; default false)."),
      limit: z.number().int().min(1).max(100).optional().describe("For log only: number of commits to return, 1..100 (default 20)."),
    },
  }, (a) => wrap(() => gitRead(rootFor(a.project), a, pushPrefixes)));

  const gitWriteAnnotations = annotationsFor("git_write");
  server.registerTool("git_write", {
    ...(gitWriteAnnotations ? { annotations: gitWriteAnnotations } : {}),
    description:
      "Controlled git write operations on any directory or worktree inside the selected project (e.g. '.worktrees/foo', '_worktrees/bar', or '.'). " +
      `Supports worktree_add, worktree_remove, add, commit, fetch (origin only, main/master or allowed development branches), branch_delete (safe -d only on allowed prefixes: ${pushPrefixList}; never main/master), and rebase (whitelisted branches only onto main/master/origin or allowed branches; use rebase_op="start"|"continue"|"abort"). ` +
      "For add, pass \".\" or subdirectories (e.g. \"src/\") in paths to stage every changed, deleted or new file beneath them in one entry, or update_tracked=true without paths to stage only tracked changes under cwd. Every file that would be staged is checked against protected paths (secret files such as .env, .ssh, *.pem, *.key, plus .git; templates like .env.example are fine) first and the whole call is refused if any matches. " +
      "Each action accepts only the parameters it uses and rejects the rest with GIT_BLOCKED instead of ignoring it (omit unused optional parameters). No push/remote/pull/config (use git_push for sanctioned git push).",
    inputSchema: {
      ...projectParam,
      action: z.enum(["worktree_add", "worktree_remove", "add", "commit", "fetch", "branch_delete", "rebase"]).describe("Write git operation to run."),
      cwd: z.string().min(1).describe('Required workspace-relative target directory or worktree path (pass "." for the main repo, or a worktree path like ".worktrees/bot-memory").'),
      branch: z.string().optional().describe(`Required branch for fetch or branch_delete (safe -d only on prefixes: ${pushPrefixList}). Optional new branch name for action="worktree_add" (defaults to "wt/<basename of cwd>").`),
      paths: z.array(z.string()).optional().describe('Required for add unless update_tracked is true: file, subdirectory or "." paths relative to cwd.'),
      update_tracked: z.boolean().optional().describe("For add only, stage tracked changes and deletions under cwd. Omit paths."),
      message: z.string().optional().describe('Required for action="commit": commit message.'),
      ref: z.string().optional().describe('Optional base ref for action="worktree_add" (defaults to HEAD), or required target ref for action="rebase" with rebase_op="start" (main, master, origin/main, origin/master, or whitelisted branch).'),
      rebase_op: z.enum(["start", "continue", "abort"]).optional().describe('For action="rebase" only: start rebase onto ref (default "start"), continue after resolving conflicts ("continue"), or abort ("abort").'),
    },
  }, (a) => wrap(() => gitWrite(rootFor(a.project), a, pushPrefixes)));

  server.registerTool("git_push", {
    annotations: annotationsFor("git_push", { readOnlyHint: false, destructiveHint: true }),
    description:
      "Job output is redacted for recognized credentials before storage and return. Push a whitelisted branch to origin inside the selected project (origin only, no --force, no main/master, hooks disabled). " +
      "To rewrite history, pass force_with_lease with the full remote SHA verified via git_read remote_head. This can discard commits. " +
      `Allowed branch prefixes: ${pushPrefixList}. If still running after the default 20-second wait (max wait_seconds: ${MAX_WAIT_SECONDS}), returns a job_id for job_status or job_log. Follow that job before retrying.`,
    inputSchema: {
      ...projectParam,
      branch: z.string().describe(`Branch name to push to origin (must match "<prefix>/<name>", allowed prefixes: ${pushPrefixList}; no "..", no refspecs, no flags).`),
      cwd: z.string().optional().describe('Workspace-relative directory or worktree path (default "."; e.g. ".worktrees/bot-memory").'),
      force_with_lease: z.string().optional().describe("Rewrite this branch only if its remote tip equals this full SHA from git_read remote_head. Can discard commits."),
      set_upstream: z.boolean().optional().describe("Set upstream tracking reference (-u / --set-upstream; default false)."),
      wait_seconds: z.number().int().min(0).max(MAX_WAIT_SECONDS).optional().describe(`Job output is redacted. Request job-style output after waiting 0..${MAX_WAIT_SECONDS} seconds. If omitted, wait 20 seconds and return stdout/stderr on fast completion or job_id if still running.`),
      timeout_seconds: z.number().int().min(1).max(120).optional().describe("Maximum push runtime in seconds, 1..120 (default 60)."),
    },
  }, (a) => wrap(() => deps.jobs.startGitPush(rootFor(a.project), a, a.project)));

  server.registerTool("project_check", {
    description:
      "Job output is redacted for recognized credentials before storage and return. Run project checks (test, build, lint, or typecheck) in the selected project/cwd using existing npm scripts or a local test runner. " +
      "Sub-scripts of those four declared in package.json also work, e.g. \"test:client\" or \"build:desktop\"; other scripts belong to job_start. " +
      "Pass actions (e.g. [\"typecheck\",\"lint\",\"test\",\"build\"]) to run those npm scripts one after another in a single job that stops at the first failure; log_tail marks each step with [i/n] npm run <script>. " +
      "Test scripts (\"test\" or \"test:<name>\") accept files, which must be existing relative paths inside cwd. With runner=tsx, vitest, jest or mocha, action must be \"test\": files are required and the runner must be installed locally in cwd (tsx runs --test, vitest runs \"run\", jest and mocha take the files directly). " +
      "tsx accepts an optional relative tsconfig. Without runner, files are passed to the npm script after \"--\". No package downloads, custom commands, flags, or environment overrides. " +
      "Test code, runner configuration, and npm lifecycle scripts run with host user privileges and may write files or use the network. " +
      "Only grant persistent approval for workspaces whose code you trust. Use wait_seconds for short checks or follow the job_id with job_status and job_log.",
    annotations: annotationsFor("project_check", { readOnlyHint: false, destructiveHint: false }),
    inputSchema: z.strictObject({
      ...fileParams,
      action: checkScriptSchema.optional().describe('Check to run: "test", "build", "lint", "typecheck", or a sub-script of theirs declared in package.json (e.g. "test:client", "build:desktop"; names up to 64 characters). Uses the matching npm script unless a test runner is selected. Pass either action or actions.'),
      actions: z.array(checkScriptSchema).min(1).max(8).optional().describe("Run these npm scripts one after another in a single job, stopping at the first failure (base checks or sub-scripts such as \"test:client\"). Not combinable with action, runner, files or tsconfig."),
      files: z.array(z.string().min(1)).min(1).optional().describe('Only for test scripts ("test" or "test:<name>"): existing file paths relative to cwd, without traversal, option prefixes, or symlinks outside cwd, passed to the npm script after "--". Required with runner.'),
      runner: z.enum(["tsx", "vitest", "jest", "mocha"]).optional().describe('Only with action="test". Use the local tsx --test, vitest run, jest or mocha from node_modules/.bin with files. Omit to run the project\'s npm test script.'),
      tsconfig: z.string().min(1).optional().describe("Only with runner=tsx. Existing TypeScript config file relative to cwd. Omit to use tsx's default config discovery."),
      wait_seconds: z.number().int().min(0).max(MAX_WAIT_SECONDS).optional().describe(`Job output is redacted. Seconds to wait for completion and log tail (0..${MAX_WAIT_SECONDS}, default 0).`),
    }),
  }, (a) => wrap(() => {
    if ((a.action === undefined) === (a.actions === undefined)) {
      throw new BridgeError("INVALID_CHECK_OPTIONS", "pass either action or actions");
    }
    if (a.actions && (a.files || a.runner || a.tsconfig)) {
      throw new BridgeError("INVALID_CHECK_OPTIONS", "runner, files and tsconfig are only allowed with a single action");
    }
    if (a.runner && a.action !== "test") {
      throw new BridgeError("INVALID_CHECK_OPTIONS", "runner is only allowed with action=test");
    }
    if (a.files && !isTestScript(a.action!)) { // exactly one of action/actions is required above
      throw new BridgeError("INVALID_CHECK_OPTIONS", "files are only allowed for test scripts (test or test:<name>)");
    }
    if (a.tsconfig && a.runner !== "tsx") {
      throw new BridgeError("INVALID_CHECK_OPTIONS", "tsconfig is only allowed with runner=tsx");
    }
    if (a.runner && !a.files) throw new BridgeError("INVALID_CHECK_OPTIONS", "files are required with runner");
    const root = rootFor(a.project);
    const cwd = resolveSafe(root, a.cwd ?? ".", { write: true });
    if (!fs.statSync(cwd.real, { throwIfNoEntry: false })?.isDirectory()) {
      throw new BridgeError("CWD_NOT_FOUND", "cwd must be an existing directory");
    }
    const relativeFile = (file: string) => {
      if (path.isAbsolute(file) || path.win32.isAbsolute(file) || file.startsWith("-") || file.split(/[\\/]/).includes("..")) {
        throw new BridgeError("PATH_INVALID", "files and tsconfig must be relative paths without traversal or option prefixes");
      }
      const safe = resolveSafe(cwd.real, file, { write: true });
      if (!fs.statSync(safe.real, { throwIfNoEntry: false })?.isFile()) {
        throw new BridgeError("PATH_INVALID", "files and tsconfig must point to existing files inside cwd");
      }
      return `./${path.relative(cwd.real, safe.abs)}`;
    };
    const files = (a.files ?? []).map(relativeFile);
    const job = { root, project: a.project, cwd: cwd.rel || ".", wait_seconds: a.wait_seconds };
    if (a.runner) {
      const command = `./node_modules/.bin/${a.runner}`;
      const runner = resolveSafe(cwd.real, command, { write: true });
      if (!fs.statSync(runner.real, { throwIfNoEntry: false })?.isFile()) {
        throw new BridgeError("TEST_RUNNER_NOT_FOUND", `local ${a.runner} is missing from node_modules/.bin in cwd`);
      }
      const args = a.runner === "tsx"
        ? [...(a.tsconfig ? ["--tsconfig", relativeFile(a.tsconfig)] : []), "--test", ...files]
        : a.runner === "vitest" ? ["run", ...files] : files;
      return deps.jobs.start({ ...job, command, args });
    }
    const manifest = resolveSafe(cwd.real, "package.json", { write: true });
    if (!fs.statSync(manifest.real, { throwIfNoEntry: false })?.isFile()) {
      throw new BridgeError("PROJECT_SCRIPT_NOT_FOUND", "cwd must contain a package.json with the requested script");
    }
    let scripts: Record<string, unknown> | undefined;
    try {
      scripts = JSON.parse(fs.readFileSync(manifest.real, "utf8").replace(/^\uFEFF/, ""))?.scripts;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") {
        throw new BridgeError("PROJECT_SCRIPT_NOT_FOUND", "cwd must contain a package.json with the requested script");
      }
      if (e instanceof SyntaxError) throw new BridgeError("INVALID_PACKAGE_JSON", "cwd contains an invalid package.json");
      throw e;
    }
    const requireScript = (name: string) => {
      const script = scripts && Object.hasOwn(scripts, name) ? scripts[name] : undefined;
      if (typeof script !== "string" || !script.trim()) {
        throw new BridgeError("PROJECT_SCRIPT_NOT_FOUND", `package.json in cwd does not define the "${name}" script`);
      }
    };
    if (a.actions) {
      // Every step is validated before the chain starts so a typo fails fast instead of mid-run
      for (const name of a.actions) requireScript(name);
      return deps.jobs.startSequence(job, a.actions);
    }
    const action = a.action!; // exactly one of action/actions is required above
    requireScript(action);
    return deps.jobs.start({
      ...job,
      command: "npm",
      args: ["--prefix", ".", "run", action, ...(files.length ? ["--", ...files] : [])],
    });
  }));

  const jobStartAnnotations = annotationsFor("job_start");
  server.registerTool("job_start", {
    ...(jobStartAnnotations ? { annotations: jobStartAnnotations } : {}),
    description:
      "Job output is redacted for recognized credentials before storage and return. Start a process directly (NO shell: sh/bash/zsh, curl/wget/nc/openssl, ssh/sudo, env/find/xargs/nice/timeout/osascript are blocked; max 3 concurrent jobs). " +
      "For existing npm test, build, lint, and typecheck scripts, prefer project_check. " +
      "Clean-room env keeps only PATH/HOME/USER/LANG/LC_ALL/TZ, adds NO_COLOR=1, FORCE_COLOR=0 and NPM_CONFIG_UPDATE_NOTIFIER=false, and uses a private per-job HOME (os.homedir() will not locate host CLI installations) and a separate private TMPDIR " +
      "(exception: sanctioned git push keeps real HOME for ssh keys). " +
      "env may add any variable for clean-room jobs except case-insensitive reserved keys/prefixes (HOME, USER, LOGNAME, SHELL, PATH, TMPDIR, NODE_OPTIONS, GH_*, GITHUB_*, GIT_*, LD_*, DYLD_*); privileged gh and git push jobs accept only NO_COLOR, FORCE_COLOR and TZ. " +
      `git blocks remote/fetch/pull/config/-c and global flags before the subcommand (use cwd instead); for push, prefer git_push (only "push origin <prefix>/<name>" is allowed; prefixes: ${pushPrefixList}). ` +
      'gh allows only "pr create/view/list/diff/checks/edit" and "issue comment" (GH_TOKEN injected from bridge .env; pr edit accepts optional PR number then inline --title/--body only, pr create and issue comment block -F/-T/--template/--attach/--body-file/--recover; issue comment takes an issue number or URL then inline --body only). ' +
      'For PRs, use command="gh" with args=["pr","view","123","--repo","owner/repo"] to avoid client URL restrictions. ' +
      `rg/grep block --hidden/--no-ignore/-u/-. Pass wait_seconds (1..${MAX_WAIT_SECONDS}) for short commands to get exit_code and log_tail in one round-trip.`,
    inputSchema: {
      ...projectParam,
      command: z.string().describe('Executable name or path (no shell syntax, e.g. "npm", "npx", "node", "git", "gh").'),
      args: z.array(z.string()).optional().describe('Argument array passed directly to the executable (default []).'),
      env: z.record(z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/), z.string().max(256)).optional().describe("Optional extra environment variables for clean-room jobs, values up to 256 characters. Case-insensitive reserved: HOME, USER, LOGNAME, SHELL, PATH, TMPDIR, NODE_OPTIONS, GH_*, GITHUB_*, GIT_*, LD_*, DYLD_*. Privileged gh and git push jobs accept only NO_COLOR, FORCE_COLOR and TZ. Jobs default to NO_COLOR=1 and FORCE_COLOR=0."),
      cwd: z.string().optional().describe('Workspace-relative working directory (default "."; use "_worktrees/<name>" to run inside a worktree).'),
      timeout_seconds: z.number().int().min(1).max(5400).optional().describe("Maximum runtime in seconds, 1..5400 (default 1800)."),
      wait_seconds: z.number().int().min(0).max(MAX_WAIT_SECONDS).optional().describe(`Job output is redacted. Optional short-blocking wait (0..${MAX_WAIT_SECONDS}s, default 0). If >0, waits up to wait_seconds for completion and returns full status + log_tail in one call.`),
      tail_lines: z.number().int().min(1).max(500).optional().describe("When wait_seconds > 0, number of trailing log lines to include, 1..500 (default 120)."),
    },
  }, (a) => wrap(() => {
    if (a.tail_lines !== undefined && !a.wait_seconds) {
      throw new BridgeError("INVALID_JOB_OPTIONS", "tail_lines only applies with wait_seconds > 0");
    }
    return deps.jobs.start({
      command: a.command,
      args: a.args,
      env: a.env,
      cwd: a.cwd,
      timeout_seconds: a.timeout_seconds,
      wait_seconds: a.wait_seconds,
      tail_lines: a.tail_lines,
      root: rootFor(a.project),
      project: a.project,
    });
  }));

  server.registerTool("job_status", {
    annotations: RO,
    description:
      `Job output is redacted for recognized credentials before storage and return. Get status, exit code, and log tail (ANSI colour codes removed) for project_check, job_start, or git_push (optional wait_seconds 0..${MAX_WAIT_SECONDS}). Set only_failures=true to search captured logs for likely failures instead of returning the tail. ` +
      "If log_tail_truncated is true, use job_log with the same job_id to search the captured output. log_cap_reached means capture stopped at 32MiB.",
    inputSchema: {
      job_id: z.string().describe("Job UUID returned by project_check, job_start, git_push, or job_list."),
      wait_seconds: z.number().int().min(0).max(MAX_WAIT_SECONDS).optional().describe(`Job output is redacted. Seconds to block waiting for completion, 0..${MAX_WAIT_SECONDS} (default 0; resolves early when the job ends).`),
      only_failures: z.boolean().optional().describe("Search captured logs for common failure markers, returning the first tail_lines matches in log_tail. Heuristic, check exit_code."),
      tail_lines: z.number().int().min(1).max(500).optional().describe("Number of trailing log lines to return, 1..500 (default 120)."),
    },
  }, (a) => wrap(() => deps.jobs.status(a)));

  server.registerTool("job_log", {
    annotations: RO,
    description: "Job output is redacted for recognized credentials before storage and return. Search project_check, job_start, or git_push logs (ANSI colour codes removed). Use is_regex for a regex and case_sensitive to control case matching. Omit query to browse. Pass next_line as from_line with the same filters to continue.",
    inputSchema: {
      job_id: z.string().describe("Job UUID returned by project_check, job_start, git_push, or job_list."),
      query: z.string().min(1).max(256).optional().describe("Search redacted logs. Literal substring or JavaScript regex pattern."),
      is_regex: z.boolean().optional().describe("Match a regex against the first 4096 characters of each line."),
      case_sensitive: z.boolean().optional().describe("Case-sensitive match (default true)."),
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

  const jobStopAnnotations = annotationsFor("job_stop");
  server.registerTool("job_stop", {
    ...(jobStopAnnotations ? { annotations: jobStopAnnotations } : {}),
    description: "Stop a running job and its entire process group (SIGTERM then SIGKILL). Returns the job's actual final status.",
    inputSchema: {
      job_id: z.string().describe("Job UUID returned by project_check, job_start, git_push, or job_list."),
    },
  }, (a) => wrap(() => deps.jobs.stop(a)));

  return server;
}
