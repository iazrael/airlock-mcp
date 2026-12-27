import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { BridgeError, resolveSafe } from "../security/pathGuard.js";

const run = promisify(execFile);

export const MAX_GIT_OUTPUT_CHARS = 200 * 1024;
export const MAX_GIT_BUFFER_BYTES = 4 * 1024 * 1024;
const BLOCKED_WORDS = new Set(["push", "remote", "fetch", "pull", "config", "-c", "--no-index", "--contents"]);
const KEEP_ENV = ["PATH", "HOME", "USER", "LANG", "LC_ALL", "TZ"];
// pushable branch prefixes: git_write worktree_add creates wt/<name>, plus the conventional
// working prefixes; overridable via GIT_PUSH_PREFIXES in the bridge .env.
// main/master/release and prefix-less branches always stay blocked.
export const DEFAULT_PUSH_PREFIXES = ["wt", "feat", "fix", "docs", "chore", "refactor", "perf", "test"];
const PREFIX_SHAPE = /^[a-z0-9][a-z0-9-]*$/;
const BRANCH_TAIL = "[A-Za-z0-9][A-Za-z0-9._-]*";
const DEFAULT_PUSH_TIMEOUT_S = 60;
const MAX_PUSH_TIMEOUT_S = 120;

export function validatePushPrefixes(pushPrefixes: string[]): void {
  if (!pushPrefixes.length || !pushPrefixes.every((p) => PREFIX_SHAPE.test(p))) {
    throw new BridgeError("COMMAND_INVALID", "push prefixes must be non-empty [a-z0-9-] tokens (GIT_PUSH_PREFIXES)");
  }
}

export function validatePushBranch(branch: string, pushPrefixes: string[] = DEFAULT_PUSH_PREFIXES): void {
  validatePushPrefixes(pushPrefixes);
  const re = new RegExp(`^(?:${pushPrefixes.join("|")})/${BRANCH_TAIL}$`);
  if (typeof branch !== "string" || !re.test(branch) || branch.includes("..")) {
    throw new BridgeError(
      "GIT_BLOCKED",
      `git push only allows branch "<prefix>/<name>" (prefixes: ${pushPrefixes.join("|")}; no "..", no refspecs, no flags)`,
    );
  }
}

export type GitReadAction = "status" | "diff" | "log" | "show" | "worktree_list" | "remote_head";
export type GitWriteAction = "worktree_add" | "worktree_remove" | "add" | "commit" | "fetch" | "branch_delete" | "rebase";
export type GitRebaseOp = "start" | "continue" | "abort";

export interface GitPushInput {
  branch: string;
  cwd?: string;
  force_with_lease?: string;
  set_upstream?: boolean;
  timeout_seconds?: number;
}

export interface GitReadInput {
  action: GitReadAction;
  branch?: string;
  cwd?: string;
  paths?: string[];
  ref?: string;
  staged?: boolean;
  stat_only?: boolean;
  check?: boolean;
  limit?: number;
}

export interface GitWriteInput {
  action: GitWriteAction;
  cwd: string;
  branch?: string;
  paths?: string[];
  update_tracked?: boolean;
  message?: string;
  ref?: string;
  rebase_op?: GitRebaseOp;
}

function cleanGitEnv(extraEnv: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = {};
  for (const k of KEEP_ENV) if (process.env[k] !== undefined) env[k] = process.env[k]!;
  return { ...env, GIT_TERMINAL_PROMPT: "0", GIT_CONFIG_NOSYSTEM: "1", ...extraEnv };
}

function guardWord(value: string, what: string): void {
  if (BLOCKED_WORDS.has(value) || value.startsWith("-") || value.includes("\0")) {
    throw new BridgeError("GIT_BLOCKED", `${what} "${value}" is not allowed`);
  }
}

function formatGitOutput(stdout: string, stderr: string) {
  let out = stdout;
  let err = stderr;
  let truncated = false;
  if (out.length > MAX_GIT_OUTPUT_CHARS) {
    out = out.slice(0, MAX_GIT_OUTPUT_CHARS);
    truncated = true;
  }
  if (err.length > MAX_GIT_OUTPUT_CHARS) {
    err = err.slice(0, MAX_GIT_OUTPUT_CHARS);
    truncated = true;
  }
  return { stdout: out, stderr: err, ...(truncated ? { truncated: true } : {}) };
}

function formatGitErrorDetail(raw: string): string {
  const detail = raw.trim();
  if (detail.length > MAX_GIT_OUTPUT_CHARS) {
    return `${detail.slice(0, MAX_GIT_OUTPUT_CHARS)}...(truncated)`;
  }
  return detail || "git command failed";
}

function killProcessGroup(pid: number, sig: NodeJS.Signals): void {
  try {
    process.kill(-pid, sig);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ESRCH") return;
    try {
      process.kill(pid, sig);
    } catch {
      // already exited
    }
  }
}

function runGitWithTimeout(cwd: string, args: string[], env: Record<string, string>, timeoutMs: number) {
  return new Promise<{ stdout: string; stderr: string; truncated?: boolean }>((resolve, reject) => {
    const child = spawn("git", ["-c", "core.hooksPath=/dev/null", ...args], {
      cwd,
      env,
      detached: true,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let outBytes = 0;
    let errBytes = 0;
    let timedOut = false;
    let bufferExceeded = false;
    let settled = false;
    let killEscalation: NodeJS.Timeout | undefined;

    const killAll = () => {
      if (child.pid === undefined) return;
      killProcessGroup(child.pid, "SIGTERM");
      killEscalation = setTimeout(() => {
        if (child.pid !== undefined) killProcessGroup(child.pid, "SIGKILL");
      }, 2000);
      killEscalation.unref();
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killAll();
    }, timeoutMs);
    timer.unref();

    const cleanup = () => {
      clearTimeout(timer);
      if (killEscalation) clearTimeout(killEscalation);
    };

    const collect = (chunks: Buffer[], buf: Buffer, isErr: boolean) => {
      const next = (isErr ? errBytes : outBytes) + buf.length;
      if (next > MAX_GIT_BUFFER_BYTES) {
        if (!bufferExceeded) {
          bufferExceeded = true;
          killAll();
        }
        return;
      }
      if (isErr) errBytes = next;
      else outBytes = next;
      chunks.push(buf);
    };

    child.stdout!.on("data", (b: Buffer) => collect(outChunks, b, false));
    child.stderr!.on("data", (b: Buffer) => collect(errChunks, b, true));

    child.on("error", (e) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new BridgeError("GIT_FAILED", formatGitErrorDetail(e.message)));
    });

    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      const stdout = Buffer.concat(outChunks).toString("utf8");
      const stderr = Buffer.concat(errChunks).toString("utf8");
      if (timedOut) {
        reject(new BridgeError("GIT_TIMEOUT", `git command timed out after ${Math.round(timeoutMs / 1000)}s`));
        return;
      }
      if (bufferExceeded) {
        reject(new BridgeError("GIT_FAILED", "git output exceeded maxBuffer"));
        return;
      }
      if (code !== 0) {
        reject(new BridgeError("GIT_FAILED", formatGitErrorDetail(stderr || stdout || `git exited with code ${code}`)));
        return;
      }
      resolve(formatGitOutput(stdout, stderr));
    });
  });
}

async function git(cwd: string, args: string[], extraEnv: Record<string, string> = {}, timeoutMs?: number) {
  const env = cleanGitEnv(extraEnv);
  if (timeoutMs !== undefined) {
    return runGitWithTimeout(cwd, args, env, timeoutMs);
  }
  try {
    const { stdout, stderr } = await run("git", ["-c", "core.hooksPath=/dev/null", ...args], {
      cwd,
      env,
      maxBuffer: MAX_GIT_BUFFER_BYTES,
    });
    return formatGitOutput(stdout, stderr);
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string; message: string };
    throw new BridgeError("GIT_FAILED", formatGitErrorDetail(err.stderr || err.stdout || err.message));
  }
}

async function hasGitUserEmail(cwd: string): Promise<boolean> {
  try {
    const { stdout } = await run("git", ["-c", "core.hooksPath=/dev/null", "config", "user.email"], {
      cwd,
      env: cleanGitEnv(),
    });
    return stdout.trim().length > 0;
  } catch {
    return false;
  }
}

function resolveExistingDir(root: string, cwd: string | undefined, write: boolean): string {
  const p = resolveSafe(root, cwd || ".", { write });
  const st = fs.statSync(p.real, { throwIfNoEntry: false });
  if (!st || !st.isDirectory()) {
    throw new BridgeError("PATH_NOT_FOUND", `directory not found: ${p.rel || "."}`);
  }
  return p.real;
}

async function verifyLinkedWorktree(dir: string, rel: string): Promise<void> {
  const dotGit = fs.lstatSync(path.join(dir, ".git"), { throwIfNoEntry: false });
  if (!dotGit || !dotGit.isFile()) {
    throw new BridgeError("WORKTREE_NOT_FOUND", `"${rel}" is not a linked git worktree`);
  }
  try {
    const { stdout } = await run("git", ["-c", "core.hooksPath=/dev/null", "rev-parse", "--show-toplevel"], {
      cwd: dir,
      env: cleanGitEnv(),
    });
    if (fs.realpathSync.native(stdout.trim()) !== dir) {
      throw new BridgeError("GIT_BLOCKED", `worktree "${rel}" resolves outside its directory`);
    }
  } catch (e) {
    if (e instanceof BridgeError) throw e;
    throw new BridgeError("WORKTREE_NOT_FOUND", `"${rel}" is not a valid git worktree`);
  }
}

function resolveTargetPaths(
  targetDir: string,
  rawPaths: string[] | undefined,
  opts: { write: boolean; allowRootDot: boolean },
): string[] {
  return (rawPaths ?? []).map((p) => {
    guardWord(p, "path");
    // Reject git pathspec magic like `:(top).env` which could bypass secret-path checks
    if (p.startsWith(":")) {
      throw new BridgeError("GIT_BLOCKED", `pathspec magic "${p}" is not allowed`);
    }
    const rel = resolveSafe(targetDir, p, { write: opts.write }).rel;
    if (rel === "") {
      if (!opts.allowRootDot) {
        throw new BridgeError("PATH_INVALID", 'pass explicit file or subdirectory paths instead of "."');
      }
      return ".";
    }
    return rel;
  });
}

async function gitCommitIdentityEnv(cwd: string): Promise<Record<string, string>> {
  return (await hasGitUserEmail(cwd))
    ? {}
    : {
      GIT_AUTHOR_NAME: "airlock-mcp",
      GIT_AUTHOR_EMAIL: "airlock@localhost",
      GIT_COMMITTER_NAME: "airlock-mcp",
      GIT_COMMITTER_EMAIL: "airlock@localhost",
    };
}

async function readCurrentBranch(cwd: string, extraEnv: Record<string, string>): Promise<string | null> {
  try {
    const { stdout } = await run("git", ["-c", "core.hooksPath=/dev/null", "symbolic-ref", "--quiet", "--short", "HEAD"], {
      cwd,
      env: cleanGitEnv(extraEnv),
      timeout: 5000,
    });
    const name = stdout.trim();
    return name.length > 0 ? name : null;
  } catch {
    return null;
  }
}

async function readActiveRebaseHeadName(cwd: string, extraEnv: Record<string, string>): Promise<string | null> {
  for (const rel of ["rebase-merge/head-name", "rebase-apply/head-name"]) {
    try {
      const { stdout } = await run("git", ["-c", "core.hooksPath=/dev/null", "rev-parse", "--git-path", rel], {
        cwd,
        env: cleanGitEnv(extraEnv),
        timeout: 5000,
      });
      const fullPath = path.resolve(cwd, stdout.trim());
      if (fs.existsSync(fullPath)) {
        return fs.readFileSync(fullPath, "utf8").trim();
      }
    } catch {
      // ignore missing git-path
    }
  }
  return null;
}

function validateRebaseTargetRef(ref: string, pushPrefixes: string[]): void {
  guardWord(ref, "ref");
  if (!ref || ref.includes("..") || ref.includes(":")) {
    throw new BridgeError("GIT_BLOCKED", `rebase target ref "${ref}" is not allowed`);
  }
  const targetBranch = ref.startsWith("origin/") ? ref.slice("origin/".length) : ref;
  if (targetBranch !== "main" && targetBranch !== "master") {
    validatePushBranch(targetBranch, pushPrefixes);
  }
}

const READ_ACTIONS = new Set<string>(["status", "diff", "log", "show", "worktree_list", "remote_head"]);
const WRITE_ACTIONS = new Set<string>(["worktree_add", "worktree_remove", "add", "commit", "fetch", "branch_delete", "rebase"]);

// The optional parameters each action really uses. Anything else is refused rather than dropped on the
// floor, so a caller is never left believing a filter or path limit was applied.
const READ_PARAMS: Record<GitReadAction, readonly string[]> = {
  status: ["paths"],
  diff: ["paths", "ref", "staged", "stat_only", "check"],
  log: ["paths", "ref", "limit", "stat_only"],
  show: ["paths", "ref", "stat_only"],
  worktree_list: [],
  remote_head: ["branch"],
};
const WRITE_PARAMS: Record<GitWriteAction, readonly string[]> = {
  worktree_add: ["branch", "ref"],
  worktree_remove: [],
  add: ["paths", "update_tracked"],
  commit: ["message"],
  fetch: ["branch"],
  branch_delete: ["branch"],
  rebase: ["ref", "rebase_op"],
};

function rejectUnusedParams(input: object, used: readonly string[], action: string): void {
  for (const [key, value] of Object.entries(input)) {
    if (value === undefined || key === "action" || key === "cwd" || key === "project") continue;
    if (!used.includes(key)) {
      throw new BridgeError("GIT_BLOCKED", `action="${action}" does not use ${key} (accepts ${used.join(", ") || "no optional parameters"})`);
    }
  }
}

function ceilingEnvFor(realRoot: string): Record<string, string> {
  const ceiling = path.dirname(realRoot);
  return ceiling !== realRoot ? { GIT_CEILING_DIRECTORIES: ceiling } : {};
}

function literalPathEnv(rels: readonly string[]): Record<string, string> {
  return rels.length ? { GIT_LITERAL_PATHSPECS: "1" } : {};
}

/**
 * Everything `git add` would stage under the given pathspecs: modified (incl. mode-only and
 * intent-to-add), deleted, optionally untracked, and unmerged entries, as plain paths relative to cwd.
 * `-u` is queried separately and stripped to its tab-delimited path column because combining `-u`
 * with `-m` turns modified output into stage lines ("<mode> <hash> <stage>\t<path>").
 */
async function filesGitWouldStage(
  cwd: string,
  pathspecs: string[],
  opts: { includeUntracked: boolean; extraEnv?: Record<string, string> },
): Promise<string[]> {
  const runOpts = { cwd, env: cleanGitEnv(opts.extraEnv), maxBuffer: MAX_GIT_BUFFER_BYTES };
  const listArgs = [
    "-c", "core.hooksPath=/dev/null", "ls-files", "-m", "-d",
    ...(opts.includeUntracked ? ["-o", "--exclude-standard"] : []), "-z", "--", ...pathspecs,
  ];
  const unmergedArgs = ["-c", "core.hooksPath=/dev/null", "ls-files", "-u", "-z", "--", ...pathspecs];
  try {
    const [{ stdout }, { stdout: unmergedOut }] = await Promise.all([
      run("git", listArgs, runOpts),
      run("git", unmergedArgs, runOpts),
    ]);
    const files = new Set<string>(stdout.split("\0").filter(Boolean));
    for (const entry of unmergedOut.split("\0")) {
      if (!entry) continue;
      const tab = entry.indexOf("\t");
      files.add(tab >= 0 ? entry.slice(tab + 1) : entry);
    }
    return [...files];
  } catch (e) {
    if (e instanceof BridgeError) throw e;
    const err = e as { stdout?: string; stderr?: string; message?: string };
    throw new BridgeError("GIT_FAILED", `could not list the files to stage: ${formatGitErrorDetail(err.stderr || err.stdout || err.message || "")}`);
  }
}

export async function gitRead(root: string, input: GitReadInput, pushPrefixes = DEFAULT_PUSH_PREFIXES) {
  const action = input.action as string;
  guardWord(action, "action");
  if (!READ_ACTIONS.has(action)) throw new BridgeError("GIT_BLOCKED", `read action "${action}" is not supported`);
  rejectUnusedParams(input, READ_PARAMS[input.action], action);
  if (input.ref !== undefined) guardWord(input.ref, "ref");

  const cwd = resolveExistingDir(root, input.cwd, false);

  switch (input.action) {
    case "remote_head": {
      if (!input.branch) throw new BridgeError("GIT_BLOCKED", "remote_head requires a branch name");
      if (input.branch !== "main" && input.branch !== "master") validatePushBranch(input.branch, pushPrefixes);
      const fullRef = `refs/heads/${input.branch}`;
      const realRoot = fs.realpathSync.native(root);
      const ceiling = path.dirname(realRoot);
      const extraEnv: Record<string, string> = { GIT_ALLOW_PROTOCOL: "file:https:ssh" };
      if (ceiling !== realRoot) extraEnv.GIT_CEILING_DIRECTORIES = ceiling;
      // Read the actual push destinations without returning or logging URLs, which may contain credentials.
      const urlOptions = { cwd, env: cleanGitEnv(extraEnv), timeout: 3000, maxBuffer: 16384 };
      let urls: string[];
      try {
        const { stdout } = await run("git", ["remote", "get-url", "--push", "--all", "origin"], urlOptions);
        urls = [...new Set(stdout.split("\n").filter(Boolean))];
      } catch {
        throw new BridgeError("GIT_FAILED", "could not resolve origin push URLs");
      }
      if (urls.length === 0 || urls.length > 5) throw new BridgeError("GIT_FAILED", "expected 1..5 distinct origin push URLs");
      const [local, ...remotes] = await Promise.all([
        git(cwd, ["for-each-ref", "--format=%(objectname)%09%(refname)", fullRef], extraEnv, 3000),
        ...urls.map(async (url, index) => {
          try {
            // Passing an expanded URL to ls-remote must not apply a second repository rewrite.
            const resolved = await run("git", ["ls-remote", "--get-url", "--", url], urlOptions);
            if (resolved.stdout !== url + "\n") throw new BridgeError("GIT_URL_REWRITE", "chained Git URL rewrite");
            return await git(cwd, ["ls-remote", "--upload-pack=git-upload-pack", "--refs", "--heads", "--", url, fullRef], extraEnv, 15000);
          } catch (e) {
            throw new BridgeError(e instanceof BridgeError ? e.code : "GIT_FAILED", `could not query origin push target ${index + 1}`);
          }
        }),
      ]);
      const exactSha = (stdout: string) => {
        for (const line of stdout.split("\n")) {
          const [sha, ref] = line.split("\t");
          if (ref?.trimEnd() === fullRef && /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(sha)) return sha;
        }
        return null;
      };
      const local_sha = exactSha(local.stdout);
      const remote_shas = remotes.map(({ stdout }) => exactSha(stdout));
      const remote_sha = remote_shas.every((sha) => sha === remote_shas[0]) ? remote_shas[0] : null;
      return { branch: input.branch, local_sha, remote_sha, remote_shas, matches: local_sha !== null && local_sha === remote_sha };
    }
    case "worktree_list":
      return git(cwd, ["worktree", "list"]);
    case "status": {
      const rels = resolveTargetPaths(cwd, input.paths, { write: false, allowRootDot: true });
      return git(cwd, ["status", "--short", "--branch", ...(rels.length ? ["--", ...rels] : [])], literalPathEnv(rels));
    }
    case "diff": {
      if (input.check && input.stat_only) throw new BridgeError("GIT_BLOCKED", "choose check or stat_only");
      const rels = resolveTargetPaths(cwd, input.paths, { write: false, allowRootDot: true });
      const pathEnv = literalPathEnv(rels);
      const args = ["diff"];
      if (input.check) args.push("--check");
      if (input.staged) args.push("--cached");
      if (input.stat_only) args.push("--stat");
      if (input.ref) args.push(input.ref);
      args.push("--", ...rels);
      if (input.check) {
        try {
          const { stdout, stderr } = await run("git", ["-c", "core.hooksPath=/dev/null", ...args], {
            cwd,
            env: cleanGitEnv(pathEnv),
            maxBuffer: MAX_GIT_BUFFER_BYTES,
          });
          return { ok: true, ...formatGitOutput(stdout, stderr) };
        } catch (e) {
          const err = e as { code?: number | string; stdout?: string; stderr?: string; message: string };
          if (err.code === 2) {
            return { ok: false, ...formatGitOutput(err.stdout ?? "", err.stderr ?? "") };
          }
          throw new BridgeError("GIT_FAILED", formatGitErrorDetail(err.stderr || err.stdout || err.message));
        }
      }
      return git(cwd, args, pathEnv);
    }
    case "log": {
      const limit = Math.min(Math.max(input.limit ?? 20, 1), 100);
      const rels = resolveTargetPaths(cwd, input.paths, { write: false, allowRootDot: true });
      return git(cwd, ["log", "--oneline", ...(input.stat_only ? ["--stat"] : []), "-n", String(limit), ...(input.ref ? [input.ref] : []), ...(rels.length ? ["--", ...rels] : [])], literalPathEnv(rels));
    }
    case "show": {
      const args = ["show", "--stat"];
      if (!input.stat_only) args.push("--patch");
      args.push(input.ref || "HEAD");
      const rels = resolveTargetPaths(cwd, input.paths, { write: false, allowRootDot: true });
      if (rels.length) args.push("--", ...rels);
      return git(cwd, args, literalPathEnv(rels));
    }
  }
}

export async function gitWrite(root: string, input: GitWriteInput, pushPrefixes = DEFAULT_PUSH_PREFIXES) {
  const action = input.action as string;
  if (!WRITE_ACTIONS.has(action)) throw new BridgeError("GIT_BLOCKED", `write action "${action}" is not supported`);
  if (!input.cwd) throw new BridgeError("PATH_INVALID", 'cwd is required for git_write (pass "." for the workspace root or a worktree path like ".worktrees/feat")');
  rejectUnusedParams(input, WRITE_PARAMS[input.action], action);
  if (input.ref !== undefined) guardWord(input.ref, "ref");

  const realRoot = fs.realpathSync.native(root);

  switch (input.action) {
    case "fetch": {
      const dir = resolveExistingDir(realRoot, input.cwd, true);
      const branch = input.branch;
      if (!branch) throw new BridgeError("GIT_BLOCKED", "fetch requires one branch");
      if (branch !== "main" && branch !== "master") validatePushBranch(branch, pushPrefixes);
      try {
        return await git(dir, ["fetch", "--quiet", "--no-tags", "--no-prune", "--no-recurse-submodules",
          "--no-write-fetch-head", "--refmap=", "origin", `refs/heads/${branch}:refs/remotes/origin/${branch}`],
          { GIT_ALLOW_PROTOCOL: "file:https:ssh", GIT_CEILING_DIRECTORIES: path.dirname(realRoot) }, 30_000);
      } catch (e) {
        if (e instanceof BridgeError && e.code === "GIT_FAILED") throw new BridgeError(e.code, "could not fetch branch from origin");
        throw e;
      }
    }
    case "worktree_add": {
      const p = resolveSafe(root, input.cwd, { write: true });
      if (p.real === realRoot) throw new BridgeError("PATH_INVALID", "worktree path must be a subdirectory inside workspace");
      const branch = input.branch ?? `wt/${path.basename(p.real)}`;
      guardWord(branch, "branch");
      if (!branch || branch.includes("..")) {
        throw new BridgeError("GIT_BLOCKED", `branch "${branch}" is not allowed`);
      }
      fs.mkdirSync(path.dirname(p.real), { recursive: true });
      return git(realRoot, ["worktree", "add", "-b", branch, p.real, ...(input.ref ? [input.ref] : [])]);
    }
    case "worktree_remove": {
      const p = resolveSafe(root, input.cwd, { write: true });
      if (p.real === realRoot) throw new BridgeError("GIT_BLOCKED", "cannot remove workspace root");
      const dir = resolveExistingDir(root, input.cwd, true);
      await verifyLinkedWorktree(dir, p.rel);
      return git(realRoot, ["worktree", "remove", "--force", dir]);
    }
    case "add": {
      const dir = resolveExistingDir(root, input.cwd, true);
      const env = { ...ceilingEnvFor(realRoot), GIT_LITERAL_PATHSPECS: "1" };
      if (input.update_tracked) {
        if (input.paths !== undefined) throw new BridgeError("GIT_BLOCKED", "choose paths or update_tracked");
        const paths = await filesGitWouldStage(dir, ["."], { includeUntracked: false, extraEnv: env });
        for (const file of paths) resolveSafe(dir, file, { write: true });
        if (!paths.length) return formatGitOutput("", "");
        return git(dir, ["add", "-u", "--", ...paths], env);
      }
      const rels = resolveTargetPaths(dir, input.paths, { write: true, allowRootDot: true });
      if (rels.length === 0) throw new BridgeError("GIT_BLOCKED", "paths required for add");
      // "." and directory pathspecs are fine, but every file they would stage goes through the path guard
      // first (modified, deleted, untracked and unmerged), so a .env or *.pem can never be swept into the index.
      for (const file of await filesGitWouldStage(dir, rels, { includeUntracked: true, extraEnv: env })) {
        resolveSafe(dir, file, { write: true });
      }
      return git(dir, ["add", "--", ...rels], env);
    }
    case "commit": {
      const dir = resolveExistingDir(root, input.cwd, true);
      if (!input.message) throw new BridgeError("GIT_BLOCKED", "message required for commit");
      const ident = await gitCommitIdentityEnv(dir);
      return git(dir, ["commit", "-m", input.message], ident);
    }
    case "branch_delete": {
      const dir = resolveExistingDir(realRoot, input.cwd, true);
      const branch = input.branch;
      if (!branch) throw new BridgeError("GIT_BLOCKED", "branch_delete requires one branch");
      validatePushBranch(branch, pushPrefixes);
      const ceiling = path.dirname(realRoot);
      const extraEnv: Record<string, string> = ceiling !== realRoot ? { GIT_CEILING_DIRECTORIES: ceiling } : {};
      // Safe merged-only delete (`-d`), never force delete (`-D`).
      return git(dir, ["branch", "-d", "--", branch], extraEnv, 15_000);
    }
    case "rebase": {
      const dir = resolveExistingDir(realRoot, input.cwd, true);
      const op = input.rebase_op ?? "start";
      if (op !== "start" && op !== "continue" && op !== "abort") {
        throw new BridgeError("GIT_BLOCKED", `rebase_op "${op}" is not supported`);
      }
      const ceiling = path.dirname(realRoot);
      const ceilingEnv: Record<string, string> = ceiling !== realRoot ? { GIT_CEILING_DIRECTORIES: ceiling } : {};
      const nonInteractiveEnv: Record<string, string> = {
        ...ceilingEnv,
        GIT_EDITOR: "true",
        GIT_SEQUENCE_EDITOR: "true",
      };
      if (op === "start") {
        if (!input.ref) throw new BridgeError("GIT_BLOCKED", 'rebase requires ref when rebase_op is "start"');
        validateRebaseTargetRef(input.ref, pushPrefixes);
        const currentBranch = await readCurrentBranch(dir, ceilingEnv);
        if (!currentBranch) {
          throw new BridgeError("GIT_BLOCKED", "rebase requires an active whitelisted branch (not detached HEAD)");
        }
        try {
          validatePushBranch(currentBranch, pushPrefixes);
        } catch {
          throw new BridgeError(
            "GIT_BLOCKED",
            `rebase only allows running on a whitelisted branch "<prefix>/<name>" (prefixes: ${pushPrefixes.join("|")}; never main/master)`,
          );
        }
        const ident = await gitCommitIdentityEnv(dir);
        return git(dir, ["rebase", "--", input.ref], { ...nonInteractiveEnv, ...ident }, 30_000);
      }
      if (input.ref !== undefined) {
        throw new BridgeError("GIT_BLOCKED", 'ref is only allowed when rebase_op is "start"');
      }
      const activeHead = await readActiveRebaseHeadName(dir, ceilingEnv);
      if (activeHead !== null) {
        if (!activeHead.startsWith("refs/heads/")) {
          throw new BridgeError("GIT_BLOCKED", "rebase continue/abort only allows a whitelisted branch");
        }
        const activeBranch = activeHead.slice("refs/heads/".length);
        try {
          validatePushBranch(activeBranch, pushPrefixes);
        } catch {
          throw new BridgeError(
            "GIT_BLOCKED",
            `rebase continue/abort only allows a whitelisted branch "<prefix>/<name>" (prefixes: ${pushPrefixes.join("|")}; never main/master)`,
          );
        }
      }
      if (op === "continue") {
        const ident = await gitCommitIdentityEnv(dir);
        return git(dir, ["rebase", "--continue"], { ...nonInteractiveEnv, ...ident }, 30_000);
      }
      return git(dir, ["rebase", "--abort"], nonInteractiveEnv, 15_000);
    }
  }
}

export function prepareGitPush(
  root: string,
  input: GitPushInput,
  pushPrefixes: string[] = DEFAULT_PUSH_PREFIXES,
) {
  validatePushBranch(input.branch, pushPrefixes);
  const realRoot = fs.realpathSync.native(root);
  const dir = resolveExistingDir(realRoot, input.cwd, true);
  const ceiling = path.dirname(realRoot);
  const extraEnv: Record<string, string> = ceiling !== realRoot ? { GIT_CEILING_DIRECTORIES: ceiling } : {};
  const timeoutS = Math.min(Math.max(input.timeout_seconds ?? DEFAULT_PUSH_TIMEOUT_S, 1), MAX_PUSH_TIMEOUT_S);
  const refspec = `refs/heads/${input.branch}:refs/heads/${input.branch}`;
  const lease = input.force_with_lease;
  if (lease !== undefined && (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(lease) || /^0+$/.test(lease))) {
    throw new BridgeError("GIT_BLOCKED", "force_with_lease requires the expected full remote SHA");
  }
  const args = ["push", ...(lease ? [`--force-with-lease=refs/heads/${input.branch}:${lease}`] : []), ...(input.set_upstream ? ["-u"] : []), "origin", refspec];
  return { cwd: dir, root: realRoot, args, extraEnv, timeoutS };
}

export async function gitPush(root: string, input: GitPushInput, pushPrefixes = DEFAULT_PUSH_PREFIXES) {
  const push = prepareGitPush(root, input, pushPrefixes);
  return git(push.cwd, push.args, push.extraEnv, push.timeoutS * 1000);
}

export async function listWorktrees(root: string) {
  if (!fs.existsSync(path.join(root, ".git"))) return [];
  const { stdout } = await run("git", ["worktree", "list", "--porcelain", "-z"], {
    cwd: root, env: cleanGitEnv({}), maxBuffer: MAX_GIT_BUFFER_BYTES, timeout: 3000,
  });
  const worktrees = [];
  for (const record of stdout.split("\0\0")) {
    const fields = record.split("\0");
    if (!fields[0].startsWith("worktree ") || fields.some((f) => f.startsWith("prunable"))) continue;
    const dir = fields[0].slice(9);
    const rel = path.relative(root, dir);
    if (rel === ".." || rel.startsWith(".." + path.sep) || !fs.existsSync(dir)) continue;
    try {
      const safe = resolveSafe(root, rel, { write: true });
      const branch = fields.find((f) => f.startsWith("branch "))?.slice(7).replace(/^refs\/heads\//, "");
      worktrees.push({
        path: safe.rel || ".",
        branch: branch || null,
        head: fields.find((f) => f.startsWith("HEAD "))?.slice(5) ?? null,
      });
    } catch (e) {
      if (!(e instanceof BridgeError)) throw e;
      // Do not advertise inaccessible worktrees.
    }
  }
  return worktrees;
}
