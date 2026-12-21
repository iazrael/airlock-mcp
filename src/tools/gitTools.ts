import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { BridgeError, resolveSafe } from "../security/pathGuard.js";
import { redactText } from "../security/credentialPrivacy.js";

const run = promisify(execFile);

const MAX_GIT_OUTPUT_CHARS = 200 * 1024;
const BLOCKED_WORDS = new Set(["push", "remote", "fetch", "pull", "config", "-c", "--no-index", "--contents"]);
const KEEP_ENV = ["PATH", "HOME", "USER", "LANG", "LC_ALL", "TZ"];

export type GitReadAction = "status" | "diff" | "log" | "show" | "worktree_list";
export type GitWriteAction = "worktree_add" | "worktree_remove" | "add" | "commit";

export interface GitReadInput {
  action: GitReadAction;
  cwd?: string;
  paths?: string[];
  ref?: string;
  staged?: boolean;
  stat_only?: boolean;
  limit?: number;
}

export interface GitWriteInput {
  action: GitWriteAction;
  cwd: string;
  branch?: string;
  paths?: string[];
  message?: string;
  ref?: string;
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

async function git(cwd: string, args: string[], extraEnv: Record<string, string> = {}) {
  const env = cleanGitEnv(extraEnv);
  try {
    const { stdout, stderr } = await run("git", ["-c", "core.hooksPath=/dev/null", ...args], {
      cwd, env, maxBuffer: 4 * 1024 * 1024,
    });
    let out = redactText(stdout);
    let err = redactText(stderr);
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
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string; message: string };
    const detail = redactText((err.stderr || err.stdout || err.message).trim());
    throw new BridgeError("GIT_FAILED", detail || "git command failed");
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

const READ_ACTIONS = new Set<string>(["status", "diff", "log", "show", "worktree_list"]);
const WRITE_ACTIONS = new Set<string>(["worktree_add", "worktree_remove", "add", "commit"]);

export async function gitRead(root: string, input: GitReadInput) {
  const action = input.action as string;
  guardWord(action, "action");
  if (!READ_ACTIONS.has(action)) throw new BridgeError("GIT_BLOCKED", `read action "${action}" is not supported`);
  if (input.ref !== undefined) guardWord(input.ref, "ref");

  const cwd = resolveExistingDir(root, input.cwd, false);

  switch (input.action) {
    case "worktree_list":
      return git(cwd, ["worktree", "list"]);
    case "status":
      return git(cwd, ["status", "--short", "--branch"]);
    case "diff": {
      const rels = resolveTargetPaths(cwd, input.paths, { write: false, allowRootDot: true });
      const args = ["diff"];
      if (input.staged) args.push("--cached");
      if (input.stat_only) args.push("--stat");
      if (input.ref) args.push(input.ref);
      args.push("--", ...rels);
      return git(cwd, args);
    }
    case "log": {
      const limit = Math.min(Math.max(input.limit ?? 20, 1), 100);
      return git(cwd, ["log", "--oneline", "-n", String(limit), ...(input.ref ? [input.ref] : [])]);
    }
    case "show": {
      const args = ["show", "--stat"];
      if (!input.stat_only) args.push("--patch");
      args.push(input.ref || "HEAD");
      return git(cwd, args);
    }
  }
}

export async function gitWrite(root: string, input: GitWriteInput) {
  const action = input.action as string;
  guardWord(action, "action");
  if (!WRITE_ACTIONS.has(action)) throw new BridgeError("GIT_BLOCKED", `write action "${action}" is not supported`);
  if (!input.cwd) throw new BridgeError("PATH_INVALID", 'cwd is required for git_write (pass "." for the workspace root or a worktree path like ".worktrees/feat")');
  if (input.ref !== undefined) guardWord(input.ref, "ref");

  const realRoot = fs.realpathSync.native(root);

  switch (input.action) {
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
      const rels = resolveTargetPaths(dir, input.paths, { write: true, allowRootDot: false });
      if (rels.length === 0) throw new BridgeError("GIT_BLOCKED", "paths required for add");
      return git(dir, ["add", "--", ...rels]);
    }
    case "commit": {
      const dir = resolveExistingDir(root, input.cwd, true);
      if (!input.message) throw new BridgeError("GIT_BLOCKED", "message required for commit");
      const ident: Record<string, string> = (await hasGitUserEmail(dir))
        ? {}
        : {
          GIT_AUTHOR_NAME: "remote-mcp-bridge",
          GIT_AUTHOR_EMAIL: "bridge@localhost",
          GIT_COMMITTER_NAME: "remote-mcp-bridge",
          GIT_COMMITTER_EMAIL: "bridge@localhost",
        };
      return git(dir, ["commit", "-m", input.message], ident);
    }
  }
}
