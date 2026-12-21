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
  worktree_name?: string;
  paths?: string[];
  ref?: string;
  staged?: boolean;
  stat_only?: boolean;
  limit?: number;
}

export interface GitWriteInput {
  action: GitWriteAction;
  worktree_name: string;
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

async function verifyRealWorktree(dir: string, name: string): Promise<void> {
  // Every git linked worktree has a `.git` file (not directory) pointing to the worktree admin dir,
  // and `git rev-parse --show-toplevel` resolves strictly to `dir` (not the parent main repo).
  const dotGit = fs.lstatSync(path.join(dir, ".git"), { throwIfNoEntry: false });
  if (!dotGit || !dotGit.isFile()) {
    throw new BridgeError("WORKTREE_NOT_FOUND", `"_worktrees/${name}" is not a git worktree; create it via git_write worktree_add`);
  }
  try {
    const { stdout } = await run("git", ["-c", "core.hooksPath=/dev/null", "rev-parse", "--show-toplevel"], {
      cwd: dir,
      env: cleanGitEnv(),
    });
    const top = fs.realpathSync.native(stdout.trim());
    if (top !== dir) {
      throw new BridgeError("GIT_BLOCKED", `worktree "${name}" resolves outside _worktrees/${name}`);
    }
  } catch (e) {
    if (e instanceof BridgeError) throw e;
    throw new BridgeError("WORKTREE_NOT_FOUND", `"_worktrees/${name}" is not a valid git worktree`);
  }
}

async function worktreeDir(
  root: string,
  name: string | undefined,
  opts: { createBase?: boolean; mustExist?: boolean } = {},
): Promise<string> {
  if (!name || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name) || name.includes("..")) {
    throw new BridgeError("GIT_BLOCKED", "worktree_name must match [A-Za-z0-9][A-Za-z0-9._-]* without '..' (bare name, e.g. 'feat-x')");
  }
  const realRoot = fs.realpathSync.native(root);
  const base = path.join(realRoot, "_worktrees");
  const baseStat = fs.lstatSync(base, { throwIfNoEntry: false });
  if (baseStat && (baseStat.isSymbolicLink() || !baseStat.isDirectory())) {
    throw new BridgeError("GIT_BLOCKED", "_worktrees must be a real directory, not a symlink");
  }
  if (opts.createBase && !baseStat) fs.mkdirSync(base, { recursive: true });

  const rel = path.join("_worktrees", name);
  const p = resolveSafe(root, rel, { write: !opts.mustExist });
  const expected = path.join(realRoot, "_worktrees", name);
  if (p.real !== expected) {
    throw new BridgeError("GIT_BLOCKED", "worktree path resolves outside _worktrees/");
  }

  if (opts.mustExist) {
    const dirStat = fs.lstatSync(p.real, { throwIfNoEntry: false });
    if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new BridgeError("WORKTREE_NOT_FOUND", `worktree "${name}" does not exist under _worktrees/`);
    }
    await verifyRealWorktree(p.real, name);
  }
  return p.real;
}

function resolveTargetPaths(
  targetDir: string,
  worktreeName: string | undefined,
  rawPaths: string[] | undefined,
  opts: { write: boolean; allowRootDot: boolean },
): string[] {
  const prefix = worktreeName ? `_worktrees/${worktreeName}` : null;
  return (rawPaths ?? []).map((p) => {
    guardWord(p, "path");
    // Reject git pathspec magic like `:(top).env` which could bypass secret-path checks
    if (p.startsWith(":")) {
      throw new BridgeError("GIT_BLOCKED", `pathspec magic "${p}" is not allowed`);
    }
    if (prefix && (p === prefix || p.startsWith(`${prefix}/`))) {
      throw new BridgeError(
        "PATH_INVALID",
        `paths must be relative to worktree "${worktreeName}" root (strip "${prefix}/" prefix)`,
      );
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

  const realRoot = fs.realpathSync.native(root);
  if (input.action === "worktree_list") {
    return git(realRoot, ["worktree", "list"]);
  }

  const cwd = input.worktree_name
    ? await worktreeDir(root, input.worktree_name, { mustExist: true })
    : realRoot;

  switch (input.action) {
    case "status":
      return git(cwd, ["status", "--short", "--branch"]);
    case "diff": {
      const rels = resolveTargetPaths(cwd, input.worktree_name, input.paths, { write: false, allowRootDot: true });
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
  if (input.ref !== undefined) guardWord(input.ref, "ref");

  const realRoot = fs.realpathSync.native(root);

  switch (input.action) {
    case "worktree_add": {
      const dir = await worktreeDir(root, input.worktree_name, { createBase: true });
      return git(realRoot, ["worktree", "add", "-b", `wt/${input.worktree_name}`, dir, ...(input.ref ? [input.ref] : [])]);
    }
    case "worktree_remove": {
      const dir = await worktreeDir(root, input.worktree_name, { mustExist: true });
      return git(realRoot, ["worktree", "remove", "--force", dir]);
    }
    case "add": {
      const dir = await worktreeDir(root, input.worktree_name, { mustExist: true });
      const rels = resolveTargetPaths(dir, input.worktree_name, input.paths, { write: true, allowRootDot: false });
      if (rels.length === 0) throw new BridgeError("GIT_BLOCKED", "paths required for add");
      return git(dir, ["add", "--", ...rels]);
    }
    case "commit": {
      const dir = await worktreeDir(root, input.worktree_name, { mustExist: true });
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
