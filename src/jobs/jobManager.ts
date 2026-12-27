import { createInterface } from "node:readline";
import { Worker } from "node:worker_threads";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { BridgeError, resolveSafe } from "../security/pathGuard.js";
import { DEFAULT_PUSH_PREFIXES, MAX_GIT_BUFFER_BYTES, MAX_GIT_OUTPUT_CHARS, prepareGitPush, validatePushBranch, validatePushPrefixes, type GitPushInput } from "../tools/gitTools.js";

export { DEFAULT_PUSH_PREFIXES };

const MAX_CONCURRENT = 3;
// The client/proxy hop times out at 60s, so the cap stays just under it (Cloudflare's own limit is 100s);
// 55s still halves the polling for test runs around 100s.
export const MAX_WAIT_SECONDS = 55;
const DEFAULT_GIT_PUSH_WAIT_S = 20;
const MAX_LOG_BYTES = 32 * 1024 * 1024;
const MAX_TAIL_READ_BYTES = 1024 * 1024;
const MAX_TIMEOUT_S = 5400;
export const DEFAULT_JOB_TTL_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_JOB_HOME_TTL_MS = 60 * 60 * 1000;
export const DEFAULT_JOB_HOME_MAX_BYTES = 2 * 1024 * 1024 * 1024;
const JOB_TEMP_DIR_NAME = /^mcp-job-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BLOCKED_BINARIES = new Set([
  "ssh", "scp", "sftp", "sudo", "su", "doas", "networksetup", "scutil",
  "sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh",
  // raw network binaries: raises the bar against one-shot exfiltration of absolute-path
  // secrets (bridge .env, ~/.config/gh/hosts.yml). Interpreters (node/python/npm/make
  // scripts) are deliberately allowed for dev workflows and can still do both — the real
  // boundary is an OS-level sandbox (seatbelt / dedicated uid), a documented residual risk.
  "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "openssl",
  // exec wrappers that would run blocked binaries on their behalf
  "env", "find", "xargs", "nice", "nohup", "setsid", "stdbuf", "timeout",
  "script", "screen", "tmux", "launchctl", "open", "osascript", "expect",
]);
const BLOCKED_GIT_ARGS = new Set(["remote", "fetch", "pull", "config", "-c"]);
// gh carries the account's GitHub privileges; only the PR flow and inline issue comments are sanctioned
const GH_ALLOWED = new Set(["create", "view", "list", "diff", "checks", "edit"]);
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
// job_start.env may pass anything to ordinary clean-room jobs except what the clean room owns or what
// decides which code runs: identity/home/path variables, GitHub CLI knobs, git's own knobs (GIT_* bypasses
// the blocked -c/config surface), node's startup options and dynamic-loader injection (matched case-insensitively).
// Privileged jobs (gh with injected GH_TOKEN, or sanctioned git push with real host HOME) accept only
// display/timezone overrides so PAGER, HTTPS_PROXY, SSH_ASKPASS or OPENSSL_CONF cannot leak host secrets.
const RESERVED_ENV_KEYS = new Set(["HOME", "USER", "LOGNAME", "SHELL", "PATH", "TMPDIR", "NODE_OPTIONS"]);
const RESERVED_ENV_PREFIXES = ["GH_", "GITHUB_", "GIT_", "LD_", "DYLD_"];
const PRIVILEGED_JOB_ENV_KEYS = new Set(["NO_COLOR", "FORCE_COLOR", "TZ"]);
const isReservedEnvKey = (key: string) => {
  const upper = key.toUpperCase();
  return RESERVED_ENV_KEYS.has(upper) || RESERVED_ENV_PREFIXES.some((p) => upper.startsWith(p));
};
const KEEP_ENV = ["PATH", "HOME", "USER", "LANG", "LC_ALL", "TZ"];

export type JobStatus = "running" | "completed" | "failed" | "stopped" | "timed_out";

export interface JobPruneOptions {
  homeTtlMs?: number;
  homeMaxBytes?: number;
}

export interface JobPruneResult {
  prunedJobs: number;
  prunedTempDirs: number;
  prunedHomeDirs: number;
}

interface StartJobInput {
  command: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  timeout_seconds?: number;
  wait_seconds?: number;
  tail_lines?: number;
  root: string;
  project?: string;
}

interface Job {
  id: string;
  pid: number;
  child: ChildProcess;
  command: string;
  args: string[];
  project: string;
  cwd: string;
  tempDir: string;
  homeDir: string | null;
  logPath: string;
  startedAt: number;
  endedAt: number | null;
  status: JobStatus;
  exitCode: number | null;
  signal: string | null;
  logBytes: number;
  logCapReached: boolean;
  stopRequested: boolean;
  timedOut: boolean;
  reapPromise?: Promise<void>;
  done: Promise<void>;
}

type OutputChannel = "stdout" | "stderr";

interface GitPushCapture {
  stdout: string;
  stderr: string;
  bytes: Record<OutputChannel, number>;
  truncated: boolean;
  overflow: boolean;
  keepOutput: boolean;
}

export interface CommandPolicy {
  /** true only for the sanctioned `git push origin <prefix>/<name>` shape, which needs the real HOME for ssh key auth. */
  keepHome: boolean;
  /** true for allowed gh pr-* calls and gh issue comment: GH_TOKEN gets injected instead of the machine-wide gh login. */
  gh: boolean;
  /** true for any git command: hooks are force-disabled and terminal prompts suppressed at spawn. */
  git: boolean;
}

function hasBlockedSearchFlags(args: string[]): boolean {
  for (const a of args) {
    if (a === "--") break;
    if (
      a === "--hidden"
      || a === "--no-ignore"
      || a.startsWith("--no-ignore-")
      || a === "--unrestricted"
      || /^-[A-Za-z0-9.]*[u.]/.test(a)
    ) {
      return true;
    }
  }
  return false;
}

const GH_CREATE_VALUE_FLAGS = new Set([
  "-b", "--body", "-t", "--title", "-B", "--base", "-H", "--head",
  "-R", "--repo", "-m", "--milestone", "-p", "--project", "-r", "--reviewer",
  "-a", "--assignee", "-l", "--label",
]);

function hasBlockedGhCreateFlags(args: string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") break;
    if (GH_CREATE_VALUE_FLAGS.has(a)) {
      i++; // skip the inline value token (e.g. Markdown "- Fix ..." body)
      continue;
    }
    if (
      a === "--body-file" || a.startsWith("--body-file=")
      || a === "--template" || a.startsWith("--template=")
      || a === "--attach" || a.startsWith("--attach=")
      || a === "--recover" || a.startsWith("--recover=")
      // Catch standalone (-F, -T), attached (-Ffile, -F=file), and clustered (-dF, -fT) short flags
      || /^-[A-Za-z]*[FT]/.test(a)
    ) {
      return true;
    }
  }
  return false;
}

/** Validated before spawn; exported for tests. `pushPrefixes` must already match PREFIX_SHAPE. */
export function validateCommand(command: string, args: string[], pushPrefixes: string[] = DEFAULT_PUSH_PREFIXES): CommandPolicy {
  if (!command || /[\s\0]/.test(command) || command.startsWith("-")) {
    throw new BridgeError("COMMAND_INVALID", "command must be a single binary name or path and must not start with '-'");
  }
  // APFS is case-insensitive: /usr/bin/CURL and /usr/bin/GIT really execute — normalize
  // before every check or the whole policy is bypassable through casing alone.
  const base = path.basename(command).toLowerCase();
  if (BLOCKED_BINARIES.has(base)) throw new BridgeError("COMMAND_BLOCKED", `${base} is not allowed`);
  // Reject standalone git plumbing helpers (e.g. git-config, git-remote, git-push)
  if (base.startsWith("git-")) {
    throw new BridgeError("COMMAND_BLOCKED", `${base} is not allowed; use git or git_read/git_write`);
  }
  if (base === "rg" || base === "grep" || base === "egrep" || base === "fgrep") {
    if (hasBlockedSearchFlags(args)) {
      throw new BridgeError("COMMAND_BLOCKED", "rg/grep flags --hidden/--no-ignore/-u/-. are not allowed; prefer search_text");
    }
  }
  if (base === "git") {
    if (args.some((a) => BLOCKED_GIT_ARGS.has(a))) {
      throw new BridgeError("COMMAND_BLOCKED", "git remote/fetch/pull/config/-c are not allowed");
    }
    // Reject global options before the subcommand (e.g. --no-pager, -C, --git-dir) so they
    // can never bypass the push whitelist below; use the tool's cwd parameter instead.
    if (args.length === 0 || args[0].startsWith("-")) {
      throw new BridgeError("COMMAND_BLOCKED", "git global flags before subcommand are not allowed; pass the subcommand first and use cwd to target a directory");
    }
    if (args[0] === "push") {
      if (args.length !== 3 || args[1] !== "origin") {
        throw new BridgeError("COMMAND_BLOCKED", `git push only allows "push origin <prefix>/<name>" (prefixes: ${pushPrefixes.join("|")}; no flags, origin only)`);
      }
      try {
        validatePushBranch(args[2], pushPrefixes);
      } catch (e) {
        if (e instanceof BridgeError && e.code === "GIT_BLOCKED") {
          throw new BridgeError("COMMAND_BLOCKED", `git push only allows "push origin <prefix>/<name>" (prefixes: ${pushPrefixes.join("|")}; no flags, origin only)`);
        }
        throw e;
      }
      return { keepHome: true, gh: false, git: true };
    }
    return { keepHome: false, gh: false, git: true };
  }
  if (base === "gh") {
    const sub = args[0];
    const isIssueComment = sub === "issue" && args[1] === "comment";
    if (!(sub === "pr" && GH_ALLOWED.has(args[1] ?? "")) && !isIssueComment) {
      throw new BridgeError("COMMAND_BLOCKED", 'gh only allows "pr create/view/list/diff/checks/edit" and "issue comment"');
    }
    if (isIssueComment) {
      if (hasBlockedGhCreateFlags(args.slice(2))) {
        throw new BridgeError("COMMAND_BLOCKED", "-F/-T/--template/--attach/--body-file/--recover read local files into the comment body; use inline --body");
      }
      // A missing body would make gh open an interactive editor that hangs the job until timeout.
      let hasBody = false;
      for (let i = 2; i < args.length; i++) {
        if (args[i] === "--") break;
        if (args[i] === "--body" || args[i] === "-b") {
          if (args[i + 1] === undefined) throw new BridgeError("COMMAND_BLOCKED", "issue comment --body requires a value");
          hasBody = true;
          i++; // skip the inline value token
          continue;
        }
      }
      if (!hasBody) throw new BridgeError("COMMAND_BLOCKED", "issue comment requires inline --body");
    }
    if (args[1] === "edit") {
      let i = /^[1-9]\d*$/.test(args[2] ?? "") ? 3 : 2;
      if (i === args.length) throw new BridgeError("COMMAND_BLOCKED", "pr edit requires a title or body");
      for (; i < args.length; i += 2) {
        if (!["--title", "-t", "--body", "-b"].includes(args[i]) || args[i + 1] === undefined) {
          throw new BridgeError("COMMAND_BLOCKED", "pr edit allows only an optional PR number and inline --title/--body");
        }
      }
    }
    if (args[1] === "create" && hasBlockedGhCreateFlags(args.slice(2))) {
      throw new BridgeError("COMMAND_BLOCKED", "-F/-T/--template/--attach/--body-file/--recover read local files into the PR body; use inline --body");
    }
    if (!process.env.GH_TOKEN) {
      throw new BridgeError("COMMAND_BLOCKED", "gh requires GH_TOKEN in the bridge .env (single-repo fine-grained PAT)");
    }
    return { keepHome: false, gh: true, git: false };
  }
  return { keepHome: false, gh: false, git: false };
}

/**
 * Clean-room env: the real HOME is never handed out (it holds ~/.ssh keys and
 * ~/.config/gh/hosts.yml a prompt-injected job could read); it is redirected to the
 * job's private home directory, except for the sanctioned push shape.
 * Colour and npm's update notice are off by default so log_tail spends its lines on real output.
 */
export function jobEnv(policy: CommandPolicy, homeDir: string): Record<string, string> {
  const env: Record<string, string> = {};
  for (const k of KEEP_ENV) if (process.env[k] !== undefined) env[k] = process.env[k]!;
  if (!policy.keepHome) env.HOME = homeDir;
  if (policy.gh) env.GH_TOKEN = process.env.GH_TOKEN!;
  if (policy.git) env.GIT_TERMINAL_PROMPT = "0";
  return { ...env, NO_COLOR: "1", FORCE_COLOR: "0", NPM_CONFIG_UPDATE_NOTIFIER: "false" };
}

// Runs npm scripts back to back inside one process group: the first failing step ends the job and the
// rest are skipped. Spawned like any other job, so kill, timeout and reap apply unchanged. Step markers
// go to stdout so they keep their order relative to the script output in the shared log.
const SEQUENCE_RUNNER = `
const { spawn } = require("node:child_process");
const scripts = JSON.parse(process.argv[1]);
const next = (i) => {
  if (i === scripts.length) return;
  const label = "npm run " + scripts[i];
  process.stdout.write("[" + (i + 1) + "/" + scripts.length + "] " + label + "\\n", () => {
    const child = spawn("npm", ["--prefix", ".", "run", scripts[i]], { stdio: "inherit" });
    child.on("error", (e) => process.stdout.write(label + ": " + e.message + "\\n"));
    child.on("close", (code, signal) => {
      if (code === 0) return next(i + 1);
      process.exitCode = code > 0 ? code : 1;
      const rest = scripts.slice(i + 1);
      const how = signal ? " exited with signal " + signal : code > 0 ? " exited with code " + code : " could not start";
      if (rest.length) process.stdout.write(label + how + "; skipping " + rest.map((s) => "npm run " + s).join(", ") + "\\n");
    });
  });
};
next(0);
`;

// CSI (colour, cursor) and OSC (title, hyperlink) escape sequences never span lines, so a per-line drop is enough.
// The OSC terminator is required: an unterminated sequence is left as-is instead of eating the rest of the line.
const ANSI_RE = /\u001B\[[0-?]*[ -/]*[@-~]|\u001B\][^\u0007\u001B]*(?:\u0007|\u001B\\)/g;
const stripAnsi = (line: string) => line.replace(ANSI_RE, "");

function buildDirNeedles(dir: string): string[] {
  const needles = [path.resolve(dir)];
  try {
    const real = fs.realpathSync(dir);
    if (!needles.includes(real)) needles.push(real);
  } catch {
    // Directory may already be gone; fall back to path.resolve(dir).
  }
  return needles;
}

function findPm2Pid(dir: string): number | null {
  const pidPath = path.join(dir, ".pm2", "pm2.pid");
  let raw: string;
  try {
    raw = fs.readFileSync(pidPath, "utf8").trim();
  } catch {
    return null;
  }
  if (!/^\d+$/.test(raw)) return null;
  const pid = Number(raw);
  if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid) return null;
  let cmd: string;
  try {
    cmd = execFileSync("ps", ["-o", "command=", "-p", String(pid)], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return null;
  }
  // Guard against PID reuse while handling macOS PM2 v7 truncating process.title mid-UUID.
  const basePrefix = path.basename(dir).slice(0, 20);
  if (!cmd.includes("PM2") || !cmd.includes(basePrefix)) return null;
  return pid;
}

function findProcessesReferencingDir(dir: string): number[] {
  if (process.platform === "win32") return [];
  const pidSet = new Set<number>();
  const pm2Pid = findPm2Pid(dir);
  if (pm2Pid !== null) pidSet.add(pm2Pid);

  let output: string;
  try {
    // -E exposes HOME=/PM2_HOME= on macOS/BSD when argv doesn't include the job home dir.
    const psArgs = process.platform === "darwin" ? ["-axww", "-E", "-o", "pid=,command="] : ["-axww", "-o", "pid=,command="];
    output = execFileSync("ps", psArgs, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return [...pidSet];
  }
  const needles = buildDirNeedles(dir);
  for (const line of output.split("\n")) {
    const match = /^\s*(\d+)\s+(.*)$/.exec(line);
    if (!match) continue;
    const pid = Number(match[1]);
    if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid) continue;
    const cmd = match[2];
    const hit = needles.some((needle) => {
      const idx = cmd.indexOf(needle);
      if (idx === -1) return false;
      const next = cmd[idx + needle.length];
      return next === undefined || /[\s/"'):,;=]/.test(next);
    });
    if (hit) pidSet.add(pid);
  }
  return [...pidSet];
}

function signalPids(pids: number[], sig: NodeJS.Signals): void {
  for (const pid of pids) {
    try {
      process.kill(pid, sig);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code !== "ESRCH" && code !== "EPERM") throw e;
    }
  }
}

async function reapProcessesByDir(dir: string): Promise<void> {
  let pids = findProcessesReferencingDir(dir);
  if (pids.length === 0) return;
  signalPids(pids, "SIGTERM");
  const termDeadline = Date.now() + 2000;
  while (Date.now() < termDeadline) {
    pids = findProcessesReferencingDir(dir);
    if (pids.length === 0) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  signalPids(pids, "SIGKILL");
  const killDeadline = Date.now() + 500;
  while (Date.now() < killDeadline) {
    pids = findProcessesReferencingDir(dir);
    if (pids.length === 0) return;
    await new Promise((r) => setTimeout(r, 25));
  }
}

function reapProcessesByDirSync(dir: string): void {
  let pids = findProcessesReferencingDir(dir);
  if (pids.length === 0) return;
  signalPids(pids, "SIGTERM");
  const termDeadline = Date.now() + 2000;
  while (Date.now() < termDeadline) {
    pids = findProcessesReferencingDir(dir);
    if (pids.length === 0) return;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
  }
  signalPids(pids, "SIGKILL");
  const killDeadline = Date.now() + 500;
  while (Date.now() < killDeadline) {
    pids = findProcessesReferencingDir(dir);
    if (pids.length === 0) return;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
  }
}

export class JobManager {
  private jobs = new Map<string, Job>();
  private logRegexWorkers = 0;

  /** pushPrefixes: GIT_PUSH_PREFIXES from the bridge .env, validated at the config boundary. */
  constructor(
    private pushPrefixes: string[] = DEFAULT_PUSH_PREFIXES,
    private tempRoot = "/tmp",
    private homeRoot = path.join(os.homedir(), ".airlock-mcp", "job-homes"),
  ) {
    validatePushPrefixes(pushPrefixes);
  }

  async start(input: StartJobInput) {
    const policy = validateCommand(input.command, input.args ?? [], this.pushPrefixes);
    return this.startProcess(input, policy);
  }

  /** Runs npm scripts one after another as a single job (one log, one exit code), stopping at the first failure. */
  async startSequence(input: Omit<StartJobInput, "command" | "args" | "env">, scripts: string[]) {
    const args = scripts.flatMap((s, i) => (i ? ["&&", "run", s] : ["run", s]));
    return this.startProcess(
      { ...input, command: "npm", args },
      { keepHome: false, gh: false, git: false },
      undefined, undefined,
      { command: process.execPath, args: ["-e", SEQUENCE_RUNNER, JSON.stringify(scripts)] },
    );
  }

  async startGitPush(root: string, input: GitPushInput & { wait_seconds?: number }, project: string) {
    const push = prepareGitPush(root, input, this.pushPrefixes);
    const capture: GitPushCapture | undefined = input.wait_seconds === undefined
      ? { stdout: "", stderr: "", bytes: { stdout: 0, stderr: 0 }, truncated: false, overflow: false, keepOutput: true }
      : undefined;
    const result = await this.startProcess({
      root: push.root,
      cwd: path.relative(push.root, push.cwd),
      project,
      command: "git",
      args: push.args,
      timeout_seconds: push.timeoutS,
      wait_seconds: input.wait_seconds ?? DEFAULT_GIT_PUSH_WAIT_S,
    }, { git: true, keepHome: true, gh: false }, { GIT_CONFIG_NOSYSTEM: "1", ...push.extraEnv }, capture);
    if (!capture) return result;
    const { stdout, stderr, truncated } = capture;
    capture.keepOutput = false;
    capture.stdout = capture.stderr = "";
    if (result.status === "running") return { status: result.status, job_id: result.job_id };
    if (result.status === "timed_out") {
      throw new BridgeError("GIT_TIMEOUT", `git command timed out after ${push.timeoutS}s`);
    }
    if (capture.overflow) throw new BridgeError("GIT_FAILED", "git output exceeded maxBuffer");
    // The fast path hands the captured output back directly, so it gets the same ANSI clean-up as job_log.
    const clean = (text: string) => text.split("\n").map(stripAnsi).join("\n");
    if (result.status !== "completed") {
      const detail = clean(stderr || stdout).trim() || "git command failed";
      throw new BridgeError("GIT_FAILED", detail + (truncated ? "...(truncated)" : ""));
    }
    return { stdout: clean(stdout), stderr: clean(stderr), ...(truncated ? { truncated: true } : {}) };
  }

  private async startProcess(
    input: StartJobInput, policy: CommandPolicy, gitEnv?: Record<string, string>, capture?: GitPushCapture,
    runner?: { command: string; args: string[] },
  ) {
    const args = input.args ?? [];
    for (const [key, value] of Object.entries(input.env ?? {})) {
      if (!ENV_KEY_RE.test(key)) {
        throw new BridgeError("ENV_NOT_ALLOWED", `${key}: job environment variable names must match [A-Za-z_][A-Za-z0-9_]*`);
      }
      if (typeof value !== "string" || value.length > 256 || value.includes("\0")) {
        throw new BridgeError("ENV_NOT_ALLOWED", `${key}: job environment values must be strings up to 256 characters`);
      }
      if ((policy.gh || policy.keepHome) && !PRIVILEGED_JOB_ENV_KEYS.has(key)) {
        throw new BridgeError(
          "ENV_NOT_ALLOWED",
          `${key} is not allowed for gh or git push jobs (privileged jobs carrying GH_TOKEN or host HOME accept only NO_COLOR, FORCE_COLOR and TZ)`,
        );
      }
      if (isReservedEnvKey(key)) {
        throw new BridgeError("ENV_NOT_ALLOWED", `${key} is reserved for the clean room (reserved: HOME, USER, LOGNAME, SHELL, PATH, TMPDIR, NODE_OPTIONS, GH_*, GITHUB_*, GIT_*, LD_*, DYLD_*)`);
      }
    }
    const running = [...this.jobs.values()].filter((j) => j.status === "running").length;
    if (running >= MAX_CONCURRENT) throw new BridgeError("JOB_LIMIT", `max ${MAX_CONCURRENT} concurrent jobs; call job_list or job_stop`);
    const safeCwd = resolveSafe(input.root, input.cwd ?? ".");
    const cwdStat = fs.statSync(safeCwd.real, { throwIfNoEntry: false });
    if (!cwdStat || !cwdStat.isDirectory()) {
      throw new BridgeError("CWD_NOT_FOUND", `working directory not found: ${safeCwd.rel || "."}`);
    }
    const timeoutS = Math.min(Math.max(input.timeout_seconds ?? 1800, 1), MAX_TIMEOUT_S);
    const waitS = Math.min(Math.max(input.wait_seconds ?? 0, 0), MAX_WAIT_SECONDS);

    const id = randomUUID();
    const dirName = `mcp-job-${randomUUID()}`;
    const tempDir = path.join(this.tempRoot, dirName);
    const homeDir = policy.keepHome ? null : path.join(this.homeRoot, dirName);
    fs.mkdirSync(tempDir, { recursive: true, mode: 0o700 });
    if (homeDir) {
      try {
        fs.mkdirSync(this.homeRoot, { recursive: true, mode: 0o700 });
        fs.mkdirSync(homeDir, { mode: 0o700 });
      } catch (e) {
        fs.rmSync(tempDir, { recursive: true, force: true });
        throw e;
      }
    }
    const logPath = path.join(tempDir, "job.log");

    const env = { ...jobEnv(policy, homeDir ?? tempDir), ...input.env, ...gitEnv };
    env.TMPDIR = tempDir;

    const useNice = process.platform !== "win32";
    // `--` stops `nice` from interpreting the command as a flag; same hook lockdown as git_read/git_write
    const gitArgs = policy.git ? ["-c", "core.hooksPath=/dev/null", ...args] : args;
    // `runner` swaps what gets spawned while the job record keeps showing command/args (used by the script chain)
    const command = runner?.command ?? input.command;
    const spawnArgs = runner?.args ?? gitArgs;
    const child = spawn(useNice ? "nice" : command, useNice ? ["-n", "19", "--", command, ...spawnArgs] : spawnArgs, {
      cwd: safeCwd.real,
      env,
      detached: true,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });

    // Attach error handler immediately before checking child.pid so async ENOENT can never crash the bridge
    let spawnErr: Error | undefined;
    let finishRef: ((code: number | null, signal: NodeJS.Signals | null, err?: Error) => void) | undefined;
    child.on("error", (e) => {
      spawnErr = e;
      if (finishRef) finishRef(null, null, e);
    });

    if (child.pid === undefined) {
      fs.rmSync(tempDir, { recursive: true, force: true });
      if (homeDir) fs.rmSync(homeDir, { recursive: true, force: true });
      throw new BridgeError("SPAWN_FAILED", spawnErr ? `process did not start: ${spawnErr.message}` : "process did not start");
    }

    let resolveDone!: () => void;
    const job: Job = {
      id,
      pid: child.pid,
      child,
      command: input.command,
      args: [...args],
      project: input.project ?? "default",
      cwd: safeCwd.rel || ".",
      tempDir,
      homeDir,
      logPath,
      startedAt: Date.now(),
      endedAt: null,
      status: "running",
      exitCode: null,
      signal: null,
      logBytes: 0,
      logCapReached: false,
      stopRequested: false,
      timedOut: false,
      done: new Promise<void>((r) => (resolveDone = r)),
    };
    this.jobs.set(id, job);

    // Decode stdout & stderr independently so a UTF-8 sequence split across chunks never turns into
    // replacement characters; the output itself is persisted verbatim.
    const stdoutDecoder = new StringDecoder("utf8");
    const stderrDecoder = new StringDecoder("utf8");
    const appendOutput = (text: string, channel: OutputChannel) => {
      if (!text) return;
      if (capture?.keepOutput) {
        const room = MAX_GIT_OUTPUT_CHARS - capture[channel].length;
        capture[channel] += text.slice(0, room);
        if (text.length > room) capture.truncated = true;
      }
      if (job.logCapReached) return;
      const buf = Buffer.from(text, "utf8");
      const room = MAX_LOG_BYTES - job.logBytes;
      const part = buf.length > room ? buf.subarray(0, room) : buf;
      fs.appendFileSync(logPath, part);
      job.logBytes += part.length;
      if (buf.length > room) job.logCapReached = true;
    };
    const readOutput = (channel: OutputChannel, decoder: StringDecoder, buf: Buffer) => {
      if (job.status !== "running" || capture?.overflow) return;
      if (capture) {
        capture.bytes[channel] += buf.length;
        if (capture.bytes[channel] > MAX_GIT_BUFFER_BYTES) {
          capture.overflow = true;
          appendOutput("git output exceeded maxBuffer\n", "stderr");
          void this.killGroup(job);
          return;
        }
      }
      appendOutput(decoder.write(buf), channel);
    };
    child.stdout!.on("data", (buf: Buffer) => readOutput("stdout", stdoutDecoder, buf));
    child.stderr!.on("data", (buf: Buffer) => readOutput("stderr", stderrDecoder, buf));

    const timer = setTimeout(() => {
      job.timedOut = true;
      void this.killGroup(job);
    }, timeoutS * 1000);

    let exitFallback: NodeJS.Timeout | undefined;
    const finish = (code: number | null, signal: NodeJS.Signals | null, err?: Error) => {
      if (job.status !== "running") return;
      clearTimeout(timer);
      if (exitFallback) clearTimeout(exitFallback);
      if (!capture?.overflow) {
        appendOutput(stdoutDecoder.end(), "stdout");
        appendOutput(stderrDecoder.end(), "stderr");
      }
      if (err) appendOutput(`spawn error: ${err.message}\n`, "stderr");
      job.exitCode = code;
      job.signal = signal;
      job.endedAt = Date.now();
      job.status = job.stopRequested ? "stopped" : job.timedOut ? "timed_out" : code === 0 && !capture?.overflow ? "completed" : "failed";
      const finalize = () => {
        if (!this.groupAlive(job)) {
          const homeDir = job.homeDir;
          if (homeDir) {
            void reapProcessesByDir(homeDir)
              .catch((e) => console.error("job home process cleanup failed:", homeDir, e))
              .finally(() => {
                this.removeHomeDir(job);
                resolveDone();
              });
            return;
          }
          this.removeHomeDir(job);
        }
        resolveDone();
      };
      if (this.groupAlive(job)) {
        void this.killGroup(job)
          .catch((e) => console.error("job group cleanup failed:", job.id, e))
          .finally(finalize);
      } else {
        finalize();
      }
    };
    finishRef = finish;
    // Prefer `close` so stdout/stderr pipes finish flushing before wait_seconds resolves;
    // keep a short post-exit fallback in case a detached grandchild holds stdio open.
    child.on("close", (code, signal) => finish(code, signal));
    child.on("exit", (code, signal) => {
      exitFallback = setTimeout(() => finish(code, signal), 200);
      exitFallback.unref();
    });

    if (waitS > 0) {
      const st = await this.status({ job_id: id, wait_seconds: waitS, tail_lines: input.tail_lines });
      return { ...st, pid: job.pid, temp_dir: tempDir };
    }

    return { job_id: id, pid: job.pid, status: "running" as const, temp_dir: tempDir };
  }

  private get(id: string): Job {
    const j = this.jobs.get(id);
    if (!j) throw new BridgeError("JOB_NOT_FOUND", id);
    return j;
  }

  list() {
    const jobs = [...this.jobs.values()]
      .sort((a, b) => b.startedAt - a.startedAt)
      .map((j) => ({
        job_id: j.id,
        status: j.status,
        command: j.command,
        args: j.args,
        project: j.project,
        cwd: j.cwd,
        exit_code: j.exitCode,
        started_at: new Date(j.startedAt).toISOString(),
        duration_ms: (j.endedAt ?? Date.now()) - j.startedAt,
      }));
    const running = jobs.filter((j) => j.status === "running").length;
    return { running, max_concurrent: MAX_CONCURRENT, jobs };
  }

  async status(input: { job_id: string; wait_seconds?: number; tail_lines?: number; only_failures?: boolean }) {
    const job = this.get(input.job_id);
    const wait = Math.min(Math.max(input.wait_seconds ?? 0, 0), MAX_WAIT_SECONDS);
    const tail = Math.min(Math.max(input.tail_lines ?? 120, 1), 500);
    if ((job.status === "running" || job.reapPromise) && wait > 0) {
      let t: NodeJS.Timeout;
      await Promise.race([job.done, new Promise<void>((r) => (t = setTimeout(r, wait * 1000)))]);
      clearTimeout(t!);
    }
    const failures = input.only_failures ? await this.log({
      job_id: job.id, limit: tail, is_regex: true, case_sensitive: false,
      query: String.raw`[✖×❌]|^\s*not ok\b|\b(?:fail(?:ed|ure|ures)?|[a-z]*error|fatal|panic)\b`,
    }) : undefined;
    const { text, truncated } = failures ? {
      text: failures.lines.map(line => line.text).join("\n"),
      truncated: failures.next_line !== null || failures.lines.some(line => line.clipped),
    } : this.tailLog(job, tail);
    return {
      job_id: job.id,
      status: job.status,
      command: job.command,
      project: job.project,
      cwd: job.cwd,
      exit_code: job.exitCode,
      signal: job.signal,
      duration_ms: (job.endedAt ?? Date.now()) - job.startedAt,
      log_tail: text,
      log_tail_truncated: truncated,
      log_cap_reached: job.logCapReached,
    };
  }

  async log(input: {
    job_id: string;
    query?: string;
    is_regex?: boolean;
    case_sensitive?: boolean;
    context_lines?: number;
    from_line?: number;
    limit?: number;
  }) {
    const job = this.get(input.job_id);
    const from = input.from_line ?? 1;
    const limit = input.limit ?? 120;
    const context = input.context_lines ?? 0;
    const insensitive = input.case_sensitive === false;
    const pattern = input.is_regex && input.query ? input.query : undefined;
    const flags = insensitive ? "i" : "";
    if (pattern) {
      if (pattern.length > 256) throw new BridgeError("INVALID_REGEX", "regex pattern exceeds 256 characters");
      try {
        new RegExp(pattern, flags);
      } catch {
        throw new BridgeError("INVALID_REGEX", "invalid JavaScript regex");
      }
      if (this.logRegexWorkers >= MAX_CONCURRENT) throw new BridgeError("JOB_LIMIT", "too many concurrent job log regex searches");
    }
    const needle = insensitive ? input.query?.toLowerCase() : input.query;
    const lines: Array<{ line: number; text: string; clipped: boolean }> = [];
    const result = { job_id: job.id, lines, total_lines: 0, next_line: null as number | null, log_cap_reached: job.logCapReached };
    const stat = fs.lstatSync(job.logPath, { throwIfNoEntry: false });
    if (!stat?.size) return result;
    if (!stat.isFile()) throw new BridgeError("PATH_FORBIDDEN", "invalid job log");
    // Reserve a slot before the first await so concurrent requests cannot exceed the limit.
    if (pattern) this.logRegexWorkers++;
    let worker: Worker | undefined;
    let reader: ReturnType<typeof createInterface> | undefined;
    let stream: fs.ReadStream | undefined;
    const pending: typeof lines = [];
    let through = 0;
    let remaining = 256 * 1024;
    const record = (entry: (typeof lines)[number], matches: boolean) => {
      if (result.next_line !== null) return;
      if (matches) through = entry.line + context;
      if (entry.line < from) return;
      pending.push(entry);
      if (entry.line > through) {
        if (pending.length > context) pending.shift();
        return;
      }
      for (const item of pending) {
        remaining -= Buffer.byteLength(JSON.stringify(item));
        if (lines.length >= limit || remaining < 0) {
          result.next_line = item.line;
          break;
        }
        lines.push(item);
      }
      pending.length = 0;
    };
    try {
      const handle = await fs.promises.open(job.logPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
      stream = handle.createReadStream({ end: stat.size - 1 });
      reader = createInterface({ input: stream, crlfDelay: Infinity });
      const deadline = Date.now() + 2000;
      const batch: typeof lines = [];
      const matchBatch = async () => {
        // Native regex evaluation can backtrack indefinitely. Run it off the bridge thread.
        const matcher = worker ??= new Worker(`
          const { parentPort, workerData } = require("node:worker_threads");
          const regex = new RegExp(workerData.pattern, workerData.flags);
          parentPort.on("message", (batch) => parentPort.postMessage(batch.map((line) => regex.test(line))));
        `, { eval: true, env: {}, execArgv: [], workerData: { pattern, flags } });
        const matches = await new Promise<boolean[]>((resolve, reject) => {
          const cleanup = () => {
            clearTimeout(timer);
            matcher.off("message", onMessage);
            matcher.off("error", onError);
          };
          const onMessage = (value: boolean[]) => {
            cleanup();
            resolve(value);
          };
          const onError = (error: Error) => {
            cleanup();
            reject(error);
          };
          const timer = setTimeout(() => {
            cleanup();
            reject(new BridgeError("REGEX_TIMEOUT", "job log regex exceeded the search time limit"));
          }, Math.max(1, deadline - Date.now()));
          matcher.once("message", onMessage);
          matcher.once("error", onError);
          matcher.postMessage(batch.map((entry) => entry.text));
        });
        batch.forEach((entry, i) => record(entry, matches[i]));
        batch.length = 0;
      };
      for await (const text of reader) {
        const line = ++result.total_lines;
        if (result.next_line !== null || line < Math.max(1, from - context)) continue;
        const clean = stripAnsi(text);
        const entry = { line, text: clean.slice(0, 4096), clipped: clean.length > 4096 };
        if (pattern) {
          batch.push(entry);
          if (batch.length === 128) await matchBatch();
        } else {
          record(entry, !needle || (insensitive ? clean.toLowerCase() : clean).includes(needle));
        }
      }
      if (pattern && batch.length) await matchBatch();
    } finally {
      reader?.close();
      stream?.destroy();
      try {
        if (worker) await worker.terminate();
      } finally {
        if (pattern) this.logRegexWorkers--;
      }
    }
    return result;
  }

  private tailLog(job: Job, lines: number): { text: string; truncated: boolean } {
    if (!fs.existsSync(job.logPath)) return { text: "", truncated: false };
    const fd = fs.openSync(job.logPath, "r");
    try {
      const size = fs.fstatSync(fd).size;
      const len = Math.min(size, MAX_TAIL_READ_BYTES);
      const readTruncated = size > len;
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, size - len);
      // job.log is raw output; drop any partial first line when seeking mid-file and ANSI escapes per returned line
      let text = buf.toString("utf8");
      if (readTruncated) {
        const nl = text.indexOf("\n");
        text = nl >= 0 ? text.slice(nl + 1) : "";
      }
      const allLines = text.split("\n");
      if (allLines.length > 1 && allLines[allLines.length - 1] === "") allLines.pop();
      const lineTruncated = allLines.length > lines;
      const slice = (lineTruncated ? allLines.slice(-lines) : allLines).map(stripAnsi);
      return { text: slice.join("\n").trimEnd(), truncated: readTruncated || lineTruncated };
    } finally {
      fs.closeSync(fd);
    }
  }

  private signalGroup(job: Job, sig: NodeJS.Signals): void {
    try {
      process.kill(-job.pid, sig);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "ESRCH") return;
      if (code === "EPERM") {
        // On macOS, killpg can return EPERM for a transitioning/zombie process group; fall back to direct pid
        try {
          process.kill(job.pid, sig);
        } catch (e2) {
          const c2 = (e2 as NodeJS.ErrnoException).code;
          if (c2 !== "ESRCH" && c2 !== "EPERM") throw e2;
        }
        return;
      }
      throw e;
    }
  }

  private groupAlive(job: Job): boolean {
    try {
      process.kill(-job.pid, 0);
      return true;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "ESRCH") return false;
      if (code === "EPERM") {
        // On macOS, killpg(..., 0) returns EPERM when the group leader is a zombie or unreachable
        if (job.status !== "running") return false;
        try {
          process.kill(job.pid, 0);
          return true;
        } catch {
          return false;
        }
      }
      throw e;
    }
  }

  private removeHomeDir(job: Job): void {
    if (!job.homeDir) return;
    try {
      fs.rmSync(job.homeDir, { recursive: true, force: true });
      job.homeDir = null;
    } catch (e) {
      console.error("job home dir cleanup failed:", job.homeDir, e);
    }
  }

  private dirSizeBytes(rootDir: string): number {
    let total = 0;
    const stack = [rootDir];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      try {
        const curStat = fs.lstatSync(cur);
        if (curStat.isSymbolicLink() || !curStat.isDirectory()) continue;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
          console.error("job home dir stat failed:", cur, e);
        }
        continue;
      }
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(cur, { withFileTypes: true });
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
          console.error("job home dir size scan failed:", cur, e);
        }
        continue;
      }
      for (const entry of entries) {
        if (entry.isSymbolicLink()) continue;
        const full = path.join(cur, entry.name);
        if (entry.isDirectory()) {
          stack.push(full);
          continue;
        }
        try {
          const st = fs.lstatSync(full);
          if (st.isSymbolicLink()) continue;
          if (st.isDirectory()) stack.push(full);
          else total += st.size;
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
            console.error("job home file stat failed:", full, e);
          }
        }
      }
    }
    return total;
  }

  private killGroup(job: Job): Promise<void> {
    if (job.reapPromise) return job.reapPromise;
    const p = (async () => {
      this.signalGroup(job, "SIGTERM");
      const deadline = Date.now() + 2000;
      while (Date.now() < deadline && this.groupAlive(job)) await new Promise((r) => setTimeout(r, 50));
      if (this.groupAlive(job)) {
        this.signalGroup(job, "SIGKILL");
        const killDeadline = Date.now() + 500;
        while (Date.now() < killDeadline && this.groupAlive(job)) await new Promise((r) => setTimeout(r, 25));
      }
    })().finally(() => {
      if (job.reapPromise === p) job.reapPromise = undefined;
    });
    job.reapPromise = p;
    return p;
  }

  async stop(input: { job_id: string }) {
    const job = this.get(input.job_id);
    if (job.status === "running") {
      job.stopRequested = true;
      await this.killGroup(job);
      await Promise.race([job.done, new Promise((r) => setTimeout(r, 1000))]);
    } else if (job.reapPromise || this.groupAlive(job)) {
      await this.killGroup(job); // leftover grandchildren of a finished job
      await Promise.race([job.done, new Promise((r) => setTimeout(r, 1000))]);
    }
    if (job.status !== "running" && !this.groupAlive(job)) {
      this.removeHomeDir(job);
    }
    return { job_id: job.id, status: job.status };
  }

  /**
   * Remove finished job records and expired temp dirs older than ttlMs, and enforce a
   * shorter TTL + total-size cap on job-homes (skipping active jobs and symlinks).
   */
  prune(
    ttlMs: number = DEFAULT_JOB_TTL_MS,
    now: number = Date.now(),
    options: JobPruneOptions = {},
  ): JobPruneResult {
    const homeTtlMs = options.homeTtlMs ?? Math.min(ttlMs, DEFAULT_JOB_HOME_TTL_MS);
    const homeMaxBytes = options.homeMaxBytes ?? DEFAULT_JOB_HOME_MAX_BYTES;
    let prunedJobs = 0;
    let prunedTempDirs = 0;
    let prunedHomeDirs = 0;

    for (const [id, job] of this.jobs) {
      if (job.status === "running" || job.endedAt === null) continue;
      if (this.groupAlive(job)) continue;
      if (job.homeDir) {
        this.removeHomeDir(job);
        if (!job.homeDir) prunedHomeDirs++;
      }
      if (now - job.endedAt <= ttlMs) continue;
      try {
        fs.rmSync(job.tempDir, { recursive: true, force: true });
      } catch (e) {
        console.error("job dir prune failed:", job.tempDir, e);
      }
      this.jobs.delete(id);
      prunedJobs++;
    }

    const activeTempDirs = new Set([...this.jobs.values()].map((j) => j.tempDir));
    const activeHomeDirs = new Set(
      [...this.jobs.values()]
        .filter((j) => j.homeDir && (j.status === "running" || this.groupAlive(j)))
        .map((j) => j.homeDir!),
    );

    let tempEntries: string[] = [];
    try {
      tempEntries = fs.readdirSync(this.tempRoot);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
        console.error("job dir scan failed:", this.tempRoot, e);
      }
    }
    for (const name of tempEntries) {
      if (!JOB_TEMP_DIR_NAME.test(name)) continue;
      const full = path.join(this.tempRoot, name);
      if (activeTempDirs.has(full)) continue;
      try {
        const st = fs.lstatSync(full);
        if (!st.isDirectory() || now - st.mtimeMs <= ttlMs) continue;
        fs.rmSync(full, { recursive: true, force: true });
        prunedTempDirs++;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
          console.error("orphan job dir prune failed:", full, e);
        }
      }
    }

    let homeEntries: string[] = [];
    try {
      homeEntries = fs.readdirSync(this.homeRoot);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
        console.error("job home dir scan failed:", this.homeRoot, e);
      }
    }
    const protectedHomes: string[] = [];
    const inactiveHomes: Array<{ full: string; mtimeMs: number }> = [];

    for (const name of homeEntries) {
      if (!JOB_TEMP_DIR_NAME.test(name)) continue;
      const full = path.join(this.homeRoot, name);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(full);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
          console.error("job home dir stat failed:", full, e);
        }
        continue;
      }
      if (!st.isDirectory()) continue;

      const isProtected = activeHomeDirs.has(full) || activeTempDirs.has(full);
      if (isProtected) {
        protectedHomes.push(full);
        continue;
      }
      if (now - st.mtimeMs > homeTtlMs) {
        try {
          reapProcessesByDirSync(full);
          fs.rmSync(full, { recursive: true, force: true });
          prunedHomeDirs++;
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
            console.error("orphan job home dir prune failed:", full, e);
          }
        }
        continue;
      }
      inactiveHomes.push({ full, mtimeMs: st.mtimeMs });
    }

    if (inactiveHomes.length > 0) {
      let totalHomeBytes = 0;
      for (const full of protectedHomes) totalHomeBytes += this.dirSizeBytes(full);
      const remainingInactive = inactiveHomes.map((item) => {
        const bytes = this.dirSizeBytes(item.full);
        totalHomeBytes += bytes;
        return { ...item, bytes };
      });
      if (totalHomeBytes > homeMaxBytes) {
        remainingInactive.sort((a, b) => a.mtimeMs - b.mtimeMs || a.full.localeCompare(b.full));
        for (const item of remainingInactive) {
          if (totalHomeBytes <= homeMaxBytes) break;
          try {
            reapProcessesByDirSync(item.full);
            fs.rmSync(item.full, { recursive: true, force: true });
            totalHomeBytes -= item.bytes;
            prunedHomeDirs++;
          } catch (e) {
            if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
              console.error("job home cap prune failed:", item.full, e);
            }
          }
        }
      }
    }

    return { prunedJobs, prunedTempDirs, prunedHomeDirs };
  }

  async stopAll(): Promise<void> {
    await Promise.all(
      [...this.jobs.values()]
        .filter((j) => j.status === "running" || Boolean(j.reapPromise) || this.groupAlive(j))
        .map((j) => this.stop({ job_id: j.id })),
    );
  }
}
