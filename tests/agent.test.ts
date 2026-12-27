import { afterAll, expect, it, vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createMcpServer } from "../src/mcpServer.js";
import { JobManager } from "../src/jobs/jobManager.js";
import { gitRead } from "../src/tools/gitTools.js";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "agent-test-"));
const jobs = new JobManager(undefined, root, path.join(root, "job-homes"));
const server = createMcpServer({ root, roots: { default: root }, jobs, backupDir: path.join(root, "backup") });
fs.mkdirSync(path.join(root, "backup"));
const client = new Client({ name: "test", version: "1" });
const [a, b] = InMemoryTransport.createLinkedPair();
await server.connect(b);
await client.connect(a);
afterAll(async () => {
  await client.close();
  await server.close();
  fs.rmSync(root, { recursive: true, force: true });
});
async function call(name: string, args: Record<string, unknown>) {
  const result = await client.callTool({ name, arguments: { project: "default", ...args } });
  return JSON.parse((result.content as { text: string }[])[0].text);
}

it("returns source verbatim in reads, searches, previews and patches", async () => {
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root });
  git("init", "-q");
  const lines = [
    "token: string", "botRunToken?: string", "abortKey: string", "key: activeWorkbenchKey",
    "bypassPermissions: 'yolo'", "freeTokens: number", "Bearer sample",
    "bypassPermissions: true,",
    "issueSessionToken(botId: string, ...)",
    "Object.entries(value).filter(([key]) => key !== 'id')",
    "tokenUsage = current.tokenUsage",
    'tokenize = "unicode61"',
    "fields[key] = value",
    "compatibilityKey: compose(x),",
    "dedupeKey: key,",
  ];
  fs.writeFileSync(path.join(root, "code.ts"), [...lines, '  password: "private-value"', 'password: >', '  private-value', 'password: "private-value"', 'const apiKey = "private-value"'].join("\n"));
  git("add", "-N", "code.ts");
  for (const text of [(await call("read_files", { files: [{ path: "code.ts" }] })).results[0].content, (await gitRead(root, { action: "diff" })).stdout]) {
    for (const line of lines) expect(text).toContain(line);
    expect(text).toContain("private-value");
  }
  const edits = [{ path: "code.ts", old_text: "token: string", new_text: "token: number" }];
  expect((await call("edit_files", { edits, dry_run: true })).edit_results[0].preview).toMatchObject({ old_text: edits[0].old_text, new_text: edits[0].new_text });
  expect((await call("edit_files", { edits })).results[0].replacements).toBe(1);
  expect((await call("search_text", { query: "token: number" })).matches).toHaveLength(1);
  expect((await call("search_text", { path: "code.ts", query: "current.tokenUsage" })).matches).toHaveLength(1);
});

it("returns package.json verbatim, token-shaped values and all", async () => {
  const token = "ghp_" + "A".repeat(30);
  const manifest = ['{', `  "keywords": ["agent", "${token}"],`, '  "dependencies": {',
    '    "jsonwebtoken": "^9.0.0"', '  },', '  "apiKey": "private-value"', '}'].join("\n");
  fs.writeFileSync(path.join(root, "package.json"), manifest);
  const { content } = (await call("read_files", { files: [{ path: "package.json" }] })).results[0];
  expect(content).toBe(manifest.split("\n").map((l, i) => `${i + 1}|${l}`).join("\n"));
});

it("isolates cwd, applies nested ignore rules and reports individual read errors", async () => {
  const cwd = ".worktrees/topic";
  const dir = path.join(root, cwd);
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(path.join(root, ".gitignore"), ".worktrees/");
  fs.writeFileSync(path.join(dir, ".git"), "worktree marker");
  fs.writeFileSync(path.join(dir, ".gitignore"), "*.js\n*.generated.ts");
  fs.writeFileSync(path.join(dir, "src/.gitignore"), "!keep.generated.ts\nother.ts");
  for (const name of ["a.js", "other.ts", "keep.generated.ts", "a.generated.ts", "a.test.ts"]) {
    expect((await call("create_file", { cwd, path: "src/" + name, content: "targetValue" })).bytes).toBe(11);
  }
  expect(fs.existsSync(path.join(root, "src/a.js"))).toBe(false);
  const hits = await call("search_text", { cwd, path: "src", query: "targetValue", glob: ["*.ts", "!*.test.ts"] });
  expect(hits.matches.map((m: any) => m.path)).toEqual(["src/keep.generated.ts"]);
  expect((await call("search_text", { cwd, query: "targetValue" })).matches).toHaveLength(2);
  expect((await call("search_text", { path: cwd, query: "targetValue" })).matches).toHaveLength(2);
  expect((await call("search_text", { cwd: cwd + "/src", query: "targetValue" })).matches).toHaveLength(2);
  const batch = await call("read_files", { cwd, files: [{ path: "src/a.js" }, { path: "../../code.ts" }, { path: ".env" }] });
  expect(batch.results[0].content).toContain("targetValue");
  expect(batch.results[1].code).toBe("PATH_OUTSIDE_WORKSPACE");
  expect(batch.results[2].code).toBe("PATH_FORBIDDEN");
  expect((await call("create_file", { cwd: ".git", path: "x", content: "bad" })).code).toBe("PATH_FORBIDDEN");
});

it("finds middle lines and pages with context", async () => {
  const job = await jobs.start({ root, command: process.execPath, args: ["-e", 'console.log("first\\nError here\\npassword=visible\\nlast")'], wait_seconds: 3 });
  const page = await call("job_log", { job_id: job.job_id, query: "Error", context_lines: 1 });
  expect(page.lines.map((l: any) => l.line)).toEqual([1, 2, 3]);
  expect(page.lines[2].text).toBe("password=[已打码]");
  expect((await call("job_log", { job_id: job.job_id, from_line: 2, limit: 1 })).next_line).toBe(3);
  expect((await call("job_log", { job_id: "unknown" })).code).toBe("JOB_NOT_FOUND");
});

it("discovers linked worktrees without exposing host paths", async () => {
  const repo = fs.mkdtempSync(path.join(root, "repo-"));
  const git = (...args: string[]) => execFileSync("git", args, { cwd: repo });
  git("init", "-q");
  git("-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qm", "base", "--allow-empty");
  git("worktree", "add", "-q", "-b", "topic", ".worktrees/topic");
  git("worktree", "add", "-q", "--detach", "../outside");
  const { listWorktrees } = await import("../src/tools/gitTools.js");
  const trees = await listWorktrees(fs.realpathSync(repo));
  expect(trees.map((t) => t.path)).toEqual([".", ".worktrees/topic"]);
  expect(trees[1].branch).toBe("topic");
  expect(trees[1].head).toBe(git("rev-parse", "HEAD").toString().trim());
});

it("limits large batches and returns config files verbatim", async () => {
  fs.writeFileSync(path.join(root, "strict.yaml"), "tokenUsage = current.tokenUsage");
  fs.writeFileSync(path.join(root, "huge.txt"), "a".repeat(270000));
  const batch = await call("read_files", { files: [{ path: "huge.txt" }, { path: "strict.yaml" }] });
  expect(batch.results[0].code).toBe("OUTPUT_LIMIT");
  expect(batch.results[1].content).toBe("1|tokenUsage = current.tokenUsage");
  expect((await call("read_files", { cwd: "missing", files: [{ path: "strict.yaml" }] })).code).toBe("NOT_A_DIR");
});

it("continues across overlapping log context without duplicates", async () => {
  const job = await jobs.start({ root, command: process.execPath, args: ["-e", 'console.log("a\\nE\\nb\\nE\\nc\\nd")'], wait_seconds: 3 });
  const args = { job_id: job.job_id, query: "E", context_lines: 1, limit: 3 };
  const first = await call("job_log", args);
  const second = await call("job_log", { ...args, from_line: first.next_line });
  expect(first.lines.concat(second.lines).map((l: any) => l.line)).toEqual([1, 2, 3, 4, 5]);
  expect(second.next_line).toBeNull();
});

it("reports a filesystem failure without losing the rest of the batch", async () => {
  fs.symlinkSync("loop", path.join(root, "loop"));
  fs.writeFileSync(path.join(root, "normal.txt"), "first\nsecond");
  const batch = await call("read_files", { files: [{ path: "loop" }, { path: "normal.txt", start_line: 2 }] });
  expect(batch.results[0].code).toBe("ELOOP");
  expect(batch.results[1].content).toBe("2|second");
});

it("edits only the selected directory and refuses sibling writes", async () => {
  const cwd = "feature";
  fs.mkdirSync(path.join(root, cwd));
  fs.writeFileSync(path.join(root, "index.ts"), "main");
  await call("create_file", { cwd, path: "index.ts", content: "one" });
  expect((await call("create_file", { cwd, path: "index.ts", content: "dup" })).message).toContain("edit_files");
  await call("edit_files", { cwd, edits: [{ path: "index.ts", old_text: "one", new_text: "two" }] });
  await call("edit_files", { cwd, edits: [{ path: "index.ts", old_text: "two", new_text: "three" }] });
  expect((await call("list_dir", { cwd })).entries[0].path).toBe("index.ts");
  expect((await call("read_files", { cwd, files: [{ path: "index.ts" }] })).results[0].content).toBe("1|three");
  expect((await call("edit_files", { cwd, edits: [{ path: "../index.ts", old_text: "main", new_text: "wrong" }] })).code).toBe("PATH_OUTSIDE_WORKSPACE");
  expect(fs.readFileSync(path.join(root, "index.ts"), "utf8")).toBe("main");
});

it("anchors ordered edits to inclusive line ranges", async () => {
  fs.writeFileSync(path.join(root, "range.txt"), "repeat\r\nrepeat\r\nlast");
  const result = await call("edit_files", { edits: [
    { path: "range.txt", old_text: "repeat", new_text: "a\r\nb", start_line: 1, end_line: 1 },
    { path: "range.txt", old_text: "repeat", new_text: "changed", start_line: 3, end_line: 3 },
  ] });
  expect(result.applied_edits).toBe(2);
  const outside = await call("edit_files", { edits: [{ path: "range.txt", old_text: "changed\r\nlast", new_text: "oops", end_line: 3 }] });
  expect(outside.code).toBe("REPLACEMENT_COUNT_MISMATCH");
  expect(fs.readFileSync(path.join(root, "range.txt"), "utf8")).toBe("a\r\nb\r\nchanged\r\nlast");
});

it("filters job logs with a case-insensitive regex", async () => {
  const job = await jobs.start({ root, command: process.execPath, args: ["-e", 'console.log(["FAIL", "ok", "error TS"].join("\\n"))'], wait_seconds: 3 });
  const out = await call("job_log", { job_id: job.job_id, query: "fail|error ts", is_regex: true, case_sensitive: false });
  expect(out.lines.map((line: { line: number }) => line.line)).toEqual([1, 3]);
  expect((await call("job_log", { job_id: job.job_id, query: "[", is_regex: true })).code).toBe("INVALID_REGEX");
});

it("passes only explicitly allowed environment variables into jobs", async () => {
  const base = { command: process.execPath, args: ["-e", "console.log(process.env.NODE_ENV)"], wait_seconds: 3 };
  expect((await call("job_start", { ...base, env: { NODE_ENV: "test-airlock" } })).log_tail).toBe("test-airlock");
  expect((await call("job_start", { ...base, env: { NODE_OPTIONS: "" } })).code).toBe("ENV_NOT_ALLOWED");
});

it("passes extra environment variables into jobs except the ones the clean room reserves", async () => {
  const base = {
    command: process.execPath, wait_seconds: 3,
    args: ["-e", 'console.log([process.env.DATABASE_PATH, process.env.HOME].join(" "))'],
  };
  const custom = await call("job_start", { ...base, env: { DATABASE_PATH: "/tmp/test.db" } });
  expect(custom.log_tail).toContain("/tmp/test.db ");
  expect(custom.log_tail).toContain("/job-homes/mcp-job-");
  expect(custom.log_tail).not.toContain(os.homedir());
  // identity/home/path, GitHub/git knobs, node startup options and loader injection stay off limits (case-insensitively)
  for (const key of ["HOME", "home", "PATH", "TMPDIR", "USER", "SHELL", "GH_TOKEN", "GH_PAGER", "gh_host", "GITHUB_API_URL", "GIT_CONFIG_COUNT", "git_dir", "NODE_OPTIONS", "DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "ld_preload"]) {
    expect((await call("job_start", { ...base, env: { [key]: "x" } })).code, key).toBe("ENV_NOT_ALLOWED");
  }
  // privileged gh and git push jobs reject arbitrary env (e.g. PAGER, HTTPS_PROXY, SSH_ASKPASS) so GH_TOKEN / host HOME stay sealed
  const prevGhToken = process.env.GH_TOKEN;
  process.env.GH_TOKEN = "ghp_" + "T".repeat(30);
  try {
    for (const key of ["PAGER", "HTTPS_PROXY", "https_proxy", "DATABASE_PATH"]) {
      expect((await call("job_start", { command: "gh", args: ["pr", "list"], env: { [key]: "x" } })).code, key).toBe("ENV_NOT_ALLOWED");
    }
  } finally {
    if (prevGhToken === undefined) delete process.env.GH_TOKEN;
    else process.env.GH_TOKEN = prevGhToken;
  }
  expect((await call("job_start", { command: "git", args: ["push", "origin", "feat/x"], env: { SSH_ASKPASS: "/tmp/x" } })).code).toBe("ENV_NOT_ALLOWED");
  // direct JobManager callers get the same key-shape check as the MCP schema
  await expect(jobs.start({ root, command: process.execPath, args: ["-e", ""], env: { "BAD-KEY": "x" } })).rejects.toThrow(/ENV_NOT_ALLOWED/);
  // malformed names and oversized values both fail the schema before any job starts
  for (const env of [{ "BAD-KEY": "x" }, { X: "x".repeat(257) }]) {
    const res = await client.callTool({ name: "job_start", arguments: { project: "default", command: "node", args: ["-e", ""], env } });
    expect(res.isError, JSON.stringify(env)).toBe(true);
  }
});

it("starts jobs colour-free by default and lets NO_COLOR / FORCE_COLOR overrides win", async () => {
  const base = {
    command: process.execPath, wait_seconds: 3,
    args: ["-e", 'console.log([process.env.NO_COLOR, process.env.FORCE_COLOR, process.env.NPM_CONFIG_UPDATE_NOTIFIER].join(" "))'],
  };
  expect((await call("job_start", base)).log_tail).toBe("1 0 false");
  expect((await call("job_start", { ...base, env: { NO_COLOR: "0", FORCE_COLOR: "1" } })).log_tail).toBe("0 1 false");
});

it("redacts job output on both streams before returning or searching logs", async () => {
  const job = await call("job_start", {
    command: process.execPath, wait_seconds: 3,
    args: ["-e", [
      'console.log("ordinary output")',
      'console.log("[INFO] password=fixture-prefixed")',
      'process.stdout.write("\\u001b[31mAPI_TO")',
      'console.error("-----BEGIN PRIVATE KEY-----\\nfixture-body\\n-----END PRIVATE KEY-----")',
      'process.stdout.write("KEN=fixture-value\\u001b[0m")',
    ].join("; ")],
  });
  expect(job.log_tail).toContain("ordinary output");
  expect(job.log_tail).toContain("API_TOKEN=[已打码]");
  expect(job.log_tail).not.toContain("fixture-");
  expect((await call("job_status", { job_id: job.job_id })).log_tail).toBe(job.log_tail);
  expect((await call("job_log", { job_id: job.job_id, query: "fixture-" })).lines).toEqual([]);
});

it("strips ANSI colour and hyperlink escapes from job_status tails and job_log pages", async () => {
  const job = await call("job_start", {
    command: process.execPath, wait_seconds: 3,
    // second line: an OSC sequence that never terminates stays untouched instead of swallowing the text after it
    args: ["-e", 'console.log("\\u001b[90mgrey\\u001b[39m \\u001b]8;;https://x\\u001b\\\\link\\u001b]8;;\\u001b\\\\"); console.log("\\u001b]0;unfinished text")'],
  });
  expect(job.log_tail).toBe("grey link\n\u001b]0;unfinished text");
  const page = await call("job_log", { job_id: job.job_id, query: "grey" });
  expect(page.lines[0].text).toBe("grey link");
});

it("runs colon-namespaced check scripts such as test:client and keeps other scripts behind job_start", async () => {
  const cwd = "checks";
  const dir = path.join(root, cwd);
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({
    scripts: { "test:client": "node print.cjs", build: "node print.cjs", deploy: "node print.cjs", pretest: "node print.cjs" },
  }));
  fs.writeFileSync(path.join(dir, "print.cjs"), "console.log(JSON.stringify([process.env.npm_lifecycle_event, ...process.argv.slice(2)]))");
  fs.writeFileSync(path.join(dir, "a.txt"), "x");
  // a sub-script of test runs like test itself and takes file arguments
  const run = await call("project_check", { cwd, action: "test:client", files: ["a.txt"], wait_seconds: 10 });
  expect(run).toMatchObject({ status: "completed", exit_code: 0 });
  expect(run.log_tail).toContain(JSON.stringify(["test:client", "./a.txt"]));
  const chain = await call("project_check", { cwd, actions: ["test:client", "build"], wait_seconds: 10 });
  expect(chain).toMatchObject({ status: "completed", exit_code: 0 });
  expect(chain.log_tail).toContain("[2/2] npm run build");
  // well-formed but not declared
  expect((await call("project_check", { cwd, action: "test:missing" })).code).toBe("PROJECT_SCRIPT_NOT_FOUND");
  // declared in package.json but outside the four check namespaces, or malformed: refused up front
  for (const action of ["deploy", "pretest", "test-client", "test:--flag"]) {
    const res = await client.callTool({ name: "project_check", arguments: { project: "default", cwd, action } });
    expect(res.isError, action).toBe(true);
  }
}, 20_000);

it("refuses git parameters the chosen action would silently ignore", async () => {
  const cwd = "ignored-params";
  const dir = path.join(root, cwd);
  fs.mkdirSync(dir);
  const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=test", "-c", "user.email=test@example.invalid", ...args], { cwd: dir });
  git("init", "-q");
  fs.writeFileSync(path.join(dir, "a.txt"), "a\n");
  git("add", ".");
  git("commit", "-qm", "one");
  fs.writeFileSync(path.join(dir, "b.txt"), "b\n");
  // a commit that was asked to cover one path must not quietly commit everything staged
  await call("git_write", { cwd, action: "add", paths: ["."] });
  expect((await call("git_write", { cwd, action: "commit", message: "x", paths: ["a.txt"] })).code).toBe("GIT_BLOCKED");
  expect((await call("git_read", { cwd, action: "log", staged: true })).code).toBe("GIT_BLOCKED");
  expect(git("status", "--short").toString().trim()).toBe("A  b.txt");
  // ...and the same action without the ignored parameter behaves as before
  expect((await call("git_read", { cwd, action: "show", paths: ["a.txt"] })).stdout).not.toContain("+b");
});

it("filters git_read log by paths and stages a subdirectory with one git_write add", async () => {
  const cwd = "logpaths";
  const dir = path.join(root, cwd);
  fs.mkdirSync(dir);
  const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=test", "-c", "user.email=test@example.invalid", ...args], { cwd: dir }).toString().trim();
  git("init", "-q");
  for (const name of ["a.txt", "b.txt"]) fs.writeFileSync(path.join(dir, name), name);
  git("add", "."); git("commit", "-qm", "both");
  fs.writeFileSync(path.join(dir, "b.txt"), "b2");
  git("add", "b.txt"); git("commit", "-qm", "b only");

  expect((await call("git_read", { cwd, action: "log", limit: 10 })).stdout).toContain("b only");
  const aOnly = await call("git_read", { cwd, action: "log", paths: ["a.txt"], limit: 10 });
  expect(aOnly.stdout).toContain("both");
  expect(aOnly.stdout).not.toContain("b only");
  expect((await call("git_read", { cwd, action: "log", paths: ["b.txt"], limit: 10 })).stdout).toContain("b only");
  expect((await call("git_read", { cwd, action: "log", paths: [".env"] })).code).toBe("PATH_FORBIDDEN");

  fs.mkdirSync(path.join(dir, "src"));
  fs.writeFileSync(path.join(dir, "src", "new.ts"), "new");
  fs.writeFileSync(path.join(dir, "a.txt"), "changed");
  await call("git_write", { cwd, action: "add", paths: ["src", "a.txt"] });
  fs.writeFileSync(path.join(dir, "src", "other.ts"), "other");
  await call("git_write", { cwd, action: "add", paths: ["src"] });
  expect(git("diff", "--cached", "--name-only").split("\n").sort()).toEqual(["a.txt", "src/new.ts", "src/other.ts"]);
});

it("backs up one regular file before deleting it and rejects unsafe targets", async () => {
  const file = path.join(root, "to-delete.txt");
  fs.writeFileSync(file, "keep in backup");
  fs.symlinkSync(file, path.join(root, "delete-link"));
  expect((await call("delete_file", { path: "delete-link" })).code).toBe("PATH_FORBIDDEN");
  expect((await call("delete_file", { path: "to-delete.txt", expected_sha256: "0".repeat(64) })).code).toBe("CONTENT_CHANGED");
  const result = await call("delete_file", { path: "to-delete.txt" });
  expect(fs.existsSync(file)).toBe(false);
  expect(fs.readFileSync(result.backup_path, "utf8")).toBe("keep in backup");
});

it("tracks an asynchronous git push and checks the exact origin branch head", async () => {
  const repo = path.join(root, "push-repo");
  const remote = path.join(root, "push-origin.git");
  fs.mkdirSync(repo);
  const git = (...args: string[]) => execFileSync("git", args, { cwd: repo, stdio: "pipe" }).toString().trim();
  git("init", "-q");
  git("init", "--bare", "-q", remote);
  git("checkout", "-qb", "feat/async");
  git("-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-qm", "base");
  const fetchRemote = path.join(root, "fetch-origin.git");
  git("init", "--bare", "-q", fetchRemote);
  git("remote", "add", "origin", fetchRemote);
  git("remote", "set-url", "--push", "origin", remote);
  fs.writeFileSync(path.join(remote, "hooks", "pre-receive"), "#!/bin/sh\necho push >> push-count\nsleep 2\n", { mode: 0o755 });
  const query = { action: "remote_head", branch: "feat/async", cwd: "push-repo" };
  expect((await call("git_read", query)).remote_sha).toBeNull();
  const schedule = globalThis.setTimeout;
  const timer = vi.spyOn(globalThis, "setTimeout").mockImplementation((handler, delay, ...args) =>
    schedule(handler, delay === 20_000 ? 100 : delay, ...args));
  let push;
  try {
    push = await call("git_push", { cwd: "push-repo", branch: "feat/async", set_upstream: true });
    expect(timer.mock.calls.some(([, delay]) => delay === 20_000)).toBe(true);
  } finally {
    timer.mockRestore();
  }
  expect(push.status).toBe("running");
  const done = await call("job_status", { job_id: push.job_id, wait_seconds: 5 });
  expect(done.status).toBe("completed");
  expect(fs.readFileSync(path.join(remote, "push-count"), "utf8")).toBe("push\n");
  const sha = git("rev-parse", "HEAD");
  expect(await call("git_read", query)).toMatchObject({ local_sha: sha, remote_sha: sha, matches: true });
  expect(git("rev-parse", "--abbrev-ref", "@{upstream}")).toBe("origin/feat/async");
  const fast = await call("git_push", { cwd: "push-repo", branch: "feat/async" });
  expect(fast).toMatchObject({ stdout: "", stderr: expect.stringContaining("Everything up-to-date") });
  expect(fast.job_id).toBeUndefined();
  expect((await call("git_push", { cwd: "push-repo", branch: "feat/missing" })).code).toBe("GIT_FAILED");
  git("branch", "feat/timeout");
  expect((await call("git_push", { cwd: "push-repo", branch: "feat/timeout", timeout_seconds: 1 })).code).toBe("GIT_TIMEOUT");
  const explicit = await call("git_push", { cwd: "push-repo", branch: "feat/async", wait_seconds: 0 });
  expect(explicit.status).toBe("running");
  expect((await call("job_status", { job_id: explicit.job_id, wait_seconds: 5 })).status).toBe("completed");
  git("remote", "set-url", "--add", "--push", "origin", fetchRemote);
  expect(await call("git_read", query)).toMatchObject({ remote_sha: null, remote_shas: [sha, null], matches: false });
  git("remote", "set-url", "--delete", "--push", "origin", fetchRemote);
  git("config", `url.${fetchRemote}.insteadOf`, remote);
  git("config", `url.${path.join(root, "other.git")}.insteadOf`, fetchRemote);
  expect((await call("git_read", query)).code).toBe("GIT_URL_REWRITE");
  expect((await call("git_push", { cwd: "push-repo", branch: "main", wait_seconds: 0 })).code).toBe("GIT_BLOCKED");
}, 10_000);

it("previews a single edit with before and after line ranges, then reports the same locations on write", async () => {
  const file = path.join(root, "preview-single.txt");
  const original = "head\r\nitem\r\nitem\r\ntail";
  fs.writeFileSync(file, original);
  const edit = {
    path: "preview-single.txt", old_text: "item\r\n", new_text: "first\r\nsecond\r\n",
    expected_replacements: 2, start_line: 2, end_line: 3,
  };
  const backupsBefore = fs.readdirSync(path.join(root, "backup"));
  const preview = await call("edit_files", { edits: [edit], dry_run: true });
  const changes = [
    { before: { start_line: 2, end_line: 2 }, after: { start_line: 2, end_line: 3 } },
    { before: { start_line: 3, end_line: 3 }, after: { start_line: 4, end_line: 5 } },
  ];
  expect(preview).toMatchObject({
    dry_run: true, applied_edits: 0, files_modified: 0, planned_edits: 1, files_to_modify: 1,
    results: [{ path: "preview-single.txt", replacements: 2 }],
    edit_results: [{
      replacements: 2, changes,
      preview: { old_text: edit.old_text, new_text: edit.new_text, truncated: false },
    }],
  });
  expect(preview.results[0].backup_path).toBeUndefined();
  expect(fs.readFileSync(file, "utf8")).toBe(original);
  expect(fs.readdirSync(path.join(root, "backup"))).toEqual(backupsBefore);

  const applied = await call("edit_files", { edits: [edit] });
  expect(applied).toMatchObject({
    applied_edits: 1, files_modified: 1,
    results: [{ path: "preview-single.txt", replacements: 2 }],
    edit_results: [{ replacements: 2, changes }],
  });
  expect(fs.existsSync(applied.results[0].backup_path)).toBe(true);
  expect(fs.readFileSync(file, "utf8")).toBe("head\r\nfirst\r\nsecond\r\nfirst\r\nsecond\r\ntail");
});

it("previews ordered batch edits without writing and reports step-by-step positions", async () => {
  const file = path.join(root, "preview-batch.txt");
  fs.writeFileSync(file, "head\nremove\ntail\n");
  const edits = [
    { path: "preview-batch.txt", old_text: "head", new_text: "start\nhead" },
    { path: "preview-batch.txt", old_text: "remove\n", new_text: "", start_line: 3, end_line: 3 },
  ];
  const backupsBefore = fs.readdirSync(path.join(root, "backup"));
  const preview = await call("edit_files", { edits, dry_run: true });
  expect(preview).toMatchObject({
    dry_run: true, applied_edits: 0, files_modified: 0, planned_edits: 2, files_to_modify: 1,
    edit_results: [
      { changes: [{ before: { start_line: 1, end_line: 1 }, after: { start_line: 1, end_line: 2 } }] },
      { changes: [{ before: { start_line: 3, end_line: 3 }, after: { start_line: 3, end_line: 3 } }],
        preview: { old_text: "remove\n", new_text: "", truncated: false } },
    ],
  });
  expect(preview.results[0].backup_path).toBeUndefined();
  expect((await call("edit_files", { edits: [...edits, { ...edits[1] }], dry_run: true })).code)
    .toBe("REPLACEMENT_COUNT_MISMATCH");
  expect(fs.readFileSync(file, "utf8")).toBe("head\nremove\ntail\n");
  expect(fs.readdirSync(path.join(root, "backup"))).toEqual(backupsBefore);

  const applied = await call("edit_files", { edits });
  expect(applied).toMatchObject({
    applied_edits: 2, files_modified: 1,
    edit_results: [
      { changes: preview.edit_results[0].changes },
      { changes: preview.edit_results[1].changes },
    ],
  });
  expect(fs.readFileSync(file, "utf8")).toBe("start\nhead\ntail\n");
});


it("bounds reported ranges and previews credential literals verbatim", async () => {
  const file = path.join(root, "preview-many.txt");
  const original = "item\n".repeat(25);
  fs.writeFileSync(file, original);
  const preview = await call("edit_files", {
    edits: [{
      path: "preview-many.txt", old_text: "item", new_text: "PASSWORD=example-credential",
      expected_replacements: 25,
    }],
    dry_run: true,
  });
  expect(preview.edit_results[0].replacements).toBe(25);
  expect(preview.edit_results[0].changes).toHaveLength(20);
  expect(preview.edit_results[0].changes_truncated).toBe(true);
  expect(preview.edit_results[0].preview.new_text).toBe("PASSWORD=example-credential");
  expect(fs.readFileSync(file, "utf8")).toBe(original);
});

it("keeps the session usable after search errors and finds literal colons", async () => {
  fs.writeFileSync(path.join(root, "memory.ts"), "':memory:'\n");
  const search = (query: string, is_regex = false) => call("search_text", { path: "memory.ts", query, is_regex });
  expect((await search("[", true)).code).toBe("INVALID_REGEX");
  fs.writeFileSync(path.join(root, "slow.ts"), "a".repeat(1000) + "!");
  expect((await call("search_text", { path: "slow.ts", query: "^(a+)+$", is_regex: true })).code).toBe("SEARCH_TIMEOUT");
  for (const q of [":memory:", ":memory:", "':memory:'"]) expect((await search(q)).matches).toHaveLength(1);
}, 10_000);

it("finds early failures beyond the tail and enforces 55-second wait_seconds cap", async () => {
  const job = await call("job_start", { command: "node", args: ["-e", "console.log('\\u001b[31m✖ failed test\\u001b[39m'); console.log('noise\\n'.repeat(300))"], wait_seconds: 30 });
  const status = await call("job_status", { job_id: job.job_id, wait_seconds: 30, only_failures: true });
  expect(status.log_tail).toBe("✖ failed test");
  expect((await call("job_status", { job_id: job.job_id })).log_tail).toContain("noise");

  // Schema rejects wait_seconds > 55 across project_check, job_start, job_status, and git_push
  for (const [tool, args] of [
    ["project_check", { project: "default", action: "test", wait_seconds: 56 }],
    ["job_start", { project: "default", command: "node", args: ["-e", ""], wait_seconds: 56 }],
    ["job_status", { job_id: job.job_id, wait_seconds: 56 }],
    ["git_push", { project: "default", branch: "feat/x", wait_seconds: 56 }],
  ] as const) {
    const res = await client.callTool({ name: tool, arguments: args });
    expect(res.isError, tool).toBe(true);
  }
  // a tail without a wait would be a silent no-op
  expect((await call("job_start", { command: "node", args: ["-e", ""], tail_lines: 5 })).code).toBe("INVALID_JOB_OPTIONS");

  // Direct JobManager calls also clamp wait_seconds > 55 down to 55_000ms
  const schedule = globalThis.setTimeout;
  const timer = vi.spyOn(globalThis, "setTimeout").mockImplementation((handler, delay, ...args) =>
    schedule(handler, delay === 55_000 ? 50 : delay, ...args));
  let sleeper: { job_id: string } | undefined;
  try {
    sleeper = await jobs.start({ root, command: process.execPath, args: ["-e", "setTimeout(()=>{}, 5000)"], wait_seconds: 99 });
    expect(timer.mock.calls.some(([, delay]) => delay === 55_000)).toBe(true);
    expect(timer.mock.calls.some(([, delay]) => delay === 99_000)).toBe(false);
  } finally {
    timer.mockRestore();
    if (sleeper) await jobs.stop({ job_id: sleeper.job_id });
  }
});

it("limits fetch, tracked updates and explicit leases", async () => {
  const cwd = "controlled";
  const dir = path.join(root, cwd);
  fs.mkdirSync(dir);
  const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=test", "-c", "user.email=test@example.invalid", ...args], { cwd: dir }).toString().trim();
  git("init", "-q", "-b", "feat/topic");
  git("init", "--bare", "-q", "../origin.git");
  git("remote", "add", "origin", "../origin.git");
  fs.mkdirSync(path.join(dir, "sub"));
  for (const file of ["sub/a", "outside"]) fs.writeFileSync(path.join(dir, file), "base");
  git("add", "sub/a", "outside");
  git("commit", "-qm", "base");
  const base = git("rev-parse", "HEAD");
  git("push", "-q", "origin", "HEAD:main", "HEAD:feat/topic");
  git("update-ref", "-d", "refs/remotes/origin/main");
  expect((await call("git_write", { cwd, action: "fetch", branch: "main" })).stdout).toBeDefined();
  expect(git("rev-parse", "origin/main")).toBe(base);
  expect((await call("git_write", { cwd, action: "fetch", branch: "main:other" })).code).toBe("GIT_BLOCKED");
  for (const file of ["sub/a", "outside", "sub/new"]) fs.writeFileSync(path.join(dir, file), "changed");
  const add = { cwd: cwd + "/sub", action: "add", update_tracked: true };
  expect((await call("git_write", { ...add, paths: ["new"] })).code).toBe("GIT_BLOCKED");
  await call("git_write", add);
  expect(git("diff", "--cached", "--name-only")).toBe("sub/a");
  // a tracked env file that really holds settings stays off limits even for tracked-only staging...
  fs.writeFileSync(path.join(dir, "sub/.env.production"), "fixture");
  git("add", "-f", "sub/.env.production");
  fs.writeFileSync(path.join(dir, "sub/.env.production"), "modified");
  expect((await call("git_write", add)).code).toBe("PATH_FORBIDDEN");
  // ...while a template file is an ordinary file: stageable and readable back through the tools
  fs.writeFileSync(path.join(dir, "sub/.env.example"), "API_KEY=\n");
  await call("git_write", { cwd: cwd + "/sub", action: "add", paths: [".env.example"] });
  expect(git("diff", "--cached", "--name-only")).toContain("sub/.env.example");
  expect((await call("read_files", { cwd: cwd + "/sub", files: [{ path: ".env.example" }] })).results[0].content).toBe("1|API_KEY=");
  git("commit", "--amend", "-qm", "replacement");
  const push = { cwd, branch: "feat/topic", force_with_lease: base };
  expect((await call("git_push", { ...push, branch: "master" })).code).toBe("GIT_BLOCKED");
  expect((await call("git_push", push)).stdout).toBeDefined();
  git("commit", "--amend", "-qm", "again");
  expect((await call("git_push", push)).code).toBe("GIT_FAILED");
});

it("returns real Git patches verbatim, quoted paths included, and keeps the path guard on explicit paths", async () => {
  const cwd = "patches";
  const dir = path.join(root, cwd);
  fs.mkdirSync(dir);
  const git = (...args: string[]) => execFileSync("git", args, { cwd: dir });
  git("init", "-q");
  git("config", "core.quotePath", "true");
  fs.writeFileSync(path.join(dir, "中文.ts"), "token: string\n");
  fs.writeFileSync(path.join(dir, "id_rsa.js"), "token: visible-fixture\n");
  fs.writeFileSync(path.join(dir, "config.yml"), "++ b/example.ts\nsecret: visible-fixture\n");
  git("add", "-N", "中文.ts", "id_rsa.js", "config.yml");
  const patch = (await call("git_read", { cwd, action: "diff" })).stdout;
  expect(patch).toContain("+token: string");
  // content is no longer masked anywhere, even for files whose names look like secrets
  expect(patch).toContain("+token: visible-fixture");
  expect(patch).toContain("+secret: visible-fixture");
  // ...but naming such a file explicitly is still refused by the path guard
  expect((await call("git_read", { cwd, action: "diff", paths: ["id_rsa.js"] })).code).toBe("PATH_FORBIDDEN");
});

it("blocks file-based PR edits and issue comments before starting gh", async () => {
  expect((await call("job_start", { command: "gh", args: ["pr", "edit", "86", "--body-file", "file"] })).code).toBe("COMMAND_BLOCKED");
  expect((await call("job_start", { command: "gh", args: ["issue", "comment", "12", "--body-file", "file"] })).code).toBe("COMMAND_BLOCKED");
  expect((await call("job_start", { command: "gh", args: ["issue", "comment", "12"] })).code).toBe("COMMAND_BLOCKED");
});

it("runs git_write branch_delete and rebase (start/abort/continue) end-to-end via MCP", async () => {
  const cwd = "rebase-e2e";
  const dir = path.join(root, cwd);
  fs.mkdirSync(dir);
  const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=test", "-c", "user.email=test@example.invalid", ...args], { cwd: dir }).toString().trim();
  git("init", "-q", "-b", "main");
  fs.writeFileSync(path.join(dir, "f.txt"), "base\n");
  git("add", "f.txt");
  git("commit", "-qm", "base");

  // Create a merged feature branch and delete it safely via MCP git_write branch_delete
  git("checkout", "-qb", "feat/merged");
  git("checkout", "-q", "main");
  expect((await call("git_write", { cwd, action: "branch_delete", branch: "feat/merged" })).stdout).toContain("Deleted branch feat/merged");
  expect((await call("git_write", { cwd, action: "branch_delete", branch: "main" })).code).toBe("GIT_BLOCKED");

  // Create a feature branch in a linked worktree of `rebase-e2e`, advance main, and rebase cleanly via MCP
  git("worktree", "add", "-qb", "feat/r1", ".worktrees/r1");
  const wtCwd = `${cwd}/.worktrees/r1`;
  fs.writeFileSync(path.join(root, wtCwd, "feature.txt"), "feat\n");
  await call("git_write", { cwd: wtCwd, action: "add", paths: ["feature.txt"] });
  await call("git_write", { cwd: wtCwd, action: "commit", message: "feat commit" });

  fs.writeFileSync(path.join(dir, "main-only.txt"), "main\n");
  git("add", "main-only.txt");
  git("commit", "-qm", "advance main");
  const mainTip = git("rev-parse", "main");

  // Running rebase while checked out on main must be blocked
  expect((await call("git_write", { cwd, action: "rebase", ref: "feat/r1" })).code).toBe("GIT_BLOCKED");
  // Running rebase on the whitelisted worktree branch onto main succeeds
  expect((await call("git_write", { cwd: wtCwd, action: "rebase", ref: "main" })).stderr).toBeDefined();
  const rebasedParent = execFileSync("git", ["rev-parse", "HEAD^"], { cwd: path.join(root, wtCwd) }).toString().trim();
  expect(rebasedParent).toBe(mainTip);

  // Remove worktree and verify unmerged branch deletion fails with GIT_FAILED (never -D)
  git("worktree", "remove", "--force", ".worktrees/r1");
  expect((await call("git_write", { cwd, action: "branch_delete", branch: "feat/r1" })).code).toBe("GIT_FAILED");
});
