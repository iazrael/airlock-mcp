import { afterAll, expect, it } from "vitest";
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
const jobs = new JobManager(undefined, root);
const server = createMcpServer({ root, roots: { default: root }, jobs, backupDir: path.join(root, "backup") });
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

it("keeps expressions searchable and credentials masked in source and patches", async () => {
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root });
  git("init", "-q");
  const lines = ["bypassPermissions: 2,", "issueSessionToken(botId: string, ...)", "filter(([key]) => ...)", "tokenUsage = current.tokenUsage"];
  fs.writeFileSync(path.join(root, "code.ts"), [...lines, '  password: "private-value"', 'password: >', '  private-value', 'password: "private-value"', 'const apiKey = "private-value"'].join("\n"));
  git("add", "-N", "code.ts");
  for (const text of [(await call("read_file", { path: "code.ts" })).content, (await gitRead(root, { action: "diff" })).stdout]) {
    for (const line of lines) expect(text).toContain(line);
    expect(text).not.toContain("private-value");
  }
  expect((await call("search_text", { query: "current.tokenUsage" })).matches).toHaveLength(1);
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

it("finds redacted middle lines and pages with context", async () => {
  const job = await jobs.start({ root, command: process.execPath, args: ["-e", 'console.log("first\\nError here\\npassword=hidden\\nlast")'], wait_seconds: 3 });
  const page = await call("job_log", { job_id: job.job_id, query: "Error", context_lines: 1 });
  expect(page.lines.map((l: any) => l.line)).toEqual([1, 2, 3]);
  expect(JSON.stringify(page)).not.toContain("hidden");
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

it("keeps strict config redaction and limits large batches", async () => {
  fs.writeFileSync(path.join(root, "strict.yaml"), "tokenUsage = current.tokenUsage");
  fs.writeFileSync(path.join(root, "huge.txt"), "a".repeat(270000));
  const batch = await call("read_files", { files: [{ path: "huge.txt" }, { path: "strict.yaml" }] });
  expect(batch.results[0].code).toBe("OUTPUT_LIMIT");
  expect(batch.results[1].content).toContain("[已打码]");
  expect((await call("read_file", { cwd: "missing", path: "strict.yaml" })).code).toBe("NOT_A_DIR");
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
  await call("edit_file", { cwd, path: "index.ts", old_text: "one", new_text: "two" });
  await call("edit_files", { cwd, edits: [{ path: "index.ts", old_text: "two", new_text: "three" }] });
  expect((await call("list_dir", { cwd })).entries[0].path).toBe("index.ts");
  expect((await call("read_file", { cwd, path: "index.ts" })).content).toBe("1|three");
  expect((await call("edit_file", { cwd, path: "../index.ts", old_text: "main", new_text: "wrong" })).code).toBe("PATH_OUTSIDE_WORKSPACE");
  expect(fs.readFileSync(path.join(root, "index.ts"), "utf8")).toBe("main");
});
