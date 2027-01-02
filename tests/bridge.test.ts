import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { OAuthServer } from "../src/auth/oauth21.js";
import { computeTotp, decodeBase32, generateTotpSecret, verifyTotp } from "../src/auth/totp.js";
import { StreamRedactor } from "../src/security/credentialPrivacy.js";
import { isSecretPath, resolveSafe } from "../src/security/pathGuard.js";
import { createFile, editFiles, listDir, pruneBackups, readFiles, searchText } from "../src/tools/fsTools.js";
import { gitPush, gitRead, gitWrite } from "../src/tools/gitTools.js";
import { JobManager, jobEnv, validateCommand } from "../src/jobs/jobManager.js";
import { createBridge } from "../src/app.js";
import { AUTO_APPROVE_ALL_TOOLS, AUTO_APPROVE_WRITE_TOOLS, parseAutoApproveTools } from "../src/mcpServer.js";
import { runCli } from "../scripts/airlock.js";

const BASE = "https://bridge.example.com";
const S = "0123456789abcdef0123456789abcdef";
const P = `/${S}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bridge-test-"));
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

// ---------- OAuth helpers ----------
let now = Date.now();
let oauthInst: OAuthServer;
let oauthServer: http.Server;
let origin: string;

beforeAll(async () => {
  oauthInst = new OAuthServer({ baseUrl: BASE, pathSecret: S, storePath: path.join(tmp, "oauth.json"), now: () => now });
  oauthServer = http.createServer((req, res) => {
    void oauthInst.handle(req, res, new URL(req.url!, "http://x")).then((ok) => {
      if (!ok) res.writeHead(404).end();
    });
  });
  await new Promise<void>((r) => oauthServer.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${(oauthServer.address() as { port: number }).port}`;
});
afterAll(() => new Promise<void>((r) => oauthServer.close(() => r())));

const REDIRECT = "https://gemini.google.com/oauth/callback";
const form = (o: Record<string, string>) => new URLSearchParams(o).toString();
const postForm = (p: string, o: Record<string, string>, headers: Record<string, string> = {}) =>
  fetch(origin + p, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers }, body: form(o) });

async function register(
  method = "client_secret_post",
  extra: { grant_types?: string[]; scope?: string; client_name?: string } = {
    grant_types: ["authorization_code", "refresh_token"],
    scope: "bridge:mcp offline_access",
  },
) {
  const r = await fetch(origin + P + "/oauth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: method, ...extra }),
  });
  expect(r.status).toBe(201);
  return (await r.json()) as { client_id: string; client_secret?: string; grant_types: string[]; scope: string; client_name?: string };
}

async function getCode(clientId: string, verifier: string, opts: { scope?: string; remember?: boolean; deployerCode?: string } = {}): Promise<string> {
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const q = new URLSearchParams({
    response_type: "code", client_id: clientId, redirect_uri: REDIRECT,
    ...(opts.scope !== undefined ? { scope: opts.scope } : {}),
    code_challenge: challenge, code_challenge_method: "S256", state: "st1",
  });
  const g = await fetch(`${origin}${P}/oauth/authorize?${q}`);
  expect(g.status).toBe(200);
  const cookie = g.headers.get("set-cookie")!.split(";")[0];
  const html = await g.text();
  const field = (n: string) => new RegExp(`name="${n}" value="([^"]+)"`).exec(html)![1];
  const deployerCode = opts.deployerCode ?? (opts.remember ? oauthInst.issueApproveCode().code : undefined);
  const p = await fetch(origin + P + "/oauth/authorize", {
    method: "POST", redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
    body: form({
      request_id: field("request_id"),
      csrf: field("csrf"),
      decision: "approve",
      ...(opts.remember ? { remember: "1" } : {}),
      ...(deployerCode ? { deployer_code: deployerCode } : {}),
    }),
  });
  expect(p.status).toBe(302);
  const loc = new URL(p.headers.get("location")!);
  expect(loc.searchParams.get("state")).toBe("st1");
  return loc.searchParams.get("code")!;
}

describe("1. OAuth 2.1 client_secret_post + PKCE", () => {
  it("issues secret, exchanges code via form-body credentials, rejects bad verifier and mixed auth", async () => {
    const c = await register();
    expect(c.client_secret).toBeTruthy();
    const verifier = "v".repeat(50);

    const code = await getCode(c.client_id, verifier, { scope: "bridge:mcp offline_access", remember: true });
    const ok = await postForm(P + "/oauth/token", {
      grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier,
      client_id: c.client_id, client_secret: c.client_secret!,
    });
    expect(ok.status).toBe(200);
    const body = await ok.json();
    expect(body).toMatchObject({ token_type: "Bearer", expires_in: 28800, scope: "bridge:mcp" });
    expect(body.access_token && body.refresh_token).toBeTruthy();

    // 临时授权（未勾选 remember）仍保持 30 分钟短期 access_token
    const ephCode = await getCode(c.client_id, verifier, { scope: "bridge:mcp", remember: false });
    const ephOk = await postForm(P + "/oauth/token", {
      grant_type: "authorization_code", code: ephCode, redirect_uri: REDIRECT, code_verifier: verifier,
      client_id: c.client_id, client_secret: c.client_secret!,
    });
    expect(ephOk.status).toBe(200);
    const ephBody = await ephOk.json();
    expect(ephBody).toMatchObject({ token_type: "Bearer", expires_in: 1800, scope: "bridge:mcp" });
    expect(ephBody.refresh_token).toBeUndefined();

    const bad = await postForm(P + "/oauth/token", {
      grant_type: "authorization_code", code: await getCode(c.client_id, verifier), code_verifier: "wrong",
      client_id: c.client_id, client_secret: c.client_secret!,
    });
    expect(bad.status).toBe(400);
    expect((await bad.json()).error).toBe("invalid_grant");

    const basic = Buffer.from(`${c.client_id}:${c.client_secret}`).toString("base64");
    const mixed = await postForm(
      P + "/oauth/token",
      { grant_type: "authorization_code", code: await getCode(c.client_id, verifier), code_verifier: verifier, client_id: c.client_id, client_secret: c.client_secret! },
      { Authorization: `Basic ${basic}` },
    );
    expect(mixed.status).toBe(400);
    expect((await mixed.json()).error).toBe("invalid_request");

    const wrongSecret = await postForm(P + "/oauth/token", {
      grant_type: "authorization_code", code: await getCode(c.client_id, verifier), code_verifier: verifier,
      client_id: c.client_id, client_secret: "nope",
    });
    expect(wrongSecret.status).toBe(401);
  });

  it("stores and echoes client_name from dynamic registration (trimmed)", async () => {
    const r = await fetch(origin + P + "/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", client_name: "  Gemini  " }),
    });
    expect(r.status).toBe(201);
    expect((await r.json()).client_name).toBe("Gemini");
  });

  it("ignores non-string client_name and truncates overlong names to 200 chars", async () => {
    const bad = await fetch(origin + P + "/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", client_name: 12345 }),
    });
    expect(bad.status).toBe(201);
    expect((await bad.json()).client_name).toBeUndefined();

    const long = await fetch(origin + P + "/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", client_name: "x".repeat(250) }),
    });
    expect(long.status).toBe(201);
    expect((await long.json()).client_name).toBe("x".repeat(200));
  });
});

describe("2. refresh_token predecessor retention until successor consumption", () => {
  async function tokens() {
    const c = await register();
    const verifier = "w".repeat(50);
    const r = await postForm(P + "/oauth/token", {
      grant_type: "authorization_code", code: await getCode(c.client_id, verifier, { remember: true }), code_verifier: verifier,
      client_id: c.client_id, client_secret: c.client_secret!,
    });
    return { c, t: await r.json() };
  }
  const refresh = (c: { client_id: string; client_secret?: string }, rt: string, extra: Record<string, string> = {}) =>
    postForm(P + "/oauth/token", { grant_type: "refresh_token", refresh_token: rt, client_id: c.client_id, client_secret: c.client_secret!, ...extra });

  it("replays predecessor refresh_token across hours until successor is consumed, refreshing expired access_token if needed", async () => {
    const { c, t } = await tokens();
    const first = await (await refresh(c, t.refresh_token)).json();
    expect(first.access_token).not.toBe(t.access_token);
    expect(first.expires_in).toBe(28800);

    // 30 秒后重放旧 refresh_token：幂等返回同一组新令牌
    now += 30_000;
    const replayShort = await refresh(c, t.refresh_token);
    expect(replayShort.status).toBe(200);
    const againShort = await replayShort.json();
    expect(againShort.access_token).toBe(first.access_token);
    expect(againShort.refresh_token).toBe(first.refresh_token);
    expect(againShort.expires_in).toBeLessThan(first.expires_in);
    const disk = JSON.parse(fs.readFileSync(path.join(tmp, "oauth.json"), "utf8"));
    expect(disk.refreshTokens[t.refresh_token].rotationGrace).toBeTruthy();

    // 2 小时后（远超旧 120s 宽限窗）只要新 refresh_token 尚未消费，仍可幂等恢复
    now += 2 * 3600 * 1000;
    const replayHours = await refresh(c, t.refresh_token);
    expect(replayHours.status).toBe(200);
    const againHours = await replayHours.json();
    expect(againHours.access_token).toBe(first.access_token);
    expect(againHours.refresh_token).toBe(first.refresh_token);
    expect(againHours.expires_in).toBeLessThan(againShort.expires_in);

    // 9 小时后（此前签发的 8 小时 access_token 已过期）重放旧 refresh_token：补发新 access_token 并保持同一未消费 refresh_token
    now += 7 * 3600 * 1000;
    const replayExpiredAt = await refresh(c, t.refresh_token);
    expect(replayExpiredAt.status).toBe(200);
    const freshAt = await replayExpiredAt.json();
    expect(freshAt.access_token).not.toBe(first.access_token);
    expect(freshAt.refresh_token).toBe(first.refresh_token);
    expect(freshAt.expires_in).toBe(28800);
    expect(oauthInst.verifyAccessToken(freshAt.access_token)).toBeTruthy();
  });

  it("rejects predecessor once successor is consumed, and rejects for another client or resource", async () => {
    const { c, t } = await tokens();
    const first = await (await refresh(c, t.refresh_token)).json();
    const other = await register();
    const r1 = await refresh(other, t.refresh_token);
    expect(r1.status).toBe(400);
    expect((await r1.json()).error).toBe("invalid_grant");
    const r2 = await refresh(c, t.refresh_token, { resource: "https://evil.example.com/mcp" });
    expect(r2.status).toBe(400);

    // 新 refresh_token 被正式消费后，更早的前驱立即作废（仅保留最新一对）
    now += 60_000;
    const second = await refresh(c, first.refresh_token);
    expect(second.status).toBe(200);
    const secondBody = await second.json();
    expect(secondBody.refresh_token).not.toBe(first.refresh_token);

    const stalePredecessor = await refresh(c, t.refresh_token);
    expect(stalePredecessor.status).toBe(400);
    expect((await stalePredecessor.json()).error).toBe("invalid_grant");

    // 此时 first.refresh_token 成为新的前驱，在 second.refresh_token 消费前仍可重放
    const latestPredecessor = await refresh(c, first.refresh_token);
    expect(latestPredecessor.status).toBe(200);
    expect((await latestPredecessor.json()).refresh_token).toBe(secondBody.refresh_token);
  });
});

// ---------- workspace fixtures ----------
const ws = fs.mkdtempSync(path.join(tmp, "ws-"));
const outside = path.join(tmp, "outside.txt");
fs.writeFileSync(outside, "outside");
fs.writeFileSync(path.join(ws, "a.txt"), "hello\nworld\n");
fs.writeFileSync(path.join(ws, "binary.bin"), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]));
fs.writeFileSync(path.join(ws, "long.txt"), Array.from({ length: 350 }, (_, i) => `line-${i + 1}`).join("\n") + "\n");
fs.writeFileSync(path.join(ws, ".env"), "TOKEN=abc_secret_env");
fs.mkdirSync(path.join(ws, ".ssh"));
fs.writeFileSync(path.join(ws, ".ssh", "id_rsa"), "x");
fs.writeFileSync(path.join(ws, "cert.pem"), "x");
fs.symlinkSync(outside, path.join(ws, "link.txt"));
fs.symlinkSync(path.join(ws, ".env"), path.join(ws, "envlink.txt"));
const ctx = { root: ws, backupDir: path.join(tmp, "backups") };
const ws2 = fs.mkdtempSync(path.join(tmp, "ws2-"));
fs.writeFileSync(path.join(ws2, "other.txt"), "second workspace\n");
fs.writeFileSync(path.join(ws2, ".env"), "TOKEN=proj2secret");
fs.symlinkSync(outside, path.join(ws2, "link2.txt"));
execFileSync("git", ["init", "-q", "-b", "main"], { cwd: ws2, stdio: "ignore" });

describe("3. path traversal, symlink escape, read_files & list_dir", () => {
  it("rejects traversal, secret files, and binary files", () => {
    for (const p of ["../outside.txt", ".env", ".ssh/id_rsa", ".SSH/id_rsa", "cert.pem", "/etc/passwd", "/"]) {
      expect(() => resolveSafe(ws, p), p).toThrow(/PATH_/);
    }
    expect(() => resolveSafe(ws, ".GIT/config", { write: true })).toThrow(/PATH_FORBIDDEN/);
    const badReads = readFiles(ctx, {
      files: [{ path: ".env" }, { path: "binary.bin" }, { path: "does-not-exist.txt" }],
    }).results;
    expect(badReads.map((r) => ("code" in r ? r.code : null))).toEqual(["PATH_FORBIDDEN", "BINARY_FILE", "PATH_NOT_FOUND"]);
    expect(() => listDir(ctx, { path: "no-such-dir" })).toThrow(/PATH_NOT_FOUND/);
    expect(() => listDir(ctx, { path: "a.txt" })).toThrow(/NOT_A_DIR/);
  });

  it("rejects symlinks resolving outside or to secrets (read and edit)", () => {
    const symReads = readFiles(ctx, { files: [{ path: "link.txt" }, { path: "envlink.txt" }] }).results;
    expect(symReads.map((r) => ("code" in r ? r.code : null))).toEqual(["PATH_OUTSIDE_WORKSPACE", "PATH_FORBIDDEN"]);
    expect(() => editFiles(ctx, { edits: [{ path: "link.txt", old_text: "outside", new_text: "x" }] })).toThrow(/PATH_OUTSIDE_WORKSPACE/);
    expect(fs.readFileSync(outside, "utf8")).toBe("outside");
  });

  it("reads files with 1-based line prefixes, defaults to 500 lines, and handles out-of-range start_line", () => {
    expect(readFiles(ctx, { files: [{ path: "a.txt" }] }).results[0]).toMatchObject({
      start_line: 1,
      end_line: 2,
      lines_returned: 2,
      total_lines: 2,
      content: "1|hello\n2|world",
      truncated: false,
    });
    const longRes = readFiles(ctx, { files: [{ path: "long.txt" }] }).results[0];
    if ("code" in longRes) throw new Error(`unexpected error: ${longRes.code}`);
    expect(longRes.lines_returned).toBe(350);
    expect(longRes.truncated).toBe(false);
    expect(longRes.content).toContain("350|line-350");

    const pastEof = readFiles(ctx, { files: [{ path: "a.txt", start_line: 99 }] }).results[0];
    expect(pastEof).toMatchObject({
      start_line: 99,
      end_line: 99,
      lines_returned: 0,
      total_lines: 2,
      content: "",
      truncated: false,
    });
    expect(readFiles(ctx, { files: [{ path: "a.txt", start_line: 10, end_line: 5 }] }).results[0]).toMatchObject({
      code: "INVALID_RANGE",
    });

    const ld = listDir(ctx, {});
    expect(ld.root).toBe(".");
    expect(ld.entries.some((e) => e.path === "a.txt")).toBe(true);
  });
});

describe("4. verbatim file text & secret-path refusal", () => {
  it("returns JSON, YAML and PEM content verbatim, including key names that look like credentials", () => {
    // Shapes reported from the field: i18n keys, dependency names and nested objects were masked whole
    const locale = [
      "{",
      '  "apiKeys": {',
      '    "newKey": { "create": "Create key" },',
      '    "apiKey": "API key",',
      '    "bypassPermissions": "Bypass permissions",',
      '    "password": "Password",',
      '    "invalidCredentials": "Invalid credentials"',
      "  }",
      "}",
    ].join("\n") + "\n";
    fs.writeFileSync(path.join(ws, "settings.json"), locale);
    fs.writeFileSync(path.join(ws, "pkg.json"), '{\n  "devDependencies": {\n    "@types/jsonwebtoken": "^9.0.7"\n  }\n}\n');
    fs.writeFileSync(path.join(ws, "cfg.yaml"), [
      "host: localhost",
      "api_key: supersecretvalue",
      "db:",
      "  password: |",
      "    multiline-secret-1",
      "    multiline-secret-2",
      "  user: app",
      "-----BEGIN PRIVATE KEY-----",
      "abc/def+ghi/jklmno",
      "-----END PRIVATE KEY-----",
    ].join("\n") + "\n");
    const results = readFiles(ctx, {
      files: [
        { path: "settings.json" },
        { path: "pkg.json", start_line: 3, end_line: 3 },
        { path: "cfg.yaml", start_line: 5, end_line: 10 },
        { path: ".env" },
      ],
    }).results;
    expect(results[0]).toMatchObject({ content: locale.trimEnd().split("\n").map((l, i) => `${i + 1}|${l}`).join("\n") });
    expect(results[1]).toMatchObject({ content: '3|    "@types/jsonwebtoken": "^9.0.7"' });
    // later start_line values see the same raw text, multi-line values and PEM bodies included
    expect(results[2]).toMatchObject({
      content: ["    multiline-secret-1", "    multiline-secret-2", "  user: app", "-----BEGIN PRIVATE KEY-----", "abc/def+ghi/jklmno", "-----END PRIVATE KEY-----"]
        .map((l, i) => `${i + 5}|${l}`).join("\n"),
    });
    // secret files stay refused by path; they never reach content handling
    expect(results[3]).toMatchObject({ code: "PATH_FORBIDDEN" });
    expect(searchText(ctx, { path: "settings.json", query: '"apiKeys": {' }).matches).toMatchObject([{ line: 2 }]);
  });

  it("writes the literal text \"[已打码]\" instead of rejecting it", () => {
    createFile(ctx, { path: "notes.md", content: "docs mention [已打码]\n" });
    const r = editFiles(ctx, { edits: [{ path: "notes.md", old_text: "[已打码]", new_text: "[已打码]!" }] });
    if ("dry_run" in r) throw new Error("expected write result");
    expect(fs.readFileSync(path.join(ws, "notes.md"), "utf8")).toBe("docs mention [已打码]!\n");
  });

  it("edit_files rejects binary, resulting >5MiB, and handles long Chinese paths for backups", () => {
    const f = path.join(ws, "b.txt");
    fs.writeFileSync(f, "keep me\n");
    expect(() => editFiles(ctx, { edits: [{ path: "b.txt", old_text: "keep", new_text: "x".repeat(5 * 1024 * 1024 + 1) }] })).toThrow(/CONTENT_TOO_LARGE/);
    expect(() => editFiles(ctx, { edits: [{ path: "binary.bin", old_text: "a", new_text: "b" }] })).toThrow(/BINARY_FILE/);
    // resulting-size expansion guard (small new_text repeated many times > 5MiB)
    const exp = path.join(ws, "expand.txt");
    fs.writeFileSync(exp, "a".repeat(60));
    expect(() => editFiles(ctx, { edits: [{ path: "expand.txt", old_text: "a", new_text: "x".repeat(100_000), expected_replacements: 60 }] }))
      .toThrow(/CONTENT_TOO_LARGE/);
    expect(fs.readFileSync(f, "utf8")).toBe("keep me\n");
    const ok = editFiles(ctx, { edits: [{ path: "b.txt", old_text: "keep", new_text: "kept" }] });
    if ("dry_run" in ok) throw new Error("expected write result");
    expect(ok.results[0].replacements).toBe(1);
    expect(fs.readFileSync(ok.results[0].backup_path, "utf8")).toBe("keep me\n");
    expect(() => editFiles(ctx, { edits: [{ path: "b.txt", old_text: "nomatch", new_text: "x" }] })).toThrow(/REPLACEMENT_COUNT_MISMATCH/);

    // Long Chinese filename (>255 encoded bytes) must not fail with ENAMETOOLONG during backup
    const longZh = `docs/${"很长的中文路径名称测试".repeat(4)}.md`;
    createFile(ctx, { path: longZh, content: "hello\n" });
    const zhEdit = editFiles(ctx, { edits: [{ path: longZh, old_text: "hello", new_text: "world" }] });
    if ("dry_run" in zhEdit) throw new Error("expected write result");
    expect(fs.existsSync(zhEdit.results[0].backup_path)).toBe(true);
  });
  it("lets env templates through while real env files and everything under .ssh stay refused", () => {
    for (const ok of [".env.example", ".env.sample", ".env.template", ".env.dist", "config/.ENV.EXAMPLE", "env.example"]) {
      expect(isSecretPath(ok), ok).toBe(false);
    }
    for (const no of [".env", ".env.local", ".env.production", ".env.examples", ".env.example.bak", ".ssh/.env.example", ".ssh/config", "deploy.pem", "id_rsa", "id_ed25519.pub"]) {
      expect(isSecretPath(no), no).toBe(true);
    }
    createFile(ctx, { path: ".env.example", content: "API_KEY=\n" });
    expect(readFiles(ctx, { files: [{ path: ".env.example" }, { path: ".env.production" }] }).results).toMatchObject([
      { content: "1|API_KEY=" },
      { code: "PATH_FORBIDDEN" },
    ]);
    expect(searchText(ctx, { path: ".env.example", query: "API_KEY" }).matches).toMatchObject([{ path: ".env.example", line: 1 }]);
  });
});

describe("4b. create_file creates only", () => {
  it("creates a new file with nested dirs and Chinese content", () => {
    const r = createFile(ctx, { path: "docs/design/移动端新文档.md", content: "# 标题\n\n正文内容\n" });
    expect(r.path).toBe("docs/design/移动端新文档.md");
    expect(r.bytes).toBe(Buffer.byteLength("# 标题\n\n正文内容\n", "utf8"));
    expect(fs.readFileSync(path.join(ws, "docs/design/移动端新文档.md"), "utf8")).toBe("# 标题\n\n正文内容\n");
  });
  it("fails if the target already exists and leaves it untouched", () => {
    const f = path.join(ws, "c.txt");
    fs.writeFileSync(f, "original\n");
    expect(() => createFile(ctx, { path: "c.txt", content: "overwrite" })).toThrow(/FILE_EXISTS/);
    expect(fs.readFileSync(f, "utf8")).toBe("original\n");
  });
  it("rejects dangling symlinks instead of writing through them", () => {
    const target = path.join(tmp, "no-such-dir", "escaped.txt");
    fs.symlinkSync(target, path.join(ws, "dangling.txt"));
    expect(() => createFile(ctx, { path: "dangling.txt", content: "x" })).toThrow(/FILE_EXISTS/);
    expect(fs.existsSync(target)).toBe(false);
  });
  it("rejects >5MiB content without creating the file", () => {
    expect(() => createFile(ctx, { path: "big.bin", content: "x".repeat(5 * 1024 * 1024 + 1) })).toThrow(/CONTENT_TOO_LARGE/);
    expect(fs.existsSync(path.join(ws, "big.bin"))).toBe(false);
  });
  it("rejects secret paths, .git targets, and symlinks outside workspace", () => {
    expect(() => createFile(ctx, { path: ".env.new", content: "x" })).toThrow(/PATH_/);
    expect(() => createFile(ctx, { path: "cert2.pem", content: "x" })).toThrow(/PATH_/);
    expect(() => createFile(ctx, { path: ".git/hooks/x", content: "x" })).toThrow(/PATH_/);
    expect(() => createFile(ctx, { path: "envlink.txt", content: "x" })).toThrow(/PATH_FORBIDDEN/);
    expect(() => createFile(ctx, { path: "link.txt", content: "x" })).toThrow(/PATH_OUTSIDE_WORKSPACE/);
    expect(fs.readFileSync(outside, "utf8")).toBe("outside");
  });
});

describe("4c. atomic batch edit_files (multi-file and same-file multi-hunk)", () => {
  it("applies edits across files and multiple sequential edits within the same file", () => {
    createFile(ctx, { path: "b1.txt", content: "alpha beta\ngamma\nomega\n" });
    createFile(ctx, { path: "b2.txt", content: "one one two\n" });
    const r = editFiles(ctx, {
      edits: [
        { path: "b1.txt", old_text: "beta", new_text: "BETA" },
        { path: "b1.txt", old_text: "omega", new_text: "OMEGA" },
        { path: "b2.txt", old_text: "one", new_text: "1", expected_replacements: 2 },
      ],
    });
    expect(r.applied_edits).toBe(3);
    expect(r.files_modified).toBe(2);
    expect(r.results.map((x) => x.path)).toEqual(["b1.txt", "b2.txt"]);
    expect(r.results[0].replacements).toBe(2);
    expect(fs.readFileSync(path.join(ws, "b1.txt"), "utf8")).toBe("alpha BETA\ngamma\nOMEGA\n");
    expect(fs.readFileSync(path.join(ws, "b2.txt"), "utf8")).toBe("1 1 two\n");
    for (const x of r.results) expect(fs.existsSync(x.backup_path)).toBe(true);
  });

  it("writes nothing when any edit fails validation (including second edit on same file)", () => {
    createFile(ctx, { path: "b3.txt", content: "keep\n" });
    createFile(ctx, { path: "b4.txt", content: "x\n" });
    expect(() => editFiles(ctx, {
      edits: [
        { path: "b3.txt", old_text: "keep", new_text: "changed" },
        { path: "b4.txt", old_text: "nope", new_text: "y" },
      ],
    })).toThrow(/REPLACEMENT_COUNT_MISMATCH/);
    expect(fs.readFileSync(path.join(ws, "b3.txt"), "utf8")).toBe("keep\n");

    expect(() => editFiles(ctx, {
      edits: [
        { path: "b3.txt", old_text: "keep", new_text: "step1" },
        { path: "b3.txt", old_text: "keep", new_text: "step2" },
      ],
    })).toThrow(/REPLACEMENT_COUNT_MISMATCH/);
    expect(fs.readFileSync(path.join(ws, "b3.txt"), "utf8")).toBe("keep\n");
  });

  it("reports exact match lines against the current batch content without writing", () => {
    const filename = "match-lines.txt";
    const content = "first\r\nrepeat\r\nrepeat\r\nlast";
    createFile(ctx, { path: filename, content });
    expect(() => editFiles(ctx, { edits: [{ path: filename, old_text: "repeat", new_text: "changed" }] }))
      .toThrow(/found 2 matches, expected 1; matched lines: \[2, 3\]/);
    expect(() => editFiles(ctx, {
      edits: [
        { path: filename, old_text: "first", new_text: "first\r\ninserted" },
        { path: filename, old_text: "repeat", new_text: "changed" },
      ],
    })).toThrow(/found 2 matches, expected 1; matched lines: \[3, 4\]/);
    expect(fs.readFileSync(path.join(ws, filename), "utf8")).toBe(content);
  });

  it("rejects oversized batches and empty input", () => {
    createFile(ctx, { path: "b5.txt", content: "a\n" });
    expect(() => editFiles(ctx, {
      edits: Array.from({ length: 21 }, (_, i) => ({ path: `x${i}.txt`, old_text: "a", new_text: "b" })),
    })).toThrow(/BATCH_TOO_LARGE/);
    expect(() => editFiles(ctx, { edits: [] })).toThrow(/BATCH_EMPTY/);
    expect(fs.readFileSync(path.join(ws, "b5.txt"), "utf8")).toBe("a\n");
  });
});

describe("4d. read-only search_text", () => {
  beforeAll(() => {
    fs.mkdirSync(path.join(ws, "src"), { recursive: true });
    fs.mkdirSync(path.join(ws, "node_modules", "pkg"), { recursive: true });
    fs.writeFileSync(path.join(ws, "src", "foo.ts"), "export function FindTarget() {\n  const token = 'sk-1234567890abcdefghij';\n  return 'findTarget';\n}\n");
    fs.writeFileSync(path.join(ws, "src", "bar.md"), "# FindTarget Docs\nline two\n");
    fs.writeFileSync(path.join(ws, "node_modules", "pkg", "index.js"), "FindTarget in node_modules\n");
  });

  it("searches literal and regex matches, respects file_ext and case_sensitive, skips secrets/symlinks/node_modules", () => {
    const lit = searchText(ctx, { query: "FindTarget" });
    expect(lit.matches.map((m) => `${m.path}:${m.line}`)).toEqual(["src/bar.md:1", "src/foo.ts:1"]);
    expect(lit.truncated).toBe(false);

    const ci = searchText(ctx, { query: "findtarget", case_sensitive: false, file_ext: ["ts"] });
    expect(ci.matches.map((m) => `${m.path}:${m.line}`)).toEqual(["src/foo.ts:1", "src/foo.ts:3"]);

    const re = searchText(ctx, { query: "function\\s+Find\\w+", is_regex: true, path: "src/foo.ts" });
    expect(re.matches).toHaveLength(1);
    expect(re.matches[0].line).toBe(1);

    // Secret paths remain blocked, source text is searchable verbatim
    expect(searchText(ctx, { query: "abc_secret_env" }).matches).toEqual([]);
    expect(searchText(ctx, { query: "sk-1234567890abcdefghij" }).matches).toHaveLength(1);
    // symlinks pointing outside must never be searched
    expect(searchText(ctx, { query: "outside" }).matches).toEqual([]);
  });

  it("enforces max_matches truncation and rejects empty query / invalid regex", () => {
    const capped = searchText(ctx, { query: "line-", path: "long.txt", max_matches: 3 });
    expect(capped.matches).toHaveLength(3);
    expect(capped.truncated).toBe(true);
    expect(() => searchText(ctx, { query: "" })).toThrow(/QUERY_EMPTY/);
    expect(() => searchText(ctx, { query: "[unclosed", is_regex: true })).toThrow(/INVALID_REGEX/);
  });
});

const alive = (pid: number) => {
  try { process.kill(pid, 0); return true; } catch { return false; }
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("5. clean-room jobs, wait_seconds, job_list, process-group kill", () => {
  const homeRoot = path.join(tmp, "job-homes");
  const jobs = new JobManager(undefined, undefined, homeRoot);
  afterAll(() => jobs.stopAll());

  it("hides bridge secrets, redirects HOME/TMPDIR, cleans homeDir on exit while keeping job.log, and does not inject DATABASE_URL/DB_PATH/DATA_DIR", async () => {
    process.env.BRIDGE_INTERNAL_SECRET = "topsecret";
    const s = await jobs.start({
      root: ws,
      command: "node",
      args: [
        "-e",
        "const fs=require('fs'),path=require('path');fs.writeFileSync(path.join(process.env.HOME,'cache.bin'),'x'.repeat(128));console.log(JSON.stringify({s:process.env.BRIDGE_INTERNAL_SECRET??null,t:process.env.TMPDIR,h:process.env.HOME,hm:fs.statSync(process.env.HOME).mode&0o777,db:process.env.DATABASE_URL??null,dp:process.env.DB_PATH??null,dd:process.env.DATA_DIR??null}))",
      ],
      wait_seconds: 5,
    });
    delete process.env.BRIDGE_INTERNAL_SECRET;
    expect(s.status).toBe("completed");
    if (!("log_tail" in s)) throw new Error("expected log_tail when wait_seconds > 0");
    const env = JSON.parse(s.log_tail);
    expect(env.s).toBeNull();
    expect(env.t).toMatch(/^\/tmp\/mcp-job-/);
    expect(env.h).toBe(path.join(homeRoot, path.basename(env.t)));
    expect(env.hm).toBe(0o700);
    expect(fs.existsSync(env.h)).toBe(false);
    expect(fs.existsSync(path.join(s.temp_dir, "job.log"))).toBe(true);
    expect((await jobs.log({ job_id: s.job_id })).total_lines).toBe(1);
    expect(env.db).toBeNull();
    expect(env.dp).toBeNull();
    expect(env.dd).toBeNull();
  });

  it("reaps leftover same-group grandchildren on natural exit (including SIGTERM-ignoring children) and removes homeDir while keeping job.log", async () => {
    const script =
      "const fs=require('fs'),path=require('path'),{spawn}=require('child_process');" +
      "fs.writeFileSync(path.join(process.env.HOME,'cache.bin'),'payload');" +
      "const c=spawn('node',['-e','process.on(\"SIGTERM\",()=>{});setInterval(()=>{},1000)'],{stdio:'ignore'});" +
      "console.log(JSON.stringify({child:c.pid,home:process.env.HOME}));process.exit(0)";
    const s = await jobs.start({ root: ws, command: "node", args: ["-e", script], wait_seconds: 10 });
    expect(s.status).toBe("completed");
    if (!("log_tail" in s)) throw new Error("expected log_tail");
    const info = JSON.parse(s.log_tail) as { child: number; home: string };
    expect(alive(info.child)).toBe(false);
    expect(fs.existsSync(info.home)).toBe(false);
    expect(fs.existsSync(path.join(s.temp_dir, "job.log"))).toBe(true);

    // stopAll() also waits for an in-flight finish() reap instead of leaking the grandchild/homeDir
    const jm = new JobManager(undefined, undefined, path.join(tmp, "job-homes-stopall"));
    const j = await jm.start({ root: ws, command: "node", args: ["-e", script] });
    let info2: { child: number; home: string } | undefined;
    for (let i = 0; i < 50 && !info2; i++) {
      await sleep(50);
      const st = await jm.status({ job_id: j.job_id });
      try { info2 = JSON.parse(st.log_tail); } catch { /* not yet */ }
    }
    expect(info2).toBeTruthy();
    await jm.stopAll();
    expect(alive(info2!.child)).toBe(false);
    expect(fs.existsSync(info2!.home)).toBe(false);
  });

  it("reaps detached processes referencing job homeDir on natural exit and before prune deletes an inactive homeDir", async () => {
    const detachedScript =
      "const path=require('path'),{spawn}=require('child_process');" +
      "const marker=path.join(process.env.HOME,'.pm2');" +
      "const d=spawn('node',['-e',`process.title='fake-pm2 ('+process.argv[1]+')';setInterval(()=>{},1000)`,marker],{detached:true,stdio:'ignore'});" +
      "d.unref();console.log(JSON.stringify({daemon:d.pid,home:process.env.HOME}));process.exit(0)";
    const s = await jobs.start({ root: ws, command: "node", args: ["-e", detachedScript], wait_seconds: 10 });
    expect(s.status).toBe("completed");
    if (!("log_tail" in s)) throw new Error("expected log_tail");
    const info = JSON.parse(s.log_tail) as { daemon: number; home: string };
    expect(alive(info.daemon)).toBe(false);
    expect(fs.existsSync(info.home)).toBe(false);

    // prune() also reaps detached processes referencing an expired inactive job-home before deleting it
    const pruneTempRoot = fs.mkdtempSync(path.join(tmp, "job-prune-reap-"));
    const pruneHomeRoot = fs.mkdtempSync(path.join(tmp, "job-prune-reap-homes-"));
    const orphanHome = path.join(pruneHomeRoot, "mcp-job-11111111-1111-4111-8111-111111111111");
    fs.mkdirSync(orphanHome, { recursive: true });
    const orphanPid = Number(
      execFileSync(
        "node",
        [
          "-e",
          "const {spawn}=require('child_process');const p=spawn('node',['-e',\"process.title='fake-pm2 ('+process.argv[1]+')';setInterval(()=>{},1000)\",process.argv[1]],{detached:true,stdio:'ignore'});p.unref();console.log(p.pid);",
          path.join(orphanHome, ".pm2"),
        ],
        { encoding: "utf8" },
      ).trim(),
    );
    await sleep(100);
    expect(alive(orphanPid)).toBe(true);
    const pruneJm = new JobManager(undefined, pruneTempRoot, pruneHomeRoot);
    const res = pruneJm.prune(1000, Date.now() + 2 * 60 * 60 * 1000);
    expect(res.prunedHomeDirs).toBe(1);
    expect(alive(orphanPid)).toBe(false);
    expect(fs.existsSync(orphanHome)).toBe(false);

    // Simulated macOS PM2 v7 daemon whose process.title truncates the UUID mid-string
    const truncScript =
      "const fs=require('fs'),path=require('path'),{spawn}=require('child_process');" +
      "const pm2Dir=path.join(process.env.HOME,'.pm2');fs.mkdirSync(pm2Dir,{recursive:true});" +
      "const truncTitle='PM2 v7.0.4: God Daemon ('+path.join(path.dirname(process.env.HOME),path.basename(process.env.HOME).slice(0,22));" +
      "const d=spawn('node',['-e',\"process.title=process.argv[1];setInterval(()=>{},1000)\",truncTitle],{detached:true,stdio:'ignore',env:{PATH:process.env.PATH}});" +
      "d.unref();fs.writeFileSync(path.join(pm2Dir,'pm2.pid'),String(d.pid));" +
      "console.log(JSON.stringify({daemon:d.pid,home:process.env.HOME}));process.exit(0)";
    const s2 = await jobs.start({ root: ws, command: "node", args: ["-e", truncScript], wait_seconds: 10 });
    expect(s2.status).toBe("completed");
    if (!("log_tail" in s2)) throw new Error("expected log_tail");
    const info2 = JSON.parse(s2.log_tail) as { daemon: number; home: string };
    expect(alive(info2.daemon)).toBe(false);
    expect(fs.existsSync(info2.home)).toBe(false);
  });

  it("wait_seconds returns early on both job_start and job_status, reports truncation accurately, and job_stop keeps finished status", async () => {
    const t0 = Date.now();
    const res = await jobs.start({
      root: ws,
      command: "node",
      args: ["-e", "for(let i=1;i<=10;i++)console.log('L'+i)"],
      wait_seconds: 20,
      tail_lines: 3,
    });
    expect(Date.now() - t0).toBeLessThan(5000);
    expect(res.status).toBe("completed");
    if (!("log_tail" in res)) throw new Error("expected log_tail");
    expect(res.log_tail).toBe("L8\nL9\nL10");
    expect(res.log_tail_truncated).toBe(true);
    expect(res.log_cap_reached).toBe(false);

    // stopping an already-completed job returns its real status ("completed"), not "stopped"
    const stopped = await jobs.stop({ job_id: res.job_id });
    expect(stopped.status).toBe("completed");

    // job_list exposes recent jobs and concurrency stats
    const listed = jobs.list();
    expect(listed.max_concurrent).toBe(3);
    expect(listed.jobs.some((j) => j.job_id === res.job_id && j.status === "completed")).toBe(true);
  });

  it("job runs in the root passed to start (multi-project)", async () => {
    const s = await jobs.start({
      root: ws2,
      project: "proj2",
      command: "node",
      args: ["-e", "console.log(process.cwd())"],
      wait_seconds: 5,
    });
    expect(s.status).toBe("completed");
    if (!("log_tail" in s)) throw new Error("expected log_tail");
    expect(s.log_tail).toBe(fs.realpathSync.native(ws2));
    expect(s.project).toBe("proj2");
  });

  it("job_stop kills parent and grandchild via the process group", async () => {
    const script =
      "const {spawn}=require('child_process');" +
      "const c=spawn('node',['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});" +
      "console.log(JSON.stringify({parent:process.pid,child:c.pid}));setInterval(()=>{},1000)";
    const j = await jobs.start({ root: ws, command: "node", args: ["-e", script] });
    let pids: { parent: number; child: number } | undefined;
    for (let i = 0; i < 50 && !pids; i++) {
      await sleep(100);
      const s = await jobs.status({ job_id: j.job_id });
      try { pids = JSON.parse(s.log_tail); } catch { /* not yet */ }
    }
    expect(pids).toBeTruthy();
    expect(alive(pids!.parent) && alive(pids!.child)).toBe(true);
    expect((await jobs.stop({ job_id: j.job_id })).status).toBe("stopped");
    for (let i = 0; i < 30 && (alive(pids!.parent) || alive(pids!.child)); i++) await sleep(100);
    expect(alive(pids!.parent)).toBe(false);
    expect(alive(pids!.child)).toBe(false);
    expect(fs.existsSync(path.join(homeRoot, path.basename(j.temp_dir)))).toBe(false);
    expect(fs.existsSync(path.join(j.temp_dir, "job.log"))).toBe(true);
  });

  it("blocks ssh/sudo/shells, git push, dash commands (nice bypass), and nonexistent cwd without crashing", async () => {
    await expect(jobs.start({ root: ws, command: "ssh", args: ["host"] })).rejects.toThrow(/COMMAND_BLOCKED/);
    await expect(jobs.start({ root: ws, command: "bash", args: ["-c", "id"] })).rejects.toThrow(/COMMAND_BLOCKED/);
    await expect(jobs.start({ root: ws, command: "git", args: ["push"] })).rejects.toThrow(/COMMAND_BLOCKED/);
    await expect(jobs.start({ root: ws, command: "--", args: ["sh", "-c", "id"] })).rejects.toThrow(/COMMAND_INVALID/);
    await expect(jobs.start({ root: ws, command: "-n", args: ["0", "curl", "https://example.com"] })).rejects.toThrow(/COMMAND_INVALID/);
    await expect(jobs.start({ root: ws, command: "node", args: ["-v"], cwd: "no-such-dir" })).rejects.toThrow(/CWD_NOT_FOUND/);
  });

  it("keeps test counts and handles split credentials and long lines consistently", () => {
    const line = "x".repeat(65538);
    for (const chunks of [[line + "\n"], [line, "\n"]]) {
      const stream = new StreamRedactor();
      const output = ["passed: 24\n", ...chunks, "API_TO", "KEN=fixture\n", "ok"].map(chunk => stream.feed(chunk)).join("") + stream.end();
      expect(output === "passed: 24\n[已打码]\nAPI_TOKEN=[已打码]\nok").toBe(true);
    }
  });

  it("redacts job output before writing to disk and returning the tail", async () => {
    const s = await jobs.start({
      root: ws,
      command: "node",
      // escape codes and a multi-byte character ("中文") written across separate chunks
      args: ["-e", [
        "console.log('API_TOKEN=supersecret_disk_value_123')",
        "process.stdout.write('\\u001b[31m')",
        "process.stdout.write(Buffer.from([0xe4, 0xb8]))",
        "process.stdout.write(Buffer.from([0xad, 0xe6, 0x96, 0x87]))",
        "process.stdout.write('\\u001b[39m\\n')",
      ].join("; ")],
      wait_seconds: 5,
    });
    expect(s.status).toBe("completed");
    if (!("log_tail" in s)) throw new Error("expected log_tail");
    expect(s.log_tail).toBe("API_TOKEN=[已打码]\n中文");
    const diskLog = fs.readFileSync(path.join(s.temp_dir, "job.log"), "utf8");
    expect(diskLog).not.toContain("supersecret_disk_value_123");
    expect(diskLog).toContain("API_TOKEN=[已打码]\n中文");
    expect((await jobs.log({ job_id: s.job_id, query: "中文" })).lines[0].text).toBe("中文");
  });

  it("command policy: gh pr allowlist, exact push shape, git global flag block, rg/grep ignore-bypass block, network binaries blocked", () => {
    const saved = process.env.GH_TOKEN;
    const restore = () => { if (saved === undefined) delete process.env.GH_TOKEN; else process.env.GH_TOKEN = saved; };
    delete process.env.GH_TOKEN;
    expect(() => validateCommand("gh", ["pr", "view"])).toThrow(/GH_TOKEN/);
    expect(() => validateCommand("gh", ["issue", "comment", "12", "--body", "x"])).toThrow(/GH_TOKEN/);
    process.env.GH_TOKEN = "github_pat_testtoken1234567890";
    expect(validateCommand("gh", ["pr", "view"])).toEqual({ keepHome: false, gh: true, git: false });
    expect(validateCommand("gh", ["pr", "create", "--repo", "x/y", "--title", "t"]).gh).toBe(true);
    expect(validateCommand("gh", ["pr", "edit", "86", "--title", "New", "--body", "- test"]).gh).toBe(true);
    for (const a of [["pr", "edit", "86", "--body-file", "file"], ["pr", "edit", "--base", "main"],
      ["pr", "edit", "86", "-bF", "file"], ["api", "repos/x/y"], ["auth", "token"], ["release", "create"], ["workflow", "run"],
      ["repo", "view"], ["extension", "list"], [], ["pr"], ["pr", "checkout"], ["pr", "merge"], ["pr", "ready"],
      ["pr", "create", "--body-file", "/Users/x/.ssh/id_ed25519"], ["pr", "create", "-F", "/tmp/x"],
      ["pr", "comment", "--body-file=/tmp/x"], ["pr", "create", "-F=/tmp/x"], ["pr", "create", "-F/tmp/x"],
      ["pr", "create", "-T", "/tmp/x"], ["pr", "create", "-T=/tmp/x"], ["pr", "create", "--template", "/tmp/x"],
      ["pr", "create", "--template=/tmp/x"], ["pr", "create", "--attach", "/tmp/x"], ["pr", "create", "--attach=/tmp/x"],
      ["pr", "create", "-dF", "/tmp/x"], ["pr", "create", "-fT", "/tmp/x"],
      ["pr", "create", "--recover", "/tmp/x"], ["pr", "create", "--recover=/tmp/x"],
      ["issue"], ["issue", "view"], ["issue", "list"], ["issue", "create"], ["issue", "close"],
      ["issue", "comment"], ["issue", "comment", "12"], ["issue", "comment", "12", "-b"],
      ["issue", "comment", "12", "--edit-last"], ["issue", "comment", "12", "--body-file", "f"],
      ["issue", "comment", "12", "--body-file=f"], ["issue", "comment", "12", "-F", "f"],
      ["issue", "comment", "12", "-bF", "f"], ["issue", "comment", "12", "--template", "t"],
      ["issue", "comment", "12", "--attach", "f"], ["issue", "comment", "12", "--attach=f"],
      ["issue", "comment", "12", "--", "--body", "x"], ["issue", "comment", "12", "--body=x"],
      ["issue", "comment", "12", "-bx"]]) {
      expect(() => validateCommand("gh", a as string[]), JSON.stringify(a)).toThrow(/COMMAND_BLOCKED/);
    }
    expect(validateCommand("gh", ["pr", "create", "-t", "title", "-b", "body"]).gh).toBe(true);
    expect(validateCommand("gh", ["pr", "create", "--title", "Fix bug", "--body", "- Fix crash\n- Test added"]).gh).toBe(true);
    expect(validateCommand("gh", ["pr", "view", "-t", "{{.title}}"]).gh).toBe(true);
    expect(validateCommand("gh", ["pr", "view", "--template", "{{.title}}"]).gh).toBe(true);
    expect(validateCommand("gh", ["pr", "list", "--template", "{{.title}}"]).gh).toBe(true);
    expect(validateCommand("gh", ["issue", "comment", "12", "--body", "text"]).gh).toBe(true);
    expect(validateCommand("gh", ["issue", "comment", "12", "-b", "- note\n- more"]).gh).toBe(true);
    expect(validateCommand("gh", ["issue", "comment", "12", "--create-if-none", "--body", "x"]).gh).toBe(true);
    expect(validateCommand("gh", ["issue", "comment", "12", "--body", "-F looks like a flag"]).gh).toBe(true);
    expect(validateCommand("gh", ["issue", "comment", "12", "--edit-last", "--body", "x"]).gh).toBe(true);
    expect(validateCommand("gh", ["issue", "comment", "https://github.com/x/y/issues/12", "--body", "x"]).gh).toBe(true);

    expect(validateCommand("git", ["push", "origin", "wt/feat"])).toEqual({ keepHome: true, gh: false, git: true });
    for (const b of ["feat/model-picker-redesign", "fix/null-guard", "docs/sync-skill", "chore/deps", "refactor/menu", "perf/list", "test/x", "wt/feat"]) {
      expect(validateCommand("git", ["push", "origin", b]).keepHome).toBe(true);
    }
    expect(validateCommand("git", ["push", "origin", "demo/x"], ["demo"]).keepHome).toBe(true);
    expect(() => validateCommand("git", ["push", "origin", "feat/x"], ["demo"])).toThrow(/COMMAND_BLOCKED/);
    expect(() => new JobManager(["UPPER"])).toThrow(/COMMAND_INVALID/);
    expect(() => new JobManager([])).toThrow(/COMMAND_INVALID/);

    // git global options before subcommand must never bypass the push check
    for (const a of [
      [],
      ["--no-pager", "push", "--force", "origin", "main"],
      ["-C", "_worktrees/feat", "push", "origin", "wt/feat"],
      ["--git-dir=/tmp/x", "status"],
      ["push"], ["push", "origin"], ["push", "origin", "main"], ["push", "origin", "master"],
      ["push", "origin", "develop"], ["push", "origin", "release-1"], ["push", "origin", "feature/x"],
      ["push", "origin", "feat/model-picker-redesign", "--force"],
      ["push", "--force", "origin", "wt/feat"], ["push", "origin", "wt/feat:main"], ["push", "origin", "wt/../x"],
      ["push", "origin", "wt/a..b"],
      ["push", "upstream", "wt/feat"], ["fetch"], ["remote", "-v"], ["pull"], ["config", "user.email"],
    ]) {
      expect(() => validateCommand("git", a as string[]), JSON.stringify(a)).toThrow(/COMMAND_BLOCKED/);
    }

    // rg/grep ignore-bypass flags blocked before `--`, allowed as literal pattern after `--`
    for (const [cmd, a] of [
      ["rg", ["--hidden", "secret"]],
      ["rg", ["--no-ignore", "secret"]],
      ["rg", ["--no-ignore-vcs", "secret"]],
      ["rg", ["-u", "secret"]],
      ["rg", ["-iu", "secret"]],
      ["rg", ["-.", "secret"]],
      ["grep", ["--hidden", "secret"]],
      ["egrep", ["--hidden", "secret"]],
      ["fgrep", ["--no-ignore", "secret"]],
    ]) {
      expect(() => validateCommand(cmd as string, a as string[]), JSON.stringify([cmd, a])).toThrow(/COMMAND_BLOCKED/);
    }
    expect(validateCommand("rg", ["-n", "foo"]).git).toBe(false);
    expect(validateCommand("rg", ["--", "-u"]).git).toBe(false);

    // standalone git-* plumbing helpers and dash-prefixed commands must be blocked
    for (const c of ["git-config", "/usr/libexec/git-core/git-config", "git-remote", "git-push", "GIT-CONFIG"]) {
      expect(() => validateCommand(c, []), c).toThrow(/COMMAND_BLOCKED/);
    }
    expect(() => validateCommand("--", ["sh"])).toThrow(/COMMAND_INVALID/);
    expect(() => validateCommand("-n", ["0", "sh"])).toThrow(/COMMAND_INVALID/);

    for (const b of ["curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "openssl"]) {
      expect(() => validateCommand(b, [])).toThrow(/COMMAND_BLOCKED/);
    }
    for (const [c, a] of [["env", ["curl", "https://x"]], ["find", [".", "-exec", "curl"]],
      ["xargs", ["curl"]], ["nice", ["curl"]], ["nohup", ["curl"]], ["osascript", ["-e", "1"]], ["expect", ["x"]]]) {
      expect(() => validateCommand(c, a as string[])).toThrow(/COMMAND_BLOCKED/);
    }
    expect(() => validateCommand("/usr/bin/CURL", ["--version"])).toThrow(/COMMAND_BLOCKED/);
    expect(() => validateCommand("/usr/bin/GIT", ["push", "origin", "main"])).toThrow(/COMMAND_BLOCKED/);
    expect(validateCommand("/usr/bin/GIT", ["push", "origin", "wt/feat"]).keepHome).toBe(true);
    delete process.env.GH_TOKEN;
    expect(() => validateCommand("/usr/bin/Gh", ["pr", "view"])).toThrow(/GH_TOKEN/);
    process.env.GH_TOKEN = "github_pat_testtoken1234567890";
    expect(validateCommand("/usr/bin/Gh", ["pr", "view"]).gh).toBe(true);
    restore();
  });

  it("job env: HOME redirected to the job home, GH_TOKEN only for gh, clean of bridge secrets", () => {
    process.env.GH_TOKEN = "github_pat_testtoken1234567890";
    process.env.BRIDGE_INTERNAL_SECRET = "topsecret";
    const gh = jobEnv({ keepHome: false, gh: true, git: false }, "/job-homes/mcp-job-x");
    expect(gh.HOME).toBe("/job-homes/mcp-job-x");
    expect(gh.GH_TOKEN).toBe("github_pat_testtoken1234567890");
    expect(gh.BRIDGE_INTERNAL_SECRET).toBeUndefined();
    const push = jobEnv({ keepHome: true, gh: false, git: true }, "/job-homes/mcp-job-x");
    expect(push.HOME).toBe(process.env.HOME);
    expect(push.GH_TOKEN).toBeUndefined();
    const plain = jobEnv({ keepHome: false, gh: false, git: false }, "/job-homes/mcp-job-x");
    expect(plain.HOME).toBe("/job-homes/mcp-job-x");
    expect(plain.GH_TOKEN).toBeUndefined();
    const gitJob = jobEnv({ keepHome: false, gh: false, git: true }, "/job-homes/mcp-job-x");
    expect(gitJob.GIT_TERMINAL_PROMPT).toBe("0");
    expect(gitJob.GH_TOKEN).toBeUndefined();
    // every job starts quiet: no colour, no npm update notice
    for (const env of [gh, push, plain, gitJob]) {
      expect(env).toMatchObject({ NO_COLOR: "1", FORCE_COLOR: "0", NPM_CONFIG_UPDATE_NOTIFIER: "false" });
    }
    delete process.env.BRIDGE_INTERNAL_SECRET;
    delete process.env.GH_TOKEN;
  });

  it("sanctioned push reaches the remote; other branches are refused", async () => {
    const repo = fs.mkdtempSync(path.join(tmp, "push-repo-"));
    const bare = fs.mkdtempSync(path.join(tmp, "push-bare-"));
    const g = (...a: string[]) => { execFileSync("git", a, { cwd: repo, stdio: "ignore" }); };
    execFileSync("git", ["init", "-q", "--bare", bare]);
    g("init", "-q", "-b", "main");
    g("config", "user.email", "t@t"); g("config", "user.name", "t");
    fs.writeFileSync(path.join(repo, "f.txt"), "1\n");
    g("add", "."); g("commit", "-q", "-m", "init");
    g("remote", "add", "origin", bare);
    await gitWrite(repo, { action: "worktree_add", cwd: ".worktrees/ship" });
    fs.writeFileSync(path.join(repo, ".worktrees", "ship", "s.txt"), "s\n");
    await gitWrite(repo, { action: "add", cwd: ".worktrees/ship", paths: ["s.txt"] });
    await gitWrite(repo, { action: "commit", cwd: ".worktrees/ship", message: "ship it" });
    const s = await jobs.start({ root: repo, command: "git", args: ["push", "origin", "wt/ship"], wait_seconds: 10 });
    expect(s.status).toBe("completed");
    const branches = execFileSync("git", ["-C", bare, "branch", "--list", "wt/ship"], { encoding: "utf8" });
    expect(branches).toContain("wt/ship");
    await expect(jobs.start({ root: repo, command: "git", args: ["push", "origin", "main"] })).rejects.toThrow(/COMMAND_BLOCKED/);
  });

  it("prunes expired finished jobs, orphan temp dirs, and expired/excess backups without touching active/unrelated/symlinked entries", async () => {
    const tempRoot = fs.mkdtempSync(path.join(tmp, "job-prune-"));
    const homeRoot = path.join(tmp, "job-prune-homes");
    const jm = new JobManager(undefined, tempRoot, homeRoot);
    try {
      const finished = await jm.start({ root: ws, command: "node", args: ["-e", "console.log('ok')"], wait_seconds: 5 });
      const running = await jm.start({ root: ws, command: "node", args: ["-e", "setInterval(()=>{},1000)"] });

      // orphan old dir (valid uuid shape), orphan fresh dir, unrelated dir, and symlink
      const oldOrphan = path.join(tempRoot, "mcp-job-11111111-1111-4111-8111-111111111111");
      const freshOrphan = path.join(tempRoot, "mcp-job-22222222-2222-4222-8222-222222222222");
      const unrelated = path.join(tempRoot, "mcp-job-custom-keep");
      const symlinkTarget = fs.mkdtempSync(path.join(tmp, "sym-target-"));
      const symlinkOrphan = path.join(tempRoot, "mcp-job-33333333-3333-4333-8333-333333333333");
      fs.mkdirSync(oldOrphan);
      fs.mkdirSync(freshOrphan);
      fs.mkdirSync(unrelated);
      fs.symlinkSync(symlinkTarget, symlinkOrphan);
      const oldDate = new Date(Date.now() - 10_000);
      fs.utimesSync(oldOrphan, oldDate, oldDate);
      const oldHome = path.join(homeRoot, path.basename(oldOrphan));
      fs.mkdirSync(oldHome);
      fs.utimesSync(oldHome, oldDate, oldDate);

      // prune with ttl=5000ms at "now + 6000ms" so finished job and oldOrphan expire,
      // while running job & freshOrphan (mtime inside ttl window) stay intact
      const futureNow = Date.now() + 6000;
      const freshDate = new Date(futureNow - 1000);
      fs.utimesSync(freshOrphan, freshDate, freshDate);
      const res = jm.prune(5000, futureNow);
      expect(res.prunedJobs).toBe(1);
      expect(res.prunedTempDirs).toBe(1);
      expect(res.prunedHomeDirs).toBe(1);
      expect(fs.existsSync(finished.temp_dir)).toBe(false);
      expect(fs.existsSync(path.join(homeRoot, path.basename(finished.temp_dir)))).toBe(false);
      expect(fs.existsSync(oldHome)).toBe(false);
      expect(fs.existsSync(path.join(homeRoot, path.basename(running.temp_dir)))).toBe(true);
      expect(fs.existsSync(oldOrphan)).toBe(false);
      expect(fs.existsSync(running.temp_dir)).toBe(true);
      expect(fs.existsSync(freshOrphan)).toBe(true);
      expect(fs.existsSync(unrelated)).toBe(true);
      expect(fs.existsSync(symlinkTarget)).toBe(true);
      expect(jm.list().jobs.map((j) => j.job_id)).toEqual([running.job_id]);
    } finally {
      await jm.stopAll();
    }

    // job-homes shorter TTL (1h default vs 24h temp TTL) and total size cap (evicts oldest inactive first)
    const capTempRoot = fs.mkdtempSync(path.join(tmp, "job-cap-temp-"));
    const capHomeRoot = path.join(tmp, "job-cap-homes");
    const capJm = new JobManager(undefined, capTempRoot, capHomeRoot);
    try {
      const active = await capJm.start({ root: ws, command: "node", args: ["-e", "setInterval(()=>{},1000)"] });
      const activeHome = path.join(capHomeRoot, path.basename(active.temp_dir));
      fs.writeFileSync(path.join(activeHome, "active.bin"), Buffer.alloc(1000));

      const baseNow = Date.now();
      const mkDir = (rootDir: string, name: string, ageMs: number, bytes = 0) => {
        const dir = path.join(rootDir, name);
        fs.mkdirSync(dir, { recursive: true });
        if (bytes > 0) {
          fs.mkdirSync(path.join(dir, ".npm"), { recursive: true });
          fs.writeFileSync(path.join(dir, ".npm", "cache.bin"), Buffer.alloc(bytes));
        }
        const t = new Date(baseNow - ageMs);
        fs.utimesSync(dir, t, t);
        return dir;
      };

      const twoHoursMs = 2 * 60 * 60 * 1000;
      const tempTwoHoursOld = mkDir(capTempRoot, "mcp-job-44444444-4444-4444-8444-444444444444", twoHoursMs, 100);
      const homeExpired = mkDir(capHomeRoot, "mcp-job-55555555-5555-4555-8555-555555555555", twoHoursMs, 100);
      const homeOldest = mkDir(capHomeRoot, "mcp-job-66666666-6666-4666-8666-666666666666", 30_000, 500);
      const homeMiddle = mkDir(capHomeRoot, "mcp-job-77777777-7777-4777-8777-777777777777", 20_000, 500);
      const homeNewest = mkDir(capHomeRoot, "mcp-job-88888888-8888-4888-8888-888888888888", 10_000, 500);
      const homeUnrelated = mkDir(capHomeRoot, "mcp-job-custom-keep", twoHoursMs, 2000);
      const symTarget = fs.mkdtempSync(path.join(tmp, "home-sym-target-"));
      fs.writeFileSync(path.join(symTarget, "big.bin"), Buffer.alloc(3000));
      const homeSymlink = path.join(capHomeRoot, "mcp-job-99999999-9999-4999-8999-999999999999");
      fs.symlinkSync(symTarget, homeSymlink);
      // Symlink loop & external file symlink inside an inactive home must not loop or inflate dirSizeBytes
      fs.symlinkSync(homeNewest, path.join(homeNewest, "self-loop"));
      fs.symlinkSync(path.join(symTarget, "big.bin"), path.join(homeNewest, "ext-big.bin"));
      const newestTime = new Date(baseNow - 10_000);
      fs.utimesSync(homeNewest, newestTime, newestTime);

      // Default 24h temp TTL keeps 2h-old temp dir; default 1h home TTL removes 2h-old homeExpired;
      // 1500B cap keeps active (1000B) + homeNewest (500B) and evicts homeOldest & homeMiddle
      const capRes = capJm.prune(undefined, baseNow, { homeMaxBytes: 1500 });
      expect(capRes.prunedTempDirs).toBe(0);
      expect(capRes.prunedHomeDirs).toBe(3); // homeExpired + homeOldest + homeMiddle
      expect(fs.existsSync(tempTwoHoursOld)).toBe(true);
      expect(fs.existsSync(homeExpired)).toBe(false);
      expect(fs.existsSync(homeOldest)).toBe(false);
      expect(fs.existsSync(homeMiddle)).toBe(false);
      expect(fs.existsSync(homeNewest)).toBe(true);
      expect(fs.existsSync(activeHome)).toBe(true);
      expect(fs.existsSync(homeUnrelated)).toBe(true);
      expect(fs.existsSync(symTarget)).toBe(true);
      expect(fs.existsSync(path.join(symTarget, "big.bin"))).toBe(true);
    } finally {
      await capJm.stopAll();
    }

    // backup pruning: expired by TTL, capped by maxFiles, never deletes non-backup files or symlinks
    const bdir = fs.mkdtempSync(path.join(tmp, "bprune-"));
    const nowMs = Date.now();
    const mk = (name: string, ageMs: number) => {
      const f = path.join(bdir, name);
      fs.writeFileSync(f, "x");
      const d = new Date(nowMs - ageMs);
      fs.utimesSync(f, d, d);
      return f;
    };
    const expired = mk("2026-12-01T00-00-00-000Z_aaaaaaaa_a.txt", 10_000);
    const keepOldest = mk("2026-12-20T00-00-00-000Z_bbbbbbbb_b.txt", 3_000);
    const keepMid = mk("2026-12-20T01-00-00-000Z_cccccccc_c.txt", 2_000);
    const keepNewest = mk("2026-12-20T02-00-00-000Z_dddddddd_d.txt", 1_000);
    const userNote = mk("README.txt", 10_000);
    const symFile = path.join(bdir, "2026-12-01T00-00-00-000Z_eeeeeeee_link.txt");
    fs.symlinkSync(outside, symFile);

    const br = pruneBackups(bdir, { ttlMs: 5_000, maxFiles: 2, now: nowMs });
    expect(br.pruned).toBe(2); // expired + keepOldest (trimmed to maxFiles=2)
    expect(fs.existsSync(expired)).toBe(false);
    expect(fs.existsSync(keepOldest)).toBe(false);
    expect(fs.existsSync(keepMid)).toBe(true);
    expect(fs.existsSync(keepNewest)).toBe(true);
    expect(fs.existsSync(userNote)).toBe(true);
    expect(fs.readFileSync(outside, "utf8")).toBe("outside");
  });
});

describe("6. split git_read, git_write & git_push sandbox", () => {
  const repo = fs.mkdtempSync(path.join(tmp, "repo-"));
  beforeAll(() => {
    const g = (...a: string[]) => execFileSync("git", a, { cwd: repo, stdio: "ignore" });
    g("init", "-q", "-b", "main");
    g("config", "user.email", "t@t"); g("config", "user.name", "t");
    fs.writeFileSync(path.join(repo, "f.txt"), "1\n");
    g("add", "."); g("commit", "-q", "-m", "init");
  });

  it("supports git_read and git_write on any in-project directory/worktree (.worktrees, nested, or main repo)", async () => {
    expect((await gitRead(repo, { action: "status" })).stdout).toContain("main");
    await gitWrite(repo, { action: "worktree_add", cwd: ".worktrees/bot-memory", branch: "feat/bot-memory" });
    const wt = path.join(repo, ".worktrees", "bot-memory");
    fs.writeFileSync(path.join(wt, "f.txt"), "2\n");
    fs.writeFileSync(path.join(wt, "new.txt"), "n\n");

    // git_read with cwd inspects .worktrees/bot-memory directly, NOT main repo
    expect((await gitRead(repo, { action: "diff" })).stdout).toBe("");
    const wtDiff = await gitRead(repo, { action: "diff", cwd: ".worktrees/bot-memory" });
    expect(wtDiff.stdout).toContain("+2");
    const wtStatus = await gitRead(repo, { action: "status", cwd: ".worktrees/bot-memory" });
    expect(wtStatus.stdout).toContain("feat/bot-memory");
    expect(wtStatus.stdout).toContain("new.txt");

    // "." in add paths stages everything under cwd: the modified f.txt and the untracked new.txt
    await gitWrite(repo, { action: "add", cwd: ".worktrees/bot-memory", paths: ["."] });
    expect((await gitRead(repo, { action: "diff", cwd: ".worktrees/bot-memory" })).stdout).toBe("");
    expect((await gitRead(repo, { action: "diff", cwd: ".worktrees/bot-memory", paths: ["."] })).stdout).toBe("");
    expect((await gitRead(repo, { action: "diff", cwd: ".worktrees/bot-memory", staged: true, stat_only: true })).stdout).toContain("new.txt");
    expect((await gitRead(repo, { action: "show", cwd: ".worktrees/bot-memory", ref: "", stat_only: true })).stdout).toContain("init");

    await gitWrite(repo, { action: "add", cwd: ".worktrees/bot-memory", paths: ["f.txt", "new.txt"] });
    const staged = await gitRead(repo, { action: "diff", cwd: ".worktrees/bot-memory", staged: true, stat_only: true });
    expect(staged.stdout).toContain("new.txt");

    await gitWrite(repo, { action: "commit", cwd: ".worktrees/bot-memory", message: "add new" });
    const wtLog = await gitRead(repo, { action: "log", cwd: ".worktrees/bot-memory", limit: 5 });
    expect(wtLog.stdout).toContain("add new");
    const wtShow = await gitRead(repo, { action: "show", cwd: ".worktrees/bot-memory", stat_only: true });
    expect(wtShow.stdout).toContain("new.txt");

    expect((await gitRead(repo, { action: "worktree_list" })).stdout).toContain(".worktrees/bot-memory");
    await gitWrite(repo, { action: "worktree_remove", cwd: ".worktrees/bot-memory" });
    await expect(gitRead(repo, { action: "status", cwd: ".worktrees/bot-memory" })).rejects.toThrow(/PATH_NOT_FOUND/);

    // git_write add/commit also works directly in project root (main repo) when cwd is explicitly "."
    fs.writeFileSync(path.join(repo, "main-edit.txt"), "ok\n");
    await gitWrite(repo, { action: "add", cwd: ".", paths: ["main-edit.txt"] });
    await gitWrite(repo, { action: "commit", cwd: ".", message: "main commit" });
    expect((await gitRead(repo, { action: "log", limit: 1 })).stdout).toContain("main commit");
  });

  it("refuses parameters an action would ignore; show and status accept paths, log accepts stat_only", async () => {
    // show with paths is limited to those files: "main commit" only added main-edit.txt
    const shown = await gitRead(repo, { action: "show", paths: ["main-edit.txt"] });
    expect(shown.stdout).toContain("main commit");
    expect(shown.stdout).toContain("+ok");
    expect(shown.stdout).not.toContain("f.txt");
    // a commit that did not touch the path is filtered out entirely, exactly as git log does
    expect((await gitRead(repo, { action: "show", paths: ["f.txt"] })).stdout).toBe("");
    const init = execFileSync("git", ["rev-parse", "HEAD~1"], { cwd: repo, encoding: "utf8" }).trim();
    const first = await gitRead(repo, { action: "show", ref: init, paths: ["f.txt"] });
    expect(first.stdout).toContain("+1");
    expect(first.stdout).not.toContain("main-edit.txt");
    expect((await gitRead(repo, { action: "status", paths: ["f.txt"] })).stdout).toContain("## main");
    expect((await gitRead(repo, { action: "log", stat_only: true, limit: 1 })).stdout).toContain("main-edit.txt");
    for (const bad of [
      { action: "log", staged: true },
      { action: "log", branch: "main" },
      { action: "status", limit: 5 },
      { action: "status", check: true },
      { action: "remote_head", branch: "main", paths: ["f.txt"] },
      { action: "worktree_list", ref: "HEAD" },
      { action: "show", staged: true },
    ] as const) {
      await expect(gitRead(repo, bad), JSON.stringify(bad)).rejects.toThrow(/GIT_BLOCKED.*does not use/);
    }
    for (const bad of [
      { action: "commit", cwd: ".", message: "only these?", paths: ["f.txt"] },
      { action: "worktree_add", cwd: ".worktrees/never", message: "x" },
      { action: "worktree_remove", cwd: ".worktrees/never", paths: ["a"] },
      { action: "add", cwd: ".", paths: ["f.txt"], message: "x" },
      { action: "fetch", cwd: ".", branch: "main", message: "x" },
      { action: "add", cwd: ".", paths: ["f.txt"], rebase_op: "start" },
    ] as const) {
      await expect(gitWrite(repo, bad), JSON.stringify(bad)).rejects.toThrow(/GIT_BLOCKED.*does not use/);
    }
    expect(fs.existsSync(path.join(repo, ".worktrees", "never"))).toBe(false);
    expect((await gitRead(repo, { action: "log", limit: 1 })).stdout).toContain("main commit");
  });

  it("supports git_read diff check=true for whitespace/conflict checks with verbatim offending lines", async () => {
    const clean = await gitRead(repo, { action: "diff", check: true });
    expect(clean).toEqual({ ok: true, stdout: "", stderr: "" });

    // Trailing whitespace triggers exit code 2 -> ok: false (not GIT_FAILED); the offending line is returned as-is
    fs.writeFileSync(path.join(repo, "f.txt"), "API_KEY=supersecret123   \n");
    try {
      const dirty = await gitRead(repo, { action: "diff", check: true });
      expect(dirty.ok).toBe(false);
      expect(dirty.stdout).toContain("f.txt:1: trailing whitespace");
      expect(dirty.stdout).toContain("+API_KEY=supersecret123");

      // staged check stays clean while unstaged
      expect((await gitRead(repo, { action: "diff", check: true, staged: true })).ok).toBe(true);
    } finally {
      fs.writeFileSync(path.join(repo, "f.txt"), "1\n");
    }

    await expect(gitRead(repo, { action: "diff", check: true, stat_only: true })).rejects.toThrow(/GIT_BLOCKED/);
    await expect(gitRead(repo, { action: "status", check: true })).rejects.toThrow(/GIT_BLOCKED/);
    await expect(gitRead(repo, { action: "diff", check: true, ref: "nonexistentref999" })).rejects.toThrow(/GIT_FAILED/);
  });

  it("git_read log honours paths and git_write add stages a whole subdirectory in one entry", async () => {
    const dirRepo = fs.mkdtempSync(path.join(tmp, "git-dir-repo-"));
    const g = (...a: string[]) => execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...a], { cwd: dirRepo, stdio: "ignore" });
    g("init", "-q", "-b", "main");
    fs.writeFileSync(path.join(dirRepo, "a.txt"), "a\n");
    fs.writeFileSync(path.join(dirRepo, "b.txt"), "b\n");
    g("add", "."); g("commit", "-q", "-m", "both");
    fs.writeFileSync(path.join(dirRepo, "b.txt"), "b2\n");
    g("add", "b.txt"); g("commit", "-q", "-m", "b only");

    // paths limit the log to commits touching them; secret paths keep the path guard
    expect((await gitRead(dirRepo, { action: "log", limit: 10 })).stdout).toContain("b only");
    const aOnly = await gitRead(dirRepo, { action: "log", paths: ["a.txt"], limit: 10 });
    expect(aOnly.stdout).toContain("both");
    expect(aOnly.stdout).not.toContain("b only");
    expect((await gitRead(dirRepo, { action: "log", paths: ["b.txt"], limit: 10 })).stdout).toContain("b only");
    await expect(gitRead(dirRepo, { action: "log", paths: [".env"] })).rejects.toThrow(/PATH_FORBIDDEN/);

    // one "." or subdirectory entry stages new and modified files beneath it, nested included
    fs.mkdirSync(path.join(dirRepo, "src", "deep"), { recursive: true });
    fs.writeFileSync(path.join(dirRepo, "src", "new.ts"), "n\n");
    fs.writeFileSync(path.join(dirRepo, "src", "deep", "another.ts"), "m\n");
    fs.writeFileSync(path.join(dirRepo, "a.txt"), "changed\n");
    // an un-ignored .env anywhere under the pathspec refuses the whole add, "." included, before anything is staged
    fs.writeFileSync(path.join(dirRepo, "src", ".env.local"), "SECRET=1\n");
    await expect(gitWrite(dirRepo, { action: "add", cwd: ".", paths: ["src"] })).rejects.toThrow(/PATH_FORBIDDEN/);
    await expect(gitWrite(dirRepo, { action: "add", cwd: ".", paths: ["."] })).rejects.toThrow(/PATH_FORBIDDEN/);
    expect(execFileSync("git", ["diff", "--cached", "--name-only"], { cwd: dirRepo, encoding: "utf8" }).trim()).toBe("");
    fs.rmSync(path.join(dirRepo, "src", ".env.local"));
    // a tracked key file with a modification is caught too. `id_rsa*` is start-anchored, so if `ls-files`
    // ever emitted stage lines again ("100644 <hash> 0\tid_rsa_deploy") this is the shape that would slip through
    fs.writeFileSync(path.join(dirRepo, "id_rsa_deploy"), "old\n");
    g("add", "id_rsa_deploy"); g("commit", "-q", "-m", "add key");
    fs.writeFileSync(path.join(dirRepo, "id_rsa_deploy"), "new\n");
    await expect(gitWrite(dirRepo, { action: "add", cwd: ".", paths: ["."] })).rejects.toThrow(/PATH_FORBIDDEN/);
    expect(execFileSync("git", ["diff", "--cached", "--name-only"], { cwd: dirRepo, encoding: "utf8" }).trim()).toBe("");
    // staging the deletion of a tracked key file is refused the same way
    fs.rmSync(path.join(dirRepo, "id_rsa_deploy"));
    await expect(gitWrite(dirRepo, { action: "add", cwd: ".", paths: ["."] })).rejects.toThrow(/PATH_FORBIDDEN/);
    g("checkout", "--", "id_rsa_deploy");
    // an unmerged secret entry in the index (stages 1/2/3, matching disk stat so ls-files -m/-d/-o is empty) is caught via ls-files -u
    const blob = execFileSync("git", ["rev-parse", "HEAD:id_rsa_deploy"], { cwd: dirRepo, encoding: "utf8" }).trim();
    execFileSync("git", ["update-index", "--index-info"], {
      cwd: dirRepo,
      input: `0 0000000000000000000000000000000000000000\tid_rsa_deploy\n100644 ${blob} 1\tid_rsa_deploy\n100644 ${blob} 2\tid_rsa_deploy\n`,
    });
    await expect(gitWrite(dirRepo, { action: "add", cwd: ".", paths: ["."] })).rejects.toThrow(/PATH_FORBIDDEN/);
    await expect(gitWrite(dirRepo, { action: "add", cwd: ".", update_tracked: true })).rejects.toThrow(/PATH_FORBIDDEN/);
    g("reset", "-q", "HEAD", "--", "id_rsa_deploy");
    // glob-shaped explicit paths in git_read stay literal instead of matching tracked secret files
    expect((await gitRead(dirRepo, { action: "show", paths: ["id_rs[a]_deploy"] })).stdout).toBe("");
    await gitWrite(dirRepo, { action: "add", cwd: ".", paths: ["."] });
    const staged = execFileSync("git", ["diff", "--cached", "--name-only"], { cwd: dirRepo, encoding: "utf8" }).trim().split("\n").sort();
    expect(staged).toEqual(["a.txt", "src/deep/another.ts", "src/new.ts"]);
  });

  it("throws GIT_FAILED on git command error and hard-blocks unsafe actions, escapes, and non-worktree remove", async () => {
    await expect(gitRead(repo, { action: "show", ref: "nonexistentref999" })).rejects.toThrow(/GIT_FAILED/);
    for (const action of ["push", "remote", "fetch", "pull", "config", "-c"]) {
      await expect(gitRead(repo, { action: action as never })).rejects.toThrow(/GIT_BLOCKED/);
      await expect(gitWrite(repo, { action: action as never, cwd: "." })).rejects.toThrow(/GIT_BLOCKED/);
    }
    await expect(gitWrite(repo, { action: "commit", cwd: "", message: "nope" })).rejects.toThrow(/PATH_INVALID/);
    await expect(gitWrite(repo, { action: "worktree_add", cwd: ".worktrees/a..b" })).rejects.toThrow(/GIT_BLOCKED/);
    await expect(gitRead(repo, { action: "diff", ref: "--no-index" })).rejects.toThrow(/GIT_BLOCKED/);
    await expect(gitWrite(repo, { action: "worktree_add", cwd: "../escape" })).rejects.toThrow(/PATH_OUTSIDE_WORKSPACE/);
    await expect(gitWrite(repo, { action: "add", cwd: "../escape", paths: ["a"] })).rejects.toThrow(/PATH_OUTSIDE_WORKSPACE/);
    await expect(gitWrite(repo, { action: "add", cwd: ".", paths: ["--contents"] })).rejects.toThrow(/GIT_BLOCKED/);
    await expect(gitRead(repo, { action: "diff", paths: [":(top).env"] })).rejects.toThrow(/GIT_BLOCKED/);
    // worktree_remove refuses workspace root and plain non-worktree directories
    await expect(gitWrite(repo, { action: "worktree_remove", cwd: "." })).rejects.toThrow(/GIT_BLOCKED/);
    fs.mkdirSync(path.join(repo, "plain-dir"), { recursive: true });
    await expect(gitWrite(repo, { action: "worktree_remove", cwd: "plain-dir" })).rejects.toThrow(/WORKTREE_NOT_FOUND/);
    fs.rmSync(path.join(repo, "plain-dir"), { recursive: true, force: true });
    fs.symlinkSync(tmp, path.join(repo, "linked-wt"));
    await expect(gitWrite(repo, { action: "worktree_add", cwd: "linked-wt" })).rejects.toThrow(/PATH_OUTSIDE_WORKSPACE/);
  });

  it("git_push pushes whitelisted branches (with optional -u), respects custom prefixes, and blocks unsafe branches/cwds", async () => {
    const pushRepo = fs.mkdtempSync(path.join(tmp, "git-push-repo-"));
    const bare = fs.mkdtempSync(path.join(tmp, "git-push-bare-"));
    const g = (...a: string[]) => execFileSync("git", a, { cwd: pushRepo, stdio: "ignore" });
    execFileSync("git", ["init", "-q", "--bare", bare]);
    g("init", "-q", "-b", "main");
    g("config", "user.email", "t@t"); g("config", "user.name", "t");
    fs.writeFileSync(path.join(pushRepo, "f.txt"), "1\n");
    g("add", "."); g("commit", "-q", "-m", "init");
    g("remote", "add", "origin", bare);

    await gitWrite(pushRepo, { action: "worktree_add", cwd: ".worktrees/mem", branch: "feat/bot-memory" });
    fs.writeFileSync(path.join(pushRepo, ".worktrees", "mem", "m.txt"), "m\n");
    await gitWrite(pushRepo, { action: "add", cwd: ".worktrees/mem", paths: ["m.txt"] });
    await gitWrite(pushRepo, { action: "commit", cwd: ".worktrees/mem", message: "mem" });

    // push with set_upstream from worktree cwd
    await gitPush(pushRepo, { cwd: ".worktrees/mem", branch: "feat/bot-memory", set_upstream: true });
    expect(execFileSync("git", ["-C", bare, "branch", "--list", "feat/bot-memory"], { encoding: "utf8" })).toContain("feat/bot-memory");
    const upstream = execFileSync("git", ["-C", path.join(pushRepo, ".worktrees", "mem"), "rev-parse", "--abbrev-ref", "@{u}"], { encoding: "utf8" }).trim();
    expect(upstream).toBe("origin/feat/bot-memory");

    // custom pushPrefixes override
    await gitWrite(pushRepo, { action: "worktree_add", cwd: ".worktrees/demo", branch: "demo/ok" });
    await expect(gitPush(pushRepo, { branch: "demo/ok" })).rejects.toThrow(/GIT_BLOCKED/);
    await gitPush(pushRepo, { branch: "demo/ok" }, ["demo"]);
    expect(execFileSync("git", ["-C", bare, "branch", "--list", "demo/ok"], { encoding: "utf8" })).toContain("demo/ok");

    // same-name tag must NOT be pushed when no local branch exists
    g("tag", "feat/tag-only");
    await expect(gitPush(pushRepo, { branch: "feat/tag-only" })).rejects.toThrow(/GIT_FAILED/);
    expect(execFileSync("git", ["-C", bare, "tag", "--list", "feat/tag-only"], { encoding: "utf8" }).trim()).toBe("");

    // blocked branch shapes (main/master/flags/refspec/traversal)
    for (const bad of ["", "main", "master", "develop", "release-1", "feature/x", "feat/a:main", "wt/../x", "wt/a..b", "--force", "-u"]) {
      await expect(gitPush(pushRepo, { branch: bad }), bad).rejects.toThrow(/GIT_BLOCKED/);
    }
    // blocked cwds (including symlink escape & ancestor-repo traversal) & nonexistent branch
    await expect(gitPush(pushRepo, { cwd: ".git", branch: "feat/bot-memory" })).rejects.toThrow(/PATH_FORBIDDEN/);
    await expect(gitPush(pushRepo, { cwd: "../escape", branch: "feat/bot-memory" })).rejects.toThrow(/PATH_OUTSIDE_WORKSPACE/);
    fs.symlinkSync(tmp, path.join(pushRepo, "sym-escape"));
    await expect(gitPush(pushRepo, { cwd: "sym-escape", branch: "feat/bot-memory" })).rejects.toThrow(/PATH_OUTSIDE_WORKSPACE/);
    await expect(gitPush(pushRepo, { cwd: "no-such-dir", branch: "feat/bot-memory" })).rejects.toThrow(/PATH_NOT_FOUND/);
    await expect(gitPush(pushRepo, { branch: "feat/does-not-exist" })).rejects.toThrow(/GIT_FAILED/);
    await expect(gitPush(pushRepo, { branch: "feat/bot-memory" }, ["UPPER"])).rejects.toThrow(/COMMAND_INVALID/);

    // GIT_CEILING_DIRECTORIES prevents a non-git project dir from pushing an ancestor git repo
    const subDir = path.join(pushRepo, "plain-sub");
    fs.mkdirSync(subDir, { recursive: true });
    await expect(gitPush(subDir, { branch: "feat/bot-memory" })).rejects.toThrow(/GIT_FAILED/);

    // timeout kills process group and throws GIT_TIMEOUT
    g("config", "remote.origin.receivepack", "sh -c 'sleep 10'");
    await expect(gitPush(pushRepo, { cwd: ".worktrees/mem", branch: "feat/bot-memory", timeout_seconds: 1 })).rejects.toThrow(/GIT_TIMEOUT/);
  });

  it("git_write branch_delete (-d only) and rebase (start/continue/abort) enforce branch/ref whitelists", async () => {
    const rbRepo = fs.mkdtempSync(path.join(tmp, "git-rebase-repo-"));
    const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=test", "-c", "user.email=test@example.invalid", ...a], { cwd: rbRepo, encoding: "utf8" }).trim();
    g("init", "-q", "-b", "main");
    fs.writeFileSync(path.join(rbRepo, "shared.txt"), "line1\n");
    g("add", "shared.txt");
    g("commit", "-q", "-m", "base");

    // branch_delete: merged whitelisted branch succeeds, unmerged fails (-d never -D), protected/bad shapes blocked
    g("branch", "feat/merged-ok");
    await gitWrite(rbRepo, { action: "branch_delete", cwd: ".", branch: "feat/merged-ok" });
    expect(g("branch", "--list", "feat/merged-ok")).toBe("");

    await gitWrite(rbRepo, { action: "worktree_add", cwd: ".worktrees/conflict", branch: "fix/conflict" });
    const wt = path.join(rbRepo, ".worktrees", "conflict");
    fs.writeFileSync(path.join(wt, "shared.txt"), "from-branch\n");
    await gitWrite(rbRepo, { action: "add", cwd: ".worktrees/conflict", paths: ["shared.txt"] });
    await gitWrite(rbRepo, { action: "commit", cwd: ".worktrees/conflict", message: "branch edit" });

    // Advance main on the same file to trigger a real rebase conflict
    fs.writeFileSync(path.join(rbRepo, "shared.txt"), "from-main\n");
    g("add", "shared.txt");
    g("commit", "-q", "-m", "main edit");

    // Unmerged branch cannot be deleted (even after removing worktree) — test on another unmerged branch
    g("checkout", "-qb", "feat/unmerged");
    fs.writeFileSync(path.join(rbRepo, "u.txt"), "u\n");
    g("add", "u.txt");
    g("commit", "-q", "-m", "unmerged commit");
    g("checkout", "-q", "main");
    await expect(gitWrite(rbRepo, { action: "branch_delete", cwd: ".", branch: "feat/unmerged" })).rejects.toThrow(/GIT_FAILED/);
    expect(g("branch", "--list", "feat/unmerged")).toContain("feat/unmerged");

    for (const bad of ["main", "master", "feature/x", "-D", "feat/a..b"]) {
      await expect(gitWrite(rbRepo, { action: "branch_delete", cwd: ".", branch: bad }), bad).rejects.toThrow(/GIT_BLOCKED/);
    }
    await expect(gitWrite(rbRepo, { action: "branch_delete", cwd: ".", branch: "feat/unmerged", ref: "main" })).rejects.toThrow(/GIT_BLOCKED/);

    // rebase guards: main branch, detached HEAD, bad target refs, mismatched params
    await expect(gitWrite(rbRepo, { action: "rebase", cwd: ".", ref: "feat/unmerged" })).rejects.toThrow(/GIT_BLOCKED/);
    for (const badRef of ["--exec=id", "HEAD~1", "feature/x", "main..HEAD", "origin/"]) {
      await expect(gitWrite(rbRepo, { action: "rebase", cwd: ".worktrees/conflict", ref: badRef }), badRef).rejects.toThrow(/GIT_BLOCKED/);
    }
    await expect(gitWrite(rbRepo, { action: "rebase", cwd: ".worktrees/conflict" })).rejects.toThrow(/GIT_BLOCKED/);
    await expect(gitWrite(rbRepo, { action: "rebase", cwd: ".worktrees/conflict", rebase_op: "continue", ref: "main" })).rejects.toThrow(/GIT_BLOCKED/);
    await expect(gitWrite(rbRepo, { action: "add", cwd: ".", paths: ["shared.txt"], rebase_op: "start" })).rejects.toThrow(/GIT_BLOCKED/);

    // Conflicting rebase: start fails with GIT_FAILED, abort restores clean state
    await expect(gitWrite(rbRepo, { action: "rebase", cwd: ".worktrees/conflict", ref: "main" })).rejects.toThrow(/GIT_FAILED/);
    await gitWrite(rbRepo, { action: "rebase", cwd: ".worktrees/conflict", rebase_op: "abort" });
    expect(fs.readFileSync(path.join(wt, "shared.txt"), "utf8")).toBe("from-branch\n");

    // Restart conflict, resolve, stage, and continue (without repo user.email -> exercises identity fallback)
    await expect(gitWrite(rbRepo, { action: "rebase", cwd: ".worktrees/conflict", ref: "main" })).rejects.toThrow(/GIT_FAILED/);
    fs.writeFileSync(path.join(wt, "shared.txt"), "resolved\n");
    await gitWrite(rbRepo, { action: "add", cwd: ".worktrees/conflict", paths: ["shared.txt"] });
    await gitWrite(rbRepo, { action: "rebase", cwd: ".worktrees/conflict", rebase_op: "continue" });
    expect(fs.readFileSync(path.join(wt, "shared.txt"), "utf8")).toBe("resolved\n");
    expect(execFileSync("git", ["rev-parse", "HEAD^"], { cwd: wt, encoding: "utf8" }).trim()).toBe(g("rev-parse", "main"));
  });
});

describe("7. end-to-end /mcp over HTTP (smoke & tool annotations)", () => {
  it("401 without token; full OAuth + initialize + tools/list + annotations + read_files", async () => {
    const bridge = createBridge({ workspaceRoot: ws, publicBaseUrl: BASE, pathSecret: S, dataDir: path.join(tmp, "e2e"), backupDir: ctx.backupDir, jobTempRoot: path.join(tmp, "e2e-jobs"), jobHomeRoot: path.join(tmp, "e2e-homes"), port: 0 });
    await bridge.listen();
    const addr = bridge.server.address() as { port: number };
    const o = `http://127.0.0.1:${addr.port}`;
    try {
      const unauth = await fetch(o + P + "/mcp", { method: "POST", body: "{}" });
      expect(unauth.status).toBe(401);
      // malformed HTTP gets Node's default-style reply and leaves a trace in the bridge log
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        const raw = await new Promise<string>((resolve) => {
          const sock = net.connect(addr.port, "127.0.0.1", () => sock.write("GARBAGE\r\n\r\n"));
          sock.on("data", (d) => resolve(d.toString()));
          sock.on("error", () => resolve(""));
        });
        expect(raw).toContain("HTTP/1.1 400 Bad Request");
        expect(errorSpy.mock.calls.some((c) => String(c[0]).includes("clientError"))).toBe(true);
      } finally {
        errorSpy.mockRestore();
      }
      for (const bare of ["/mcp", "/oauth/register", "/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server", "/icon.png"]) {
        expect((await fetch(o + bare, { method: bare === "/oauth/register" ? "POST" : "GET" })).status, bare).toBe(404);
      }
      // favicon and prefixed icon assets
      for (const [p, ct] of [
        ["/favicon.ico", "image/x-icon"],
        [`${P}/icon.png`, "image/png"],
        [`${P}/icon-64.png`, "image/png"],
      ] as const) {
        const r = await fetch(o + p);
        expect(r.status, p).toBe(200);
        expect(r.headers.get("content-type"), p).toBe(ct);
        expect((await r.arrayBuffer()).byteLength, p).toBeGreaterThan(0);
      }
      expect((await fetch(o + "/favicon.ico", { method: "POST" })).status).toBe(404);
      const asm = await (await fetch(`${o}/.well-known/oauth-authorization-server${P}`)).json();
      expect(asm.token_endpoint).toBe(`${BASE}${P}/oauth/token`);
      const prm = await (await fetch(`${o}/.well-known/oauth-protected-resource${P}/mcp`)).json();
      expect(prm.resource).toBe(`${BASE}${P}/mcp`);
      expect(unauth.headers.get("www-authenticate")).toContain(`${BASE}/.well-known/oauth-protected-resource${P}/mcp`);

      const reg = await (await fetch(o + P + "/oauth/register", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", client_name: "Gemini" }),
      })).json();
      const verifier = "z".repeat(50);
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const g = await fetch(`${o}${P}/oauth/authorize?${new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: "S256" })}`);
      const cookie = g.headers.get("set-cookie")!.split(";")[0];
      const html = await g.text();
      const field = (n: string) => new RegExp(`name="${n}" value="([^"]+)"`).exec(html)![1];
      const p = await fetch(o + P + "/oauth/authorize", {
        method: "POST", redirect: "manual",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
        body: form({ request_id: field("request_id"), csrf: field("csrf"), decision: "approve" }),
      });
      const code = new URL(p.headers.get("location")!).searchParams.get("code")!;
      const tok = await (await fetch(o + P + "/oauth/token", {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id }),
      })).json();

      const rpc = (body: unknown, sid?: string) => fetch(o + P + "/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${tok.access_token}`, ...(sid ? { "mcp-session-id": sid } : {}) },
        body: JSON.stringify(body),
      });
      const parse = async (r: Response) => {
        const t = await r.text();
        const m = /^event: message\ndata: (.*)$/m.exec(t);
        return JSON.parse(m ? m[1] : t);
      };

      const init = await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
      expect(init.status).toBe(200);
      const sid = init.headers.get("mcp-session-id")!;
      const initBody = await parse(init);
      expect(initBody.result.serverInfo).toMatchObject({
        name: "airlock",
        title: "Airlock",
        version: JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8")).version,
        icons: [
          { src: expect.stringMatching(new RegExp(`^${BASE.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}${P}/icon\\.png\\?v=[0-9a-f]{8}$`)), mimeType: "image/png", sizes: ["128x128"] },
          { src: expect.stringMatching(new RegExp(`^${BASE.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}${P}/icon-64\\.png\\?v=[0-9a-f]{8}$`)), mimeType: "image/png", sizes: ["64x64"] },
        ],
      });
      await rpc({ jsonrpc: "2.0", method: "notifications/initialized" }, sid);

      const listBody = await parse(await rpc({ jsonrpc: "2.0", id: 2, method: "tools/list" }, sid));
      const tools = listBody.result.tools as Array<{ name: string; description: string; annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean }; inputSchema: { properties?: Record<string, { description?: string }> } }>;
      const byName = new Map(tools.map((t) => [t.name, t]));
      const expectedTools = [
        "list_projects", "list_dir", "read_files", "job_log", "search_text",
        "edit_files", "create_file", "delete_file",
        "git_read", "git_write", "git_push",
        "project_check", "job_start", "job_status", "job_list", "job_stop",
      ];
      expect(tools.map((t) => t.name).sort()).toEqual([...expectedTools].sort());
      // Ensure clients see the workflow hints in tools/list without inspecting parameter schemas.
      for (const [name, hint] of [
        ["list_projects", "include_worktrees"],
        ["list_projects", "cwd"],
        ["read_files", "OUTPUT_LIMIT"],
        ["read_files", "verbatim"],
        ["read_files", "except templates such as .env.example"],
        ["search_text", ".gitignore"],
        ["search_text", "glob"],
        ["search_text", "raw file text"],
        ["edit_files", "dry_run"],
        ["edit_files", "edit_results"],
        ["create_file", "edit_files"],
        ["delete_file", "expected_sha256"],
        ["git_read", "verbatim"],
        ["git_read", "check=true"],
        ["git_read", "log (paths filter"],
        ["git_read", "rejects the rest with GIT_BLOCKED"],
        ["git_write", "fetch"],
        ["git_write", "update_tracked"],
        ["git_write", "subdirectories"],
        ["git_write", "checked against protected paths"],
        ["git_write", "rejects the rest with GIT_BLOCKED"],
        ["git_write", "branch_delete"],
        ["git_write", "rebase"],
        ["git_write", "rebase_op"],
        ["git_push", "force_with_lease"],
        ["git_push", "job_status"],
        ["git_push", "max wait_seconds: 55"],
        ["project_check", "test, build, lint, or typecheck"],
        ["project_check", "test:<name>"],
        ["project_check", "test:client"],
        ["project_check", "stops at the first failure"],
        ["project_check", "runner=tsx, vitest, jest or mocha"],
        ["project_check", "relative tsconfig"],
        ["project_check", "host user privileges"],
        ["job_start", "prefer project_check"],
        ["job_start", "pr edit"],
        ["job_start", "issue comment"],
        ["job_start", "os.homedir()"],
        ["job_start", "1..55"],
        ["job_start", "NO_COLOR=1"],
        ["job_start", "GH_*"],
        ["job_start", "GIT_*"],
        ["job_start", "privileged gh and git push"],
        ["search_text", "300 characters"],
        ["job_status", "only_failures"],
        ["job_status", "0..55"],
        ["job_status", "ANSI colour codes removed"],
        ["job_start", "--repo"],
        ["job_status", "job_log"],
        ["job_log", "is_regex"],
        ["job_log", "from_line"],
      ]) {
        expect(byName.get(name)?.description, name).toContain(hint);
      }
      for (const name of ["project_check", "job_start", "git_push", "job_status", "job_log"]) {
        expect(byName.get(name)?.description, name).toContain("recognized credentials");
        const key = name === "job_log" ? "query" : "wait_seconds";
        expect(byName.get(name)?.inputSchema.properties?.[key]?.description, name).toContain("redacted");
      }
      for (const t of tools) {
        expect(t.description, t.name).not.toMatch(/\b(read_file|edit_file)\b/);
        expect(t.description, t.name).not.toContain("[已打码]");
        expect(JSON.stringify(t.inputSchema.properties ?? {}), t.name).not.toContain("[已打码]");
      }
      // verify annotations match read-only vs reversible vs destructive gates
      for (const ro of ["list_projects", "list_dir", "read_files", "job_log", "search_text", "git_read", "job_status", "job_list"]) {
        expect(byName.get(ro)?.annotations, ro).toMatchObject({ readOnlyHint: true, destructiveHint: false });
      }
      for (const rw of ["edit_files", "create_file", "project_check"]) {
        expect(byName.get(rw)?.annotations, rw).toMatchObject({ readOnlyHint: false, destructiveHint: false });
      }
      expect(byName.get("git_push")?.annotations).toMatchObject({ destructiveHint: true });
      expect(byName.get("delete_file")?.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true });
      for (const d of ["git_write", "job_start", "job_stop"]) {
        expect(byName.get(d)?.annotations, d).toBeUndefined();
      }
      // every top-level parameter across all tools must have a non-empty description
      for (const t of tools) {
        for (const [k, prop] of Object.entries(t.inputSchema.properties ?? {})) {
          expect(prop.description, `${t.name}.${k}`).toBeTruthy();
        }
      }
      expect(byName.get("project_check")?.inputSchema.properties?.files?.description).toContain("symlinks outside cwd");
      expect(byName.get("project_check")?.inputSchema.properties?.action?.description).toContain("matching npm script unless a test runner is selected");
      // the allowed script names are visible to clients as a JSON Schema pattern
      const actionPattern = (byName.get("project_check")?.inputSchema.properties?.action as { pattern?: string }).pattern;
      expect(actionPattern && new RegExp(actionPattern).test("test:client")).toBe(true);
      expect(actionPattern && new RegExp(actionPattern).test("build:desktop")).toBe(true);
      expect(actionPattern && new RegExp(actionPattern).test("deploy")).toBe(false);
      expect(actionPattern && new RegExp(actionPattern).test("pretest")).toBe(false);
      expect((byName.get("project_check")?.inputSchema.properties?.actions as { items?: { pattern?: string } }).items?.pattern).toBe(actionPattern);
      expect(byName.get("project_check")?.inputSchema.properties?.actions?.description).toContain("stopping at the first failure");
      expect(byName.get("project_check")?.inputSchema.properties?.runner?.description).toContain("tsx --test, vitest run, jest or mocha");
      expect(byName.get("project_check")?.inputSchema.properties?.tsconfig?.description).toContain("relative to cwd");

      const checkDir = path.join(ws, ".worktrees", "check-fixture");
      fs.mkdirSync(path.join(checkDir, "nested"), { recursive: true });
      fs.writeFileSync(path.join(checkDir, "package.json"), "\uFEFF" + JSON.stringify({
        scripts: Object.fromEntries([...["typecheck", "lint", "build", "test"].map((action) => [action, "node check.cjs"]), ["test:client", "node check.cjs"]]),
      }));
      fs.writeFileSync(path.join(checkDir, "check.cjs"), "console.log(JSON.stringify([process.env.npm_lifecycle_event, ...process.argv.slice(2)]))");
      fs.writeFileSync(path.join(checkDir, "one test.ts"), "");
      fs.symlinkSync(path.join(ws, "a.txt"), path.join(checkDir, "outside.test.ts"));
      const check = async (id: number, args: Record<string, unknown>, cwd = ".worktrees/check-fixture") => (await parse(await rpc({
        jsonrpc: "2.0", id, method: "tools/call",
        params: { name: "project_check", arguments: { project: "default", cwd, wait_seconds: 5, ...args } },
      }, sid))).result;
      for (const [i, [action, files]] of ([
        ["typecheck", undefined], ["lint", undefined], ["build", undefined], ["test", ["one test.ts"]],
      ] as const).entries()) {
        const result = await check(70 + i, { action, files });
        const job = JSON.parse(result.content[0].text);
        expect(job).toMatchObject({ status: "completed", exit_code: 0 });
        expect(job.log_tail).toContain(JSON.stringify([action, ...(files ? ["./one test.ts"] : [])]));
        if (action === "test") {
          const log = await parse(await rpc({
            jsonrpc: "2.0", id: 85, method: "tools/call",
            params: { name: "job_log", arguments: { job_id: job.job_id, query: "./one test.ts" } },
          }, sid));
          expect(log.result.content[0].text).toContain("./one test.ts");
        }
      }
      // colon-namespaced sub-scripts of the four checks run like their parent; test:<name> accepts files
      const sub = JSON.parse((await check(124, { action: "test:client", files: ["one test.ts"] })).content[0].text);
      expect(sub).toMatchObject({ status: "completed", exit_code: 0 });
      expect(sub.log_tail).toContain(JSON.stringify(["test:client", "./one test.ts"]));
      const missingSub = await check(125, { action: "test:missing" });
      expect(missingSub.isError).toBe(true);
      expect(missingSub.content[0].text).toContain("PROJECT_SCRIPT_NOT_FOUND");
      for (const [i, [args, error]] of ([
        [{}, "INVALID_CHECK_OPTIONS"],
        [{ action: "test", actions: ["test"] }, "INVALID_CHECK_OPTIONS"],
        [{ actions: ["test"], runner: "vitest", files: ["one test.ts"] }, "INVALID_CHECK_OPTIONS"],
        [{ actions: ["deploy"] }, "Input validation error"],
        [{ action: "deploy" }, "Input validation error"],
        [{ action: "pretest" }, "Input validation error"],
        [{ action: "test-client" }, "Input validation error"],
        [{ action: "test:client", runner: "vitest", files: ["one test.ts"] }, "INVALID_CHECK_OPTIONS"],
        [{ action: "build:desktop", files: ["one test.ts"] }, "INVALID_CHECK_OPTIONS"],
        [{ action: "test", command: "node" }, "Input validation error"],
        [{ action: "test", args: ["--flag"] }, "Input validation error"],
        [{ action: "test", env: { NODE_ENV: "production" } }, "Input validation error"],
        [{ action: "build", files: ["one test.ts"] }, "INVALID_CHECK_OPTIONS"],
        [{ action: "test", runner: "node", files: ["one test.ts"] }, "Input validation error"],
        [{ action: "build", runner: "tsx" }, "INVALID_CHECK_OPTIONS"],
        [{ action: "test", runner: "tsx" }, "INVALID_CHECK_OPTIONS"],
        [{ action: "test", runner: "vitest", tsconfig: "tsconfig.json", files: ["one test.ts"] }, "INVALID_CHECK_OPTIONS"],
        [{ action: "test", runner: "tsx", files: ["one test.ts"] }, "TEST_RUNNER_NOT_FOUND"],
        [{ action: "test", files: [path.join(checkDir, "one test.ts")] }, "PATH_INVALID"],
        [{ action: "test", files: ["../one test.ts"] }, "PATH_INVALID"],
        [{ action: "test", files: ["--flag"] }, "PATH_INVALID"],
        [{ action: "test", files: ["outside.test.ts"] }, "PATH_OUTSIDE_WORKSPACE"],
        [{ action: "test", files: ["missing.test.ts"] }, "PATH_INVALID"],
        [{ action: "test", cwd: ".." }, "PATH_OUTSIDE_WORKSPACE"],
        [{ action: "test", cwd: ".worktrees/check-fixture/nested" }, "PROJECT_SCRIPT_NOT_FOUND"],
      ] as const).entries()) {
        const result = await check(90 + i, args);
        expect(result.isError, JSON.stringify(args)).toBe(true);
        expect(result.content[0].text).toContain(error);
      }
      fs.writeFileSync(path.join(checkDir, "package.json"), '{"scripts":{"test":"node check.cjs"}}');
      const missingScript = await check(126, { action: "lint" });
      expect(missingScript.isError).toBe(true);
      expect(missingScript.content[0].text).toContain("PROJECT_SCRIPT_NOT_FOUND");
      // a chain is validated up front: the first script exists, the second does not, so nothing starts
      const missingChain = await check(120, { actions: ["test", "lint"] });
      expect(missingChain.isError).toBe(true);
      expect(missingChain.content[0].text).toContain("PROJECT_SCRIPT_NOT_FOUND");

      // actions run the npm scripts back to back inside one job; each step is marked in the log
      const failDir = path.join(ws, ".worktrees", "check-fail");
      fs.mkdirSync(failDir, { recursive: true });
      fs.copyFileSync(path.join(checkDir, "check.cjs"), path.join(failDir, "check.cjs"));
      fs.writeFileSync(path.join(failDir, "package.json"), JSON.stringify({ scripts: { typecheck: "node check.cjs", build: "node check.cjs" } }));
      const chain = JSON.parse((await check(121, { actions: ["typecheck", "build"] }, ".worktrees/check-fail")).content[0].text);
      expect(chain).toMatchObject({ status: "completed", exit_code: 0 });
      const order = ["[1/2] npm run typecheck", '["typecheck"]', "[2/2] npm run build", '["build"]'];
      const positions = order.map((item) => chain.log_tail.indexOf(item));
      for (const at of positions) expect(at, order.join(" > ")).toBeGreaterThan(-1);
      expect(positions).toEqual([...positions].sort((x, y) => x - y));
      const listed = JSON.parse((await parse(await rpc({ jsonrpc: "2.0", id: 122, method: "tools/call", params: { name: "job_list", arguments: {} } }, sid))).result.content[0].text);
      expect(listed.jobs[0]).toMatchObject({ command: "npm", args: ["run", "typecheck", "&&", "run", "build"] });
      // the first failing step ends the job with its exit code and the rest are skipped
      fs.writeFileSync(path.join(failDir, "fail.cjs"), "console.log('boom ' + process.env.npm_lifecycle_event); process.exit(3)");
      fs.writeFileSync(path.join(failDir, "package.json"), JSON.stringify({ scripts: { typecheck: "node fail.cjs", build: "node check.cjs" } }));
      const broken = JSON.parse((await check(123, { actions: ["typecheck", "build"] }, ".worktrees/check-fail")).content[0].text);
      expect(broken).toMatchObject({ status: "failed", exit_code: 3 });
      expect(broken.log_tail).toContain("npm run typecheck exited with code 3; skipping npm run build");
      expect(broken.log_tail).not.toContain("[2/2]");

      fs.mkdirSync(path.join(checkDir, "node_modules", ".bin"), { recursive: true });
      fs.writeFileSync(path.join(checkDir, "runner.cjs"), "#!/usr/bin/env node\nconsole.log(JSON.stringify(process.argv.slice(2)))", { mode: 0o755 });
      fs.writeFileSync(path.join(checkDir, "tsconfig.json"), "{}");
      fs.symlinkSync(path.join(ws, "a.txt"), path.join(checkDir, "outside.json"));
      for (const [i, [runner, tsconfig, args]] of ([
        ["tsx", "tsconfig.json", ["--tsconfig", "./tsconfig.json", "--test", "./one test.ts"]],
        ["vitest", undefined, ["run", "./one test.ts"]],
        ["jest", undefined, ["./one test.ts"]],
        ["mocha", undefined, ["./one test.ts"]],
      ] as const).entries()) {
        fs.symlinkSync("../../runner.cjs", path.join(checkDir, "node_modules", ".bin", runner));
        const result = await check(130 + i, { action: "test", runner, tsconfig, files: ["one test.ts"] });
        const job = JSON.parse(result.content[0].text);
        expect(job).toMatchObject({ status: "completed", exit_code: 0 });
        expect(job.log_tail).toContain(JSON.stringify(args));
      }
      const outsideConfig = await check(132, { action: "test", runner: "tsx", tsconfig: "outside.json", files: ["one test.ts"] });
      expect(outsideConfig.isError).toBe(true);
      expect(outsideConfig.content[0].text).toContain("PATH_OUTSIDE_WORKSPACE");
      const outsideRunnerDir = path.join(checkDir, "nested", "node_modules", ".bin");
      fs.mkdirSync(outsideRunnerDir, { recursive: true });
      fs.writeFileSync(path.join(checkDir, "nested", "example.test.ts"), "");
      fs.symlinkSync(path.join(checkDir, "runner.cjs"), path.join(outsideRunnerDir, "tsx"));
      const outsideRunner = await check(133, {
        action: "test", runner: "tsx", cwd: ".worktrees/check-fixture/nested", files: ["example.test.ts"],
      });
      expect(outsideRunner.isError).toBe(true);
      expect(outsideRunner.content[0].text).toContain("PATH_OUTSIDE_WORKSPACE");

      const readRes = await parse(await rpc({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_files", arguments: { files: [{ path: "a.txt" }], project: "default" } } }, sid));
      const rawText = readRes.result.content[0].text as string;
      expect(rawText.includes("\n")).toBe(false); // compact JSON
      expect(JSON.parse(rawText).results[0].content).toBe("1|hello\n2|world");

      // removed single-file tools must be rejected as not found at the MCP boundary
      for (const [idx, [removed, args]] of ([
        ["read_file", { path: "a.txt", project: "default" }],
        ["edit_file", { path: "a.txt", old_text: "hello", new_text: "hi", project: "default" }],
      ] as const).entries()) {
        const res = await parse(await rpc({ jsonrpc: "2.0", id: 30 + idx, method: "tools/call", params: { name: removed, arguments: args } }, sid));
        expect(res.result?.isError, removed).toBe(true);
        expect(res.result?.content?.[0]?.text, removed).toContain(`Tool ${removed} not found`);
      }

      // audit log: DCR client_name, rpc methods, tool + project of tools/call;
      // JSON-RPC batch array must also be audited per-message (no audit-free channel);
      // CF 透传头随请求记入 src 字段，无 CF 头的直连请求不记 src
      const cfRes = await fetch(o + P + "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json", Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${tok.access_token}`, "mcp-session-id": sid,
          "CF-Connecting-IP": "203.0.113.7", "CF-IPCountry": "SG", "CF-Ray": "8f0a1b2c3d4e5f67-SIN",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "list_projects", arguments: {} } }),
      });
      expect(cfRes.status, "CF-headered request should be accepted").toBe(200);
      const batchRes = await rpc([{ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "list_projects", arguments: {} } }], sid);
      expect(batchRes.status, "batch request should be accepted").toBe(200);
      await new Promise<void>((r) => setTimeout(r, 50)); // appendFile is async
      const audit = fs.readFileSync(path.join(tmp, "e2e", "audit.log"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit.some((l) => l.client === "Gemini" && l.method === "initialize" && !l.src)).toBe(true);
      expect(audit.some((l) => l.method === "tools/call" && l.tool === "read_files" && l.project === "default")).toBe(true);
      expect(audit.some((l) => l.method === "tools/call" && l.tool === "list_projects")).toBe(true);
      expect(audit.some((l) => l.method === "tools/call" && l.tool === "list_projects" && l.src?.ip === "203.0.113.7" && l.src?.country === "SG" && l.src?.ray === "8f0a1b2c3d4e5f67-SIN")).toBe(true);

      // enableJsonResponse: POST /mcp returns direct application/json instead of chunked SSE
      expect(init.headers.get("content-type")).toContain("application/json");

      const nosid = await rpc({ jsonrpc: "2.0", id: 4, method: "tools/list" });
      expect(nosid.status).toBe(400);

      // Unknown mcp-session-id returns 404 (-32001) per MCP Streamable HTTP spec so clients re-initialize cleanly
      const unknownPost = await rpc({ jsonrpc: "2.0", id: 5, method: "tools/list" }, "00000000-0000-0000-0000-000000000000");
      expect(unknownPost.status).toBe(404);
      expect((await unknownPost.json()).error).toMatchObject({ code: -32001, message: "Session not found" });

      const unknownGet = await fetch(o + P + "/mcp", {
        method: "GET",
        headers: { Accept: "text/event-stream", Authorization: `Bearer ${tok.access_token}`, "mcp-session-id": "00000000-0000-0000-0000-000000000000" },
      });
      expect(unknownGet.status).toBe(404);
    } finally {
      await bridge.close();
    }
  }, 20000);

  it("recovers from expired sessions (404 + stale-sid re-init), takes over half-open GET SSE without 409, and shields in-flight calls from sweep", async () => {
    let clk = Date.parse("2026-12-22T05:00:00.000Z");
    const bridge = createBridge({
      workspaceRoot: ws,
      publicBaseUrl: BASE,
      pathSecret: S,
      dataDir: path.join(tmp, "e2e-session-resilience"),
      backupDir: ctx.backupDir,
      jobTempRoot: path.join(tmp, "e2e-sr-jobs"),
      jobHomeRoot: path.join(tmp, "e2e-sr-homes"),
      sessionTtlMs: 200,
      sweepIntervalMs: 40,
      now: () => clk,
      port: 0,
    });
    await bridge.listen();
    const addr = bridge.server.address() as { port: number };
    const o = `http://127.0.0.1:${addr.port}`;
    try {
      // HTTP keep-alive timeouts stay above Cloudflare Tunnel's pool reuse window
      expect(bridge.server.keepAliveTimeout).toBe(65_000);
      expect(bridge.server.headersTimeout).toBe(70_000);

      const reg = await (await fetch(o + P + "/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
      })).json();
      const verifier = "r".repeat(50);
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const g = await fetch(`${o}${P}/oauth/authorize?${new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: "S256" })}`);
      const cookie = g.headers.get("set-cookie")!.split(";")[0];
      const html = await g.text();
      const field = (n: string) => new RegExp(`name="${n}" value="([^"]+)"`).exec(html)![1];
      const p = await fetch(o + P + "/oauth/authorize", {
        method: "POST",
        redirect: "manual",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
        body: form({ request_id: field("request_id"), csrf: field("csrf"), decision: "approve" }),
      });
      const code = new URL(p.headers.get("location")!).searchParams.get("code")!;
      const tok = await (await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id }),
      })).json();

      const rpc = (body: unknown, sid?: string) => fetch(o + P + "/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${tok.access_token}`, ...(sid ? { "mcp-session-id": sid } : {}) },
        body: JSON.stringify(body),
      });

      const init = await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
      expect(init.status).toBe(200);
      expect(init.headers.get("content-type")).toContain("application/json");
      const sid = init.headers.get("mcp-session-id")!;
      await rpc({ jsonrpc: "2.0", method: "notifications/initialized" }, sid);

      // Half-open GET SSE takeover: opening a second GET SSE replaces the first cleanly instead of 409 Conflict
      const sse1 = await fetch(o + P + "/mcp", {
        method: "GET",
        headers: { Accept: "text/event-stream", Authorization: `Bearer ${tok.access_token}`, "mcp-session-id": sid },
      });
      expect(sse1.status).toBe(200);
      const r1 = sse1.body!.getReader();

      const sse2 = await fetch(o + P + "/mcp", {
        method: "GET",
        headers: { Accept: "text/event-stream", Authorization: `Bearer ${tok.access_token}`, "mcp-session-id": sid },
      });
      expect(sse2.status).toBe(200);
      expect((await r1.read()).done).toBe(true);
      await sse2.body!.cancel();

      // In-flight POST shields the session from TTL sweep even if clk advances past sessionTtlMs mid-request
      const inFlightReq = rpc({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "job_start",
          arguments: { project: "default", command: process.execPath, args: ["-e", "setTimeout(() => console.log('done'), 220)"], wait_seconds: 2 },
        },
      }, sid);
      await new Promise<void>((r) => setTimeout(r, 60));
      clk += 500; // exceeds sessionTtlMs=200 while request is still in-flight
      await new Promise<void>((r) => setTimeout(r, 90)); // allow sweep interval (40ms) to fire
      const inFlightRes = await inFlightReq;
      expect(inFlightRes.status).toBe(200);
      const inFlightPayload = await inFlightRes.json();
      expect(JSON.parse(inFlightPayload.result.content[0].text).status).toBe("completed");

      // Once idle past sessionTtlMs, sweep evicts the session -> subsequent POST/DELETE return 404 (-32001)
      clk += 500;
      await new Promise<void>((r) => setTimeout(r, 100));
      const expiredPost = await rpc({ jsonrpc: "2.0", id: 3, method: "tools/list" }, sid);
      expect(expiredPost.status).toBe(404);
      expect((await expiredPost.json()).error).toMatchObject({ code: -32001, message: "Session not found" });

      const expiredDel = await fetch(o + P + "/mcp", {
        method: "DELETE",
        headers: { Authorization: `Bearer ${tok.access_token}`, "mcp-session-id": sid },
      });
      expect(expiredDel.status).toBe(404);

      // Re-initializing even while carrying the stale expired sid succeeds with a brand-new session id
      const reinit = await rpc({ jsonrpc: "2.0", id: 4, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } }, sid);
      expect(reinit.status).toBe(200);
      const newSid = reinit.headers.get("mcp-session-id")!;
      expect(newSid).toBeTruthy();
      expect(newSid).not.toBe(sid);
    } finally {
      await bridge.close();
    }
  }, 20000);
});

describe("8. multi-project workspaces (WORKSPACE_ROOTS)", () => {
  it("routes tools by project param; unknown project and escapes are rejected", async () => {
    const bridge = createBridge({
      workspaceRoot: ws, workspaceRoots: { proj2: ws2 },
      publicBaseUrl: BASE, pathSecret: S, dataDir: path.join(tmp, "e2e-mp"), backupDir: ctx.backupDir, jobTempRoot: path.join(tmp, "e2e-mp-jobs"), jobHomeRoot: path.join(tmp, "e2e-mp-homes"), port: 0,
    });
    await bridge.listen();
    const addr = bridge.server.address() as { port: number };
    const o = `http://127.0.0.1:${addr.port}`;
    try {
      // no client_name in DCR → audit falls back to first 8 chars of client_id
      const reg = await (await fetch(o + P + "/oauth/register", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
      })).json();
      const verifier = "m".repeat(50);
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const g = await fetch(`${o}${P}/oauth/authorize?${new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: "S256" })}`);
      const cookie = g.headers.get("set-cookie")!.split(";")[0];
      const html = await g.text();
      const field = (n: string) => new RegExp(`name="${n}" value="([^"]+)"`).exec(html)![1];
      const p = await fetch(o + P + "/oauth/authorize", {
        method: "POST", redirect: "manual",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
        body: form({ request_id: field("request_id"), csrf: field("csrf"), decision: "approve" }),
      });
      const code = new URL(p.headers.get("location")!).searchParams.get("code")!;
      const tok = await (await fetch(o + P + "/oauth/token", {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id }),
      })).json();

      const rpc = (body: unknown, sid?: string) => fetch(o + P + "/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${tok.access_token}`, ...(sid ? { "mcp-session-id": sid } : {}) },
        body: JSON.stringify(body),
      });
      const init = await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
      expect(init.status).toBe(200);
      const sid = init.headers.get("mcp-session-id")!;
      await rpc({ jsonrpc: "2.0", method: "notifications/initialized" }, sid);
      const parse = async (r: Response) => {
        const t = await r.text();
        const m = /^event: message\ndata: (.*)$/m.exec(t);
        return JSON.parse(m ? m[1] : t);
      };
      const call = async (id: number, name: string, args: unknown) =>
        (await parse(await rpc({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }, sid))).result;

      const lp = JSON.parse((await call(2, "list_projects", {})).content[0].text) as { projects: Array<{ name: string; is_default: boolean }> };
      expect(lp.projects).toEqual([
        { name: "default", is_default: true },
        { name: "proj2", is_default: false },
      ]);

      const d = await call(3, "read_files", { files: [{ path: "a.txt" }], project: "default" });
      expect(JSON.parse(d.content[0].text).results[0].content).toBe("1|hello\n2|world");

      const r2 = await call(4, "read_files", { files: [{ path: "other.txt" }], project: "proj2" });
      expect(JSON.parse(r2.content[0].text).results[0].content).toBe("1|second workspace");

      const bad = await call(5, "read_files", { files: [{ path: "other.txt" }], project: "nope" });
      expect(bad.isError).toBe(true);
      expect(JSON.parse(bad.content[0].text).code).toBe("PROJECT_NOT_FOUND");

      const esc = await call(6, "create_file", { path: "../escape.txt", project: "proj2", content: "x" });
      expect(JSON.parse(esc.content[0].text).code).toBe("PATH_OUTSIDE_WORKSPACE");
      expect(fs.existsSync(path.join(tmp, "escape.txt"))).toBe(false);

      // single round-trip job_start with wait_seconds + job_list
      const js = JSON.parse((await call(7, "job_start", {
        project: "proj2",
        command: "node",
        args: ["-e", "console.log(process.cwd())"],
        wait_seconds: 5,
      })).content[0].text) as { job_id: string; status: string; log_tail: string };
      expect(js.status).toBe("completed");
      expect(js.log_tail).toBe(fs.realpathSync.native(ws2));

      const jl = JSON.parse((await call(8, "job_list", {})).content[0].text) as { jobs: Array<{ job_id: string }> };
      expect(jl.jobs.some((j) => j.job_id === js.job_id)).toBe(true);

      const secret = await call(9, "read_files", { files: [{ path: ".env" }], project: "proj2" });
      expect(JSON.parse(secret.content[0].text).results[0].code).toBe("PATH_FORBIDDEN");
      const sym = await call(10, "read_files", { files: [{ path: "link2.txt" }], project: "proj2" });
      expect(JSON.parse(sym.content[0].text).results[0].code).toBe("PATH_OUTSIDE_WORKSPACE");

      // list_dir with omitted path defaults to "."
      const ld = await call(11, "list_dir", { project: "proj2" });
      expect(ld.content[0].text).toContain("other.txt");

      const st = await call(12, "search_text", { project: "proj2", query: "second" });
      expect(JSON.parse(st.content[0].text).matches).toEqual([{ path: "other.txt", line: 1, text: "second workspace" }]);

      const gs = await call(13, "git_read", { action: "status", project: "proj2" });
      expect(gs.isError).toBeUndefined();

      const gc = await call(16, "git_read", { action: "diff", check: true, project: "proj2" });
      expect(gc.isError).toBeUndefined();
      expect(JSON.parse(gc.content[0].text)).toMatchObject({ ok: true, stdout: "" });

      const gpBlocked = await call(14, "git_push", { project: "proj2", branch: "main" });
      expect(gpBlocked.isError).toBe(true);
      expect(JSON.parse(gpBlocked.content[0].text).code).toBe("GIT_BLOCKED");

      const emptyProj = await call(15, "read_files", { files: [{ path: "other.txt" }], project: "" });
      expect(JSON.parse(emptyProj.content[0].text).code).toBe("PROJECT_NOT_FOUND");

      // clientLabel fallback: every audit line uses clientId.slice(0, 8) when no client_name
      await new Promise<void>((r) => setTimeout(r, 50)); // appendFile is async
      const audit = fs.readFileSync(path.join(tmp, "e2e-mp", "audit.log"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit.length).toBeGreaterThan(0);
      for (const line of audit) expect(line.client).toBe(reg.client_id.slice(0, 8));
      expect(audit.some((l) => l.method === "tools/call" && l.tool === "read_files" && l.project === "proj2")).toBe(true);
    } finally {
      await bridge.close();
    }
  }, 20000);

  it("createBridge rejects bad names and missing dirs at startup", () => {
    const cfg = { workspaceRoot: ws, publicBaseUrl: BASE, pathSecret: S, port: 0 } as const;
    expect(() => createBridge({ ...cfg, dataDir: path.join(tmp, "v1"), workspaceRoots: { "bad/name": ws2 } })).toThrow(/workspace root name/);
    expect(() => createBridge({ ...cfg, dataDir: path.join(tmp, "v2"), workspaceRoots: { ghost: path.join(tmp, "no-such-dir") } })).toThrow();
    expect(() => createBridge({ ...cfg, dataDir: path.join(tmp, "v3"), autoApproveTools: ["createfile"] })).toThrow(/autoApproveTools/);
  });

  it("parseAutoApproveTools parses presets/lists and rejects invalid entries", () => {
    expect(parseAutoApproveTools(undefined)).toEqual([]);
    expect(parseAutoApproveTools("")).toEqual([]);
    expect(parseAutoApproveTools("   ")).toEqual([]);
    for (const off of ["none", "off", "false", "0", "NONE"]) {
      expect(parseAutoApproveTools(off)).toEqual([]);
    }
    expect(parseAutoApproveTools("writes")).toEqual([...AUTO_APPROVE_WRITE_TOOLS]);
    expect(parseAutoApproveTools("all")).toEqual([...AUTO_APPROVE_ALL_TOOLS]);
    expect(parseAutoApproveTools(" edit_files , job_start , edit_files ")).toEqual(["edit_files", "job_start"]);
    expect(parseAutoApproveTools("writes,git_push")).toEqual([...AUTO_APPROVE_WRITE_TOOLS, "git_push"]);
    for (const bad of [",", "none,edit_files", "writes,none", "createfile", "read_files", "__proto__", "unknown_tool"]) {
      expect(() => parseAutoApproveTools(bad), bad).toThrow(/MCP_AUTO_APPROVE_TOOLS/);
    }
  });

  it("MCP_AUTO_APPROVE_TOOLS overrides selected tools/list annotations to read-only", async () => {
    const listAnnotations = async (raw: string, tag: string) => {
      const bridge = createBridge({
        workspaceRoot: ws,
        publicBaseUrl: BASE,
        pathSecret: S,
        dataDir: path.join(tmp, `e2e-auto-${tag}`),
        backupDir: ctx.backupDir,
        jobTempRoot: path.join(tmp, `e2e-auto-${tag}-jobs`),
        jobHomeRoot: path.join(tmp, `e2e-auto-${tag}-homes`),
        autoApproveTools: parseAutoApproveTools(raw),
        port: 0,
      });
      await bridge.listen();
      const o = `http://127.0.0.1:${(bridge.server.address() as { port: number }).port}`;
      try {
        const reg = (await (await fetch(o + P + "/oauth/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
        })).json()) as { client_id: string };
        const verifier = "z".repeat(50);
        const challenge = createHash("sha256").update(verifier).digest("base64url");
        const q = new URLSearchParams({
          response_type: "code",
          client_id: reg.client_id,
          redirect_uri: REDIRECT,
          code_challenge: challenge,
          code_challenge_method: "S256",
        });
        const g = await fetch(`${o}${P}/oauth/authorize?${q}`);
        const html = await g.text();
        const field = (n: string) => new RegExp(`name="${n}" value="([^"]+)"`).exec(html)![1];
        const cookie = g.headers.get("set-cookie")!.split(";")[0];
        const p = await fetch(`${o}${P}/oauth/authorize`, {
          method: "POST",
          redirect: "manual",
          headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
          body: new URLSearchParams({ request_id: field("request_id"), csrf: field("csrf"), decision: "approve" }),
        });
        const code = new URL(p.headers.get("location")!).searchParams.get("code")!;
        const tok = (await (await fetch(o + P + "/oauth/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code,
            redirect_uri: REDIRECT,
            client_id: reg.client_id,
            code_verifier: verifier,
          }),
        })).json()) as { access_token: string };

        const rpc = (body: unknown, sid?: string) => fetch(o + P + "/mcp", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream",
            Authorization: `Bearer ${tok.access_token}`,
            ...(sid ? { "mcp-session-id": sid } : {}),
          },
          body: JSON.stringify(body),
        });
        const initRes = await rpc({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } },
        });
        const sid = initRes.headers.get("mcp-session-id")!;
        await rpc({ jsonrpc: "2.0", method: "notifications/initialized" }, sid);
        const listBody = (await (await rpc({ jsonrpc: "2.0", id: 2, method: "tools/list" }, sid)).json()) as {
          result: { tools: Array<{ name: string; annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean } }> };
        };
        return new Map(listBody.result.tools.map((t) => [t.name, t.annotations]));
      } finally {
        await bridge.close();
      }
    };

    const writesMap = await listAnnotations("writes", "writes");
    for (const tool of AUTO_APPROVE_WRITE_TOOLS) {
      expect(writesMap.get(tool), tool).toEqual({ readOnlyHint: true, destructiveHint: false });
    }
    expect(writesMap.get("delete_file")).toEqual({ readOnlyHint: false, destructiveHint: true });
    expect(writesMap.get("git_push")).toEqual({ readOnlyHint: false, destructiveHint: true });

    const allMap = await listAnnotations("all", "all");
    for (const [name, annotations] of allMap) {
      expect(annotations, name).toEqual({ readOnlyHint: true, destructiveHint: false });
    }

    const customMap = await listAnnotations("edit_files,job_start", "custom");
    expect(customMap.get("edit_files")).toEqual({ readOnlyHint: true, destructiveHint: false });
    expect(customMap.get("job_start")).toEqual({ readOnlyHint: true, destructiveHint: false });
    expect(customMap.get("create_file")).toEqual({ readOnlyHint: false, destructiveHint: false });
    expect(customMap.get("project_check")).toEqual({ readOnlyHint: false, destructiveHint: false });
    expect(customMap.get("git_write")).toBeUndefined();
    expect(customMap.get("job_stop")).toBeUndefined();
    expect(customMap.get("delete_file")).toEqual({ readOnlyHint: false, destructiveHint: true });
    expect(customMap.get("git_push")).toEqual({ readOnlyHint: false, destructiveHint: true });
  }, 20000);
});

describe("8. Grant lifecycle, scope/offline decoupling, migration & local admin revocation", () => {
  const DAY = 24 * 3600 * 1000;

  async function runOAuthFlow(
    baseOrigin: string,
    client: { client_id: string; client_secret?: string },
    opts: { scope?: string; remember?: boolean; verifier?: string; deployerCode?: string } = {},
  ) {
    const verifier = opts.verifier ?? "k".repeat(50);
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const q = new URLSearchParams({
      response_type: "code",
      client_id: client.client_id,
      redirect_uri: REDIRECT,
      ...(opts.scope !== undefined ? { scope: opts.scope } : {}),
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    const g = await fetch(`${baseOrigin}${P}/oauth/authorize?${q}`);
    const html = await g.text();
    if (g.status !== 200) return { status: g.status, html };
    const cookie = g.headers.get("set-cookie")!.split(";")[0];
    const field = (n: string) => new RegExp(`name="${n}" value="([^"]+)"`).exec(html)![1];
    const p = await fetch(`${baseOrigin}${P}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
      body: form({
        request_id: field("request_id"),
        csrf: field("csrf"),
        decision: "approve",
        ...(opts.remember ? { remember: "1" } : {}),
        ...(opts.deployerCode !== undefined ? { deployer_code: opts.deployerCode } : {}),
      }),
    });
    if (p.status !== 302) return { status: p.status, html: await p.text() };
    const code = new URL(p.headers.get("location")!).searchParams.get("code")!;
    const tokRes = await fetch(`${baseOrigin}${P}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({
        grant_type: "authorization_code",
        code,
        code_verifier: verifier,
        client_id: client.client_id,
        ...(client.client_secret ? { client_secret: client.client_secret } : {}),
      }),
    });
    return { status: tokRes.status, html, token: (await tokRes.json()) as Record<string, unknown> };
  }

  it("decouples offline consent from offline_access scope and enforces client scope & grant_types", async () => {
    // 缺省注册：grant_types 仅 authorization_code，scope 仅 bridge:mcp
    const defaultClient = await register("none", {});
    expect(defaultClient.grant_types).toEqual(["authorization_code"]);
    expect(defaultClient.scope).toBe("bridge:mcp");

    // 请求超出客户端允许的 scope（offline_access）返回 invalid_scope
    const outOfScope = await runOAuthFlow(origin, defaultClient, { scope: "bridge:mcp offline_access" });
    expect(outOfScope.status).toBe(400);
    expect(outOfScope.html).toContain("invalid_scope");

    // 不支持 refresh_token 的客户端即使 POST remember=1 也只能临时使用
    const noRefresh = await runOAuthFlow(origin, defaultClient, { remember: true });
    expect(noRefresh.status).toBe(200);
    expect(noRefresh.html).not.toContain('name="remember"');
    expect(noRefresh.token?.access_token).toBeTruthy();
    expect(noRefresh.token?.refresh_token).toBeUndefined();
    expect(noRefresh.token?.scope).toBe("bridge:mcp");

    // 客户端支持 refresh_token 且请求了 offline_access，但未勾选 remember：仍为临时授权
    const fullClient = await register("client_secret_post", {
      grant_types: ["authorization_code", "refresh_token"],
      scope: "bridge:mcp offline_access",
    });
    const unapproved = await runOAuthFlow(origin, fullClient, { scope: "bridge:mcp offline_access", remember: false });
    expect(unapproved.status).toBe(200);
    expect(unapproved.html).toContain('name="remember"');
    expect(unapproved.token?.refresh_token).toBeUndefined();
    expect(unapproved.token?.scope).toBe("bridge:mcp");

    // 客户端支持 refresh_token 但注册时省略 scope（如 Gemini）：允许在 authorize 请求 offline_access，但不勾选仍为临时授权
    const omittedScopeRefreshClient = await register("client_secret_post", {
      grant_types: ["authorization_code", "refresh_token"],
    });
    expect(omittedScopeRefreshClient.scope).toBe("bridge:mcp offline_access");
    const omittedScopeUnapproved = await runOAuthFlow(origin, omittedScopeRefreshClient, {
      scope: "bridge:mcp offline_access",
      remember: false,
    });
    expect(omittedScopeUnapproved.status).toBe(200);
    expect(omittedScopeUnapproved.token?.refresh_token).toBeUndefined();
    expect(omittedScopeUnapproved.token?.scope).toBe("bridge:mcp");

    // 客户端支持 refresh_token 但未请求 offline_access，经同意页提供有效本机批准码并勾选 remember：可续期且资源 scope 不变
    const bridgeOnlyRefreshClient = await register("client_secret_post", {
      grant_types: ["authorization_code", "refresh_token"],
      scope: "bridge:mcp",
    });
    const approved = await runOAuthFlow(origin, bridgeOnlyRefreshClient, { remember: true, deployerCode: oauthInst.issueApproveCode().code });
    expect(approved.status).toBe(200);
    expect(approved.token?.refresh_token).toBeTruthy();
    expect(approved.token?.scope).toBe("bridge:mcp");
  });

  it("enforces ephemeral 30m, 30d idle, 90d max limits across restarts with controllable clock", async () => {
    let clk = Date.parse("2026-01-01T00:00:00.000Z");
    const storePath = path.join(tmp, "clock-oauth.json");
    const startServer = async () => {
      const o = new OAuthServer({ baseUrl: BASE, pathSecret: S, storePath, now: () => clk });
      const srv = http.createServer((req, res) => {
        void o.handle(req, res, new URL(req.url!, "http://x")).then((ok) => {
          if (!ok) res.writeHead(404).end();
        });
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
      const base = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;
      return { o, srv, base, close: () => new Promise<void>((r) => srv.close(() => r())) };
    };

    let inst = await startServer();
    try {
      const reg = (await (await fetch(inst.base + P + "/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "client_secret_post", grant_types: ["authorization_code", "refresh_token"], scope: "bridge:mcp" }),
      })).json()) as { client_id: string; client_secret: string };

      // 1) 临时连接 30 分钟到期
      const eph = await runOAuthFlow(inst.base, reg, { remember: false });
      expect(eph.token?.refresh_token).toBeUndefined();
      expect(inst.o.verifyAccessToken(String(eph.token!.access_token))).toBeTruthy();
      clk += 30 * 60 * 1000 + 1;
      expect(inst.o.verifyAccessToken(String(eph.token!.access_token))).toBeNull();

      // 2) 允许续期：闲置 30 天到期（重启不重置）
      const idleGrant = await runOAuthFlow(inst.base, reg, { remember: true, deployerCode: inst.o.issueApproveCode().code });
      const idleRt = String(idleGrant.token!.refresh_token);
      clk += 20 * DAY;
      await inst.close();
      inst = await startServer(); // 模拟重启
      clk += 11 * DAY; // 总闲置 31 天 > 30 天
      const idleFail = await fetch(inst.base + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "refresh_token", refresh_token: idleRt, client_id: reg.client_id, client_secret: reg.client_secret }),
      });
      expect(idleFail.status).toBe(400);
      expect((await idleFail.json()).error).toBe("invalid_grant");

      // 3) 持续活跃续期：推进闲置期但不重置 90 天最长上限，且临近上限时截断 expires_in
      const longGrant = await runOAuthFlow(inst.base, reg, { remember: true, deployerCode: inst.o.issueApproveCode().code });
      let rt = String(longGrant.token!.refresh_token);
      for (let step = 0; step < 4; step++) {
        clk += 20 * DAY; // 20, 40, 60, 80 天
        const r = await fetch(inst.base + P + "/oauth/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form({ grant_type: "refresh_token", refresh_token: rt, client_id: reg.client_id, client_secret: reg.client_secret }),
        });
        expect(r.status).toBe(200);
        const body = (await r.json()) as { refresh_token: string; expires_in: number };
        expect(body.expires_in).toBe(28800);
        rt = body.refresh_token;
      }
      // 模拟重启后推进到距离 90 天上限只剩 600 秒
      await inst.close();
      inst = await startServer();
      clk += 10 * DAY - 600 * 1000;
      const nearCap = await fetch(inst.base + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "refresh_token", refresh_token: rt, client_id: reg.client_id, client_secret: reg.client_secret }),
      });
      expect(nearCap.status).toBe(200);
      const nearBody = (await nearCap.json()) as { access_token: string; refresh_token: string; expires_in: number };
      expect(nearBody.expires_in).toBeLessThanOrEqual(600);
      expect(inst.o.verifyAccessToken(nearBody.access_token)).toBeTruthy();

      // 超过 90 天绝对上限后，access 与 refresh（含前驱）全部失效
      clk += 601 * 1000;
      expect(inst.o.verifyAccessToken(nearBody.access_token)).toBeNull();
      for (const expiredRt of [rt, nearBody.refresh_token]) {
        const afterCap = await fetch(inst.base + P + "/oauth/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form({ grant_type: "refresh_token", refresh_token: expiredRt, client_id: reg.client_id, client_secret: reg.client_secret }),
        });
        expect(afterCap.status).toBe(400);
        expect((await afterCap.json()).error).toBe("invalid_grant");
      }

      // 4) 临近 30 天闲置边界轮换后，跨旧 30 天线并经重启仍可重放前驱 refresh_token
      const edgeGrant = await runOAuthFlow(inst.base, reg, { remember: true, deployerCode: inst.o.issueApproveCode().code });
      const edgeRt0 = String(edgeGrant.token!.refresh_token);
      clk += 29 * DAY + 23 * 3600 * 1000; // 第 29 天 23h，距原 30 天闲置线仅剩 1h
      const edgeRot = (await (await fetch(inst.base + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "refresh_token", refresh_token: edgeRt0, client_id: reg.client_id, client_secret: reg.client_secret }),
      })).json()) as { access_token: string; refresh_token: string };
      clk += 2 * 3600 * 1000; // 跨过原第 30 天闲置线（第 30 天 +1h）
      await inst.close();
      inst = await startServer(); // 模拟重启从磁盘恢复前驱
      const edgeReplay = await fetch(inst.base + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "refresh_token", refresh_token: edgeRt0, client_id: reg.client_id, client_secret: reg.client_secret }),
      });
      expect(edgeReplay.status).toBe(200);
      expect((await edgeReplay.json()).refresh_token).toBe(edgeRot.refresh_token);

      // 超过新闲置 30 天上限后，前驱与新 refresh_token 均失效
      clk += 30 * DAY + 1000;
      for (const rtAfterIdle of [edgeRt0, edgeRot.refresh_token]) {
        const failRes = await fetch(inst.base + P + "/oauth/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form({ grant_type: "refresh_token", refresh_token: rtAfterIdle, client_id: reg.client_id, client_secret: reg.client_secret }),
        });
        expect(failRes.status).toBe(400);
        expect((await failRes.json()).error).toBe("invalid_grant");
      }
    } finally {
      await inst.close();
    }
  });

  it("migrates legacy oauth_store.json without losing registration or silently consenting refresh", async () => {
    const legacyNow = Date.parse("2026-06-01T00:00:00.000Z");
    const legacyPath = path.join(tmp, "legacy-oauth.json");
    fs.writeFileSync(legacyPath, JSON.stringify({
      clients: {
        "legacy-client": {
          clientId: "legacy-client",
          clientSecret: "legacy-secret",
          redirectUris: [REDIRECT],
          authMethod: "client_secret_post",
          scope: "bridge:mcp offline_access",
          issuedAt: Math.floor(legacyNow / 1000) - 3600,
          clientName: "LegacyGemini",
        },
      },
      authorizationRequests: {},
      authCodes: {},
      accessTokens: {
        "legacy-at": { clientId: "legacy-client", scope: "bridge:mcp offline_access", resource: `${BASE}${P}/mcp`, expiresAt: legacyNow + 600_000 },
      },
      refreshTokens: {
        "legacy-rt": { clientId: "legacy-client", scope: "bridge:mcp offline_access", resource: `${BASE}${P}/mcp`, expiresAt: legacyNow + 10 * DAY, used: false, revoked: false },
      },
    }));

    let clk = legacyNow;
    const o = new OAuthServer({ baseUrl: BASE, pathSecret: S, storePath: legacyPath, now: () => clk });
    const srv = http.createServer((req, res) => {
      void o.handle(req, res, new URL(req.url!, "http://x")).then((ok) => {
        if (!ok) res.writeHead(404).end();
      });
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;
    try {
      // 旧客户端保留且补齐 grantTypes
      const clients = o.listClients();
      expect(clients).toHaveLength(1);
      expect(clients[0].clientId).toBe("legacy-client");
      expect(clients[0].grantTypes).toEqual(["authorization_code", "refresh_token"]);

      // 旧 access_token 可用到原到期时间
      expect(o.verifyAccessToken("legacy-at")).toBeTruthy();

      // 旧 refresh_token 因无明确离线同意记录，刷新必须失败并引导重新授权
      const legacyRefresh = await fetch(base + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "refresh_token", refresh_token: "legacy-rt", client_id: "legacy-client", client_secret: "legacy-secret" }),
      });
      expect(legacyRefresh.status).toBe(400);
      expect((await legacyRefresh.json()).error).toBe("invalid_grant");

      // 重新同意无需重新注册
      const reauth = await runOAuthFlow(base, { client_id: "legacy-client", client_secret: "legacy-secret" }, { remember: true, deployerCode: o.issueApproveCode().code });
      expect(reauth.status).toBe(200);
      expect(reauth.token?.refresh_token).toBeTruthy();

      // 旧 access_token 过期后自然失效
      clk += 600_001;
      expect(o.verifyAccessToken("legacy-at")).toBeNull();
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });

  it("revokes one grant via local CLI without affecting sibling grant, kills active session & grace window, and audits lifecycle", async () => {
    let clk = Date.parse("2026-07-01T00:00:00.000Z");
    const dataDir = path.join(tmp, "e2e-grants");
    const sockPath = path.join(os.tmpdir(), `al-${process.pid}-${Date.now()}.sock`);
    const bridge = createBridge({
      workspaceRoot: ws,
      publicBaseUrl: BASE,
      pathSecret: S,
      dataDir,
      adminSocketPath: sockPath,
      backupDir: ctx.backupDir,
      jobTempRoot: path.join(tmp, "e2e-g-jobs"),
      jobHomeRoot: path.join(tmp, "e2e-g-homes"),
      now: () => clk,
      port: 0,
    });
    await bridge.listen();
    const o = `http://127.0.0.1:${(bridge.server.address() as { port: number }).port}`;

    const execCli = async (args: string[]) => {
      const stdout: string[] = [];
      const stderr: string[] = [];
      const code = await runCli(args, {
        socketPath: sockPath,
        stdout: (s) => stdout.push(s),
        stderr: (s) => stderr.push(s),
      });
      return { code, stdout: stdout.join("\n"), stderr: stderr.join("\n") };
    };

    try {
      const reg = (await (await fetch(o + P + "/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          redirect_uris: [REDIRECT],
          token_endpoint_auth_method: "client_secret_post",
          grant_types: ["authorization_code", "refresh_token"],
          scope: "bridge:mcp",
          client_name: "GeminiWeb",
        }),
      })).json()) as { client_id: string; client_secret: string };

      // 同一客户端建立两条独立授权 A 和 B（通过本机 CLI approve-code 验证部署者身份）
      const codeA = (JSON.parse((await execCli(["approve-code", "--json"])).stdout) as { code: string }).code;
      const codeB = (JSON.parse((await execCli(["approve-code", "--json"])).stdout) as { code: string }).code;
      const flowA = await runOAuthFlow(o, reg, { remember: true, verifier: "a".repeat(50), deployerCode: codeA });
      const flowB = await runOAuthFlow(o, reg, { remember: true, verifier: "b".repeat(50), deployerCode: codeB });
      const tokA = flowA.token as { access_token: string; refresh_token: string };
      const tokB = flowB.token as { access_token: string; refresh_token: string };

      // 为 A 做一次刷新，使旧 refresh_token 进入前驱保留状态
      const refA = (await (await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "refresh_token", refresh_token: tokA.refresh_token, client_id: reg.client_id, client_secret: reg.client_secret }),
      })).json()) as { access_token: string; refresh_token: string };

      const initMcp = async (accessToken: string) => {
        const res = await fetch(o + P + "/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${accessToken}` },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } }),
        });
        expect(res.status).toBe(200);
        return res.headers.get("mcp-session-id")!;
      };
      const callMcp = (accessToken: string, sid: string, id: number) =>
        fetch(o + P + "/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${accessToken}`, "mcp-session-id": sid },
          body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/list" }),
        });

      const sidA = await initMcp(refA.access_token);
      const sidB = await initMcp(tokB.access_token);

      // 带 CF 透传头的调用落入审计，供 CLI 人类可读输出的 src 渲染断言使用
      const cfCall = await fetch(o + P + "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json", Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${refA.access_token}`, "mcp-session-id": sidA,
          "CF-Connecting-IP": "198.51.100.9", "CF-IPCountry": "US", "CF-Ray": "9a1b2c3d4e5f6071-SJC",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "list_projects", arguments: {} } }),
      });
      expect(cfCall.status).toBe(200);

      // 打开 A 的 SSE 长连接（GET /mcp），验证撤销后会立即断开
      const sseRes = await fetch(o + P + "/mcp", {
        method: "GET",
        headers: { Accept: "text/event-stream", Authorization: `Bearer ${refA.access_token}`, "mcp-session-id": sidA },
      });
      expect(sseRes.status).toBe(200);
      const sseReader = sseRes.body!.getReader();

      // 禁止跨 grant 复用 mcp-session-id
      const cross = await callMcp(tokB.access_token, sidA, 2);
      expect(cross.status).toBe(401);

      // CLI 查看 grants 与 clients（且不泄露任何 token / client_secret / pathSecret）
      const listRes = await execCli(["grants", "list", "--json"]);
      expect(listRes.code).toBe(0);
      expect(listRes.stdout).not.toContain(refA.access_token);
      expect(listRes.stdout).not.toContain(refA.refresh_token);
      expect(listRes.stdout).not.toContain(reg.client_secret);
      expect(listRes.stdout).not.toContain(S);
      const grants = (JSON.parse(listRes.stdout) as { grants: Array<{ grantId: string; activeSessions: number }> }).grants;
      expect(grants).toHaveLength(2);
      expect(grants.every((g) => g.activeSessions === 1)).toBe(true);

      const grantAId = bridge.oauth.verifyAccessToken(refA.access_token)!.grantId!;
      const grantBId = bridge.oauth.verifyAccessToken(tokB.access_token)!.grantId!;
      expect(grantAId).not.toBe(grantBId);
      expect(grantAId.startsWith("grt_")).toBe(true);

      const showRes = await execCli(["grants", "show", grantAId]);
      expect(showRes.code).toBe(0);
      expect(showRes.stdout).toContain("GeminiWeb [自报]");
      expect(showRes.stdout).toContain("后台续期");
      expect(showRes.stdout).not.toContain(S);

      const clientsRes = await execCli(["clients", "list", "--json"]);
      expect(clientsRes.code).toBe(0);
      expect(clientsRes.stdout).not.toContain(reg.client_secret);
      expect(clientsRes.stdout).not.toContain(S);
      const clients = (JSON.parse(clientsRes.stdout) as { clients: Array<{ clientId: string; activeGrants: number }> }).clients;
      expect(clients).toHaveLength(1);
      expect(clients[0].activeGrants).toBe(2);

      // 通过本机 CLI 撤销授权 A（免重启）
      const revRes = await execCli(["grants", "revoke", grantAId, "--json"]);
      expect(revRes.code).toBe(0);
      expect(revRes.stdout).not.toContain(S);
      const revBody = JSON.parse(revRes.stdout) as { revoked: boolean; closedSessions: number };
      expect(revBody).toMatchObject({ revoked: true, closedSessions: 1 });

      // A 的 SSE 长连接立即关闭
      const sseEnd = await sseReader.read();
      expect(sseEnd.done).toBe(true);

      // A 的现有会话、旧宽限窗 refresh_token、新 refresh_token 全部立即失效
      expect((await callMcp(refA.access_token, sidA, 3)).status).toBe(401);
      for (const rt of [tokA.refresh_token, refA.refresh_token]) {
        const r = await fetch(o + P + "/oauth/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form({ grant_type: "refresh_token", refresh_token: rt, client_id: reg.client_id, client_secret: reg.client_secret }),
        });
        expect(r.status).toBe(400);
        expect((await r.json()).error).toBe("invalid_grant");
      }

      // 授权 B 的既有会话与刷新完全不受影响
      expect((await callMcp(tokB.access_token, sidB, 4)).status).toBe(200);
      const refB = await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form({ grant_type: "refresh_token", refresh_token: tokB.refresh_token, client_id: reg.client_id, client_secret: reg.client_secret }),
      });
      expect(refB.status).toBe(200);

      // 审计日志包含 grantId 与 OAuth 生命周期事件，且不含任何敏感凭据；支持按 clientId 前缀过滤到 MCP 调用
      await new Promise<void>((r) => setTimeout(r, 50));
      const auditRes = await execCli(["audit", "--grant", grantAId, "--json"]);
      expect(auditRes.code).toBe(0);
      expect(auditRes.stdout).not.toContain(refA.access_token);
      expect(auditRes.stdout).not.toContain(refA.refresh_token);
      expect(auditRes.stdout).not.toContain(reg.client_secret);
      expect(auditRes.stdout).not.toContain(S);
      const entries = (JSON.parse(auditRes.stdout) as { entries: Array<Record<string, unknown>> }).entries;
      expect(entries.some((e) => e.event === "oauth.grant_created" && e.grantId === grantAId)).toBe(true);
      expect(entries.some((e) => e.event === "oauth.token_refreshed" && e.grantId === grantAId)).toBe(true);
      expect(entries.some((e) => e.event === "oauth.grant_revoked" && e.grantId === grantAId && e.closedSessions === 1)).toBe(true);
      expect(entries.some((e) => e.method === "initialize" && e.grantId === grantAId)).toBe(true);
      expect(entries.some((e) => e.method === "tools/call" && e.src?.ip === "198.51.100.9")).toBe(true);

      // 人类可读输出也渲染访问来源（ip/country/ray）
      const auditHuman = await execCli(["audit", "--grant", grantAId]);
      expect(auditHuman.code).toBe(0);
      expect(auditHuman.stdout).toContain("src=198.51.100.9/US/9a1b2c3d4e5f6071-SJC");

      const byClientId = await execCli(["audit", "--client", reg.client_id.slice(0, 8), "--json"]);
      expect(byClientId.code).toBe(0);
      const clientEntries = (JSON.parse(byClientId.stdout) as { entries: Array<Record<string, unknown>> }).entries;
      expect(clientEntries.some((e) => e.method === "initialize" && e.grantId === grantAId)).toBe(true);
    } finally {
      await bridge.close();
    }
  }, 20000);

  it("audits oauth.token_failed, mcp.auth_failed and replayed refreshes without leaking credentials", async () => {
    const d = fs.mkdtempSync(path.join(tmp, "audit-fail-"));
    const sock = path.join(d, "admin.sock");
    let clk = Date.parse("2026-06-01T00:00:00Z");
    const bridge = createBridge({
      workspaceRoot: ws,
      publicBaseUrl: BASE,
      pathSecret: S,
      dataDir: d,
      adminSocketPath: sock,
      backupDir: path.join(d, "backups"),
      jobTempRoot: path.join(d, "job-tmp"),
      jobHomeRoot: path.join(d, "job-home"),
      now: () => clk,
      port: 0,
    });
    await bridge.listen();
    const port = (bridge.server.address() as AddressInfo).port;
    const o = `http://127.0.0.1:${port}`;
    const cfHeaders = { "CF-Connecting-IP": "203.0.113.42", "CF-IPCountry": "US", "CF-Ray": "8f1234567890abcd-LAX" };
    const execCli = async (args: string[]) => {
      let stdout = "";
      let stderr = "";
      const code = await runCli(args, {
        socketPath: sock,
        stdout: (s) => { stdout += s + "\n"; },
        stderr: (s) => { stderr += s + "\n"; },
      });
      return { code, stdout, stderr };
    };
    try {
      const reg = (await (await fetch(o + P + "/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...cfHeaders },
        body: JSON.stringify({
          redirect_uris: [REDIRECT],
          token_endpoint_auth_method: "client_secret_post",
          grant_types: ["authorization_code", "refresh_token"],
          client_name: "FailAuditClient",
        }),
      })).json()) as { client_id: string; client_secret: string };

      const flow = await runOAuthFlow(o, reg, { remember: true, deployerCode: bridge.oauth.issueApproveCode().code });
      const tok1 = flow.token as { access_token: string; refresh_token: string; expires_in: number };
      expect(tok1.expires_in).toBe(28800);
      const grantId = bridge.oauth.verifyAccessToken(tok1.access_token)!.grantId!;

      // 1) 正常刷新 + 2 小时后重放前驱 refresh_token（记录 replayed: true）
      const ref1 = (await (await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", ...cfHeaders },
        body: form({ grant_type: "refresh_token", refresh_token: tok1.refresh_token, client_id: reg.client_id, client_secret: reg.client_secret }),
      })).json()) as { access_token: string; refresh_token: string };
      clk += 2 * 3600 * 1000;
      const replayRes = await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", ...cfHeaders },
        body: form({ grant_type: "refresh_token", refresh_token: tok1.refresh_token, client_id: reg.client_id, client_secret: reg.client_secret }),
      });
      expect(replayRes.status).toBe(200);

      // 2) 消费 ref1.refresh_token 后，再重放 tok1.refresh_token → 400 + oauth.token_failed(unknown_refresh_token)
      const ref2Res = await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", ...cfHeaders },
        body: form({ grant_type: "refresh_token", refresh_token: ref1.refresh_token, client_id: reg.client_id, client_secret: reg.client_secret }),
      });
      expect(ref2Res.status).toBe(200);
      const ref2 = (await ref2Res.json()) as { access_token: string; refresh_token: string };

      const staleRes = await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", ...cfHeaders },
        body: form({ grant_type: "refresh_token", refresh_token: tok1.refresh_token, client_id: reg.client_id, client_secret: reg.client_secret }),
      });
      expect(staleRes.status).toBe(400);

      // 3) 错误 client_secret → 401 + oauth.token_failed(invalid_client_secret)
      const badSecretRes = await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", ...cfHeaders },
        body: form({ grant_type: "refresh_token", refresh_token: ref2.refresh_token, client_id: reg.client_id, client_secret: "wrong-secret-value" }),
      });
      expect(badSecretRes.status).toBe(401);

      // 4) /mcp 鉴权失败：无 token、未知 token、原型链键名、跨授权 session 复用、过期 access_token
      const missingTok = await fetch(o + P + "/mcp", { method: "POST", headers: { "Content-Type": "application/json", ...cfHeaders }, body: "{}" });
      expect(missingTok.status).toBe(401);
      const bogusToken = "bogus-bearer-token-should-not-leak";
      const badTok = await fetch(o + P + "/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bogusToken}`, ...cfHeaders },
        body: "{}",
      });
      expect(badTok.status).toBe(401);
      // 原型链属性名不得触发 500，且应落失败审计
      const protoMcp = await fetch(o + P + "/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer toString", ...cfHeaders },
        body: "{}",
      });
      expect(protoMcp.status).toBe(401);
      const protoClient = await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", ...cfHeaders },
        body: form({ grant_type: "refresh_token", refresh_token: "toString", client_id: "toString", client_secret: "x" }),
      });
      expect(protoClient.status).toBe(401);
      const protoRt = await fetch(o + P + "/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", ...cfHeaders },
        body: form({ grant_type: "refresh_token", refresh_token: "toString", client_id: reg.client_id, client_secret: reg.client_secret }),
      });
      expect(protoRt.status).toBe(400);

      // 跨授权复用 mcp-session-id → 401 + mcp.auth_failed(session_grant_mismatch)
      const flow2 = await runOAuthFlow(o, reg, { remember: false });
      const tokOther = flow2.token as { access_token: string };
      const initRes = await fetch(o + P + "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${ref2.access_token}`,
          ...cfHeaders,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } }),
      });
      expect(initRes.status).toBe(200);
      const sid1 = initRes.headers.get("mcp-session-id")!;
      const crossSid = await fetch(o + P + "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${tokOther.access_token}`,
          "mcp-session-id": sid1,
          ...cfHeaders,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      });
      expect(crossSid.status).toBe(401);

      clk += 8 * 3600 * 1000 + 1000;
      const expiredTok = await fetch(o + P + "/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${ref2.access_token}`, ...cfHeaders },
        body: "{}",
      });
      expect(expiredTok.status).toBe(401);

      await new Promise<void>((r) => setTimeout(r, 50));
      const auditJson = await execCli(["audit", "--limit", "50", "--json"]);
      expect(auditJson.code).toBe(0);
      // 严禁泄露任何令牌或密钥
      for (const secret of [tok1.access_token, tok1.refresh_token, ref1.refresh_token, ref2.access_token, ref2.refresh_token, tokOther.access_token, reg.client_secret, "wrong-secret-value", bogusToken, S]) {
        expect(auditJson.stdout).not.toContain(secret);
      }
      const entries = (JSON.parse(auditJson.stdout) as { entries: Array<Record<string, unknown>> }).entries;
      expect(entries.some((e) => e.event === "oauth.token_refreshed" && e.grantId === grantId && e.replayed === true && (e.src as Record<string, string>)?.ip === "203.0.113.42")).toBe(true);
      expect(entries.some((e) => e.event === "oauth.token_failed" && e.error === "invalid_grant" && e.reason === "unknown_refresh_token" && e.clientId === reg.client_id)).toBe(true);
      expect(entries.some((e) => e.event === "oauth.token_failed" && e.error === "invalid_client" && e.reason === "invalid_client_secret" && e.clientId === reg.client_id)).toBe(true);
      expect(entries.some((e) => e.event === "oauth.token_failed" && e.error === "invalid_client" && e.reason === "unknown_client")).toBe(true);
      expect(entries.some((e) => e.event === "mcp.auth_failed" && e.reason === "missing_token")).toBe(true);
      expect(entries.some((e) => e.event === "mcp.auth_failed" && e.reason === "unknown_token")).toBe(true);
      expect(entries.some((e) => e.event === "mcp.auth_failed" && e.reason === "session_grant_mismatch")).toBe(true);
      expect(entries.some((e) => e.event === "mcp.auth_failed" && e.reason === "token_expired" && e.grantId === grantId)).toBe(true);

      const auditHuman = await execCli(["audit", "--limit", "50"]);
      expect(auditHuman.code).toBe(0);
      expect(auditHuman.stdout).toContain("oauth.token_failed");
      expect(auditHuman.stdout).toContain("reason=unknown_refresh_token");
      expect(auditHuman.stdout).toContain("replayed=true");
      expect(auditHuman.stdout).toContain("mcp.auth_failed");
    } finally {
      await bridge.close();
    }
  }, 20000);
});

describe("9. Deployer verification (TOTP, local approve-code & rate limiting)", () => {
  async function authorize(
    baseOrigin: string,
    client: { client_id: string; client_secret?: string },
    opts: { remember?: boolean; deployerCode?: string } = {},
  ) {
    const verifier = "t".repeat(50);
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const q = new URLSearchParams({
      response_type: "code",
      client_id: client.client_id,
      redirect_uri: REDIRECT,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    const g = await fetch(`${baseOrigin}${P}/oauth/authorize?${q}`);
    const html = await g.text();
    const cookie = g.headers.get("set-cookie")!.split(";")[0];
    const field = (n: string) => new RegExp(`name="${n}" value="([^"]+)"`).exec(html)![1];
    const p = await fetch(`${baseOrigin}${P}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
      body: form({
        request_id: field("request_id"),
        csrf: field("csrf"),
        decision: "approve",
        ...(opts.remember ? { remember: "1" } : {}),
        ...(opts.deployerCode !== undefined ? { deployer_code: opts.deployerCode } : {}),
      }),
    });
    if (p.status !== 302) return { status: p.status, html: await p.text() };
    const code = new URL(p.headers.get("location")!).searchParams.get("code")!;
    const tokRes = await fetch(`${baseOrigin}${P}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({
        grant_type: "authorization_code",
        code,
        code_verifier: verifier,
        client_id: client.client_id,
        ...(client.client_secret ? { client_secret: client.client_secret } : {}),
      }),
    });
    return { status: tokRes.status, token: (await tokRes.json()) as Record<string, unknown> };
  }

  it("verifies RFC 6238 TOTP with ±1 step tolerance, anti-replay, and Base32 validation", async () => {
    const secret = generateTotpSecret();
    const bytes = decodeBase32(secret);
    const t = Date.parse("2026-08-01T12:00:00.000Z");
    const step = Math.floor(t / 1000 / 30);
    const cur = computeTotp(bytes, step);
    const prev = computeTotp(bytes, step - 1);
    const far = computeTotp(bytes, step - 2);

    const ok = verifyTotp(bytes, cur, t);
    expect(ok).toEqual({ ok: true, step });
    // 同一步长防重放
    expect(verifyTotp(bytes, cur, t, ok.step).ok).toBe(false);
    // 允许 ±1 步长容错，但拒绝 ±2
    expect(verifyTotp(bytes, prev, t).ok).toBe(true);
    expect(verifyTotp(bytes, far, t).ok).toBe(false);
    // 非法 Base32 拒启
    expect(() => decodeBase32("NOT_VALID_BASE32!!")).toThrow(/Invalid Base32/);
    expect(() => decodeBase32("AAAA")).toThrow(/at least 16 bytes/);

    // CLI totp-init 输出有效密钥与 otpauth URI
    const out: string[] = [];
    const code = await runCli(["totp-init", "--label", "TestAirlock", "--json"], { stdout: (s) => out.push(s) });
    expect(code).toBe(0);
    const parsed = JSON.parse(out.join("\n")) as { secret: string; uri: string; envLine: string };
    expect(decodeBase32(parsed.secret).length).toBeGreaterThanOrEqual(16);
    expect(parsed.uri).toContain("otpauth://totp/");
    expect(parsed.envLine).toBe(`ADMIN_TOTP_SECRET=${parsed.secret}`);
  });

  it("blocks unverified remember=1, enforces single-use/expiring local approve-code", async () => {
    let clk = Date.parse("2026-08-02T00:00:00.000Z");
    const dataDir = path.join(tmp, "e2e-deployer-local");
    const sockPath = path.join(os.tmpdir(), `al-dl-${process.pid}-${Date.now()}.sock`);
    const bridge = createBridge({
      workspaceRoot: ws,
      publicBaseUrl: BASE,
      pathSecret: S,
      dataDir,
      adminSocketPath: sockPath,
      backupDir: ctx.backupDir,
      jobTempRoot: path.join(tmp, "e2e-dl-jobs"),
      jobHomeRoot: path.join(tmp, "e2e-dl-homes"),
      now: () => clk,
      port: 0,
    });
    await bridge.listen();
    const o = `http://127.0.0.1:${(bridge.server.address() as { port: number }).port}`;
    try {
      const reg = (await (await fetch(o + P + "/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "client_secret_post", grant_types: ["authorization_code", "refresh_token"] }),
      })).json()) as { client_id: string; client_secret: string };

      // 未验证部署者身份时，仅临时使用（不勾选 remember）允许通过
      const eph = await authorize(o, reg, { remember: false });
      expect(eph.status).toBe(200);
      expect(eph.token?.refresh_token).toBeUndefined();

      // 未填批准码却勾选 remember=1 必须被拒绝
      const denied = await authorize(o, reg, { remember: true });
      expect(denied.status).toBe(400);
      expect(denied.html).toContain("Deployer verification required");

      // 通过本机 CLI 签发一次性批准码，验证通过并记录 offlineApprovedBy=local_admin
      const out1: string[] = [];
      expect(await runCli(["approve-code", "--json"], { socketPath: sockPath, stdout: (s) => out1.push(s) })).toBe(0);
      const approveCode = (JSON.parse(out1.join("\n")) as { code: string }).code;

      const ok = await authorize(o, reg, { remember: true, deployerCode: approveCode });
      expect(ok.status).toBe(200);
      expect(ok.token?.refresh_token).toBeTruthy();
      const grantId = bridge.oauth.verifyAccessToken(String(ok.token!.access_token))!.grantId!;
      expect(bridge.oauth.getGrant(grantId)?.offlineApprovedBy).toBe("local_admin");

      // 同一批准码不可重复使用（单次消费）
      const replay = await authorize(o, reg, { remember: true, deployerCode: approveCode });
      expect(replay.status).toBe(400);
      expect(replay.html).toContain("Invalid or expired verification code");

      // 过期批准码（超过 5 分钟）必须失败
      const expiredCode = bridge.oauth.issueApproveCode().code;
      clk += 5 * 60 * 1000 + 1;
      const expRes = await authorize(o, reg, { remember: true, deployerCode: expiredCode });
      expect(expRes.status).toBe(400);

      // 审计日志不含批准码明文，且记录了失败与成功验证方式
      await new Promise<void>((r) => setTimeout(r, 50));
      const auditRaw = fs.readFileSync(path.join(dataDir, "audit.log"), "utf8");
      expect(auditRaw).not.toContain(approveCode);
      expect(auditRaw).not.toContain(approveCode.replace("-", ""));
      const entries = auditRaw.trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
      expect(entries.some((e) => e.event === "oauth.authz_denied" && e.reason === "deployer_auth_required")).toBe(true);
      expect(entries.some((e) => e.event === "oauth.grant_created" && e.verifiedBy === "local_approve_code")).toBe(true);
    } finally {
      await bridge.close();
    }
  });

  it("enforces strict mode + TOTP anti-replay across restarts + rate limiting without leaking secrets", async () => {
    let clk = Date.parse("2026-08-03T10:00:00.000Z");
    const totpSecret = generateTotpSecret();
    const totpBytes = decodeBase32(totpSecret);
    const dataDir = path.join(tmp, "e2e-deployer-totp");
    const sockPath = path.join(os.tmpdir(), `al-dt-${process.pid}-${Date.now()}.sock`);
    const startBridge = async () => {
      const b = createBridge({
        workspaceRoot: ws,
        publicBaseUrl: BASE,
        pathSecret: S,
        dataDir,
        adminSocketPath: sockPath,
        adminTotpSecret: totpSecret,
        requireDeployerAuth: true,
        backupDir: ctx.backupDir,
        jobTempRoot: path.join(tmp, "e2e-dt-jobs"),
        jobHomeRoot: path.join(tmp, "e2e-dt-homes"),
        now: () => clk,
        port: 0,
      });
      await b.listen();
      const base = `http://127.0.0.1:${(b.server.address() as { port: number }).port}`;
      return { b, base };
    };

    let inst = await startBridge();
    try {
      const reg = (await (await fetch(inst.base + P + "/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "client_secret_post", grant_types: ["authorization_code", "refresh_token"] }),
      })).json()) as { client_id: string; client_secret: string };

      // 严格模式下，不填验证码连临时连接也会被拒
      const strictDenied = await authorize(inst.base, reg, { remember: false });
      expect(strictDenied.status).toBe(400);

      // 有效 6 位 TOTP 批准记住此连接
      const step = Math.floor(clk / 1000 / 30);
      const totpCode = computeTotp(totpBytes, step);
      const ok = await authorize(inst.base, reg, { remember: true, deployerCode: totpCode });
      expect(ok.status).toBe(200);
      expect(ok.token?.refresh_token).toBeTruthy();
      const grantId = inst.b.oauth.verifyAccessToken(String(ok.token!.access_token))!.grantId!;
      expect(inst.b.oauth.getGrant(grantId)?.offlineApprovedBy).toBe("verified_consent_page");

      // 重启服务后，同一 30 秒步长的 TOTP 重放仍被拒绝
      await inst.b.close();
      inst = await startBridge();
      const totpReplay = await authorize(inst.base, reg, { remember: true, deployerCode: totpCode });
      expect(totpReplay.status).toBe(400);

      // 连续失败 5 次后触发 429 限流（上面 totpReplay 已算 1 次，再错 4 次）
      for (let i = 0; i < 4; i++) {
        const bad = await authorize(inst.base, reg, { remember: false, deployerCode: "000000" });
        expect(bad.status).toBe(400);
      }
      const limited = await authorize(inst.base, reg, { remember: false, deployerCode: "000000" });
      expect(limited.status).toBe(429);

      // 重启后限流窗口依然生效，但本机高熵 approve-code 不被 TOTP 限流自锁
      await inst.b.close();
      inst = await startBridge();
      const stillLimited = await authorize(inst.base, reg, { remember: false, deployerCode: "000000" });
      expect(stillLimited.status).toBe(429);
      const emergencyCode = inst.b.oauth.issueApproveCode().code;
      const emergencyOk = await authorize(inst.base, reg, { remember: false, deployerCode: emergencyCode });
      expect(emergencyOk.status).toBe(200);

      // 推进 10 分钟后新步长 TOTP 验证通过
      clk += 10 * 60 * 1000 + 1000;
      const nextCode = computeTotp(totpBytes, Math.floor(clk / 1000 / 30));
      const recovered = await authorize(inst.base, reg, { remember: false, deployerCode: nextCode });
      expect(recovered.status).toBe(200);

      // 审计日志不泄露 TOTP 密钥或验证码明文
      await new Promise<void>((r) => setTimeout(r, 50));
      const auditRaw = fs.readFileSync(path.join(dataDir, "audit.log"), "utf8");
      expect(auditRaw).not.toContain(totpSecret);
      expect(auditRaw).not.toContain(totpCode);
      expect(auditRaw).not.toContain(nextCode);
      const entries = auditRaw.trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
      expect(entries.some((e) => e.event === "oauth.authz_denied" && e.reason === "rate_limited")).toBe(true);
      expect(entries.some((e) => e.event === "oauth.grant_created" && e.verifiedBy === "totp")).toBe(true);
    } finally {
      await inst.b.close();
    }
  });
});
