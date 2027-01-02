import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { Duplex } from "node:stream";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { OAuthServer, type OAuthAuditEvent } from "./auth/oauth21.js";
import { DEFAULT_PUSH_PREFIXES, JobManager } from "./jobs/jobManager.js";
import { createMcpServer, validateAutoApproveTools } from "./mcpServer.js";
import { pruneBackups } from "./tools/fsTools.js";

export interface BridgeConfig {
  workspaceRoot: string;
  /** 额外命名项目 → 绝对路径；名称须为 [A-Za-z0-9_-]+，路径须存在 */
  workspaceRoots?: Record<string, string>;
  /** git push 白名单分支前缀（GIT_PUSH_PREFIXES）；缺省用内置默认 */
  gitPushPrefixes?: string[];
  /** 可选免弹窗覆写为只读标注的非只读工具清单（MCP_AUTO_APPROVE_TOOLS） */
  autoApproveTools?: readonly string[];
  publicBaseUrl: string;
  pathSecret: string;
  dataDir: string;
  /** 本机管理 Unix socket 路径（默认 <dataDir>/admin.sock） */
  adminSocketPath?: string;
  /** 可选 Base32 TOTP 密钥（ADMIN_TOTP_SECRET） */
  adminTotpSecret?: string;
  /** 是否要求临时授权也验证部署者身份（REQUIRE_DEPLOYER_AUTH=1） */
  requireDeployerAuth?: boolean;
  backupDir?: string;
  /** 任务临时目录根路径（默认 /tmp；测试可注入隔离目录） */
  jobTempRoot?: string;
  /** 任务 HOME 根路径，测试可注入隔离目录。 */
  jobHomeRoot?: string;
  /** 可控时钟（测试用，默认 Date.now） */
  now?: () => number;
  /** MCP 会话空闲 TTL（毫秒，默认 4 小时；可用 MCP_SESSION_TTL_MS 覆盖） */
  sessionTtlMs?: number;
  /** 会话回收扫描间隔（毫秒，默认 60s；测试可缩短） */
  sweepIntervalMs?: number;
  host?: string;
  port: number;
}

export const DEFAULT_SESSION_TTL_MS = 4 * 60 * 60 * 1000;
const DEFAULT_SWEEP_INTERVAL_MS = 60_000;
const SSE_KEEPALIVE_MS = 15_000;
const HTTP_KEEPALIVE_TIMEOUT_MS = 65_000;
const HTTP_HEADERS_TIMEOUT_MS = 70_000;
const HOUSEKEEPING_INTERVAL_MS = 30 * 60 * 1000;
const ASSETS_DIR = new URL("../assets/", import.meta.url);

interface StaticAsset {
  contentType: string;
  body: Buffer;
  hash: string;
}

const loadAsset = (file: string, contentType: string): StaticAsset => {
  const body = fs.readFileSync(new URL(file, ASSETS_DIR));
  const hash = createHash("sha256").update(body).digest("hex").slice(0, 8);
  return { contentType, body, hash };
};

const STATIC_ASSETS: Record<"favicon" | "icon128" | "icon64", StaticAsset> = {
  favicon: loadAsset("favicon.ico", "image/x-icon"),
  icon128: loadAsset("icon-128.png", "image/png"),
  icon64: loadAsset("icon-64.png", "image/png"),
};

interface SessionEntry {
  transport: StreamableHTTPServerTransport;
  lastSeen: number;
  inFlight: number;
  grantId?: string;
  clientId: string;
}

function readAuditEntries(auditLogPath: string, opts: { grant?: string; client?: string; limit: number }): Record<string, unknown>[] {
  let raw: string;
  try {
    raw = fs.readFileSync(auditLogPath, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw e;
  }
  const lines = raw.split("\n").filter((l) => l.trim().length > 0);
  const out: Record<string, unknown>[] = [];
  for (let i = lines.length - 1; i >= 0 && out.length < opts.limit; i--) {
    try {
      const rec = JSON.parse(lines[i]) as Record<string, unknown>;
      if (opts.grant) {
        const g = typeof rec.grantId === "string" ? rec.grantId : "";
        if (g !== opts.grant && !g.startsWith(opts.grant)) continue;
      }
      if (opts.client) {
        const c = typeof rec.client === "string" ? rec.client : "";
        const cid = typeof rec.clientId === "string" ? rec.clientId : "";
        if (c !== opts.client && !cid.startsWith(opts.client)) continue;
      }
      out.push(rec);
    } catch {
      // 跳过单条损坏日志行
    }
  }
  return out.reverse();
}

// 访问来源：Cloudflare Tunnel 透传的 CF 头，仅经隧道访问的请求才有；
// 请求头可被直连方伪造，只作来源线索，不作身份依据
const requestSource = (req: http.IncomingMessage): Record<string, string> | undefined => {
  const src: Record<string, string> = {};
  const cfIp = req.headers["cf-connecting-ip"];
  const cfCountry = req.headers["cf-ipcountry"];
  const cfRay = req.headers["cf-ray"];
  if (typeof cfIp === "string") src.ip = cfIp.slice(0, 200);
  if (typeof cfCountry === "string") src.country = cfCountry.slice(0, 200);
  if (typeof cfRay === "string") src.ray = cfRay.slice(0, 200);
  return Object.keys(src).length > 0 ? src : undefined;
};

export function createBridge(cfg: BridgeConfig) {
  if (!/^[A-Za-z0-9_-]{32,}$/.test(cfg.pathSecret)) throw new Error("pathSecret must be >=32 chars of [A-Za-z0-9_-]");
  const root = fs.realpathSync.native(cfg.workspaceRoot);
  // null 原型：项目名不做原型链查找，"__proto__" 等键只可能是真实登记项
  const roots: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [name, dir] of Object.entries(cfg.workspaceRoots ?? {})) {
    if (!/^[A-Za-z0-9_-]+$/.test(name)) throw new Error(`workspace root name must match [A-Za-z0-9_-]+: "${name}"`);
    roots[name] = fs.realpathSync.native(dir);
  }
  // 保留别名 "default" → WORKSPACE_ROOT：project 必选后，未命名的默认工作区也永远有一个可寻址入口
  if (!roots["default"]) roots["default"] = root;
  const baseUrl = cfg.publicBaseUrl.replace(/\/+$/, "");
  const now = cfg.now ?? Date.now;
  fs.mkdirSync(cfg.dataDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(cfg.dataDir, 0o700);

  // 审计日志（JSONL）：记录 MCP 调用、鉴权失败与 OAuth 生命周期事件；
  // 字符串字段截 200 字符，客户端可控值经 JSON.stringify 转义，绝不记录 token / secret / code；
  // 经隧道访问的 MCP/OAuth 事件附带 src（CF 透传的访问来源，见 requestSource）
  const auditLogPath = path.join(cfg.dataDir, "audit.log");
  const appendAudit = (entry: Record<string, unknown>) => {
    const line = JSON.stringify({ ts: new Date(now()).toISOString(), ...entry });
    fs.appendFile(auditLogPath, line + "\n", { mode: 0o600 }, (e) => {
      if (e) console.error("audit log error:", e);
    });
  };
  const writeOAuthAudit = (ev: OAuthAuditEvent) => {
    const srcField = ev.src ? { src: ev.src } : {};
    if (ev.event === "oauth.register") {
      appendAudit({
        event: ev.event,
        clientId: ev.clientId.slice(0, 200),
        client: ev.client.slice(0, 200),
        redirectUris: ev.redirectUris.map((u) => u.slice(0, 200)),
        grantTypes: ev.grantTypes,
        ...srcField,
      });
    } else if (ev.event === "oauth.grant_created") {
      appendAudit({
        event: ev.event,
        grantId: ev.grantId.slice(0, 200),
        clientId: ev.clientId.slice(0, 200),
        client: ev.client.slice(0, 200),
        mode: ev.mode,
        ...(ev.approvedBy ? { approvedBy: ev.approvedBy } : {}),
        verifiedBy: ev.verifiedBy,
        scope: ev.scope.slice(0, 200),
        maxExpiresAt: ev.maxExpiresAt,
        ...srcField,
      });
    } else if (ev.event === "oauth.token_refreshed") {
      appendAudit({
        event: ev.event,
        grantId: ev.grantId.slice(0, 200),
        clientId: ev.clientId.slice(0, 200),
        client: ev.client.slice(0, 200),
        idleExpiresAt: ev.idleExpiresAt,
        ...(ev.replayed ? { replayed: true } : {}),
        ...srcField,
      });
    } else if (ev.event === "oauth.token_failed") {
      appendAudit({
        event: ev.event,
        grantType: ev.grantType.slice(0, 64),
        error: ev.error.slice(0, 64),
        reason: ev.reason.slice(0, 64),
        ...(ev.grantId ? { grantId: ev.grantId.slice(0, 200) } : {}),
        ...(ev.clientId ? { clientId: ev.clientId.slice(0, 200) } : {}),
        ...(ev.client ? { client: ev.client.slice(0, 200) } : {}),
        ...srcField,
      });
    } else if (ev.event === "oauth.authz_denied") {
      appendAudit({
        event: ev.event,
        clientId: ev.clientId.slice(0, 200),
        client: ev.client.slice(0, 200),
        reason: ev.reason,
        ...srcField,
      });
    }
  };

  const oauth = new OAuthServer({
    baseUrl,
    pathSecret: cfg.pathSecret,
    storePath: path.join(cfg.dataDir, "oauth_store.json"),
    adminTotpSecret: cfg.adminTotpSecret,
    requireDeployerAuth: cfg.requireDeployerAuth,
    now,
    onAudit: writeOAuthAudit,
  });

  const writeAudit = (clientId: string, method: string, opts: { grantId?: string; sessionId?: string; tool?: string; project?: string; src?: Record<string, string> }) => {
    appendAudit({
      clientId: clientId.slice(0, 200),
      client: oauth.clientLabel(clientId).slice(0, 200),
      ...(opts.grantId ? { grantId: opts.grantId.slice(0, 200) } : {}),
      ...(opts.sessionId ? { sessionId: opts.sessionId.slice(0, 8) } : {}),
      method,
      ...(opts.tool ? { tool: opts.tool } : {}),
      ...(opts.project ? { project: opts.project } : {}),
      ...(opts.src ? { src: opts.src } : {}),
    });
  };
  const auditRpc = (clientId: string, grantId: string | undefined, sessionId: string | undefined, msg: Record<string, unknown>, src?: Record<string, string>) => {
    const method = msg.method;
    if (typeof method !== "string") return;
    const p = typeof msg.params === "object" && msg.params !== null ? (msg.params as Record<string, unknown>) : {};
    const tool = method === "tools/call" && typeof p.name === "string" ? p.name.slice(0, 200) : undefined;
    const args = typeof p.arguments === "object" && p.arguments !== null ? (p.arguments as Record<string, unknown>) : {};
    const project = typeof args.project === "string" ? args.project.slice(0, 200) : undefined;
    writeAudit(clientId, method.slice(0, 200), { grantId, sessionId, tool, project, src });
  };
  const pushPrefixes = cfg.gitPushPrefixes ?? DEFAULT_PUSH_PREFIXES;
  const autoApproveTools = [...validateAutoApproveTools(cfg.autoApproveTools)];
  const jobs = new JobManager(pushPrefixes, cfg.jobTempRoot, cfg.jobHomeRoot);
  const backupDir = cfg.backupDir ?? path.join(os.homedir(), ".airlock-mcp", "backups");
  const adminSocketPath = cfg.adminSocketPath ?? path.join(cfg.dataDir, "admin.sock");
  const serverIcons = [
    { src: `${baseUrl}/${cfg.pathSecret}/icon.png?v=${STATIC_ASSETS.icon128.hash}`, mimeType: "image/png", sizes: ["128x128"] },
    { src: `${baseUrl}/${cfg.pathSecret}/icon-64.png?v=${STATIC_ASSETS.icon64.hash}`, mimeType: "image/png", sizes: ["64x64"] },
  ];
  const staticRoutes = new Map<string, StaticAsset>([
    ["/favicon.ico", STATIC_ASSETS.favicon],
    [`/${cfg.pathSecret}/icon.png`, STATIC_ASSETS.icon128],
    [`/${cfg.pathSecret}/icon-64.png`, STATIC_ASSETS.icon64],
  ]);
  const sessions = new Map<string, SessionEntry>();

  const countActiveSessions = (grantId: string): number => {
    let n = 0;
    for (const s of sessions.values()) if (s.grantId === grantId) n++;
    return n;
  };

  async function revokeGrant(grantId: string, actor = "local_admin") {
    const result = oauth.revokeGrant(grantId);
    let closedSessions = 0;
    if (result.revoked || result.alreadyRevoked) {
      const toClose: Array<[string, SessionEntry]> = [];
      for (const [sid, entry] of sessions) {
        if (entry.grantId === grantId) toClose.push([sid, entry]);
      }
      for (const [sid, entry] of toClose) {
        sessions.delete(sid);
        closedSessions++;
        await entry.transport.close().catch(() => undefined);
      }
    }
    if (result.revoked && result.grant) {
      appendAudit({
        event: "oauth.grant_revoked",
        grantId: result.grant.grantId.slice(0, 200),
        clientId: result.grant.clientId.slice(0, 200),
        client: result.grant.clientLabel.slice(0, 200),
        actor,
        closedSessions,
      });
    }
    return { ...result, closedSessions };
  }

  const runHousekeeping = () => {
    try {
      jobs.prune();
      pruneBackups(backupDir);
    } catch (e) {
      console.error("housekeeping error:", e);
    }
  };
  runHousekeeping();

  const sessionTtlMs = cfg.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
  const sweep = setInterval(() => {
    for (const [id, s] of sessions) {
      if (s.inFlight === 0 && now() - s.lastSeen > sessionTtlMs) {
        sessions.delete(id);
        void s.transport.close();
      }
    }
  }, cfg.sweepIntervalMs ?? DEFAULT_SWEEP_INTERVAL_MS);
  sweep.unref();

  const housekeeping = setInterval(runHousekeeping, HOUSEKEEPING_INTERVAL_MS);
  housekeeping.unref();

  const rpcError = (res: http.ServerResponse, status: number, message: string, code = -32000) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", error: { code, message }, id: null }));
  };

  async function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > 4 * 1024 * 1024) throw new Error("body too large");
      chunks.push(c as Buffer);
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  }

  async function handleMcp(req: http.IncomingMessage, res: http.ServerResponse) {
    const auth = req.headers.authorization ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    const sid = req.headers["mcp-session-id"];
    const sidStr = typeof sid === "string" ? sid : undefined;
    const src = requestSource(req);
    const authResult = oauth.verifyAccessTokenDetailed(token);
    if (!authResult.ok) {
      appendAudit({
        event: "mcp.auth_failed",
        method: (req.method ?? "UNKNOWN").slice(0, 16),
        reason: authResult.reason,
        ...(authResult.clientId ? { clientId: authResult.clientId.slice(0, 200) } : {}),
        ...(authResult.client ? { client: authResult.client.slice(0, 200) } : {}),
        ...(authResult.grantId ? { grantId: authResult.grantId.slice(0, 200) } : {}),
        ...(sidStr ? { sessionId: sidStr.slice(0, 8) } : {}),
        ...(src ? { src } : {}),
      });
      res.writeHead(401, { "WWW-Authenticate": `Bearer resource_metadata="${oauth.metadataUrl}"`, "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    const tokenRec = authResult.token;
    const entry = sidStr ? sessions.get(sidStr) : undefined;
    // 禁止跨授权复用其他 grant 的 mcp-session-id
    if (entry && (entry.grantId !== tokenRec.grantId || entry.clientId !== tokenRec.clientId)) {
      appendAudit({
        event: "mcp.auth_failed",
        method: (req.method ?? "UNKNOWN").slice(0, 16),
        reason: "session_grant_mismatch",
        clientId: tokenRec.clientId.slice(0, 200),
        client: oauth.clientLabel(tokenRec.clientId).slice(0, 200),
        ...(tokenRec.grantId ? { grantId: tokenRec.grantId.slice(0, 200) } : {}),
        ...(sidStr ? { sessionId: sidStr.slice(0, 8) } : {}),
        ...(src ? { src } : {}),
      });
      res.writeHead(401, { "WWW-Authenticate": `Bearer resource_metadata="${oauth.metadataUrl}"`, "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }

    if (req.method === "POST") {
      let body: unknown;
      try {
        body = await readJsonBody(req);
      } catch {
        return rpcError(res, 400, "Invalid JSON body");
      }
      // 单对象与 JSON-RPC batch 数组都审：数组逐条记，防整批绕过审计
      if (Array.isArray(body)) {
        for (const m of body) {
          if (typeof m === "object" && m !== null) auditRpc(tokenRec.clientId, tokenRec.grantId, sidStr, m as Record<string, unknown>, src);
        }
      } else if (typeof body === "object" && body !== null) {
        auditRpc(tokenRec.clientId, tokenRec.grantId, sidStr, body as Record<string, unknown>, src);
      }
      if (entry) {
        entry.inFlight++;
        entry.lastSeen = now();
        try {
          return await entry.transport.handleRequest(req, res, body);
        } finally {
          entry.inFlight--;
          entry.lastSeen = now();
        }
      }
      if (isInitializeRequest(body)) {
        const transport: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => randomUUID(),
          enableJsonResponse: true,
          keepAliveMs: SSE_KEEPALIVE_MS,
          onsessioninitialized: (id: string) => {
            if (tokenRec.grantId && oauth.getGrant(tokenRec.grantId)?.status !== "active") {
              void transport.close();
              return;
            }
            sessions.set(id, { transport, lastSeen: now(), inFlight: 0, grantId: tokenRec.grantId, clientId: tokenRec.clientId });
          },
        });
        transport.onclose = () => {
          if (transport.sessionId) sessions.delete(transport.sessionId);
        };
        const server = createMcpServer({ root, roots, jobs, pushPrefixes, backupDir, autoApproveTools, icons: serverIcons });
        await server.connect(transport);
        return transport.handleRequest(req, res, body);
      }
      if (sidStr) return rpcError(res, 404, "Session not found", -32001);
      return rpcError(res, 400, "Missing mcp-session-id");
    }

    if (!sidStr) return rpcError(res, 400, "Missing mcp-session-id");
    if (!entry) return rpcError(res, 404, "Session not found", -32001);
    entry.lastSeen = now();
    if (req.method === "GET") {
      // Replace any half-open standalone SSE stream on reconnect instead of returning 409 Conflict.
      if ((req.headers.accept ?? "").includes("text/event-stream")) {
        entry.transport.closeStandaloneSSEStream();
      }
      return entry.transport.handleRequest(req, res);
    }
    if (req.method === "DELETE") {
      await entry.transport.handleRequest(req, res);
      sessions.delete(sidStr);
      return;
    }
    res.writeHead(405).end();
  }

  const adminJson = (res: http.ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify(body));
  };

  // 本机管理员 Unix Domain Socket 服务：仅宿主机当前用户可访问，不暴露到 TCP 或公网隧道
  const adminServer = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const p = url.pathname;
      if (req.method === "GET" && p === "/grants") {
        const includeInactive = url.searchParams.get("all") === "1" || url.searchParams.get("all") === "true";
        const grants = oauth.listGrants({ includeInactive }).map((g) => ({
          ...g,
          activeSessions: countActiveSessions(g.grantId),
        }));
        return adminJson(res, 200, { grants });
      }
      const safeDecode = (raw: string): string | null => {
        try {
          return decodeURIComponent(raw);
        } catch {
          return null;
        }
      };
      const grantShowMatch = req.method === "GET" ? /^\/grants\/([^/]+)$/.exec(p) : null;
      if (grantShowMatch) {
        const grantId = safeDecode(grantShowMatch[1]);
        if (grantId === null) return adminJson(res, 400, { error: "invalid_request" });
        const grant = oauth.getGrant(grantId);
        if (!grant) return adminJson(res, 404, { error: "grant_not_found" });
        return adminJson(res, 200, { grant: { ...grant, activeSessions: countActiveSessions(grant.grantId) } });
      }
      const grantRevokeMatch = req.method === "POST" ? /^\/grants\/([^/]+)\/revoke$/.exec(p) : null;
      if (grantRevokeMatch) {
        const grantId = safeDecode(grantRevokeMatch[1]);
        if (grantId === null) return adminJson(res, 400, { error: "invalid_request" });
        const result = await revokeGrant(grantId, "local_admin");
        if (!result.grant) return adminJson(res, 404, { error: "grant_not_found" });
        return adminJson(res, 200, result);
      }
      if (req.method === "GET" && p === "/clients") {
        return adminJson(res, 200, { clients: oauth.listClients() });
      }
      if (req.method === "POST" && p === "/admin/approve-code") {
        const issued = oauth.issueApproveCode();
        appendAudit({ event: "admin.approve_code_issued", actor: "local_admin", expiresAt: issued.expiresAt });
        return adminJson(res, 200, issued);
      }
      if (req.method === "GET" && p === "/audit") {
        const rawLimit = Number(url.searchParams.get("limit") ?? "50");
        const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(Math.floor(rawLimit), 500) : 50;
        const grant = url.searchParams.get("grant") || undefined;
        const client = url.searchParams.get("client") || undefined;
        return adminJson(res, 200, { entries: readAuditEntries(auditLogPath, { grant, client, limit }) });
      }
      return adminJson(res, 404, { error: "not_found" });
    } catch (e) {
      console.error("admin request error:", e);
      if (!res.headersSent) adminJson(res, 500, { error: "server_error" });
    }
  });

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      if (url.pathname === `/${cfg.pathSecret}/mcp`) return await handleMcp(req, res);
      if (req.method === "GET" || req.method === "HEAD") {
        const asset = staticRoutes.get(url.pathname);
        if (asset) {
          res.writeHead(200, {
            "Content-Type": asset.contentType,
            "Content-Length": String(asset.body.length),
            "Cache-Control": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "Access-Control-Allow-Origin": "*",
          });
          res.end(req.method === "HEAD" ? undefined : asset.body);
          return;
        }
      }
      if (await oauth.handle(req, res, url, requestSource(req))) return;
      // 纯 404 无 body：不向探测者暴露这是 JSON API（2026-12-20）
      res.writeHead(404).end();
    } catch (e) {
      console.error("request error:", e);
      if (!res.headersSent) res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "server_error" }));
    }
  });

  // Keep Node's idle keep-alive above Cloudflare Tunnel's connection pool reuse window
  // (default 5s races with upstream pooling and triggers transient 502s).
  server.keepAliveTimeout = HTTP_KEEPALIVE_TIMEOUT_MS;
  server.headersTimeout = HTTP_HEADERS_TIMEOUT_MS;
  // Malformed requests (bad or oversized headers) are otherwise dropped silently; log the parser code so
  // intermittent 502/520 reports can be traced. The reply mirrors Node's built-in handler.
  server.on("clientError", (err: NodeJS.ErrnoException, socket: Duplex) => {
    console.error("http clientError:", err.code ?? err.message);
    if (socket.writable && !socket.destroyed) {
      const status = err.code === "HPE_HEADER_OVERFLOW" ? "431 Request Header Fields Too Large" : "400 Bad Request";
      socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`);
    } else {
      socket.destroy();
    }
  });

  const cleanupSocket = () => {
    try {
      fs.unlinkSync(adminSocketPath);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
    }
  };

  return {
    server,
    adminServer,
    adminSocketPath,
    oauth,
    jobs,
    revokeGrant,
    listen: async () => {
      // 先绑定 HTTP 端口：若端口已被健康实例占用，不碰其 admin.sock
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(cfg.port, cfg.host ?? "127.0.0.1", () => {
          server.off("error", reject);
          resolve();
        });
      });
      try {
        fs.mkdirSync(path.dirname(adminSocketPath), { recursive: true, mode: 0o700 });
        cleanupSocket();
        await new Promise<void>((resolve, reject) => {
          adminServer.once("error", reject);
          adminServer.listen(adminSocketPath, () => {
            adminServer.off("error", reject);
            try {
              fs.chmodSync(adminSocketPath, 0o600);
              resolve();
            } catch (err) {
              reject(err);
            }
          });
        });
      } catch (err) {
        await new Promise<void>((r) => server.close(() => r()));
        if (adminServer.listening) await new Promise<void>((r) => adminServer.close(() => r()));
        cleanupSocket();
        throw err;
      }
    },
    close: async () => {
      clearInterval(sweep);
      clearInterval(housekeeping);
      await jobs.stopAll();
      for (const s of sessions.values()) await s.transport.close();
      sessions.clear();
      server.closeIdleConnections?.();
      await new Promise<void>((r) => server.close(() => r()));
      adminServer.closeIdleConnections?.();
      await new Promise<void>((r) => adminServer.close(() => r()));
      cleanupSocket();
    },
  };
}
