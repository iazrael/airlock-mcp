import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { OAuthServer } from "./auth/oauth21.js";
import { DEFAULT_PUSH_PREFIXES, JobManager } from "./jobs/jobManager.js";
import { createMcpServer } from "./mcpServer.js";
import { pruneBackups } from "./tools/fsTools.js";

export interface BridgeConfig {
  workspaceRoot: string;
  /** 额外命名项目 → 绝对路径；名称须为 [A-Za-z0-9_-]+，路径须存在 */
  workspaceRoots?: Record<string, string>;
  /** git push 白名单分支前缀（GIT_PUSH_PREFIXES）；缺省用内置默认 */
  gitPushPrefixes?: string[];
  publicBaseUrl: string;
  pathSecret: string;
  dataDir: string;
  backupDir?: string;
  /** 任务临时目录根路径（默认 /tmp；测试可注入隔离目录） */
  jobTempRoot?: string;
  /** 任务 HOME 根路径，测试可注入隔离目录。 */
  jobHomeRoot?: string;
  host?: string;
  port: number;
}

const SESSION_TTL_MS = 30 * 60 * 1000;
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
}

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
  const oauth = new OAuthServer({ baseUrl, pathSecret: cfg.pathSecret, storePath: path.join(cfg.dataDir, "oauth_store.json") });
  fs.mkdirSync(cfg.dataDir, { recursive: true, mode: 0o700 });
  // 审计日志（JSONL）：谁(clientName/clientId 前 8 位)、何时、调了什么 JSON-RPC method / 工具 / 项目；
  // 字段一律截 200 字符，客户端可控值经 JSON.stringify 转义，不会破坏单行格式
  const auditLogPath = path.join(cfg.dataDir, "audit.log");
  const writeAudit = (clientId: string, method: string, tool?: string, project?: string) => {
    const line = JSON.stringify({
      ts: new Date().toISOString(),
      client: oauth.clientLabel(clientId),
      method,
      ...(tool ? { tool } : {}),
      ...(project ? { project } : {}),
    });
    fs.appendFile(auditLogPath, line + "\n", { mode: 0o600 }, (e) => {
      if (e) console.error("audit log error:", e);
    });
  };
  const auditRpc = (clientId: string, msg: Record<string, unknown>) => {
    const method = msg.method;
    if (typeof method !== "string") return;
    const p = typeof msg.params === "object" && msg.params !== null ? (msg.params as Record<string, unknown>) : {};
    const tool = method === "tools/call" && typeof p.name === "string" ? p.name.slice(0, 200) : undefined;
    const args = typeof p.arguments === "object" && p.arguments !== null ? (p.arguments as Record<string, unknown>) : {};
    const project = typeof args.project === "string" ? args.project.slice(0, 200) : undefined;
    writeAudit(clientId, method.slice(0, 200), tool, project);
  };
  const pushPrefixes = cfg.gitPushPrefixes ?? DEFAULT_PUSH_PREFIXES;
  const jobs = new JobManager(pushPrefixes, cfg.jobTempRoot, cfg.jobHomeRoot);
  const backupDir = cfg.backupDir ?? path.join(os.homedir(), ".airlock-mcp", "backups");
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

  const runHousekeeping = () => {
    try {
      jobs.prune();
      pruneBackups(backupDir);
    } catch (e) {
      console.error("housekeeping error:", e);
    }
  };
  runHousekeeping();

  const sweep = setInterval(() => {
    for (const [id, s] of sessions) {
      if (Date.now() - s.lastSeen > SESSION_TTL_MS) {
        sessions.delete(id);
        void s.transport.close();
      }
    }
  }, 60_000);
  sweep.unref();

  const housekeeping = setInterval(runHousekeeping, HOUSEKEEPING_INTERVAL_MS);
  housekeeping.unref();

  const rpcError = (res: http.ServerResponse, status: number, message: string) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message }, id: null }));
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
    const tokenRec = token ? oauth.verifyAccessToken(token) : null;
    if (!tokenRec) {
      res.writeHead(401, { "WWW-Authenticate": `Bearer resource_metadata="${oauth.metadataUrl}"`, "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    const sid = req.headers["mcp-session-id"];
    const entry = typeof sid === "string" ? sessions.get(sid) : undefined;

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
          if (typeof m === "object" && m !== null) auditRpc(tokenRec.clientId, m as Record<string, unknown>);
        }
      } else if (typeof body === "object" && body !== null) {
        auditRpc(tokenRec.clientId, body as Record<string, unknown>);
      }
      if (entry) {
        entry.lastSeen = Date.now();
        return entry.transport.handleRequest(req, res, body);
      }
      if (!sid && isInitializeRequest(body)) {
        const transport: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => randomUUID(),
          onsessioninitialized: (id: string) => void sessions.set(id, { transport, lastSeen: Date.now() }),
        });
        transport.onclose = () => {
          if (transport.sessionId) sessions.delete(transport.sessionId);
        };
        const server = createMcpServer({ root, roots, jobs, pushPrefixes, backupDir, icons: serverIcons });
        await server.connect(transport);
        return transport.handleRequest(req, res, body);
      }
      return rpcError(res, 400, "Missing or unknown mcp-session-id");
    }

    if (!entry) return rpcError(res, 400, "Missing or unknown mcp-session-id");
    entry.lastSeen = Date.now();
    if (req.method === "GET") return entry.transport.handleRequest(req, res);
    if (req.method === "DELETE") {
      await entry.transport.handleRequest(req, res);
      sessions.delete(sid as string);
      return;
    }
    res.writeHead(405).end();
  }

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
      if (await oauth.handle(req, res, url)) return;
      // 纯 404 无 body：不向探测者暴露这是 JSON API（2026-12-20）
      res.writeHead(404).end();
    } catch (e) {
      console.error("request error:", e);
      if (!res.headersSent) res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "server_error" }));
    }
  });

  return {
    server,
    oauth,
    jobs,
    listen: () => new Promise<void>((r) => server.listen(cfg.port, cfg.host ?? "127.0.0.1", r)),
    close: async () => {
      clearInterval(sweep);
      clearInterval(housekeeping);
      await jobs.stopAll();
      for (const s of sessions.values()) await s.transport.close();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}
