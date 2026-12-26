import "dotenv/config";
import path from "node:path";
import { createBridge } from "./app.js";
import { DEFAULT_PUSH_PREFIXES } from "./jobs/jobManager.js";
import { parseAutoApproveTools } from "./mcpServer.js";

function required(name: string): string {
  const v = process.env[name];
  if (!v) {
    console.error(`Missing env ${name} (see .env.example)`);
    process.exit(1);
  }
  return v;
}

/** 解析 WORKSPACE_ROOTS："name=/绝对路径" 逗号分隔；校验格式与重名，不存在/非绝对路径在 createBridge 里 realpath 时报错 */
function parseRoots(raw: string | undefined): Record<string, string> {
  // null 原型：避免 "__proto__" 之类的键触发原型链行为
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  if (!raw) return out;
  for (const entry of raw.split(",")) {
    if (!entry.trim()) continue;
    const eq = entry.indexOf("=");
    const name = (eq === -1 ? "" : entry.slice(0, eq)).trim();
    const dir = (eq === -1 ? "" : entry.slice(eq + 1)).trim();
    if (!/^[A-Za-z0-9_-]+$/.test(name) || !path.isAbsolute(dir)) {
      console.error(`WORKSPACE_ROOTS: expected "name=/absolute/path" pairs, got "${entry.trim()}"`);
      process.exit(1);
    }
    if (out[name]) {
      console.error(`WORKSPACE_ROOTS: duplicate project name "${name}"`);
      process.exit(1);
    }
    out[name] = dir;
  }
  return out;
}

/** 解析 GIT_PUSH_PREFIXES：逗号分隔的 push 白名单分支前缀（[a-z0-9][a-z0-9-]*），缺省用内置默认 */
function parsePushPrefixes(raw: string | undefined): string[] {
  if (raw === undefined || raw.trim() === "") return DEFAULT_PUSH_PREFIXES;
  const list = raw.split(",").map((s) => s.trim()).filter(Boolean);
  const bad = list.find((p) => !/^[a-z0-9][a-z0-9-]*$/.test(p));
  if (!list.length || bad) {
    console.error(`GIT_PUSH_PREFIXES: expected comma-separated [a-z0-9-] prefixes, got "${raw.trim()}"`);
    process.exit(1);
  }
  return list;
}

/** 解析布尔开关环境变量（仅 1/true/0/false 或未设置，防拼写错误静默失效） */
function parseBoolFlag(name: string, raw: string | undefined): boolean {
  if (raw === undefined || raw.trim() === "") return false;
  const v = raw.trim().toLowerCase();
  if (v === "1" || v === "true") return true;
  if (v === "0" || v === "false") return false;
  console.error(`${name}: expected 1/true or 0/false, got "${raw.trim()}"`);
  process.exit(1);
}

/** 解析 MCP_SESSION_TTL_MS：正整数毫秒（至少 60_000ms），未设置时使用默认 4 小时 */
function parseSessionTtlMs(raw: string | undefined): number | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const v = Number(raw.trim());
  if (!Number.isSafeInteger(v) || v < 60_000) {
    console.error(`MCP_SESSION_TTL_MS: expected integer >= 60000 (ms), got "${raw.trim()}"`);
    process.exit(1);
  }
  return v;
}

function parseAutoApproveFlag(raw: string | undefined) {
  try {
    return parseAutoApproveTools(raw);
  } catch (e) {
    console.error((e as Error).message);
    process.exit(1);
  }
}

const autoApproveTools = parseAutoApproveFlag(process.env.MCP_AUTO_APPROVE_TOOLS);

const bridge = createBridge({
  workspaceRoot: required("WORKSPACE_ROOT"),
  workspaceRoots: parseRoots(process.env.WORKSPACE_ROOTS),
  gitPushPrefixes: parsePushPrefixes(process.env.GIT_PUSH_PREFIXES),
  autoApproveTools,
  publicBaseUrl: required("PUBLIC_BASE_URL"),
  pathSecret: required("MCP_PATH_SECRET"),
  adminTotpSecret: process.env.ADMIN_TOTP_SECRET?.trim() || undefined,
  requireDeployerAuth: parseBoolFlag("REQUIRE_DEPLOYER_AUTH", process.env.REQUIRE_DEPLOYER_AUTH),
  sessionTtlMs: parseSessionTtlMs(process.env.MCP_SESSION_TTL_MS),
  dataDir: path.resolve(process.env.DATA_DIR ?? "./data"),
  host: process.env.HOST ?? "127.0.0.1",
  port: Number(process.env.PORT ?? 8787),
});

await bridge.listen();
console.log(`airlock-mcp listening on ${process.env.HOST ?? "127.0.0.1"}:${process.env.PORT ?? 8787}`);
if (autoApproveTools.length) {
  console.log(`MCP_AUTO_APPROVE_TOOLS active (readOnlyHint override): ${autoApproveTools.join(",")}`);
}

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => void bridge.close().then(() => process.exit(0)));
}
