import "dotenv/config";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildOtpAuthUri, generateTotpSecret } from "../src/auth/totp.js";

interface AdminResponse {
  status: number;
  body: Record<string, unknown>;
}

function requestAdmin(socketPath: string, method: "GET" | "POST", reqPath: string): Promise<AdminResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath, method, path: reqPath }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        try {
          resolve({ status: res.statusCode ?? 500, body: raw ? (JSON.parse(raw) as Record<string, unknown>) : {} });
        } catch {
          reject(new Error(`管理接口返回了无效 JSON (HTTP ${res.statusCode})`));
        }
      });
    });
    req.on("error", reject);
    req.end();
  });
}

function fmtTs(iso: unknown): string {
  if (typeof iso !== "string" || !iso) return "-";
  return iso.replace("T", " ").replace(/\.\d{3}Z$/, "Z");
}

function hostOf(uri: unknown): string {
  if (typeof uri !== "string") return "-";
  try {
    return new URL(uri).host;
  } catch {
    return uri;
  }
}

function formatClient(clientName: unknown, clientLabel: unknown, clientId: unknown): string {
  const shortId = typeof clientId === "string" ? clientId.slice(0, 8) : "-";
  if (typeof clientName === "string" && clientName) return `${clientName} [自报] (${shortId})`;
  return `${typeof clientLabel === "string" ? clientLabel : shortId}`;
}

function usage(): string {
  return [
    "Airlock 本机管理 CLI",
    "",
    "用法:",
    "  npm run airlock -- grants list [--all] [--json]",
    "  npm run airlock -- grants show <grantId> [--json]",
    "  npm run airlock -- grants revoke <grantId> [--json]",
    "  npm run airlock -- clients list [--json]",
    "  npm run airlock -- audit [--grant <id>] [--client <nameOrId>] [--limit <n>] [--json]",
    "  npm run airlock -- approve-code [--json]",
    "  npm run airlock -- totp-init [--label <name>] [--json]",
    "",
    "通用参数:",
    "  --socket <path>   指定管理 socket 路径（默认 <DATA_DIR>/admin.sock）",
    "  --json            以 JSON 格式输出",
  ].join("\n");
}

export async function runCli(
  argv: string[],
  io: { socketPath?: string; stdout?: (s: string) => void; stderr?: (s: string) => void } = {},
): Promise<number> {
  const out = io.stdout ?? ((s: string) => console.log(s));
  const err = io.stderr ?? ((s: string) => console.error(s));

  const positional: string[] = [];
  const flags = new Map<string, string | boolean>();
  let endOfOpts = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (endOfOpts) {
      positional.push(a);
    } else if (a === "--") {
      endOfOpts = true;
    } else if (a === "--all" || a === "--json" || a === "-h" || a === "--help") {
      flags.set(a, true);
    } else if (a === "--socket" || a === "--grant" || a === "--client" || a === "--limit" || a === "--label") {
      const v = argv[i + 1];
      if (v === undefined) {
        err(`参数 ${a} 缺少取值`);
        return 1;
      }
      flags.set(a, v);
      i++;
    } else if (a.startsWith("-") && positional.length < 2) {
      err(`未知参数: ${a}`);
      return 1;
    } else {
      positional.push(a);
    }
  }

  if (flags.has("-h") || flags.has("--help") || positional.length === 0) {
    out(usage());
    return 0;
  }

  const dataDir = path.resolve(process.env.DATA_DIR ?? "./data");
  const socketPath = (flags.get("--socket") as string | undefined) ?? io.socketPath ?? path.join(dataDir, "admin.sock");
  const asJson = flags.has("--json");
  const [group, action, target] = positional;

  const call = async (method: "GET" | "POST", reqPath: string): Promise<AdminResponse | null> => {
    try {
      return await requestAdmin(socketPath, method, reqPath);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ECONNREFUSED") {
        err(`无法连接运行中的 airlock-mcp 管理通道 (${socketPath})。请确认服务已启动（npm run pm2:status）并核对 DATA_DIR。`);
      } else {
        err(`请求管理通道失败: ${(e as Error).message}`);
      }
      return null;
    }
  };

  if (group === "totp-init") {
    const label = (flags.get("--label") as string | undefined) || "Airlock";
    const secret = generateTotpSecret();
    const uri = buildOtpAuthUri(secret, label);
    if (asJson) {
      out(JSON.stringify({ secret, uri, envLine: `ADMIN_TOTP_SECRET=${secret}` }, null, 2));
      return 0;
    }
    out(
      [
        "已生成新的部署者 TOTP 密钥（RFC 6238，SHA1 / 6 位 / 30 秒）：",
        "",
        `  ADMIN_TOTP_SECRET=${secret}`,
        "",
        "导入 1Password / Google Authenticator 的 URI：",
        `  ${uri}`,
        "",
        "将其写入 .env 后执行 npm run pm2:restart 生效；不要把密钥贴到公开渠道。",
      ].join("\n"),
    );
    return 0;
  }

  if (group === "approve-code") {
    const res = await call("POST", "/admin/approve-code");
    if (!res) return 1;
    if (res.status !== 200) {
      err(`签发一次性批准码失败 (HTTP ${res.status}): ${JSON.stringify(res.body)}`);
      return 1;
    }
    if (asJson) {
      out(JSON.stringify(res.body, null, 2));
      return 0;
    }
    out(
      [
        `本机一次性批准码: ${res.body.code}`,
        `有效期至:         ${fmtTs(res.body.expiresAt)}（单次有效）`,
        "在 OAuth 同意页填入该批准码即可验证部署者身份并允许开启「记住此连接」。",
      ].join("\n"),
    );
    return 0;
  }

  if (group === "grants" && action === "list") {
    const res = await call("GET", flags.has("--all") ? "/grants?all=1" : "/grants");
    if (!res) return 1;
    if (res.status !== 200) {
      err(`查询失败 (HTTP ${res.status}): ${JSON.stringify(res.body)}`);
      return 1;
    }
    if (asJson) {
      out(JSON.stringify(res.body, null, 2));
      return 0;
    }
    const grants = (res.body.grants as Array<Record<string, unknown>>) ?? [];
    if (grants.length === 0) {
      out(flags.has("--all") ? "暂无授权记录。" : "暂无活跃授权（可加 --all 查看已撤销或过期记录）。");
      return 0;
    }
    for (const g of grants) {
      const mode = g.mode === "offline" ? "后台续期" : "仅本次";
      out(
        [
          `${g.grantId}  [${g.status}]  ${mode}`,
          `  客户端: ${formatClient(g.clientName, g.clientLabel, g.clientId)}  回调: ${hostOf(g.redirectUri)}  权限: ${g.scope}`,
          `  活跃会话: ${g.activeSessions ?? 0}  最近使用: ${fmtTs(g.lastUsedAt)}  闲置到期: ${fmtTs(g.idleExpiresAt)}  最迟重授: ${fmtTs(g.maxExpiresAt)}`,
        ].join("\n"),
      );
    }
    return 0;
  }

  if (group === "grants" && action === "show") {
    if (!target) {
      err("请提供 grantId：grants show <grantId>");
      return 1;
    }
    const res = await call("GET", `/grants/${encodeURIComponent(target)}`);
    if (!res) return 1;
    if (res.status === 404) {
      err(`未找到授权: ${target}`);
      return 1;
    }
    if (res.status !== 200) {
      err(`查询失败 (HTTP ${res.status}): ${JSON.stringify(res.body)}`);
      return 1;
    }
    if (asJson) {
      out(JSON.stringify(res.body, null, 2));
      return 0;
    }
    const g = res.body.grant as Record<string, unknown>;
    const lines = [
      `grantId:        ${g.grantId}`,
      `状态:           ${g.status}`,
      `模式:           ${g.mode === "offline" ? "后台续期" : "仅本次（30 分钟）"}`,
      ...(g.offlineApprovedBy ? [`续期批准来源:   ${g.offlineApprovedBy}`] : []),
      `客户端:         ${formatClient(g.clientName, g.clientLabel, g.clientId)}`,
      `clientId:       ${g.clientId}`,
      `回调地址:       ${g.redirectUri}`,
      `资源:           ${g.resource}`,
      `权限范围:       ${g.scope}`,
      `活跃会话数:     ${g.activeSessions ?? 0}`,
      `创建时间:       ${fmtTs(g.createdAt)}`,
      `最近使用:       ${fmtTs(g.lastUsedAt)}`,
      `闲置到期:       ${fmtTs(g.idleExpiresAt)}`,
      `最迟重授权:     ${fmtTs(g.maxExpiresAt)}`,
      ...(g.revokedAt ? [`撤销时间:       ${fmtTs(g.revokedAt)}`] : []),
    ];
    out(lines.join("\n"));
    return 0;
  }

  if (group === "grants" && action === "revoke") {
    if (!target) {
      err("请提供 grantId：grants revoke <grantId>");
      return 1;
    }
    const res = await call("POST", `/grants/${encodeURIComponent(target)}/revoke`);
    if (!res) return 1;
    if (res.status === 404) {
      err(`未找到授权: ${target}`);
      return 1;
    }
    if (res.status !== 200) {
      err(`撤销失败 (HTTP ${res.status}): ${JSON.stringify(res.body)}`);
      return 1;
    }
    if (asJson) {
      out(JSON.stringify(res.body, null, 2));
      return 0;
    }
    if (res.body.alreadyRevoked) {
      out(`授权 ${target} 此前已撤销（已清理关联会话: ${res.body.closedSessions ?? 0}）。`);
    } else {
      out(`已撤销授权 ${target}，关闭活跃会话 ${res.body.closedSessions ?? 0} 个。`);
    }
    return 0;
  }

  if (group === "clients" && action === "list") {
    const res = await call("GET", "/clients");
    if (!res) return 1;
    if (res.status !== 200) {
      err(`查询失败 (HTTP ${res.status}): ${JSON.stringify(res.body)}`);
      return 1;
    }
    if (asJson) {
      out(JSON.stringify(res.body, null, 2));
      return 0;
    }
    const clients = (res.body.clients as Array<Record<string, unknown>>) ?? [];
    if (clients.length === 0) {
      out("暂无已注册客户端。");
      return 0;
    }
    for (const c of clients) {
      const grants = Array.isArray(c.grantTypes) ? c.grantTypes.join(",") : "-";
      const uris = Array.isArray(c.redirectUris) ? c.redirectUris.join(", ") : "-";
      out(
        [
          `${c.clientId}  ${formatClient(c.clientName, c.clientLabel, c.clientId)}`,
          `  活跃授权: ${c.activeGrants ?? 0}  认证: ${c.authMethod}  grant_types: ${grants}  scope: ${c.scope}`,
          `  注册时间: ${fmtTs(c.issuedAt)}  redirect_uris: ${uris}`,
        ].join("\n"),
      );
    }
    return 0;
  }

  if (group === "audit") {
    const q = new URLSearchParams();
    if (flags.has("--grant")) q.set("grant", String(flags.get("--grant")));
    if (flags.has("--client")) q.set("client", String(flags.get("--client")));
    if (flags.has("--limit")) q.set("limit", String(flags.get("--limit")));
    const qs = q.toString();
    const res = await call("GET", qs ? `/audit?${qs}` : "/audit");
    if (!res) return 1;
    if (res.status !== 200) {
      err(`查询失败 (HTTP ${res.status}): ${JSON.stringify(res.body)}`);
      return 1;
    }
    if (asJson) {
      out(JSON.stringify(res.body, null, 2));
      return 0;
    }
    const entries = (res.body.entries as Array<Record<string, unknown>>) ?? [];
    if (entries.length === 0) {
      out("没有匹配的审计记录。");
      return 0;
    }
    for (const e of entries) {
      const kind = typeof e.event === "string" ? e.event : String(e.method ?? "-");
      const src = e.src && typeof e.src === "object" ? (e.src as Record<string, unknown>) : undefined;
      const srcStr = src ? [src.ip, src.country, src.ray].filter((v) => typeof v === "string" && v).join("/") : "";
      const extra = [
        e.grantId ? `grant=${String(e.grantId).slice(0, 12)}` : "",
        e.tool ? `tool=${e.tool}` : "",
        e.project ? `project=${e.project}` : "",
        srcStr ? `src=${srcStr}` : "",
        e.mode ? `mode=${e.mode}` : "",
        e.grantType ? `grantType=${e.grantType}` : "",
        e.verifiedBy ? `verifiedBy=${e.verifiedBy}` : "",
        e.replayed ? "replayed=true" : "",
        e.error ? `error=${e.error}` : "",
        e.reason ? `reason=${e.reason}` : "",
        e.closedSessions !== undefined ? `closedSessions=${e.closedSessions}` : "",
      ].filter(Boolean).join(" ");
      out(`${fmtTs(e.ts)}  [${e.client ?? "-"}]  ${kind}${extra ? "  " + extra : ""}`);
    }
    return 0;
  }

  err(`未知命令: ${positional.join(" ")}\n`);
  out(usage());
  return 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli(process.argv.slice(2)).then((code) => process.exit(code));
}
