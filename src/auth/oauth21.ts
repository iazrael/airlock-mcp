import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { IncomingMessage, ServerResponse } from "node:http";

export const ACCESS_TTL_S = 1800;
export const GRANT_IDLE_TTL_MS = 30 * 24 * 3600 * 1000;
export const GRANT_MAX_TTL_MS = 90 * 24 * 3600 * 1000;
const GRANT_RETENTION_MS = 90 * 24 * 3600 * 1000;
const CODE_TTL_MS = 300_000;
const GRACE_MS = 120_000;

const SUPPORTED_GRANT_TYPES = ["authorization_code", "refresh_token"] as const;
const SUPPORTED_SCOPES = ["bridge:mcp", "offline_access"] as const;
const DEFAULT_SCOPE = "bridge:mcp";

export type GrantType = (typeof SUPPORTED_GRANT_TYPES)[number];
export type OfflineApprovalSource = "consent_page" | "local_admin";
export type GrantStatus = "active" | "revoked" | "expired";

export interface Client {
  clientId: string;
  clientSecret?: string;
  redirectUris: string[];
  authMethod: "client_secret_post" | "client_secret_basic" | "none";
  scope: string;
  grantTypes: GrantType[];
  issuedAt: number;
  clientName?: string;
}

export interface Grant {
  grantId: string;
  clientId: string;
  redirectUri: string;
  resource: string;
  scope: string;
  offlineAllowed: boolean;
  offlineApprovedBy?: OfflineApprovalSource;
  createdAt: number;
  lastUsedAt: number;
  idleExpiresAt: number;
  maxExpiresAt: number;
  revokedAt?: number;
}

export interface GrantSummary {
  grantId: string;
  clientId: string;
  clientLabel: string;
  clientName?: string;
  redirectUri: string;
  resource: string;
  scope: string;
  mode: "ephemeral" | "offline";
  offlineAllowed: boolean;
  offlineApprovedBy?: OfflineApprovalSource;
  status: GrantStatus;
  createdAt: string;
  lastUsedAt: string;
  idleExpiresAt: string;
  maxExpiresAt: string;
  revokedAt?: string;
}

export interface ClientSummary {
  clientId: string;
  clientLabel: string;
  clientName?: string;
  redirectUris: string[];
  authMethod: Client["authMethod"];
  scope: string;
  grantTypes: GrantType[];
  issuedAt: string;
  activeGrants: number;
}

interface AuthRequest {
  clientId: string;
  redirectUri: string;
  scope: string;
  resourceScope: string;
  codeChallenge: string;
  state?: string;
  resource: string;
  browserToken: string;
  csrf: string;
  expiresAt: number;
}

interface AuthCode {
  grantId: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  codeChallenge: string;
  resource: string;
  expiresAt: number;
  used: boolean;
}

export interface AccessToken {
  grantId?: string;
  clientId: string;
  scope: string;
  resource: string;
  expiresAt: number;
}

interface RefreshToken {
  grantId?: string;
  clientId: string;
  scope: string;
  resource: string;
  expiresAt: number;
  used: boolean;
  revoked: boolean;
  rotationGrace?: { accessToken: string; refreshToken: string; accessTokenExpiresAt: number; rotatedAt: string };
}

interface Store {
  clients: Record<string, Client>;
  grants: Record<string, Grant>;
  authorizationRequests: Record<string, AuthRequest>;
  authCodes: Record<string, AuthCode>;
  accessTokens: Record<string, AccessToken>;
  refreshTokens: Record<string, RefreshToken>;
}

export type OAuthAuditEvent =
  | { event: "oauth.register"; clientId: string; client: string; redirectUris: string[]; grantTypes: GrantType[] }
  | {
      event: "oauth.grant_created";
      grantId: string;
      clientId: string;
      client: string;
      mode: "ephemeral" | "offline";
      approvedBy?: OfflineApprovalSource;
      scope: string;
      maxExpiresAt: string;
    }
  | { event: "oauth.token_refreshed"; grantId: string; clientId: string; client: string; idleExpiresAt: string };

export interface OAuthOptions {
  baseUrl: string; // e.g. https://bridge.example.com
  pathSecret: string; // random path segment; every endpoint lives under /<pathSecret>/
  storePath: string;
  now?: () => number;
  onAudit?: (ev: OAuthAuditEvent) => void;
}

const b64u = (n = 32) => randomBytes(n).toString("base64url");
const sha256b64u = (s: string) => createHash("sha256").update(s).digest("base64url");
function safeEq(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const fmtDate = (ms: number) => new Date(ms).toISOString().slice(0, 10);

class HttpError extends Error {
  constructor(public status: number, public body: Record<string, unknown>) { super(String(body.error)); }
}
const oerr = (status: number, error: string, description?: string) =>
  new HttpError(status, { error, ...(description ? { error_description: description } : {}) });

export class OAuthServer {
  readonly resource: string;
  readonly metadataUrl: string;
  private readonly root: string; // issuer: <baseUrl>/<pathSecret>
  private readonly prefix: string; // /<pathSecret>
  private store: Store;
  private now: () => number;
  private onAudit?: (ev: OAuthAuditEvent) => void;

  constructor(private opts: OAuthOptions) {
    this.prefix = `/${opts.pathSecret}`;
    this.root = `${opts.baseUrl}${this.prefix}`;
    this.resource = `${this.root}/mcp`;
    // RFC 9728 path-insertion form; the bare root well-known is deliberately not served (it would leak the secret)
    this.metadataUrl = `${opts.baseUrl}/.well-known/oauth-protected-resource${this.prefix}/mcp`;
    this.now = opts.now ?? Date.now;
    this.onAudit = opts.onAudit;
    this.store = this.load();
  }

  private load(): Store {
    const empty: Store = { clients: {}, grants: {}, authorizationRequests: {}, authCodes: {}, accessTokens: {}, refreshTokens: {} };
    try {
      const parsed = JSON.parse(fs.readFileSync(this.opts.storePath, "utf8")) as Partial<Store>;
      const store: Store = { ...empty, ...parsed, grants: parsed.grants ?? {} };
      // 兼容旧版客户端注册记录：缺失 grantTypes 时保留续期能力声明，不强制重新注册
      for (const client of Object.values(store.clients)) {
        if (!Array.isArray(client.grantTypes) || client.grantTypes.length === 0) {
          client.grantTypes = ["authorization_code", "refresh_token"];
        }
      }
      return store;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return empty;
      throw e;
    }
  }

  private save(): void {
    const t = this.now();
    for (const [k, v] of Object.entries(this.store.authorizationRequests)) if (v.expiresAt < t) delete this.store.authorizationRequests[k];
    for (const [k, v] of Object.entries(this.store.authCodes)) if (v.expiresAt < t) delete this.store.authCodes[k];
    for (const [k, v] of Object.entries(this.store.accessTokens)) {
      const grant = v.grantId ? this.store.grants[v.grantId] : undefined;
      if (v.expiresAt < t || (v.grantId && (!grant || grant.revokedAt !== undefined))) delete this.store.accessTokens[k];
    }
    for (const [k, v] of Object.entries(this.store.refreshTokens)) {
      const grant = v.grantId ? this.store.grants[v.grantId] : undefined;
      const graceEnd = v.rotationGrace ? Date.parse(v.rotationGrace.rotatedAt) + GRACE_MS : 0;
      if (v.expiresAt < t || (v.used && graceEnd < t) || (v.grantId && (!grant || grant.revokedAt !== undefined))) {
        delete this.store.refreshTokens[k];
      }
    }
    for (const [k, g] of Object.entries(this.store.grants)) {
      const endAt = g.revokedAt ?? Math.min(g.idleExpiresAt, g.maxExpiresAt);
      if (endAt + GRANT_RETENTION_MS < t) delete this.store.grants[k];
    }
    fs.mkdirSync(path.dirname(this.opts.storePath), { recursive: true, mode: 0o700 });
    const tmp = `${this.opts.storePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.store), { mode: 0o600 });
    fs.renameSync(tmp, this.opts.storePath);
  }

  private grantStatus(g: Grant, t = this.now()): GrantStatus {
    if (g.revokedAt !== undefined) return "revoked";
    if (t >= Math.min(g.idleExpiresAt, g.maxExpiresAt)) return "expired";
    return "active";
  }

  private redactResource(resource: string): string {
    return resource.replace(`${this.prefix}/`, "/<redacted>/");
  }

  private toGrantSummary(g: Grant, t = this.now()): GrantSummary {
    const client = this.store.clients[g.clientId];
    return {
      grantId: g.grantId,
      clientId: g.clientId,
      clientLabel: this.clientLabel(g.clientId),
      ...(client?.clientName ? { clientName: client.clientName } : {}),
      redirectUri: g.redirectUri,
      resource: this.redactResource(g.resource),
      scope: g.scope,
      mode: g.offlineAllowed ? "offline" : "ephemeral",
      offlineAllowed: g.offlineAllowed,
      ...(g.offlineApprovedBy ? { offlineApprovedBy: g.offlineApprovedBy } : {}),
      status: this.grantStatus(g, t),
      createdAt: new Date(g.createdAt).toISOString(),
      lastUsedAt: new Date(g.lastUsedAt).toISOString(),
      idleExpiresAt: new Date(g.idleExpiresAt).toISOString(),
      maxExpiresAt: new Date(g.maxExpiresAt).toISOString(),
      ...(g.revokedAt !== undefined ? { revokedAt: new Date(g.revokedAt).toISOString() } : {}),
    };
  }

  /** Returns the token record if valid for /mcp, else null. */
  verifyAccessToken(token: string): AccessToken | null {
    const t = this.now();
    const rec = this.store.accessTokens[token];
    if (!rec || rec.expiresAt <= t || rec.resource !== this.resource) return null;
    if (!rec.scope.split(" ").includes("bridge:mcp")) return null;
    if (rec.grantId) {
      const grant = this.store.grants[rec.grantId];
      if (!grant || grant.revokedAt !== undefined || t >= Math.min(grant.idleExpiresAt, grant.maxExpiresAt)) return null;
      grant.lastUsedAt = t;
    }
    return rec;
  }

  /** Token 校验之外的短身份标签：优先 DCR 自报的 client_name，退化为 clientId 前 8 位 */
  clientLabel(clientId: string): string {
    return this.store.clients[clientId]?.clientName ?? clientId.slice(0, 8);
  }

  listGrants(opts: { includeInactive?: boolean } = {}): GrantSummary[] {
    const t = this.now();
    return Object.values(this.store.grants)
      .map((g) => this.toGrantSummary(g, t))
      .filter((g) => opts.includeInactive || g.status === "active")
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  getGrant(grantId: string): GrantSummary | null {
    const g = this.store.grants[grantId];
    return g ? this.toGrantSummary(g) : null;
  }

  listClients(): ClientSummary[] {
    const t = this.now();
    const activeByClient = new Map<string, number>();
    for (const g of Object.values(this.store.grants)) {
      if (this.grantStatus(g, t) === "active") {
        activeByClient.set(g.clientId, (activeByClient.get(g.clientId) ?? 0) + 1);
      }
    }
    return Object.values(this.store.clients)
      .map((c) => ({
        clientId: c.clientId,
        clientLabel: this.clientLabel(c.clientId),
        ...(c.clientName ? { clientName: c.clientName } : {}),
        redirectUris: [...c.redirectUris],
        authMethod: c.authMethod,
        scope: c.scope,
        grantTypes: [...c.grantTypes],
        issuedAt: new Date(c.issuedAt * 1000).toISOString(),
        activeGrants: activeByClient.get(c.clientId) ?? 0,
      }))
      .sort((a, b) => b.issuedAt.localeCompare(a.issuedAt));
  }

  /** 撤销单条授权并清理关联凭证（含刷新宽限窗） */
  revokeGrant(grantId: string): { revoked: boolean; alreadyRevoked?: boolean; grant?: GrantSummary } {
    const g = this.store.grants[grantId];
    if (!g) return { revoked: false };
    if (g.revokedAt !== undefined) return { revoked: false, alreadyRevoked: true, grant: this.toGrantSummary(g) };
    g.revokedAt = this.now();
    for (const [k, v] of Object.entries(this.store.authCodes)) if (v.grantId === grantId) delete this.store.authCodes[k];
    for (const [k, v] of Object.entries(this.store.accessTokens)) if (v.grantId === grantId) delete this.store.accessTokens[k];
    for (const [k, v] of Object.entries(this.store.refreshTokens)) if (v.grantId === grantId) delete this.store.refreshTokens[k];
    this.save();
    return { revoked: true, grant: this.toGrantSummary(g) };
  }

  /** Handles OAuth routes. Returns false if the URL is not an OAuth route. */
  async handle(req: IncomingMessage, res: ServerResponse, url: URL): Promise<boolean> {
    const m = req.method;
    const wk = "/.well-known/";
    const p = url.pathname;
    const isPrm = p === `${wk}oauth-protected-resource${this.prefix}/mcp` || p === `${this.prefix}${wk}oauth-protected-resource`;
    const isAsm = p === `${wk}oauth-authorization-server${this.prefix}` || p === `${this.prefix}${wk}oauth-authorization-server`;
    const sub = p.startsWith(this.prefix + "/") ? p.slice(this.prefix.length) : "";
    try {
      if (isPrm && m === "GET") return this.json(res, 200, this.protectedResource());
      if (isAsm && m === "GET") return this.json(res, 200, this.serverMetadata());
      if (sub === "/oauth/register" && m === "POST") return this.json(res, 201, this.register(await readJson(req)));
      if (sub === "/oauth/authorize" && m === "GET") return this.authorizeGet(req, res, url);
      if (sub === "/oauth/authorize" && m === "POST") return this.authorizePost(req, res);
      if (sub === "/oauth/token" && m === "POST") return this.json(res, 200, this.token(req, await readBody(req)));
      return false;
    } catch (e) {
      if (e instanceof HttpError) return this.json(res, e.status, e.body);
      throw e;
    }
  }

  private json(res: ServerResponse, status: number, body: unknown): true {
    res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", Pragma: "no-cache" });
    res.end(JSON.stringify(body));
    return true;
  }

  private protectedResource() {
    return {
      resource: this.resource,
      authorization_servers: [this.root],
      scopes_supported: [...SUPPORTED_SCOPES],
      resource_documentation: `${this.root}/`,
    };
  }

  private serverMetadata() {
    const b = this.root;
    return {
      issuer: b,
      authorization_endpoint: `${b}/oauth/authorize`,
      token_endpoint: `${b}/oauth/token`,
      registration_endpoint: `${b}/oauth/register`,
      response_types_supported: ["code"],
      grant_types_supported: [...SUPPORTED_GRANT_TYPES],
      code_challenge_methods_supported: ["S256"],
      scopes_supported: [...SUPPORTED_SCOPES],
      token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic", "none"],
    };
  }

  private normScope(scope: unknown, allowed: readonly string[] = SUPPORTED_SCOPES, fallback: string = DEFAULT_SCOPE): string {
    const wanted = typeof scope === "string" && scope.trim() ? scope.trim().split(/\s+/) : fallback.split(/\s+/);
    if (!wanted.every((s) => SUPPORTED_SCOPES.includes(s as (typeof SUPPORTED_SCOPES)[number]) && allowed.includes(s))) {
      throw oerr(400, "invalid_scope");
    }
    return [...new Set(wanted)].join(" ");
  }

  private normGrantTypes(raw: unknown): GrantType[] {
    if (raw === undefined) return ["authorization_code"];
    if (!Array.isArray(raw) || raw.length === 0) throw oerr(400, "invalid_client_metadata", "grant_types must be a non-empty array");
    const unique: GrantType[] = [];
    for (const item of raw) {
      if (typeof item !== "string" || !SUPPORTED_GRANT_TYPES.includes(item as GrantType)) {
        throw oerr(400, "invalid_client_metadata", `unsupported grant_type: ${String(item)}`);
      }
      if (!unique.includes(item as GrantType)) unique.push(item as GrantType);
    }
    if (!unique.includes("authorization_code")) {
      throw oerr(400, "invalid_client_metadata", "grant_types must include authorization_code");
    }
    return unique;
  }

  private register(body: Record<string, unknown>) {
    const uris = body.redirect_uris;
    if (!Array.isArray(uris) || uris.length === 0 || !uris.every((u) => typeof u === "string" && validRedirect(u))) {
      throw oerr(400, "invalid_redirect_uri", "redirect_uris must be https (or loopback http) URLs");
    }
    const method = (body.token_endpoint_auth_method ?? "client_secret_post") as Client["authMethod"];
    if (!["client_secret_post", "client_secret_basic", "none"].includes(method)) throw oerr(400, "invalid_client_metadata");
    const grantTypes = this.normGrantTypes(body.grant_types);
    const defaultClientScope = grantTypes.includes("refresh_token") ? SUPPORTED_SCOPES.join(" ") : DEFAULT_SCOPE;
    const scope = this.normScope(body.scope, SUPPORTED_SCOPES, defaultClientScope);
    const clientName = typeof body.client_name === "string" ? body.client_name.trim().slice(0, 200) || undefined : undefined;
    const client: Client = {
      clientId: b64u(),
      redirectUris: uris as string[],
      authMethod: method,
      scope,
      grantTypes,
      issuedAt: Math.floor(this.now() / 1000),
      ...(clientName ? { clientName } : {}),
      ...(method === "none" ? {} : { clientSecret: b64u() }),
    };
    this.store.clients[client.clientId] = client;
    this.save();
    this.onAudit?.({
      event: "oauth.register",
      clientId: client.clientId,
      client: this.clientLabel(client.clientId),
      redirectUris: client.redirectUris,
      grantTypes: client.grantTypes,
    });
    return {
      client_id: client.clientId,
      client_id_issued_at: client.issuedAt,
      redirect_uris: client.redirectUris,
      grant_types: client.grantTypes,
      response_types: ["code"],
      token_endpoint_auth_method: method,
      ...(client.clientSecret ? { client_secret: client.clientSecret, client_secret_expires_at: 0 } : {}),
      ...(clientName ? { client_name: clientName } : {}),
      scope,
    };
  }

  // ---- /oauth/authorize ----

  private authorizeGet(_req: IncomingMessage, res: ServerResponse, url: URL): true {
    const q = url.searchParams;
    const client = this.store.clients[q.get("client_id") ?? ""];
    const redirectUri = q.get("redirect_uri") ?? "";
    // Without a trusted client + redirect_uri we must not redirect: show the error instead.
    if (!client || !client.redirectUris.includes(redirectUri)) return this.html(res, 400, "<h1>Invalid client or redirect_uri</h1>");
    if (q.get("response_type") !== "code") return this.html(res, 400, "<h1>unsupported_response_type</h1>");
    if (q.get("code_challenge_method") !== "S256" || !q.get("code_challenge")) return this.html(res, 400, "<h1>PKCE S256 required</h1>");
    const resource = q.get("resource") ?? this.resource;
    if (resource !== this.resource) return this.html(res, 400, "<h1>invalid_target</h1>");
    const clientAllowedScopes = client.scope.split(/\s+/).filter(Boolean);
    let scope: string;
    try {
      scope = this.normScope(q.get("scope"), clientAllowedScopes);
    } catch {
      return this.html(res, 400, "<h1>invalid_scope</h1>");
    }
    const resourceScopes = scope.split(" ").filter((s) => s !== "offline_access");
    if (!resourceScopes.includes("bridge:mcp")) return this.html(res, 400, "<h1>invalid_scope</h1>");
    const resourceScope = resourceScopes.join(" ");

    const id = b64u(), browserToken = b64u(), csrf = b64u();
    const t = this.now();
    this.store.authorizationRequests[id] = {
      clientId: client.clientId,
      redirectUri,
      scope,
      resourceScope,
      codeChallenge: q.get("code_challenge")!,
      state: q.get("state") ?? undefined,
      resource,
      browserToken,
      csrf,
      expiresAt: t + CODE_TTL_MS,
    };
    this.save();

    const canOffline = client.grantTypes.includes("refresh_token");
    const maxDate = fmtDate(t + GRANT_MAX_TTL_MS);
    const clientDisplay = client.clientName
      ? `${esc(client.clientName)} (self-reported, id: <code>${esc(client.clientId.slice(0, 8))}</code>)`
      : `<code>${esc(client.clientId.slice(0, 8))}</code>`;
    const offlineOption = canOffline
      ? `<p><label><input type="checkbox" name="remember" value="1"> 记住此连接（允许后台续期；连续闲置 30 天或最迟 <code>${esc(maxDate)}</code> 需重新授权）</label></p>`
      : `<p>此客户端未声明支持 <code>refresh_token</code>，仅支持临时使用（30 分钟）。</p>`;

    const page = `<!doctype html><meta charset="utf-8"><title>Authorize Airlock</title>
<h1>Authorize MCP client</h1>
<p>Client: ${clientDisplay}</p>
<p>Resource: <code>${esc(resource)}</code></p>
<p>Permissions: <code>${esc(resourceScope)}</code></p>
<p>Redirect URI: <code>${esc(redirectUri)}</code></p>
<p>默认仅本次使用：访问令牌有效 30 分钟，到期需重新授权。</p>
<form method="post" action="${esc(this.prefix)}/oauth/authorize">
<input type="hidden" name="request_id" value="${esc(id)}"><input type="hidden" name="csrf" value="${esc(csrf)}">
${offlineOption}
<button name="decision" value="approve">Approve</button> <button name="decision" value="deny">Deny</button></form>`;
    return this.html(res, 200, page, {
      "Set-Cookie": `bridge_authz=${browserToken}; HttpOnly; Secure; SameSite=Strict; Path=${this.prefix}/oauth/authorize; Max-Age=300`,
    });
  }

  private async authorizePost(req: IncomingMessage, res: ServerResponse): Promise<true> {
    const form = await readBody(req);
    const ar = this.store.authorizationRequests[String(form.request_id ?? "")];
    const cookie = /(?:^|;\s*)bridge_authz=([^;]+)/.exec(req.headers.cookie ?? "")?.[1] ?? "";
    if (!ar || ar.expiresAt < this.now() || !safeEq(ar.csrf, String(form.csrf ?? "")) || !safeEq(ar.browserToken, cookie)) {
      return this.html(res, 400, "<h1>Request expired or invalid</h1>");
    }
    delete this.store.authorizationRequests[String(form.request_id)];
    const redirect = new URL(ar.redirectUri);
    if (form.decision !== "approve") {
      redirect.searchParams.set("error", "access_denied");
    } else {
      const t = this.now();
      const client = this.store.clients[ar.clientId];
      const canOffline = Boolean(client?.grantTypes.includes("refresh_token"));
      const offlineAllowed = canOffline && form.remember === "1";
      const grantId = `grt_${b64u()}`;
      const grant: Grant = {
        grantId,
        clientId: ar.clientId,
        redirectUri: ar.redirectUri,
        resource: ar.resource,
        scope: ar.resourceScope,
        offlineAllowed,
        ...(offlineAllowed ? { offlineApprovedBy: "consent_page" as const } : {}),
        createdAt: t,
        lastUsedAt: t,
        idleExpiresAt: t + (offlineAllowed ? GRANT_IDLE_TTL_MS : ACCESS_TTL_S * 1000),
        maxExpiresAt: t + (offlineAllowed ? GRANT_MAX_TTL_MS : ACCESS_TTL_S * 1000),
      };
      this.store.grants[grantId] = grant;
      const code = b64u();
      this.store.authCodes[code] = {
        grantId,
        clientId: ar.clientId,
        redirectUri: ar.redirectUri,
        scope: ar.resourceScope,
        codeChallenge: ar.codeChallenge,
        resource: ar.resource,
        expiresAt: t + CODE_TTL_MS,
        used: false,
      };
      redirect.searchParams.set("code", code);
      this.onAudit?.({
        event: "oauth.grant_created",
        grantId,
        clientId: grant.clientId,
        client: this.clientLabel(grant.clientId),
        mode: offlineAllowed ? "offline" : "ephemeral",
        ...(grant.offlineApprovedBy ? { approvedBy: grant.offlineApprovedBy } : {}),
        scope: grant.scope,
        maxExpiresAt: new Date(grant.maxExpiresAt).toISOString(),
      });
    }
    if (ar.state) redirect.searchParams.set("state", ar.state);
    this.save();
    res.writeHead(302, {
      Location: redirect.toString(),
      "Cache-Control": "no-store",
      "Set-Cookie": `bridge_authz=; Max-Age=0; Path=${this.prefix}/oauth/authorize`,
    });
    res.end();
    return true;
  }

  private html(res: ServerResponse, status: number, body: string, extra: Record<string, string> = {}): true {
    res.writeHead(status, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "frame-ancestors 'none'; base-uri 'none'",
      ...extra,
    });
    res.end(body);
    return true;
  }

  // ---- /oauth/token ----

  private authenticateClient(req: IncomingMessage, form: Record<string, unknown>): Client {
    const basic = req.headers.authorization?.startsWith("Basic ") ? req.headers.authorization.slice(6) : undefined;
    const bodySecret = typeof form.client_secret === "string" && form.client_secret !== "" ? form.client_secret : undefined;
    if (basic && bodySecret) throw oerr(400, "invalid_request", "use only one client authentication method");
    let id = typeof form.client_id === "string" ? form.client_id : "";
    let secret = bodySecret;
    if (basic) {
      const [bid, ...rest] = Buffer.from(basic, "base64").toString("utf8").split(":");
      id = decodeURIComponent(bid ?? "");
      secret = decodeURIComponent(rest.join(":"));
    }
    const client = this.store.clients[id];
    if (!client) throw oerr(401, "invalid_client");
    if (client.authMethod !== "none") {
      if (!secret || !client.clientSecret || !safeEq(client.clientSecret, secret)) throw oerr(401, "invalid_client");
    }
    return client;
  }

  private issueForGrant(grant: Grant, t: number): { accessToken: string; refreshToken?: string; expiresIn: number; accessExpiresAt: number } {
    const grantExpiry = Math.min(grant.idleExpiresAt, grant.maxExpiresAt);
    const accessExpiresAt = Math.min(t + ACCESS_TTL_S * 1000, grantExpiry);
    const expiresIn = Math.max(1, Math.ceil((accessExpiresAt - t) / 1000));
    const accessToken = b64u();
    this.store.accessTokens[accessToken] = {
      grantId: grant.grantId,
      clientId: grant.clientId,
      scope: grant.scope,
      resource: grant.resource,
      expiresAt: accessExpiresAt,
    };
    if (!grant.offlineAllowed) {
      return { accessToken, expiresIn, accessExpiresAt };
    }
    const refreshToken = b64u();
    this.store.refreshTokens[refreshToken] = {
      grantId: grant.grantId,
      clientId: grant.clientId,
      scope: grant.scope,
      resource: grant.resource,
      expiresAt: grantExpiry,
      used: false,
      revoked: false,
    };
    return { accessToken, refreshToken, expiresIn, accessExpiresAt };
  }

  private token(req: IncomingMessage, form: Record<string, unknown>) {
    const client = this.authenticateClient(req, form);
    const resourceParam = typeof form.resource === "string" && form.resource ? form.resource : this.resource;
    if (resourceParam !== this.resource) throw oerr(400, "invalid_target");
    const respond = (access_token: string, expires_in: number, scope: string, refresh_token?: string) => ({
      access_token,
      token_type: "Bearer",
      expires_in,
      scope,
      ...(refresh_token ? { refresh_token } : {}),
    });

    const t = this.now();

    if (form.grant_type === "authorization_code") {
      const code = this.store.authCodes[String(form.code ?? "")];
      if (!code || code.used || code.expiresAt < t || code.clientId !== client.clientId) throw oerr(400, "invalid_grant");
      code.used = true;
      delete this.store.authCodes[String(form.code)];
      const verifier = String(form.code_verifier ?? "");
      if (!verifier || !safeEq(sha256b64u(verifier), code.codeChallenge)) { this.save(); throw oerr(400, "invalid_grant", "PKCE verification failed"); }
      if (form.redirect_uri !== undefined && form.redirect_uri !== code.redirectUri) { this.save(); throw oerr(400, "invalid_grant"); }
      if (code.resource !== resourceParam) { this.save(); throw oerr(400, "invalid_grant"); }
      const grant = this.store.grants[code.grantId];
      if (!grant || grant.revokedAt !== undefined) { this.save(); throw oerr(400, "invalid_grant"); }
      grant.lastUsedAt = t;
      if (!grant.offlineAllowed) {
        grant.idleExpiresAt = t + ACCESS_TTL_S * 1000;
        grant.maxExpiresAt = t + ACCESS_TTL_S * 1000;
      } else if (t >= Math.min(grant.idleExpiresAt, grant.maxExpiresAt)) {
        this.save();
        throw oerr(400, "invalid_grant");
      }
      const issued = this.issueForGrant(grant, t);
      this.save();
      return respond(issued.accessToken, issued.expiresIn, grant.scope, issued.refreshToken);
    }

    if (form.grant_type === "refresh_token") {
      if (!client.grantTypes.includes("refresh_token")) throw oerr(400, "unauthorized_client");
      const old = this.store.refreshTokens[String(form.refresh_token ?? "")];
      if (!old || old.clientId !== client.clientId || old.resource !== resourceParam || old.expiresAt <= t) throw oerr(400, "invalid_grant");
      // 旧数据没有 grantId 或无离线同意记录：不替用户同意，引导重新授权
      if (!old.grantId) throw oerr(400, "invalid_grant");
      const grant = this.store.grants[old.grantId];
      if (!grant || grant.revokedAt !== undefined || !grant.offlineAllowed || grant.clientId !== client.clientId || grant.resource !== resourceParam) {
        throw oerr(400, "invalid_grant");
      }
      if (t >= Math.min(grant.idleExpiresAt, grant.maxExpiresAt)) throw oerr(400, "invalid_grant");

      if (old.used || old.revoked) {
        const g = old.rotationGrace;
        if (g && t - Date.parse(g.rotatedAt) <= GRACE_MS) {
          const remaining = Math.ceil((Math.min(g.accessTokenExpiresAt, grant.idleExpiresAt, grant.maxExpiresAt) - t) / 1000);
          if (remaining > 0) return respond(g.accessToken, remaining, grant.scope, g.refreshToken);
        }
        throw oerr(400, "invalid_grant");
      }

      grant.lastUsedAt = t;
      grant.idleExpiresAt = Math.min(t + GRANT_IDLE_TTL_MS, grant.maxExpiresAt);
      const issued = this.issueForGrant(grant, t);
      old.used = true;
      old.revoked = true;
      old.rotationGrace = {
        accessToken: issued.accessToken,
        refreshToken: issued.refreshToken!,
        accessTokenExpiresAt: issued.accessExpiresAt,
        rotatedAt: new Date(t).toISOString(),
      };
      this.onAudit?.({
        event: "oauth.token_refreshed",
        grantId: grant.grantId,
        clientId: grant.clientId,
        client: this.clientLabel(grant.clientId),
        idleExpiresAt: new Date(grant.idleExpiresAt).toISOString(),
      });
      this.save();
      return respond(issued.accessToken, issued.expiresIn, grant.scope, issued.refreshToken);
    }
    throw oerr(400, "unsupported_grant_type");
  }
}

function validRedirect(u: string): boolean {
  try {
    const url = new URL(u);
    if (url.hash) return false;
    return url.protocol === "https:" || (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname));
  } catch {
    return false;
  }
}

async function rawBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 64 * 1024) throw oerr(413, "invalid_request", "body too large");
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  try {
    const v = JSON.parse((await rawBody(req)) || "{}");
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error("not an object");
    return v;
  } catch (e) {
    if (e instanceof HttpError) throw e;
    throw oerr(400, "invalid_client_metadata", "invalid JSON body");
  }
}

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const text = await rawBody(req);
  if ((req.headers["content-type"] ?? "").includes("application/json")) {
    try { return JSON.parse(text || "{}"); } catch { throw oerr(400, "invalid_request", "invalid JSON body"); }
  }
  return Object.fromEntries(new URLSearchParams(text));
}
