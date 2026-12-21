import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { IncomingMessage, ServerResponse } from "node:http";

const ACCESS_TTL_S = 1800;
const REFRESH_TTL_MS = 30 * 24 * 3600 * 1000;
const CODE_TTL_MS = 300_000;
const GRACE_MS = 120_000;
const SCOPES = ["bridge:mcp", "offline_access"];

interface Client {
  clientId: string; clientSecret?: string; redirectUris: string[];
  authMethod: "client_secret_post" | "client_secret_basic" | "none"; scope: string; issuedAt: number;
  clientName?: string;
}
interface AuthRequest {
  clientId: string; redirectUri: string; scope: string; codeChallenge: string; state?: string;
  resource: string; browserToken: string; csrf: string; expiresAt: number;
}
interface AuthCode {
  clientId: string; redirectUri: string; scope: string; codeChallenge: string; resource: string;
  expiresAt: number; used: boolean;
}
interface AccessToken { clientId: string; scope: string; resource: string; expiresAt: number }
interface RefreshToken {
  clientId: string; scope: string; resource: string; expiresAt: number; used: boolean; revoked: boolean;
  rotationGrace?: { accessToken: string; refreshToken: string; accessTokenExpiresAt: number; rotatedAt: string };
}
interface Store {
  clients: Record<string, Client>;
  authorizationRequests: Record<string, AuthRequest>;
  authCodes: Record<string, AuthCode>;
  accessTokens: Record<string, AccessToken>;
  refreshTokens: Record<string, RefreshToken>;
}

export interface OAuthOptions {
  baseUrl: string; // e.g. https://bridge.example.com
  pathSecret: string; // random path segment; every endpoint lives under /<pathSecret>/
  storePath: string;
  now?: () => number;
}

const b64u = (n = 32) => randomBytes(n).toString("base64url");
const sha256b64u = (s: string) => createHash("sha256").update(s).digest("base64url");
function safeEq(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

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

  constructor(private opts: OAuthOptions) {
    this.prefix = `/${opts.pathSecret}`;
    this.root = `${opts.baseUrl}${this.prefix}`;
    this.resource = `${this.root}/mcp`;
    // RFC 9728 path-insertion form; the bare root well-known is deliberately not served (it would leak the secret)
    this.metadataUrl = `${opts.baseUrl}/.well-known/oauth-protected-resource${this.prefix}/mcp`;
    this.now = opts.now ?? Date.now;
    this.store = this.load();
  }

  private load(): Store {
    const empty: Store = { clients: {}, authorizationRequests: {}, authCodes: {}, accessTokens: {}, refreshTokens: {} };
    try {
      return { ...empty, ...JSON.parse(fs.readFileSync(this.opts.storePath, "utf8")) };
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return empty;
      throw e;
    }
  }

  private save(): void {
    const t = this.now();
    for (const [k, v] of Object.entries(this.store.authorizationRequests)) if (v.expiresAt < t) delete this.store.authorizationRequests[k];
    for (const [k, v] of Object.entries(this.store.authCodes)) if (v.expiresAt < t) delete this.store.authCodes[k];
    for (const [k, v] of Object.entries(this.store.accessTokens)) if (v.expiresAt < t) delete this.store.accessTokens[k];
    for (const [k, v] of Object.entries(this.store.refreshTokens)) {
      const graceEnd = v.rotationGrace ? Date.parse(v.rotationGrace.rotatedAt) + GRACE_MS : 0;
      if (v.expiresAt < t || (v.used && graceEnd < t)) delete this.store.refreshTokens[k];
    }
    fs.mkdirSync(path.dirname(this.opts.storePath), { recursive: true, mode: 0o700 });
    const tmp = `${this.opts.storePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.store), { mode: 0o600 });
    fs.renameSync(tmp, this.opts.storePath);
  }

  /** Returns the token record if valid for /mcp, else null. */
  verifyAccessToken(token: string): AccessToken | null {
    const rec = this.store.accessTokens[token];
    if (!rec || rec.expiresAt <= this.now() || rec.resource !== this.resource) return null;
    return rec.scope.split(" ").includes("bridge:mcp") ? rec : null;
  }

  /** Token 校验之外的短身份标签：优先 DCR 自报的 client_name，退化为 clientId 前 8 位 */
  clientLabel(clientId: string): string {
    return this.store.clients[clientId]?.clientName ?? clientId.slice(0, 8);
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
      scopes_supported: SCOPES,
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
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      scopes_supported: SCOPES,
      token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic", "none"],
    };
  }

  private normScope(scope: unknown): string {
    const wanted = typeof scope === "string" && scope.trim() ? scope.trim().split(/\s+/) : SCOPES;
    if (!wanted.every((s) => SCOPES.includes(s))) throw oerr(400, "invalid_scope");
    return [...new Set(wanted)].join(" ");
  }

  private register(body: Record<string, unknown>) {
    const uris = body.redirect_uris;
    if (!Array.isArray(uris) || uris.length === 0 || !uris.every((u) => typeof u === "string" && validRedirect(u))) {
      throw oerr(400, "invalid_redirect_uri", "redirect_uris must be https (or loopback http) URLs");
    }
    const method = (body.token_endpoint_auth_method ?? "client_secret_post") as Client["authMethod"];
    if (!["client_secret_post", "client_secret_basic", "none"].includes(method)) throw oerr(400, "invalid_client_metadata");
    const scope = this.normScope(body.scope);
    const clientName = typeof body.client_name === "string" ? body.client_name.trim().slice(0, 200) || undefined : undefined;
    const client: Client = {
      clientId: b64u(), redirectUris: uris as string[], authMethod: method, scope, issuedAt: Math.floor(this.now() / 1000),
      ...(clientName ? { clientName } : {}),
      ...(method === "none" ? {} : { clientSecret: b64u() }),
    };
    this.store.clients[client.clientId] = client;
    this.save();
    return {
      client_id: client.clientId,
      client_id_issued_at: client.issuedAt,
      redirect_uris: client.redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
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
    let scope: string;
    try {
      scope = this.normScope(q.get("scope"));
    } catch {
      return this.html(res, 400, "<h1>invalid_scope</h1>");
    }
    const id = b64u(), browserToken = b64u(), csrf = b64u();
    this.store.authorizationRequests[id] = {
      clientId: client.clientId, redirectUri, scope, codeChallenge: q.get("code_challenge")!,
      state: q.get("state") ?? undefined, resource, browserToken, csrf, expiresAt: this.now() + CODE_TTL_MS,
    };
    this.save();
    const page = `<!doctype html><meta charset="utf-8"><title>Authorize</title>
<h1>Authorize MCP client</h1>
<p>Grant <code>${esc(scope)}</code> to a client redirecting to <code>${esc(redirectUri)}</code>?</p>
<form method="post" action="${esc(this.prefix)}/oauth/authorize">
<input type="hidden" name="request_id" value="${esc(id)}"><input type="hidden" name="csrf" value="${esc(csrf)}">
<button name="decision" value="approve">Approve</button> <button name="decision" value="deny">Deny</button></form>`;
    return this.html(res, 200, page, { "Set-Cookie": `bridge_authz=${browserToken}; HttpOnly; Secure; SameSite=Strict; Path=${this.prefix}/oauth/authorize; Max-Age=300` });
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
      const code = b64u();
      this.store.authCodes[code] = {
        clientId: ar.clientId, redirectUri: ar.redirectUri, scope: ar.scope, codeChallenge: ar.codeChallenge,
        resource: ar.resource, expiresAt: this.now() + CODE_TTL_MS, used: false,
      };
      redirect.searchParams.set("code", code);
    }
    if (ar.state) redirect.searchParams.set("state", ar.state);
    this.save();
    res.writeHead(302, { Location: redirect.toString(), "Cache-Control": "no-store", "Set-Cookie": `bridge_authz=; Max-Age=0; Path=${this.prefix}/oauth/authorize` });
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

  private issue(clientId: string, scope: string, resource: string) {
    const t = this.now();
    const accessToken = b64u(), refreshToken = b64u();
    this.store.accessTokens[accessToken] = { clientId, scope, resource, expiresAt: t + ACCESS_TTL_S * 1000 };
    this.store.refreshTokens[refreshToken] = { clientId, scope, resource, expiresAt: t + REFRESH_TTL_MS, used: false, revoked: false };
    return { accessToken, refreshToken };
  }

  private token(req: IncomingMessage, form: Record<string, unknown>) {
    const client = this.authenticateClient(req, form);
    const resourceParam = typeof form.resource === "string" && form.resource ? form.resource : this.resource;
    if (resourceParam !== this.resource) throw oerr(400, "invalid_target");
    const respond = (access_token: string, refresh_token: string, expires_in: number, scope: string) =>
      ({ access_token, token_type: "Bearer", expires_in, scope, refresh_token });

    if (form.grant_type === "authorization_code") {
      const code = this.store.authCodes[String(form.code ?? "")];
      if (!code || code.used || code.expiresAt < this.now() || code.clientId !== client.clientId) throw oerr(400, "invalid_grant");
      code.used = true;
      delete this.store.authCodes[String(form.code)];
      const verifier = String(form.code_verifier ?? "");
      if (!verifier || !safeEq(sha256b64u(verifier), code.codeChallenge)) { this.save(); throw oerr(400, "invalid_grant", "PKCE verification failed"); }
      if (form.redirect_uri !== undefined && form.redirect_uri !== code.redirectUri) { this.save(); throw oerr(400, "invalid_grant"); }
      if (code.resource !== resourceParam) { this.save(); throw oerr(400, "invalid_grant"); }
      const t = this.issue(client.clientId, code.scope, code.resource);
      this.save();
      return respond(t.accessToken, t.refreshToken, ACCESS_TTL_S, code.scope);
    }

    if (form.grant_type === "refresh_token") {
      const old = this.store.refreshTokens[String(form.refresh_token ?? "")];
      if (!old || old.clientId !== client.clientId || old.resource !== resourceParam || old.expiresAt < this.now()) throw oerr(400, "invalid_grant");
      if (old.used || old.revoked) {
        const g = old.rotationGrace;
        if (g && this.now() - Date.parse(g.rotatedAt) <= GRACE_MS) {
          const remaining = Math.ceil((g.accessTokenExpiresAt - this.now()) / 1000);
          if (remaining > 0) return respond(g.accessToken, g.refreshToken, remaining, old.scope);
        }
        throw oerr(400, "invalid_grant");
      }
      const t = this.issue(client.clientId, old.scope, old.resource);
      old.used = true;
      old.revoked = true;
      old.rotationGrace = {
        accessToken: t.accessToken, refreshToken: t.refreshToken,
        accessTokenExpiresAt: this.store.accessTokens[t.accessToken].expiresAt,
        rotatedAt: new Date(this.now()).toISOString(),
      };
      this.save();
      return respond(t.accessToken, t.refreshToken, ACCESS_TTL_S, old.scope);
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
