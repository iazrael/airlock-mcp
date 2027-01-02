const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const SHARED_CSS = `
:root {
  --bg: #f4f5f7;
  --card: #ffffff;
  --surface: #f8fafc;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --text: #0f172a;
  --muted: #475569;
  --accent: #0f766e;
  --accent-hover: #115e59;
  --accent-soft: #f0fdfa;
  --accent-border: #5eead4;
  --accent-ink: #ffffff;
  --danger: #b91c1c;
  --danger-soft: #fef2f2;
  --danger-border: #fecaca;
  --code-bg: #f1f5f9;
  --shadow: 0 1px 2px rgba(15, 23, 42, 0.05), 0 10px 28px rgba(15, 23, 42, 0.06);
  --radius-card: 16px;
  --radius-panel: 10px;
  --radius-control: 8px;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0b0f14;
    --card: #121821;
    --surface: #17202c;
    --border: #243041;
    --border-strong: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #14b8a6;
    --accent-hover: #2dd4bf;
    --accent-soft: rgba(20, 184, 166, 0.12);
    --accent-border: rgba(45, 212, 191, 0.45);
    --accent-ink: #042f2e;
    --danger: #f87171;
    --danger-soft: rgba(248, 113, 113, 0.12);
    --danger-border: rgba(248, 113, 113, 0.35);
    --code-bg: #1e293b;
    --shadow: 0 1px 2px rgba(0, 0, 0, 0.3), 0 12px 32px rgba(0, 0, 0, 0.45);
  }
}
*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  min-height: 100%;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
  font-size: 15px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
body {
  display: flex;
  align-items: center;
  justify-content: center;
  padding: max(20px, env(safe-area-inset-top)) max(16px, env(safe-area-inset-right))
           max(24px, env(safe-area-inset-bottom)) max(16px, env(safe-area-inset-left));
}
.card {
  width: 100%;
  max-width: 448px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--radius-card);
  box-shadow: var(--shadow);
  padding: 24px;
  display: flex;
  flex-direction: column;
  gap: 20px;
}
@media (max-width: 440px) {
  body { align-items: flex-start; }
  .card { padding: 20px; gap: 16px; }
}
.header {
  display: flex;
  align-items: center;
  gap: 12px;
}
.brand-mark {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  color: var(--accent);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.brand-mark.is-error {
  background: var(--danger-soft);
  border-color: var(--danger-border);
  color: var(--danger);
}
.header-text {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.eyebrow {
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--accent);
}
.eyebrow.is-error { color: var(--danger); }
h1 {
  margin: 0;
  font-size: 20px;
  line-height: 1.3;
  font-weight: 650;
  letter-spacing: -0.01em;
}
.meta {
  margin: 0;
  padding: 14px 16px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-panel);
  display: grid;
  grid-template-columns: 76px minmax(0, 1fr);
  row-gap: 10px;
  column-gap: 12px;
  font-size: 13.5px;
}
.meta dt {
  color: var(--muted);
  font-weight: 500;
  align-self: baseline;
}
.meta dd {
  margin: 0;
  color: var(--text);
  min-width: 0;
  overflow-wrap: anywhere;
  align-self: baseline;
}
code {
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  font-size: 0.9em;
  background: var(--code-bg);
  padding: 2px 6px;
  border-radius: 5px;
}
.meta dd code.url {
  background: transparent;
  padding: 0;
  border-radius: 0;
  font-size: 13px;
  line-height: 1.45;
  color: var(--text);
}
.pill {
  display: inline-flex;
  align-items: center;
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--accent);
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  padding: 2px 8px;
  border-radius: 999px;
}
.tag-muted {
  color: var(--muted);
  font-size: 12.5px;
}
form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.option-card {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 14px 16px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-panel);
  cursor: pointer;
  transition: border-color 140ms ease-out, background-color 140ms ease-out;
}
.option-card:hover { border-color: var(--border-strong); }
.option-card:has(input:checked) {
  background: var(--accent-soft);
  border-color: var(--accent-border);
}
.option-card input[type="checkbox"] {
  width: 18px;
  height: 18px;
  margin: 2px 0 0;
  accent-color: var(--accent);
  flex-shrink: 0;
  cursor: pointer;
}
.option-body {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.option-title {
  font-size: 14.5px;
  font-weight: 600;
  color: var(--text);
}
.option-desc {
  font-size: 13px;
  color: var(--muted);
  line-height: 1.45;
}
.notice {
  margin: 0;
  padding: 12px 14px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-panel);
  font-size: 13px;
  color: var(--muted);
  line-height: 1.5;
}
.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.field-label {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  font-size: 14px;
  font-weight: 600;
  color: var(--text);
}
.field-badge {
  font-size: 12px;
  font-weight: 500;
  color: var(--muted);
}
form:has(.remember-check:checked) .field-badge.is-conditional {
  color: var(--accent);
  font-weight: 600;
}
.field input[type="text"] {
  width: 100%;
  height: 44px;
  padding: 0 12px;
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  font-size: 16px;
  color: var(--text);
  background: var(--card);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-control);
  outline: none;
  transition: border-color 140ms ease-out, box-shadow 140ms ease-out;
}
.field input[type="text"]::placeholder {
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
  font-size: 14px;
  color: var(--muted);
  opacity: 0.8;
}
.field input[type="text"]:focus-visible {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-soft);
}
.field-hint {
  margin: 0;
  font-size: 12.5px;
  color: var(--muted);
  line-height: 1.5;
}
.actions {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
  margin-top: 4px;
}
@media (max-width: 360px) {
  .actions { grid-template-columns: 1fr; }
}
.btn {
  appearance: none;
  height: 44px;
  padding: 0 16px;
  border-radius: var(--radius-control);
  font-family: inherit;
  font-size: 15px;
  font-weight: 600;
  line-height: 1;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  transition: background-color 140ms ease-out, border-color 140ms ease-out, color 140ms ease-out, transform 100ms ease-out;
}
.btn:active { transform: scale(0.985); }
.btn:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
.btn-primary {
  background: var(--accent);
  color: var(--accent-ink);
  border: 1px solid transparent;
}
.btn-primary:hover { background: var(--accent-hover); }
.btn-secondary {
  background: var(--card);
  color: var(--text);
  border: 1px solid var(--border-strong);
}
.btn-secondary:hover {
  background: var(--danger-soft);
  border-color: var(--danger-border);
  color: var(--danger);
}
.error-detail {
  margin: 0;
  font-size: 14.5px;
  color: var(--muted);
  line-height: 1.55;
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { transition: none !important; }
  .btn:active { transform: none; }
}
`;

const SHIELD_ICON = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>`;
const ALERT_ICON = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;

function wrapDocument(title: string, body: string): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<title>${esc(title)}</title>
<style>${SHARED_CSS}</style>
</head>
<body>
${body}
</body>
</html>`;
}

export interface AuthorizePageParams {
  prefix: string;
  requestId: string;
  csrf: string;
  clientId: string;
  clientName?: string;
  redactedResource: string;
  resourceScope: string;
  redirectUri: string;
  canOffline: boolean;
  hasTotp: boolean;
  requireDeployerAuth: boolean;
  maxDate: string;
}

export function renderAuthorizePage(p: AuthorizePageParams): string {
  const shortId = p.clientId.slice(0, 8);
  const clientDisplay = p.clientName
    ? `${esc(p.clientName)} <span class="tag-muted">(自报 · <code>${esc(shortId)}</code>)</span>`
    : `<code>${esc(shortId)}</code>`;

  const codePlaceholder = p.hasTotp ? "6 位 TOTP 或一次性批准码" : "XXXXX-XXXXX";
  const codeHint = p.requireDeployerAuth
    ? p.hasTotp
      ? "严格准入已开启：请输入 6 位 TOTP 动态码，或本机运行 <code>npm run airlock -- approve-code</code> 获取一次性批准码。"
      : "严格准入已开启：请在本机运行 <code>npm run airlock -- approve-code</code> 获取一次性批准码。"
    : p.hasTotp
      ? "不勾选则仅本次使用（30 分钟）；勾选后需输入 6 位 TOTP 动态码或本机一次性批准码。"
      : "不勾选则仅本次使用（30 分钟）；勾选后请在本机运行 <code>npm run airlock -- approve-code</code> 获取一次性批准码。";

  const offlineBlock = p.canOffline
    ? `<label class="option-card">
  <input class="remember-check" type="checkbox" name="remember" value="1">
  <span class="option-body">
    <span class="option-title">记住此连接（后台续期）</span>
    <span class="option-desc">单次令牌 8 小时；连续闲置 30 天或最迟 <code>${esc(p.maxDate)}</code> 需重新授权。</span>
  </span>
</label>`
    : `<p class="notice">此客户端未声明支持 <code>refresh_token</code>，仅支持临时使用（30 分钟）。</p>`;

  const badgeText = p.requireDeployerAuth ? "必填" : "勾选续期时必填";
  const deployerBlock = p.canOffline || p.requireDeployerAuth
    ? `<div class="field">
  <label class="field-label" for="deployer_code">
    <span>部署者验证码</span>
    <span class="field-badge${p.requireDeployerAuth ? "" : " is-conditional"}">${badgeText}</span>
  </label>
  <input id="deployer_code" type="text" name="deployer_code" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" placeholder="${esc(codePlaceholder)}"${p.requireDeployerAuth ? " required" : ""}>
  <p class="field-hint">${codeHint}</p>
</div>`
    : "";

  const body = `<main class="card">
  <header class="header">
    <span class="brand-mark">${SHIELD_ICON}</span>
    <div class="header-text">
      <span class="eyebrow">Airlock MCP</span>
      <h1>授权 MCP 客户端</h1>
    </div>
  </header>
  <dl class="meta">
    <dt>客户端</dt><dd>${clientDisplay}</dd>
    <dt>资源</dt><dd><code class="url">${esc(p.redactedResource)}</code></dd>
    <dt>权限</dt><dd><span class="pill">${esc(p.resourceScope)}</span></dd>
    <dt>回调地址</dt><dd><code class="url">${esc(p.redirectUri)}</code></dd>
  </dl>
  <form method="post" action="${esc(p.prefix)}/oauth/authorize">
    <input type="hidden" name="request_id" value="${esc(p.requestId)}">
    <input type="hidden" name="csrf" value="${esc(p.csrf)}">
    ${offlineBlock}
    ${deployerBlock}
    <div class="actions">
      <button type="submit" name="decision" value="approve" class="btn btn-primary">批准授权</button>
      <button type="submit" name="decision" value="deny" class="btn btn-secondary">拒绝</button>
    </div>
  </form>
</main>`;

  return wrapDocument("Authorize Airlock", body);
}

export function renderAuthorizeErrorPage(heading: string, detail?: string): string {
  const body = `<main class="card" role="alert">
  <header class="header">
    <span class="brand-mark is-error">${ALERT_ICON}</span>
    <div class="header-text">
      <span class="eyebrow is-error">Airlock MCP</span>
      <h1>${esc(heading)}</h1>
    </div>
  </header>
  ${detail ? `<p class="error-detail">${esc(detail)}</p>` : ""}
</main>`;
  return wrapDocument(heading, body);
}
