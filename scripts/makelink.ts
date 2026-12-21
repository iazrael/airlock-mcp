import "dotenv/config";
import { spawnSync } from "node:child_process";

const NAME = "airlock";
const secret = process.env.MCP_PATH_SECRET ?? "";
const publicBase = (process.env.PUBLIC_BASE_URL ?? "").replace(/\/+$/, "");
const port = process.env.PORT ?? "8787";

if (!/^[A-Za-z0-9_-]{32,}$/.test(secret)) {
  console.error("Missing/invalid MCP_PATH_SECRET in .env — generate one with: openssl rand -hex 16 (see .env.example)");
  process.exit(1);
}

const localUrl = `http://127.0.0.1:${port}/${secret}/mcp`;
const publicUrl = publicBase ? `${publicBase}/${secret}/mcp` : "";

// Cursor 一键安装链接：config 为 mcpServers 片段 JSON 的 base64（https://cursor.com/docs/mcp/install-links）
const cursorLink = (url: string) =>
  `cursor://anysphere.cursor-deeplink/mcp/install?name=${NAME}&config=${encodeURIComponent(
    Buffer.from(JSON.stringify({ [NAME]: { url } })).toString("base64"),
  )}`;
// VS Code 一键安装链接：整段配置 JSON 做 URL 编码（https://code.visualstudio.com/api/extension-guides/ai/mcp）
const vscodeLink = (url: string) =>
  `vscode:mcp/install?${encodeURIComponent(JSON.stringify({ name: NAME, type: "http", url }))}`;

function copyClipboard(text: string): boolean {
  const candidates: Array<[string, string[]]> =
    process.platform === "darwin" ? [["pbcopy", []]]
    : process.platform === "win32" ? [["clip", []]]
    : [["wl-copy", []], ["xclip", ["-selection", "clipboard"]]];
  for (const [cmd, args] of candidates) {
    const r = spawnSync(cmd, args, { input: text, stdio: ["pipe", "ignore", "ignore"] });
    if (r.status === 0) return true;
  }
  return false;
}

console.log("Airlock MCP 接入链接\n====================");
if (publicUrl) {
  console.log(`公网 URL（Gemini 网页端 / ChatGPT / claude.ai / Claude Desktop）:\n  ${publicUrl}`);
  if (/example\.com/.test(publicUrl)) console.log("⚠ PUBLIC_BASE_URL 仍是 .env.example 占位值，请改成你的真实域名");
} else {
  console.log("公网 URL: 未配置（.env 缺 PUBLIC_BASE_URL，公网客户端暂不可用）");
}
console.log(`本机 URL（同机客户端直连，免公网隧道）:\n  ${localUrl}`);

if (publicUrl) {
  console.log(copyClipboard(publicUrl) ? "\n✓ 公网 URL 已复制到剪贴板" : "\n(剪贴板不可用，请从上方手动复制)");
}

const primary = publicUrl || localUrl;
console.log("\n各端接入（首次连接都会走一遍 OAuth 授权弹窗，授权一次即可）:");
console.log(`  Gemini 网页端    设置 → 连接器 → 添加自定义连接器 → 粘贴公网 URL`);
console.log(`  ChatGPT          设置 → 连接器 → 先开启 Developer mode → 创建连接器 → 粘贴公网 URL`);
console.log(`  claude.ai        Settings → Connectors → Add custom connector → 粘贴公网 URL`);
console.log(`  Claude Code      claude mcp add --transport http ${NAME} ${primary}   (随后在 /mcp 里完成认证)`);
console.log(`  Codex CLI        codex mcp add ${NAME} --url ${primary}`);
console.log(`  ZCode            mcp.servers 里加 ${JSON.stringify({ [NAME]: { type: "http", url: primary } })}`);
console.log(`                   (~/.zcode/cli/config.json 用户级，或 <repo>/.zcode/config.json 工作区级)`);
console.log(`  Cursor           浏览器打开一键安装链接:\n                   ${cursorLink(primary)}`);
console.log(`  VS Code          浏览器打开一键安装链接，或用命令行直接加:\n                   ${vscodeLink(primary)}`);
console.log(`                   code --add-mcp '${JSON.stringify({ name: NAME, type: "http", url: primary })}'`);

console.log("\n⚠ 链接内嵌路径密钥，等同密码：只发给自己登录的设备与客户端，不要贴到公开渠道");
