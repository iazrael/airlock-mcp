export const REDACTION_MARKER = "[已打码]";

const KEYWORDS = "KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|CREDENTIAL|密码|密钥|令牌";
// `key: value` / `key=value` / `"key": value` where the key name contains a sensitive word
const KEY_LINE = new RegExp(
  `^(\\s*(?:export\\s+)?["']?[^\\s:="']*?(?:${KEYWORDS})[^\\s:="']*["']?\\s*[:=]\\s*)(.*)$`,
  "i",
);
// inline JSON: "..token..": "value"
const INLINE_JSON = new RegExp(`("[^"\\n]*?(?:${KEYWORDS})[^"\\n]*"\\s*:\\s*)"[^"\\n]*"`, "gi");
const BLOCK_SCALAR = /^[|>][+-]?\d*\s*(#.*)?$/;
const PEM_BEGIN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PEM_END = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;

const TOKEN_SHAPES: RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+\/=-]+/g,
  /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g,
  /\bsk-[A-Za-z0-9_-]{16,}/g,
  /\bAIza[A-Za-z0-9_-]{30,}/g,
  /\bya29\.[A-Za-z0-9._-]+/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
];
const HIGH_ENTROPY = /(?<![\w\/.\-])[A-Za-z0-9+=_-]{32,}(?![\w\/])/g;

function redactTokens(line: string): string {
  let out = line.replace(INLINE_JSON, `$1"${REDACTION_MARKER}"`);
  for (const re of TOKEN_SHAPES) {
    out = out.replace(re, (m) => (m.startsWith("Bearer") ? `Bearer ${REDACTION_MARKER}` : REDACTION_MARKER));
  }
  // opaque strings: require mixed case + digit so hex hashes and snake_case names stay intact
  return out.replace(HIGH_ENTROPY, (m) => (/[a-z]/.test(m) && /[A-Z]/.test(m) && /\d/.test(m) ? REDACTION_MARKER : m));
}

/** Line-buffered, UTF-8 chunk-safe streaming redactor with cross-line state (PEM, YAML block scalar, split values). */
export class StreamRedactor {
  private fileMode: "strict" | "source" | "package";

  constructor(private mode: "strict" | "source" | "package" | "patch" = "strict") {
    this.fileMode = mode === "patch" ? "strict" : mode;
  }

  private decoder = new TextDecoder("utf-8");
  private buf = "";
  private inPem = false;
  private block: { indent: number } | null = null;
  private pendingValue = false;

  feed(chunk: Uint8Array | string): string {
    this.buf += typeof chunk === "string" ? chunk : this.decoder.decode(chunk, { stream: true });
    let out = "";
    let idx: number;
    while ((idx = this.buf.indexOf("\n")) >= 0) {
      const line = this.buf.slice(0, idx);
      this.buf = this.buf.slice(idx + 1);
      out += this.line(line) + "\n";
    }
    return out;
  }

  end(): string {
    this.buf += this.decoder.decode();
    const rest = this.buf;
    this.buf = "";
    return rest.length ? this.line(rest) : "";
  }

  private line(raw: string): string {
    if (this.mode === "patch") {
      if (raw.startsWith("diff --git ")) this.fileMode = "strict";
      if (raw.startsWith("+++ b/")) this.fileMode = modeForFile(raw.slice(6).trimEnd());
      if (/^[+ -]/.test(raw)) return raw[0] + this.redactLine(raw.slice(1));
    }
    return this.redactLine(raw);
  }

  private redactLine(raw: string): string {
    const cr = raw.endsWith("\r") ? "\r" : "";
    const line = cr ? raw.slice(0, -1) : raw;

    if (this.inPem) {
      if (PEM_END.test(line)) this.inPem = false;
      return "" + cr; // swallowed; marker already emitted at BEGIN
    }
    if (PEM_BEGIN.test(line)) {
      this.inPem = !PEM_END.test(line);
      return line.replace(/-----BEGIN[\s\S]*$/, REDACTION_MARKER) + cr;
    }
    if (this.block) {
      const indent = line.length - line.trimStart().length;
      if (line.trim() === "" || indent > this.block.indent) return "" + cr;
      this.block = null;
    }
    if (this.pendingValue) {
      this.pendingValue = false;
      if (line.trim() !== "" && !/^\s*["']?[^"':=]+["']?\s*[:=]/.test(line)) {
        const trail = line.trimEnd().endsWith(",") ? "," : "";
        return line.match(/^\s*/)![0] + REDACTION_MARKER + trail + cr;
      }
    }

    const m = KEY_LINE.exec(line);
    if (this.fileMode === "source") {
      if (m && !/["'`]/.test(line) && (
        /\)\s*=>/.test(line) && m[2].startsWith(">") ||
        /^\s*[\w$]+\([\w$]+:\s*[\w$]+\s*[,)]/.test(line) && !/(?:password|secret|token|key)\s*=/i.test(line) ||
        /^\s*[\w$]+\s*=\s*[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)+[;,]?\s*$/.test(line) ||
        /^\s*\w*Permissions?\s*:\s*\d+,?\s*$/.test(line)
      )) return redactTokens(line) + cr;
      // Keep these code forms visible and still scan them for token values.
      if (m && (
        /^\s*bypassPermissions\s*:\s*(?:true|false)\s*,?\s*$/.test(line) ||
        /^\s*tokenize\s*=\s*(["'\x60])(?:unicode61|ascii|porter|trigram)(?: [\w -]+)?\1\s*[,;]?\s*$/.test(line) ||
        /^\s*(?:fields\[key\]\s*=|(?:compatibilityKey|dedupeKey)\s*:)\s*[\w$.]+(?:\([\w$.,\s]*\))?\s*[,;]?\s*$/.test(line) ||
        /^\s*Object\.entries\([\w$.]+\)\.filter\(\(\[key\]\)\s*=>\s*key\s*[!=]==?\s*(['"])[\w.-]+\1\)\s*;?\s*$/.test(line)
      )) return redactTokens(line) + cr;
      // Keep declarations with quoted values protected even when a language keyword precedes the name.
      const assignment = /^(\s*(?:(?:export|const|let|var|private|public|readonly|static)\s+)*[\w$.]+\s*(?::\s*\w+\s*)?=\s*)["'`]/.exec(line);
      if (assignment && /key|token|secret|pass|credential/i.test(assignment[1])) {
        return assignment[1] + REDACTION_MARKER + cr;
      }
    }
    if (this.fileMode === "package" && m) {
      if (m[1].trimStart().startsWith('"keywords"') && (m[2] === "[" || /^\[\s*(?:"[^"\\]*"\s*(?:,\s*"[^"\\]*"\s*)*)?\],?\s*$/.test(m[2]))) {
        return redactTokens(line) + cr;
      }
      // Skip the key-based fallback only for a literal dependency version.
      if (m[1].trimStart().startsWith('"jsonwebtoken"') && /^"[~^]?\d+\.\d+\.\d+(?:-[\w.-]+)?"\s*,?\s*$/.test(m[2])) {
        return m[1] + redactTokens(m[2]) + cr;
      }
    }
    if (m) {
      const value = m[2].trim();
      if (BLOCK_SCALAR.test(value)) {
        this.block = { indent: line.length - line.trimStart().length };
        return m[1] + REDACTION_MARKER + cr;
      }
      if (value === "") {
        this.pendingValue = true;
        return line + cr;
      }
      return m[1] + REDACTION_MARKER + (value.endsWith(",") ? "," : "") + cr;
    }
    if (/\bBearer\s*$/i.test(line)) this.pendingValue = true;
    return redactTokens(line) + cr;
  }
}

function modeForFile(file: string): "strict" | "source" | "package" {
  if (/(?:^|\/)package\.json$/.test(file)) return "package";
  return /\.(?:[cm]?[jt]sx?|py|go|rs|java|kt|swift|cpp|cs|rb)$/i.test(file) ? "source" : "strict";
}

export function redactText(text: string, options?: { file?: string; patch?: boolean }): string {
  const r = new StreamRedactor(options?.patch ? "patch" : modeForFile(options?.file ?? ""));
  return r.feed(text) + r.end();
}
