// CSI (colour, cursor) and OSC (title, hyperlink) escape sequences never span lines, so a per-line drop is enough.
// The OSC terminator is required: an unterminated sequence is left as-is instead of eating the rest of the line.
const ANSI_RE = /\u001B\[[0-?]*[ -/]*[@-~]|\u001B\][^\u0007\u001B]*(?:\u0007|\u001B\\)/g;
const stripAnsi = (line: string) => line.replace(ANSI_RE, "");

const MAX_LINE_CHARS = 65536;
const REDACTION_MARKER = "[已打码]";

const KEYWORDS = "KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS(?!ED)|CREDENTIAL|密码|密钥|令牌";
// `key: value` / `key=value` / `"key": value` where the key name contains a sensitive word
const KEY_LINE = new RegExp(
  `(?:^|\\s)(["']?[^\\s:="']*?(?:${KEYWORDS})[^\\s:="']*["']?\\s*[:=]\\s*)([\\s\\S]*)$`,
  "i",
);
// inline JSON: "..token..": "value"
const INLINE_JSON = new RegExp(`("[^"\\n]*?(?:${KEYWORDS})[^"\\n]*"\\s*:\\s*)"[^"\\n]*"`, "gi");
const BLOCK_SCALAR = /^[|>][+-]?\d*\s*(#.*)?$/;
const PEM_BEGIN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PEM_END = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;

const TOKEN_SHAPES: RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+\/=-]+/gi,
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
  private decoder = new TextDecoder("utf-8");
  private buf = "";
  private oversized = false;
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
      out += (this.oversized ? "" : this.line(line)) + "\n";
      this.oversized = false;
    }
    // Never buffer an unbounded unterminated line or persist its unexamined suffix.
    if (this.oversized || this.buf.length > MAX_LINE_CHARS) {
      if (!this.oversized) out += REDACTION_MARKER;
      this.oversized = true;
      this.buf = "";
    }
    return out;
  }

  end(): string {
    this.buf += this.decoder.decode();
    const rest = this.buf;
    this.buf = "";
    return !this.oversized && rest.length ? this.line(rest) : "";
  }

  private line(raw: string): string {
    if (raw.length > MAX_LINE_CHARS) return REDACTION_MARKER;
    raw = stripAnsi(raw);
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
    if (m) {
      const prefix = redactTokens(line.slice(0, line.length - m[2].length));
      const value = m[2].trim();
      if (BLOCK_SCALAR.test(value)) {
        this.block = { indent: line.length - line.trimStart().length };
        return prefix + REDACTION_MARKER + cr;
      }
      if (value === "") {
        this.pendingValue = true;
        return prefix + cr;
      }
      return prefix + REDACTION_MARKER + (value.endsWith(",") ? "," : "") + cr;
    }
    if (/\bBearer\s*$/i.test(line)) this.pendingValue = true;
    return redactTokens(line) + cr;
  }
}
