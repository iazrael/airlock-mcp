import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const TOTP_STEP_S = 30;
const TOTP_DIGITS = 6;
const MIN_SECRET_BYTES = 16;

export function encodeBase32(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function decodeBase32(raw: string): Buffer {
  const cleaned = raw.replace(/[\s-]+/g, "").replace(/=+$/, "").toUpperCase();
  if (!cleaned) throw new Error("Empty Base32 secret");
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error("Invalid Base32 character in ADMIN_TOTP_SECRET");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const buf = Buffer.from(bytes);
  if (buf.length < MIN_SECRET_BYTES) {
    throw new Error(`ADMIN_TOTP_SECRET must decode to at least ${MIN_SECRET_BYTES} bytes`);
  }
  return buf;
}

export function generateTotpSecret(bytes = 20): string {
  if (bytes < MIN_SECRET_BYTES) throw new Error(`TOTP secret must be >= ${MIN_SECRET_BYTES} bytes`);
  return encodeBase32(randomBytes(bytes));
}

export function buildOtpAuthUri(secret: string, label = "Airlock", issuer = "AirlockMCP"): string {
  const cleanSecret = encodeBase32(decodeBase32(secret));
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(label)}?secret=${cleanSecret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_STEP_S}`;
}

export function computeTotp(secretBytes: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac("sha1", secretBytes).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binCode =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binCode % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, "0");
}

/**
 * 校验 RFC 6238 6 位 TOTP（允许 ±1 个 30 秒步长，常量时间比对，单步防重放）。
 */
export function verifyTotp(
  secretBytes: Buffer,
  rawCode: string,
  nowMs: number,
  lastUsedStep?: number,
): { ok: boolean; step?: number } {
  const code = rawCode.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(code)) return { ok: false };
  const codeBuf = Buffer.from(code, "utf8");
  const currentStep = Math.floor(nowMs / 1000 / TOTP_STEP_S);

  let matchedStep: number | undefined;
  for (const delta of [-1, 0, 1]) {
    const step = currentStep + delta;
    if (step < 0) continue;
    const expected = Buffer.from(computeTotp(secretBytes, step), "utf8");
    if (timingSafeEqual(codeBuf, expected)) {
      matchedStep = step;
    }
  }
  if (matchedStep === undefined) return { ok: false };
  if (lastUsedStep !== undefined && matchedStep <= lastUsedStep) return { ok: false };
  return { ok: true, step: matchedStep };
}
