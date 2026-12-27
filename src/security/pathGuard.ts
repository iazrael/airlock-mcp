import fs from "node:fs";
import path from "node:path";

export class BridgeError extends Error {
  constructor(public code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "BridgeError";
  }
}

const SECRET_BASENAME = [/^\.env$/i, /^\.env\..+/i, /\.pem$/i, /\.key$/i, /^id_rsa/i, /^id_ed25519/i];
// Env templates are meant to be committed and read back, so they are not treated as secrets.
// Anything else under .env.* (.env.local, .env.production, even .env.example.bak) stays off limits.
const TEMPLATE_BASENAME = /^\.env\.(?:example|sample|template|dist)$/i;

export function isSecretPath(rel: string): boolean {
  const segs = rel.split(path.sep).filter(Boolean);
  if (segs.some((s) => s.toLowerCase() === ".ssh")) return true;
  const base = segs[segs.length - 1] ?? "";
  if (TEMPLATE_BASENAME.test(base)) return false;
  return SECRET_BASENAME.some((re) => re.test(base));
}

function isInside(root: string, target: string): boolean {
  return target === root || target.startsWith(root + path.sep);
}

/** realpath of the longest existing prefix + the not-yet-existing remainder. */
function realpathLoose(p: string): string {
  const rest: string[] = [];
  let cur = p;
  for (;;) {
    try {
      const real = fs.realpathSync.native(cur);
      return path.join(real, ...rest.reverse());
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      const parent = path.dirname(cur);
      if (parent === cur) throw e;
      rest.push(path.basename(cur));
      cur = parent;
    }
  }
}

export interface SafePath {
  abs: string; // lexical absolute path
  real: string; // resolved real path
  rel: string; // path relative to real root
}

/**
 * Resolve a workspace-relative path. Rejects traversal, symlink escape and secret files.
 * `write: true` additionally blocks anything under `.git`.
 */
export function resolveSafe(root: string, input: string, opts: { write?: boolean } = {}): SafePath {
  if (typeof input !== "string" || input.includes("\0")) {
    throw new BridgeError("PATH_INVALID", "invalid path");
  }
  const realRoot = fs.realpathSync.native(root);
  const abs = path.resolve(realRoot, input);
  if (!isInside(realRoot, abs)) throw new BridgeError("PATH_OUTSIDE_WORKSPACE", "path escapes workspace");
  const lexRel = path.relative(realRoot, abs);
  if (isSecretPath(lexRel)) throw new BridgeError("PATH_FORBIDDEN", "secret file is not accessible");

  const real = realpathLoose(abs);
  if (!isInside(realRoot, real)) throw new BridgeError("PATH_OUTSIDE_WORKSPACE", "symlink resolves outside workspace");
  const rel = path.relative(realRoot, real);
  if (isSecretPath(rel)) throw new BridgeError("PATH_FORBIDDEN", "secret file is not accessible");
  if (
    opts.write
    && (rel.split(path.sep).some((s) => s.toLowerCase() === ".git")
      || lexRel.split(path.sep).some((s) => s.toLowerCase() === ".git"))
  ) {
    throw new BridgeError("PATH_FORBIDDEN", ".git is read-only");
  }
  return { abs, real, rel };
}
