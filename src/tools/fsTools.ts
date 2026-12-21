import ignore from "ignore";
import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { BridgeError, isSecretPath, resolveSafe } from "../security/pathGuard.js";
import { REDACTION_MARKER, redactText } from "../security/credentialPrivacy.js";

export interface FsContext {
  root: string;
  backupDir?: string;
  projectRoot?: string;
}

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", ".next", ".turbo", "coverage"]);
const MAX_READ_BYTES = 5 * 1024 * 1024;
const MAX_WRITE_BYTES = 5 * 1024 * 1024;
const MAX_BATCH_EDITS = 20;
const MAX_SEARCH_MATCHES = 200;
const MAX_SEARCH_LINE_CHARS = 300;
const MAX_REGEX_LINE_CHARS = 4096;
const MAX_REGEX_LEN = 200;
const MAX_SEARCH_FILES = 2000;
const MAX_SEARCH_MS = 3000;
const BINARY_CHECK_BYTES = 8192;
export const DEFAULT_BACKUP_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const DEFAULT_MAX_BACKUPS = 500;
const BACKUP_FILE_PREFIX = /^\d{4}-\d{2}-\d{2}T/;

function isBinaryBuffer(buf: Buffer): boolean {
  const len = Math.min(buf.length, BINARY_CHECK_BYTES);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function makeBackupPath(backupDir: string, relPath: string): string {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const nonce = randomUUID().slice(0, 8);
  const encoded = encodeURIComponent(relPath);
  const safeName = encoded.length > 160
    ? `${encoded.slice(0, 140)}_${createHash("sha256").update(relPath).digest("hex").slice(0, 12)}`
    : encoded;
  return path.join(backupDir, `${stamp}_${nonce}_${safeName}`);
}

function statExisting(realPath: string, relPath: string): fs.Stats {
  const stat = fs.statSync(realPath, { throwIfNoEntry: false });
  if (!stat) throw new BridgeError("PATH_NOT_FOUND", `path not found: ${relPath || "."}`);
  return stat;
}

function readEditableText(realPath: string, relPath: string): string {
  const stat = statExisting(realPath, relPath);
  if (!stat.isFile()) throw new BridgeError("NOT_A_FILE", `not a regular file: ${relPath}`);
  if (stat.size > MAX_READ_BYTES) throw new BridgeError("FILE_TOO_LARGE", `${relPath}: file exceeds 5MiB limit`);
  const buf = fs.readFileSync(realPath);
  if (isBinaryBuffer(buf)) throw new BridgeError("BINARY_FILE", `${relPath}: binary file is not supported`);
  return buf.toString("utf8");
}

function writeAtomic(realPath: string, content: string): void {
  const mode = fs.statSync(realPath).mode;
  const tmp = `${realPath}.mcp-tmp-${process.pid}-${randomUUID().slice(0, 6)}`;
  try {
    fs.writeFileSync(tmp, content, { mode });
    fs.renameSync(tmp, realPath);
  } catch (e) {
    fs.rmSync(tmp, { force: true });
    throw e;
  }
}

export function listDir(ctx: FsContext, input: { path?: string; max_depth?: number; max_entries?: number }) {
  const maxDepth = Math.min(Math.max(input.max_depth ?? 2, 1), 5);
  const maxEntries = Math.min(Math.max(input.max_entries ?? 500, 1), 500);
  const start = resolveSafe(ctx.root, input.path || ".");
  const startStat = statExisting(start.real, start.rel);
  if (!startStat.isDirectory()) throw new BridgeError("NOT_A_DIR", `not a directory: ${start.rel || "."}`);
  const realRoot = fs.realpathSync.native(ctx.root);
  const entries: Array<{ path: string; type: "file" | "dir"; size?: number }> = [];
  let truncated = false;

  const walk = (dir: string, depth: number): void => {
    for (const d of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entries.length >= maxEntries) {
        truncated = true;
        return;
      }
      const full = path.join(dir, d.name);
      const rel = path.relative(realRoot, full);
      if (d.isDirectory()) {
        if (SKIP_DIRS.has(d.name)) continue;
        entries.push({ path: rel, type: "dir" });
        if (depth < maxDepth) walk(full, depth + 1);
        if (truncated) return;
      } else {
        // symlinks are listed as files and never followed
        const size = d.isFile() ? fs.statSync(full).size : undefined;
        entries.push({ path: rel, type: "file", ...(size === undefined ? {} : { size }) });
      }
    }
  };
  walk(start.real, 1);
  return { root: path.relative(realRoot, start.real) || ".", entries, truncated };
}

export function readFile(ctx: FsContext, input: { path: string; start_line?: number; end_line?: number }) {
  const p = resolveSafe(ctx.root, input.path);
  const stat = statExisting(p.real, p.rel);
  if (!stat.isFile()) throw new BridgeError("NOT_A_FILE", "not a regular file");
  if (stat.size > MAX_READ_BYTES) throw new BridgeError("FILE_TOO_LARGE", "file exceeds 5MiB read limit");
  const buf = fs.readFileSync(p.real);
  if (isBinaryBuffer(buf)) throw new BridgeError("BINARY_FILE", "binary file is not supported");

  const start = Math.max(input.start_line ?? 1, 1);
  if (input.end_line !== undefined && input.end_line < start) {
    throw new BridgeError("INVALID_RANGE", "end_line must be >= start_line");
  }

  // Redact the full file before slicing so multi-line secrets (PEM, YAML block scalars,
  // multi-line JSON values) cannot be bypassed by requesting a later start_line.
  const lines = buf.length === 0 ? [] : redactText(buf.toString("utf8"), { file: p.rel }).split("\n");
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  const end = Math.min(input.end_line ?? start + 499, start + 499, lines.length);

  if (start > lines.length) {
    return {
      path: p.rel,
      start_line: start,
      end_line: start,
      lines_returned: 0,
      total_lines: lines.length,
      content: "",
      truncated: false,
    };
  }

  const slice = lines.slice(start - 1, end);
  const numbered = slice.map((line, i) => `${start + i}|${line}`).join("\n");
  return {
    path: p.rel,
    start_line: start,
    end_line: end,
    lines_returned: slice.length,
    total_lines: lines.length,
    content: numbered,
    truncated: end < lines.length,
  };
}

export function readFiles(ctx: FsContext, input: { files: Array<Parameters<typeof readFile>[1]> }) {
  const results = [];
  let remaining = 256 * 1024;
  for (const file of input.files) {
    try {
      const result = readFile(ctx, file);
      const size = Buffer.byteLength(JSON.stringify(result));
      if (size > remaining) {
        results.push({ path: file.path, code: "OUTPUT_LIMIT", message: "request fewer lines or files" });
        continue;
      }
      remaining -= size;
      results.push(result);
    } catch (e) {
      if (e instanceof BridgeError) {
        results.push({ path: file.path, code: e.code, message: e.message });
      } else {
        const code = (e as NodeJS.ErrnoException).code ?? "READ_FAILED";
        console.error("read_files failed", file.path, code);
        results.push({ path: file.path, code, message: "unable to read file" });
      }
    }
  }
  return { results };
}

export function searchText(
  ctx: FsContext,
  input: {
    query: string;
    path?: string;
    is_regex?: boolean;
    case_sensitive?: boolean;
    file_ext?: string[];
    glob?: string[];
    max_matches?: number;
  },
) {
  if (!input.query) throw new BridgeError("QUERY_EMPTY", "query must not be empty");
  const caseSensitive = input.case_sensitive ?? true;
  let matcher: (line: string) => boolean;
  if (input.is_regex) {
    if (input.query.length > MAX_REGEX_LEN) {
      throw new BridgeError("INVALID_REGEX", `regex pattern exceeds ${MAX_REGEX_LEN} characters`);
    }
    try {
      const re = new RegExp(input.query, caseSensitive ? "" : "i");
      matcher = (line) => re.test(line.length > MAX_REGEX_LINE_CHARS ? line.slice(0, MAX_REGEX_LINE_CHARS) : line);
    } catch (e) {
      throw new BridgeError("INVALID_REGEX", `invalid regex: ${(e as Error).message}`);
    }
  } else {
    const needle = caseSensitive ? input.query : input.query.toLowerCase();
    matcher = caseSensitive
      ? (line) => line.includes(needle)
      : (line) => line.toLowerCase().includes(needle);
  }

  const extFilter = input.file_ext?.length
    ? new Set(input.file_ext.map((e) => (e.startsWith(".") ? e.toLowerCase() : `.${e.toLowerCase()}`)))
    : null;
  const include = input.glob?.filter((g) => !g.startsWith("!")) ?? [];
  const exclude = input.glob?.filter((g) => g.startsWith("!")).map((g) => g.slice(1)) ?? [];
  const included = ignore().add(include);
  const excluded = ignore().add(exclude);
  const maxMatches = Math.min(Math.max(input.max_matches ?? 50, 1), MAX_SEARCH_MATCHES);
  const start = resolveSafe(ctx.root, input.path || ".");
  const startStat = statExisting(start.real, start.rel);
  const realRoot = fs.realpathSync.native(ctx.root);
  const matches: Array<{ path: string; line: number; text: string }> = [];
  let truncated = false;
  let filesScanned = 0;
  const deadline = Date.now() + MAX_SEARCH_MS;

  const budgetExceeded = (): boolean => {
    if (filesScanned >= MAX_SEARCH_FILES || Date.now() > deadline) {
      truncated = true;
      return true;
    }
    return false;
  };

  const scanFile = (full: string, rel: string): void => {
    if (truncated || budgetExceeded()) return;
    if (isSecretPath(rel)) return;
    const relative = rel.split(path.sep).join("/");
    if ((include.length && !included.ignores(relative)) || excluded.ignores(relative)) return;
    if (extFilter && !extFilter.has(path.extname(rel).toLowerCase())) return;
    let stat: fs.Stats;
    try {
      stat = fs.statSync(full);
    } catch {
      return;
    }
    if (!stat.isFile() || stat.size > MAX_READ_BYTES) return;
    const buf = fs.readFileSync(full);
    if (buf.length === 0 || isBinaryBuffer(buf)) return;
    filesScanned++;
    const lines = redactText(buf.toString("utf8"), { file: rel }).split("\n");
    if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
    for (let i = 0; i < lines.length; i++) {
      if ((i & 255) === 0 && Date.now() > deadline) {
        truncated = true;
        return;
      }
      if (matcher(lines[i])) {
        if (matches.length >= maxMatches) {
          truncated = true;
          return;
        }
        const raw = lines[i];
        const text = raw.length > MAX_SEARCH_LINE_CHARS ? `${raw.slice(0, MAX_SEARCH_LINE_CHARS)}...` : raw;
        matches.push({ path: rel, line: i + 1, text });
      }
    }
  };

  type Rule = { base: string; patterns: ignore.Ignore };
  const rules: Rule[] = [];
  const loadRules = (dir: string) => {
    const file = path.join(dir, ".gitignore");
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (stat?.isFile() && stat.size <= MAX_READ_BYTES) {
      rules.push({ base: dir, patterns: ignore().add(fs.readFileSync(file, "utf8")) });
    }
  };
  const ignored = (full: string, directory: boolean) => {
    for (let i = rules.length - 1; i >= 0; i--) {
      const { base, patterns } = rules[i];
      const rel = path.relative(base, full).split(path.sep).join("/");
      const match = patterns.test(rel + (directory ? "/" : ""));
      if (match.ignored || match.unignored) return match.ignored;
    }
    return false;
  };
  const walk = (dir: string): void => {
    const previous = rules.length;
    loadRules(dir);
    if (truncated || budgetExceeded()) return;
    for (const d of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (truncated || budgetExceeded()) return;
      const full = path.join(dir, d.name);
      const rel = path.relative(realRoot, full);
      if (ignored(full, d.isDirectory())) continue;
      if (d.isDirectory()) {
        if (SKIP_DIRS.has(d.name) || [".worktrees", "_worktrees", ".codegraph"].includes(d.name) || isSecretPath(rel)) continue;
        walk(full);
      } else if (d.isFile()) {
        // symlinks are skipped (d.isFile() is false for symlinks)
        scanFile(full, rel);
      }
    }
    rules.length = previous;
  };

  // Preserve ancestor rules for a scoped search. An explicit worktree starts its own ignore chain.
  const projectRoot = ctx.projectRoot ?? realRoot;
  let dir = startStat.isDirectory() ? start.real : path.dirname(start.real);
  while (dir !== projectRoot && !fs.existsSync(path.join(dir, ".git"))) {
    const parent = path.dirname(dir);
    if (parent === dir) throw new BridgeError("PATH_OUTSIDE_WORKSPACE", "invalid search root");
    dir = parent;
  }
  for (const part of path.relative(dir, start.real).split(path.sep).filter(Boolean)) {
    loadRules(dir);
    dir = path.join(dir, part);
    if (ignored(dir, dir !== start.real || startStat.isDirectory())) {
      return { root: start.rel, matches, truncated, files_scanned: filesScanned };
    }
  }
  if (startStat.isFile()) {
    scanFile(start.real, start.rel);
  } else if (startStat.isDirectory()) {
    walk(start.real);
  } else {
    throw new BridgeError("NOT_A_FILE", "target must be a file or directory");
  }

  return {
    root: path.relative(realRoot, start.real) || ".",
    matches,
    truncated,
    files_scanned: filesScanned,
  };
}

function describeMatchMismatch(content: string, oldText: string, count: number, expected: number, firstLine: number): string {
  const lines: number[] = [];
  let match = 0;
  let line = firstLine;
  let newline = content.indexOf("\n");
  for (let i = 0; i < Math.min(count, 20); i++) {
    match = content.indexOf(oldText, match);
    while (newline !== -1 && newline < match) {
      line++;
      newline = content.indexOf("\n", newline + 1);
    }
    lines.push(line);
    match += oldText.length;
  }
  const omitted = count > lines.length ? ` + ${count - lines.length} more` : "";
  return `found ${count} matches, expected ${expected}; matched lines: [${lines.join(", ")}]${omitted}`;
}


interface TextEdit {
  path: string;
  old_text: string;
  new_text: string;
  expected_replacements?: number;
  start_line?: number;
  end_line?: number;
}

const MAX_REPORTED_CHANGES = 20;
const MAX_PREVIEW_CHARS = 512;

function previewEditText(edit: TextEdit) {
  const oldText = redactText(edit.old_text);
  const newText = redactText(edit.new_text);
  return {
    old_text: oldText.slice(0, MAX_PREVIEW_CHARS),
    new_text: newText.slice(0, MAX_PREVIEW_CHARS),
    truncated: oldText.length > MAX_PREVIEW_CHARS || newText.length > MAX_PREVIEW_CHARS,
  };
}

function countNewlines(text: string): number {
  let count = 0;
  for (let at = text.indexOf("\n"); at !== -1; at = text.indexOf("\n", at + 1)) count++;
  return count;
}

function replaceExactText(content: string, edit: TextEdit, label = "") {
  const { old_text, new_text, start_line, end_line } = edit;
  const firstLine = start_line ?? 1;
  let start = 0;
  let end = content.length;
  if (start_line !== undefined || end_line !== undefined) {
    const lastLine = end_line ?? Infinity;
    if (!Number.isSafeInteger(firstLine) || firstLine < 1 ||
        (end_line !== undefined && (!Number.isSafeInteger(end_line) || end_line < firstLine))) {
      throw new BridgeError("INVALID_LINE_RANGE", `${label}invalid inclusive line range`);
    }
    let line = 1;
    let newline = content.indexOf("\n");
    while (line < firstLine && newline !== -1) {
      start = newline + 1;
      line++;
      newline = content.indexOf("\n", start);
    }
    if (line !== firstLine) throw new BridgeError("INVALID_LINE_RANGE", `${label}start_line exceeds file length`);
    if (end_line !== undefined) {
      while (line < lastLine && newline !== -1) {
        line++;
        newline = content.indexOf("\n", newline + 1);
      }
      if (line !== lastLine) throw new BridgeError("INVALID_LINE_RANGE", `${label}end_line exceeds file length`);
      if (newline !== -1) end = newline + 1;
    }
  }
  const scope = content.slice(start, end).split(old_text);
  const count = scope.length - 1;
  const expected = edit.expected_replacements ?? 1;
  if (count !== expected) {
    const mismatch = describeMatchMismatch(content.slice(start, end), old_text, count, expected, firstLine);
    throw new BridgeError("REPLACEMENT_COUNT_MISMATCH", label + mismatch);
  }
  const changes: Array<{
    before: { start_line: number; end_line: number };
    after: { start_line: number; end_line: number };
  }> = [];
  const changedCount = old_text === new_text ? 0 : count;
  if (changedCount > 0) {
    const oldBreaks = countNewlines(old_text);
    const newBreaks = countNewlines(new_text);
    const beforeSpan = oldBreaks - Number(old_text.endsWith("\n"));
    const afterSpan = newBreaks - Number(new_text.endsWith("\n"));
    let beforeLine = firstLine;
    let afterLine = firstLine;
    for (let i = 0; i < Math.min(changedCount, MAX_REPORTED_CHANGES); i++) {
      const gapBreaks = countNewlines(scope[i]);
      beforeLine += gapBreaks;
      afterLine += gapBreaks;
      changes.push({
        before: { start_line: beforeLine, end_line: beforeLine + beforeSpan },
        after: { start_line: afterLine, end_line: afterLine + afterSpan },
      });
      beforeLine += oldBreaks;
      afterLine += newBreaks;
    }
  }
  return {
    updated: content.slice(0, start) + scope.join(new_text) + content.slice(end),
    count,
    changes,
    changes_truncated: changedCount > changes.length,
  };
}

export function editFile(
  ctx: FsContext,
  input: TextEdit & { dry_run?: boolean },
) {
  if (input.new_text.includes(REDACTION_MARKER) || input.old_text.includes(REDACTION_MARKER)) {
    throw new BridgeError("REDACTION_MARKER_REJECTED", `text contains ${REDACTION_MARKER}; re-read the real value locally`);
  }
  if (Buffer.byteLength(input.new_text, "utf8") > MAX_WRITE_BYTES) {
    throw new BridgeError("CONTENT_TOO_LARGE", "new_text exceeds 5MiB write limit");
  }
  const p = resolveSafe(ctx.root, input.path, { write: true });
  if (input.old_text === "") throw new BridgeError("EMPTY_OLD_TEXT", "old_text must not be empty");
  const original = readEditableText(p.real, p.rel);
  const { updated, count, changes, changes_truncated } = replaceExactText(original, input);
  if (Buffer.byteLength(updated, "utf8") > MAX_WRITE_BYTES) {
    throw new BridgeError("CONTENT_TOO_LARGE", "resulting file exceeds 5MiB write limit");
  }

  const result = { path: p.rel, replacements: count, changes, changes_truncated };
  if (input.dry_run) return { ...result, dry_run: true, preview: previewEditText(input) };

  const backupDir = ctx.backupDir ?? path.join(os.homedir(), ".airlock-mcp", "backups");
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  const backup_path = makeBackupPath(backupDir, p.rel);
  fs.copyFileSync(p.real, backup_path);

  writeAtomic(p.real, updated);
  return { ...result, backup_path };
}

/** Batch version of editFile: supports multiple edits across different files or multiple
 *  sequential edits within the same file. Validates every edit in memory first, backs up
 *  each unique file once, then applies all writes — any write-phase failure rolls back. */
export function editFiles(
  ctx: FsContext,
  input: { edits: TextEdit[]; dry_run?: boolean },
) {
  if (!input.edits?.length) throw new BridgeError("BATCH_EMPTY", "edits must not be empty");
  if (input.edits.length > MAX_BATCH_EDITS) throw new BridgeError("BATCH_TOO_LARGE", `max ${MAX_BATCH_EDITS} edits per call`);

  interface PreparedFile {
    path: string;
    real: string;
    current: string;
    replacements: number;
  }
  const files = new Map<string, PreparedFile>();
  const edit_results: Array<{
    path: string;
    replacements: number;
    changes: ReturnType<typeof replaceExactText>["changes"];
    changes_truncated: boolean;
    preview?: ReturnType<typeof previewEditText>;
  }> = [];
  let totalNewBytes = 0;

  for (let i = 0; i < input.edits.length; i++) {
    const e = input.edits[i];
    if (e.new_text.includes(REDACTION_MARKER) || e.old_text.includes(REDACTION_MARKER)) {
      throw new BridgeError("REDACTION_MARKER_REJECTED", `edit[${i}] text contains ${REDACTION_MARKER}; re-read the real value locally`);
    }
    if (e.old_text === "") throw new BridgeError("EMPTY_OLD_TEXT", `edit[${i}] old_text must not be empty`);
    totalNewBytes += Buffer.byteLength(e.new_text, "utf8");
    if (totalNewBytes > MAX_WRITE_BYTES) throw new BridgeError("CONTENT_TOO_LARGE", "batch exceeds 5MiB total new content");

    const p = resolveSafe(ctx.root, e.path, { write: true });
    let state = files.get(p.real);
    if (!state) {
      state = {
        path: p.rel,
        real: p.real,
        current: readEditableText(p.real, p.rel),
        replacements: 0,
      };
      files.set(p.real, state);
    }
    const { updated, count, changes, changes_truncated } = replaceExactText(state.current, e, `edit[${i}] (${e.path}): `);
    if (Buffer.byteLength(updated, "utf8") > MAX_WRITE_BYTES) {
      throw new BridgeError("CONTENT_TOO_LARGE", `edit[${i}] (${e.path}): resulting file exceeds 5MiB write limit`);
    }
    state.current = updated;
    state.replacements += count;
    edit_results.push({
      path: state.path, replacements: count, changes, changes_truncated,
      ...(input.dry_run ? { preview: previewEditText(e) } : {}),
    });
  }

  if (input.dry_run) {
    return {
      dry_run: true,
      applied_edits: 0,
      files_modified: 0,
      planned_edits: input.edits.length,
      files_to_modify: files.size,
      results: [...files.values()].map(({ path, replacements }) => ({ path, replacements })),
      edit_results,
    };
  }

  const backupDir = ctx.backupDir ?? path.join(os.homedir(), ".airlock-mcp", "backups");
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  const backups = [...files.values()].map((file) => {
    const backup_path = makeBackupPath(backupDir, file.path);
    fs.copyFileSync(file.real, backup_path);
    return { file, backup_path };
  });

  const results: Array<{ path: string; replacements: number; backup_path: string }> = [];
  try {
    for (const { file, backup_path } of backups) {
      writeAtomic(file.real, file.current);
      results.push({ path: file.path, replacements: file.replacements, backup_path });
    }
  } catch (e) {
    for (const r of results) {
      const b = backups.find((x) => x.file.path === r.path)!;
      try {
        fs.copyFileSync(b.backup_path, b.file.real);
      } catch (rollbackErr) {
        console.error("editFiles rollback failed for", r.path, rollbackErr);
      }
    }
    throw e;
  }
  return { applied_edits: input.edits.length, files_modified: results.length, results, edit_results };
}

export function createFile(ctx: FsContext, input: { path: string; content: string }) {
  if (input.content.includes(REDACTION_MARKER)) {
    throw new BridgeError("REDACTION_MARKER_REJECTED", `content contains ${REDACTION_MARKER}; re-read the real value locally`);
  }
  if (Buffer.byteLength(input.content, "utf8") > MAX_WRITE_BYTES) {
    throw new BridgeError("CONTENT_TOO_LARGE", "content exceeds 5MiB write limit");
  }
  const p = resolveSafe(ctx.root, input.path, { write: true });
  // lstat 不跟随软链：悬空软链（目标不存在的 link）也会被拒，防止写穿到链接目标
  if (fs.lstatSync(p.real, { throwIfNoEntry: false }) !== undefined) {
    throw new BridgeError("FILE_EXISTS", "target already exists; use edit_file to modify existing files");
  }
  fs.mkdirSync(path.dirname(p.real), { recursive: true });
  // flag "wx" = O_CREAT|O_EXCL：原子 create-only，末段是软链时同样 EEXIST
  fs.writeFileSync(p.real, input.content, { mode: 0o644, flag: "wx" });
  return { path: p.rel, bytes: Buffer.byteLength(input.content, "utf8") };
}

export function deleteFile(ctx: FsContext, input: { path: string; expected_sha256?: string }) {
  const p = resolveSafe(ctx.root, input.path, { write: true });
  if (p.abs !== p.real) throw new BridgeError("PATH_FORBIDDEN", "cannot delete through a symlink");
  const stat = fs.lstatSync(p.abs, { throwIfNoEntry: false });
  if (!stat) throw new BridgeError("PATH_NOT_FOUND", `path not found: ${p.rel}`);
  if (stat.isSymbolicLink()) throw new BridgeError("PATH_FORBIDDEN", "cannot delete symlinks");
  if (!stat.isFile()) throw new BridgeError("NOT_A_FILE", `not a regular file: ${p.rel || "."}`);
  if (stat.size > MAX_READ_BYTES) throw new BridgeError("FILE_TOO_LARGE", "file exceeds 5MiB limit");

  const backupDir = ctx.backupDir ?? path.join(os.homedir(), ".airlock-mcp", "backups");
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  const backup_path = makeBackupPath(backupDir, p.rel);
  const fd = fs.openSync(p.abs, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const opened = fs.fstatSync(fd);
    if (opened.dev !== stat.dev || opened.ino !== stat.ino || opened.size !== stat.size) {
      throw new BridgeError("CONTENT_CHANGED", "file changed before backup");
    }
    const bytes = Buffer.alloc(stat.size + 1);
    const size = fs.readSync(fd, bytes, 0, bytes.length, 0);
    const content = bytes.subarray(0, size);
    if (size !== stat.size || (input.expected_sha256 !== undefined &&
        createHash("sha256").update(content).digest("hex") !== input.expected_sha256)) {
      throw new BridgeError("CONTENT_CHANGED", "file size or SHA-256 does not match");
    }
    fs.writeFileSync(backup_path, content, { flag: "wx", mode: 0o600 });
    const current = fs.lstatSync(p.abs, { throwIfNoEntry: false });
    if (!current || current.dev !== opened.dev || current.ino !== opened.ino ||
        current.size !== opened.size || current.mtimeMs !== opened.mtimeMs || current.ctimeMs !== opened.ctimeMs) {
      throw new BridgeError("CONTENT_CHANGED", "file changed during backup");
    }
    fs.unlinkSync(p.abs);
  } finally {
    fs.closeSync(fd);
  }
  return { path: p.rel, backup_path };
}

/** Delete backup files older than ttlMs, and trim oldest excess beyond maxFiles. */
export function pruneBackups(
  backupDir: string,
  opts: { ttlMs?: number; maxFiles?: number; now?: number } = {},
): { pruned: number } {
  const ttlMs = opts.ttlMs ?? DEFAULT_BACKUP_TTL_MS;
  const maxFiles = opts.maxFiles ?? DEFAULT_MAX_BACKUPS;
  const now = opts.now ?? Date.now();
  let names: string[];
  try {
    names = fs.readdirSync(backupDir);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return { pruned: 0 };
    throw e;
  }

  const kept: Array<{ full: string; mtimeMs: number }> = [];
  let pruned = 0;
  for (const name of names) {
    if (!BACKUP_FILE_PREFIX.test(name)) continue;
    const full = path.join(backupDir, name);
    try {
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink() || !st.isFile()) continue;
      if (now - st.mtimeMs > ttlMs) {
        fs.rmSync(full, { force: true });
        pruned++;
      } else {
        kept.push({ full, mtimeMs: st.mtimeMs });
      }
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
        console.error("backup prune failed:", full, e);
      }
    }
  }

  if (kept.length > maxFiles) {
    kept.sort((a, b) => a.mtimeMs - b.mtimeMs);
    for (const item of kept.slice(0, kept.length - maxFiles)) {
      try {
        fs.rmSync(item.full, { force: true });
        pruned++;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
          console.error("backup cap prune failed:", item.full, e);
        }
      }
    }
  }
  return { pruned };
}
