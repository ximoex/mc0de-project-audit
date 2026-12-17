#!/usr/bin/env node
"use strict";

/**
 * mC0de Project Audit v1.0.4
 * Local Project Scanner & Codebase Health Auditor
 * Zero runtime dependencies. Read-only. Offline.
 */

const fs = require("fs");
const path = require("path");
const os = require("os");
const readline = require("readline");
const { performance } = require("perf_hooks");

const VERSION = "1.0.4";
const PRODUCT = "mC0de Project Audit";
const HOMEPAGE = "https://mc0de.com/";
const JSON_SCHEMA = "mc0de-project-audit-report/v1";

const DEFAULTS = {
  maxFiles: 50000,
  maxDirs: 20000,
  maxDepth: 30,
  maxEntries: 100000,
  maxFileRead: 2 * 1024 * 1024,
  maxTotalRead: 100 * 1024 * 1024,
  largeFileThreshold: 10 * 1024 * 1024,
  timeoutSec: 120,
  failOn: "medium",
  maxFindings: 5000,
  maxEvidenceLen: 240,
  maxLargestFiles: 25,
  maxExtBuckets: 80,
  excessiveLines: 3000,
};

const SEVERITY_RANK = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1 };
const FAIL_ON_RANK = { critical: 5, high: 4, medium: 3, low: 2, none: 0 };

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
  cyan: "\x1b[36m",
  magenta: "\x1b[35m",
};

function colorEnabled(flags) {
  if (flags && flags.noColor) return false;
  if (process.env.NO_COLOR) return false;
  if (flags && flags.json) return false;
  return !!(process.stdout.isTTY && process.env.TERM !== "dumb");
}

function colorize(text, code, enabled = true) {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

// One String.raw template; backtick via interpolation.
const ASCII_BANNER = String.raw`
  __  __  ____ ___      _
 |  \/  |/ ___/ _ \  __| | ___
 | |\/| | |  | | | |/ _${"`"} |/ _ \
 | |  | | |__| |_| | (_| |  __/
 |_|  |_|\____\___/ \__,_|\___|
`;

function printBanner(useColor = true) {
  console.log(colorize(ASCII_BANNER, ANSI.green + ANSI.bold, useColor));
  console.log(
    colorize(`${PRODUCT} v${VERSION}`, ANSI.bold, useColor) +
      colorize(" | Local Project Scanner & Codebase Health Auditor", ANSI.dim, useColor)
  );
  console.log(colorize(HOMEPAGE, ANSI.cyan, useColor));
  console.log("");
}

function stripControlChars(s) {
  return String(s ?? "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
}

/** Redact home and absolute project roots. Does not call other redactors (no recursion). */
function redactAbsolutePaths(text, projectRoot) {
  let s = stripControlChars(String(text ?? ""));
  const home = os.homedir();
  if (home && home.length > 1) {
    const esc = home.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    s = s.replace(new RegExp(esc, "gi"), "~");
  }
  if (projectRoot) {
    const root = path.resolve(projectRoot);
    if (root.length > 1) {
      const esc = root.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      s = s.replace(new RegExp(esc, "gi"), "<project>");
    }
  }
  s = s.replace(/(^|[\s"'(=])(\/(?:home|Users|tmp|var|private)\/[^\s"')]+)/gi, "$1<path>");
  s = s.replace(/(^|[\s"'(=])([A-Za-z]:\\[^\s"')]+)/g, "$1<path>");
  return s;
}

function sanitizeCliMessage(message, projectRoot) {
  return redactAbsolutePaths(message, projectRoot);
}

function relativeDisplayPath(absPath, projectRoot) {
  if (!absPath) return "";
  const root = path.resolve(projectRoot);
  const resolved = path.resolve(absPath);
  if (resolved === root) return ".";
  if (resolved.startsWith(root + path.sep)) {
    return resolved.slice(root.length + 1).split(path.sep).join("/");
  }
  return "<outside-project>";
}

function isPathInside(parent, child) {
  const p = path.resolve(parent);
  const c = path.resolve(child);
  if (process.platform === "win32") {
    return c.toLowerCase() === p.toLowerCase() || c.toLowerCase().startsWith(p.toLowerCase() + path.sep);
  }
  return c === p || c.startsWith(p + path.sep);
}

function requireInt(name, value, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`Invalid integer for ${name}`);
  }
  return value;
}

/** Strip JSONC comments without corrupting strings. */
function stripJsonc(input) {
  const s = String(input);
  let out = "";
  let i = 0;
  let inStr = false;
  let quote = "";
  let escaped = false;
  while (i < s.length) {
    const ch = s[i];
    if (inStr) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) inStr = false;
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = true;
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && s[i + 1] === "/") {
      i += 2;
      while (i < s.length && s[i] !== "\n" && s[i] !== "\r") i += 1;
      continue;
    }
    if (ch === "/" && s[i + 1] === "*") {
      i += 2;
      while (i + 1 < s.length && !(s[i] === "*" && s[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  out = out.replace(/,(\s*[}\]])/g, "$1");
  return out;
}

function parseJsonc(text) {
  return JSON.parse(stripJsonc(text));
}

function tryParseJson(text) {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (err) {
    return { ok: false, error: String(err.message || err) };
  }
}

function tryParseJsonc(text) {
  try {
    return { ok: true, value: parseJsonc(text) };
  } catch (err) {
    return { ok: false, error: String(err.message || err) };
  }
}

function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KiB`;
  if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function truncateEvidence(s, max = DEFAULTS.maxEvidenceLen) {
  const t = stripControlChars(String(s ?? "")).replace(/\s+/g, " ").trim();
  if (t.length <= max) return t;
  return t.slice(0, max - 1) + "…";
}

const SENSITIVE_BASENAMES = new Set([
  ".env",
  ".env.local",
  ".env.development",
  ".env.production",
  ".env.staging",
  "id_rsa",
  "id_dsa",
  "id_ecdsa",
  "id_ed25519",
  "private.key",
  "private-key.pem",
  "server.key",
  "credentials.json",
  "service-account.json",
  ".npmrc",
  ".pypirc",
]);

function isSensitiveBasename(name) {
  const base = path.basename(String(name || "")).toLowerCase();
  if (SENSITIVE_BASENAMES.has(base)) return true;
  if (base.endsWith(".pem") || base.endsWith(".p12") || base.endsWith(".pfx")) return true;
  if (base.startsWith(".env.") && !/\.example$|\.sample$|\.template$|\.dist$/i.test(base)) return true;
  if (/^id_(rsa|dsa|ecdsa|ed25519)$/i.test(base)) return true;
  return false;
}

function isExampleEnvName(name) {
  return /\.env\.(example|sample|template|dist)$/i.test(name) || /^(env\.example|\.env\.example)$/i.test(name);
}

/* ---------------- Ignore patterns (documented subset) ----------------
 * Supports: comments (#), blank lines, negation (!), directory suffix (/),
 * leading slash (anchored to ignore-file directory), *, ?, ** (directory-spanning),
 * nested .gitignore / .mc0deignore. Does NOT implement full gitignore character
 * classes, escaped spaces, or git's exact pathspec edge cases.
 */
function globToRegExp(pattern, { dirOnly = false } = {}) {
  let p = pattern;
  let anchored = false;
  if (p.startsWith("/")) {
    anchored = true;
    p = p.slice(1);
  }
  const parts = [];
  let i = 0;
  while (i < p.length) {
    if (p[i] === "*" && p[i + 1] === "*") {
      if (p[i + 2] === "/") {
        parts.push("(?:.*/)?");
        i += 3;
      } else {
        parts.push(".*");
        i += 2;
      }
      continue;
    }
    const ch = p[i];
    if (ch === "*") {
      parts.push("[^/]*");
    } else if (ch === "?") {
      parts.push("[^/]");
    } else if ("+.^$()[]{}|\\".includes(ch)) {
      parts.push("\\" + ch);
    } else {
      parts.push(ch);
    }
    i += 1;
  }
  let body = parts.join("");
  if (dirOnly) body += "(?:/.*)?";
  const prefix = anchored ? "^" : "(?:^|/)";
  return new RegExp(prefix + body + "$");
}

function parseIgnoreContent(text, baseRel = "") {
  const rules = [];
  const lines = String(text || "").split(/\r?\n/);
  for (const raw of lines) {
    let line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    let negate = false;
    if (line.startsWith("!")) {
      negate = true;
      line = line.slice(1);
    }
    const dirOnly = line.endsWith("/");
    if (dirOnly) line = line.slice(0, -1);
    if (!line) continue;
    let pattern = line;
    if (baseRel) {
      if (pattern.startsWith("/")) pattern = baseRel.replace(/\\/g, "/") + pattern;
      else if (!pattern.includes("/")) {
        // unanchored basename match remains global under this ignore file's tree via matchIgnore
      } else {
        pattern = baseRel.replace(/\\/g, "/") + "/" + pattern;
      }
    }
    // Keep leading slash so globToRegExp can mark root-anchored rules.
    rules.push({
      negate,
      dirOnly,
      pattern,
      regex: globToRegExp(pattern, { dirOnly }),
      raw: raw.trim(),
      baseRel,
    });
  }
  return rules;
}

function matchIgnoreRules(relPosix, isDir, rules) {
  let ignored = false;
  for (const rule of rules) {
    const candidate = relPosix.replace(/^\/+/, "");
    if (rule.dirOnly && !isDir && !candidate.includes("/")) {
      // dir-only rules can still match a file path under that dir via regex dirOnly expand
    }
    if (rule.regex.test(candidate) || (isDir && rule.regex.test(candidate + "/"))) {
      ignored = !rule.negate;
    }
  }
  return ignored;
}

const DEFAULT_EXCLUDE_DIRS = new Set([
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  ".ruff_cache",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".astro",
  "dist",
  "build",
  "out",
  "coverage",
  ".cache",
  ".gradle",
  "target",
  "obj",
  ".idea",
  ".turbo",
  ".vercel",
  ".output",
  "vendor",
  ".venv",
  "venv",
  "bin",
]);

/** Technology-aware: keep bin/vendor when they look like intentional source. */
function shouldDefaultExcludeDir(name, ctx) {
  const n = String(name);
  if (!DEFAULT_EXCLUDE_DIRS.has(n) && n !== "bin" && n !== "vendor") return false;
  if (n === "bin" && ctx && ctx.keepBin) return false;
  if (n === "vendor" && ctx && ctx.keepVendor) return false;
  if (DEFAULT_EXCLUDE_DIRS.has(n)) return true;
  return false;
}

const WINDOWS_RESERVED = new Set(
  "CON PRN AUX NUL COM1 COM2 COM3 COM4 COM5 COM6 COM7 COM8 COM9 LPT1 LPT2 LPT3 LPT4 LPT5 LPT6 LPT7 LPT8 LPT9".split(" ")
);

function hasNonportableName(basename) {
  if (!basename) return null;
  if (/[\x00-\x1f<>:"|?*]/.test(basename)) return "contains reserved characters";
  if (/[ .]$/.test(basename)) return "trailing space or period";
  const stem = basename.split(".")[0].toUpperCase();
  if (WINDOWS_RESERVED.has(stem)) return "Windows reserved device name";
  return null;
}

function openNoFollow(absPath) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  try {
    return fs.openSync(absPath, flags);
  } catch (err) {
    if (err && (err.code === "ELOOP" || err.code === "EMLINK")) {
      const e = new Error("Refusing to follow symbolic link");
      e.code = "ERR_SYMLINK";
      throw e;
    }
    throw err;
  }
}

/**
 * Walk every path component under projectRoot with lstat.
 * Refuses intermediate or final symlinks so open() cannot follow a redirected parent.
 * Lexical isPathInside alone is insufficient when an intermediate directory is a symlink.
 */
function assertContainedComponents(projectRoot, absPath) {
  const root = path.resolve(projectRoot);
  const target = path.resolve(absPath);
  if (!isPathInside(root, target)) {
    const e = new Error("Path escapes project root");
    e.code = "ERR_ESCAPE";
    throw e;
  }
  const rel = path.relative(root, target);
  if (!rel || rel === "") return { root, target, finalStat: fs.lstatSync(target) };
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    const e = new Error("Path escapes project root");
    e.code = "ERR_ESCAPE";
    throw e;
  }
  let cur = root;
  const parts = rel.split(path.sep).filter(Boolean);
  let finalStat = null;
  for (let i = 0; i < parts.length; i++) {
    cur = path.join(cur, parts[i]);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      const e = new Error(sanitizeCliMessage(err.message, projectRoot));
      e.code = err.code || "ERR_STAT";
      throw e;
    }
    if (st.isSymbolicLink()) {
      const e = new Error(i === parts.length - 1 ? "Refusing to follow symbolic link" : "Refusing path via intermediate symbolic link directory");
      e.code = "ERR_SYMLINK";
      throw e;
    }
    if (i < parts.length - 1 && !st.isDirectory()) {
      const e = new Error("Intermediate path component is not a directory");
      e.code = "ERR_NOT_DIR";
      throw e;
    }
    finalStat = st;
  }
  return { root, target, finalStat };
}

/** Best-effort verify an open fd still resolves inside the project (Linux /proc). */
function verifyOpenedFdInside(fd, projectRoot) {
  if (process.platform !== "linux") return;
  try {
    const link = fs.readlinkSync(`/proc/self/fd/${fd}`);
    // Some kernels prefix with " (deleted)" etc.
    const cleaned = String(link).replace(/ \(deleted\)$/, "");
    if (cleaned.startsWith("/") && !isPathInside(projectRoot, cleaned)) {
      const e = new Error("Opened file escaped project root");
      e.code = "ERR_ESCAPE";
      throw e;
    }
  } catch (err) {
    if (err && err.code === "ERR_ESCAPE") throw err;
    // /proc unavailable — documented platform limitation
  }
}

function readFileSafe(absPath, projectRoot, budget, { maxBytes } = {}) {
  if (budget && !checkDeadline(budget)) {
    const e = new Error("Audit deadline or cancellation stopped reads");
    e.code = "ERR_DEADLINE";
    throw e;
  }
  const { target, finalStat: st } = assertContainedComponents(projectRoot, absPath);
  if (!st.isFile()) {
    const e = new Error("Not a regular file");
    e.code = "ERR_NOT_FILE";
    throw e;
  }
  const limit = Math.min(maxBytes != null ? maxBytes : budget.maxFileRead, budget.maxFileRead);
  if (budget.totalRead + Math.min(st.size, limit) > budget.maxTotalRead) {
    markLimit(budget, "max-total-read");
    const e = new Error("Cumulative read budget exceeded");
    e.code = "ERR_READ_BUDGET";
    throw e;
  }
  let fd;
  try {
    // Re-validate components immediately before open (narrows TOCTOU window; not eliminable on all platforms)
    assertContainedComponents(projectRoot, target);
    fd = openNoFollow(target);
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      const e = new Error("Opened handle is not a regular file");
      e.code = "ERR_NOT_FILE";
      throw e;
    }
    if (fst.ino !== st.ino || fst.dev !== st.dev) {
      const e = new Error("File changed between lstat and open");
      e.code = "ERR_RACE";
      throw e;
    }
    verifyOpenedFdInside(fd, projectRoot);
    const toRead = Math.min(fst.size, limit);
    const buf = Buffer.alloc(toRead);
    let offset = 0;
    while (offset < toRead) {
      if (budget && !checkDeadline(budget)) {
        const e = new Error("Audit deadline or cancellation stopped reads");
        e.code = "ERR_DEADLINE";
        throw e;
      }
      const n = fs.readSync(fd, buf, offset, toRead - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    budget.totalRead += offset;
    return { buffer: buf.subarray(0, offset), size: fst.size, truncated: fst.size > offset };
  } finally {
    if (fd != null) {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore */
      }
    }
  }
}

function yieldToEventLoop() {
  return new Promise((resolve) => setImmediate(resolve));
}

async function maybeYield(budget, every = 25) {
  budget._ops = (budget._ops || 0) + 1;
  if (budget._ops % every === 0) {
    await yieldToEventLoop();
  }
  return checkDeadline(budget);
}

function createBudget(options) {
  return {
    maxFiles: options.maxFiles,
    maxDirs: options.maxDirs,
    maxDepth: options.maxDepth,
    maxEntries: options.maxEntries,
    maxFileRead: options.maxFileRead,
    maxTotalRead: options.maxTotalRead,
    largeFileThreshold: options.largeFileThreshold,
    deadlineMs: options.deadlineMs,
    startedAt: performance.now(),
    totalRead: 0,
    filesSeen: 0,
    dirsSeen: 0,
    entriesSeen: 0,
    incomplete: false,
    incompleteReasons: [],
    cancelled: false,
  };
}

function checkDeadline(budget) {
  if (budget.cancelled) {
    budget.incomplete = true;
    if (!budget.incompleteReasons.includes("cancelled")) budget.incompleteReasons.push("cancelled");
    return false;
  }
  if (performance.now() - budget.startedAt > budget.deadlineMs) {
    budget.incomplete = true;
    if (!budget.incompleteReasons.includes("deadline")) budget.incompleteReasons.push("deadline");
    return false;
  }
  return true;
}

function markLimit(budget, reason) {
  budget.incomplete = true;
  if (!budget.incompleteReasons.includes(reason)) budget.incompleteReasons.push(reason);
}

function createFindingCollector(budget) {
  const findings = [];
  let truncated = false;
  return {
    add(finding) {
      if (findings.length >= DEFAULTS.maxFindings) {
        truncated = true;
        return;
      }
      findings.push({
        id: finding.id,
        category: finding.category,
        severity: finding.severity,
        title: stripControlChars(finding.title || ""),
        explanation: stripControlChars(finding.explanation || ""),
        path: finding.path ? stripControlChars(String(finding.path).split(path.sep).join("/")) : null,
        line: finding.line != null ? finding.line : null,
        evidence: truncateEvidence(finding.evidence || ""),
        recommendation: stripControlChars(finding.recommendation || ""),
        confidence: finding.confidence || "medium",
      });
    },
    list() {
      return findings;
    },
    truncated() {
      return truncated;
    },
  };
}


/** Bounded incremental directory enumeration via opendir (does not preload entire listings). */
function* iterateDirentsBounded(absDir, budget) {
  let dir;
  try {
    dir = fs.opendirSync(absDir);
  } catch (err) {
    const e = new Error(err.message || "opendir failed");
    e.code = err.code || "ERR_OPENDIR";
    throw e;
  }
  try {
    for (;;) {
      if (!checkDeadline(budget)) return;
      let ent;
      try {
        ent = dir.readSync();
      } catch (err) {
        return;
      }
      if (ent === null) return;
      budget.entriesSeen += 1;
      if (budget.entriesSeen > budget.maxEntries) {
        markLimit(budget, "max-entries");
        return;
      }
      yield ent;
    }
  } finally {
    try {
      dir.closeSync();
    } catch {
      /* ignore */
    }
  }
}

async function loadIgnoreFiles(projectRoot, budget, options) {
  const rules = [];
  const sources = [];
  const queue = [{ rel: "", depth: 0 }];
  const seenDirs = new Set([""]);
  while (queue.length) {
    if (!(await maybeYield(budget, 10))) break;
    if (!checkDeadline(budget)) break;
    const { rel, depth } = queue.shift();
    if (depth > budget.maxDepth) {
      markLimit(budget, "max-depth");
      continue;
    }
    const abs = path.join(projectRoot, rel);
    try {
      if (rel) assertContainedComponents(projectRoot, abs);
    } catch (err) {
      if (err.code === "ERR_SYMLINK" || err.code === "ERR_ESCAPE") continue;
      continue;
    }
    budget.dirsSeen += 1;
    if (budget.dirsSeen > budget.maxDirs) {
      markLimit(budget, "max-dirs");
      break;
    }
    let dirIter;
    try {
      dirIter = iterateDirentsBounded(abs, budget);
    } catch {
      continue;
    }
    for (const ent of dirIter) {
      if (!checkDeadline(budget)) break;
      if (budget.incompleteReasons.includes("max-entries")) break;
      const name = ent.name;
      const childRel = rel ? `${rel}/${name}` : name;
      const childAbs = path.join(projectRoot, childRel);
      let st;
      try {
        st = fs.lstatSync(childAbs);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (name === "node_modules" || name === ".git" || name === ".hg" || name === ".svn") continue;
        if (name === "vendor" || name === "dist" || name === "build" || name === "coverage" || name === ".next" || name === "target") continue;
        if (!seenDirs.has(childRel)) {
          seenDirs.add(childRel);
          queue.push({ rel: childRel, depth: depth + 1 });
        }
        continue;
      }
      if (!st.isFile()) continue;
      const isGit = options.respectGitignore && name === ".gitignore";
      const isMc = name === ".mc0deignore";
      const isCustom = options.ignoreFile && path.resolve(projectRoot, options.ignoreFile) === path.resolve(childAbs);
      if (!isGit && !isMc && !isCustom) continue;
      try {
        const read = readFileSafe(childAbs, projectRoot, budget, { maxBytes: 512 * 1024 });
        const text = read.buffer.toString("utf8");
        const baseRel = rel.replace(/\\/g, "/");
        const parsed = parseIgnoreContent(text, baseRel);
        rules.push(...parsed);
        sources.push(childRel.split(path.sep).join("/"));
      } catch (err) {
        if (err && (err.code === "ERR_READ_BUDGET" || err.code === "ERR_DEADLINE")) break;
        if (err && (err.code === "ERR_ESCAPE" || err.code === "ERR_SYMLINK")) markLimit(budget, "ignore-path-rejected");
      }
    }
  }
  if (options.ignoreFile) {
    const customAbs = path.resolve(projectRoot, options.ignoreFile);
    if (isPathInside(projectRoot, customAbs) && !sources.includes(relativeDisplayPath(customAbs, projectRoot))) {
      try {
        if (fs.existsSync(customAbs)) {
          const read = readFileSafe(customAbs, projectRoot, budget, { maxBytes: 512 * 1024 });
          rules.push(...parseIgnoreContent(read.buffer.toString("utf8"), ""));
          sources.push(relativeDisplayPath(customAbs, projectRoot));
        }
      } catch (err) {
        if (err && (err.code === "ERR_READ_BUDGET" || err.code === "ERR_DEADLINE")) {
          /* marked */
        } else if (err && (err.code === "ERR_ESCAPE" || err.code === "ERR_SYMLINK")) {
          markLimit(budget, "ignore-path-rejected");
        }
      }
    }
  }
  return { rules, sources };
}


function compileUserGlobs(patterns) {
  return (patterns || []).map((p) => ({
    raw: p,
    regex: globToRegExp(String(p).replace(/^\//, "").replace(/\\/g, "/"), { dirOnly: String(p).endsWith("/") }),
  }));
}

function matchesAnyGlob(relPosix, globs) {
  for (const g of globs) {
    if (g.regex.test(relPosix)) return true;
  }
  return false;
}

async function traverseProject(projectRoot, options, budget, excludeExact = new Set()) {
  const files = [];
  const dirs = [];
  const skipped = [];
  const excluded = [];
  const symlinks = [];
  const brokenLinks = [];
  const specials = [];
  const emptyDirs = [];
  const caseMap = new Map();
  let maxDepthSeen = 0;

  const ignoreData = await loadIgnoreFiles(projectRoot, budget, options);
  const includeGlobs = compileUserGlobs(options.include);
  const excludeGlobs = compileUserGlobs(options.exclude);

  // Pre-detect keepBin/keepVendor hints from root manifests without full content audits yet
  const ctx = { keepBin: false, keepVendor: false };
  try {
    const pkgPath = path.join(projectRoot, "package.json");
    if (fs.existsSync(pkgPath) && fs.lstatSync(pkgPath).isFile()) {
      const read = readFileSafe(pkgPath, projectRoot, budget, { maxBytes: 256 * 1024 });
      const parsed = tryParseJson(read.buffer.toString("utf8"));
      if (parsed.ok && parsed.value && (parsed.value.bin || (parsed.value.name && String(parsed.value.name).includes("cli")))) {
        ctx.keepBin = true;
      }
    }
  } catch {
    /* ignore */
  }
  try {
    if (fs.existsSync(path.join(projectRoot, "composer.json"))) {
      // PHP composer vendor is usually dependencies — keep default exclude unless --include-generated
    }
    // CLI shell projects often use bin/
    if (fs.existsSync(path.join(projectRoot, "bin")) && fs.existsSync(path.join(projectRoot, "package.json"))) {
      ctx.keepBin = true;
    }
  } catch {
    /* ignore */
  }

  const stack = [{ rel: "", depth: 0 }];
  while (stack.length) {
    if (!(await maybeYield(budget, 15))) break;
    if (!checkDeadline(budget)) break;
    const { rel, depth } = stack.pop();
    if (depth > budget.maxDepth) {
      markLimit(budget, "max-depth");
      continue;
    }
    maxDepthSeen = Math.max(maxDepthSeen, depth);
    const absDir = path.join(projectRoot, rel);
    if (rel) {
      try {
        assertContainedComponents(projectRoot, absDir);
      } catch (err) {
        skipped.push({ path: rel.split(path.sep).join("/"), reason: err.code === "ERR_SYMLINK" ? "symlink-parent" : "containment", detail: sanitizeCliMessage(err.message, projectRoot) });
        continue;
      }
    }
    budget.dirsSeen += 1;
    if (budget.dirsSeen > budget.maxDirs) {
      markLimit(budget, "max-dirs");
      break;
    }
    if (rel) dirs.push({ path: rel.split(path.sep).join("/"), depth });

    let sawEntry = false;
    let dirIter;
    try {
      dirIter = iterateDirentsBounded(absDir, budget);
    } catch (err) {
      skipped.push({ path: rel || ".", reason: "unreadable-directory", detail: sanitizeCliMessage(err.message, projectRoot) });
      continue;
    }
    for (const ent of dirIter) {
      if (!checkDeadline(budget)) break;
      if (budget.incompleteReasons.includes("max-entries")) break;
      sawEntry = true;
      const name = ent.name;
      const childRel = rel ? `${rel}/${name}` : name;
      const childRelPosix = childRel.split(path.sep).join("/");
      const childAbs = path.join(projectRoot, childRel);

      if (excludeExact.has(path.resolve(childAbs))) {
        excluded.push({ path: childRelPosix, reason: "export-target" });
        continue;
      }

      if (!options.includeHidden && name.startsWith(".") && name !== ".gitignore" && name !== ".mc0deignore" && name !== ".env" && name !== ".env.example" && name !== ".env.sample" && name !== ".editorconfig" && name !== ".npmignore" && !name.startsWith(".env.")) {
        // Still allow common config dotfiles via explicit list below after lstat
      }

      let st;
      try {
        st = fs.lstatSync(childAbs);
      } catch (err) {
        skipped.push({ path: childRelPosix, reason: "lstat-failed", detail: sanitizeCliMessage(err.message, projectRoot) });
        continue;
      }

      const lowerKey = childRelPosix.toLowerCase();
      if (caseMap.has(lowerKey) && caseMap.get(lowerKey) !== childRelPosix) {
        // collision recorded later in structure audit via caseMap export
      } else {
        caseMap.set(lowerKey, childRelPosix);
      }

      if (st.isSymbolicLink()) {
        let target = null;
        let broken = false;
        try {
          target = fs.readlinkSync(childAbs);
          // Identify broken without following into traversal
          try {
            fs.statSync(childAbs);
          } catch {
            broken = true;
          }
        } catch {
          broken = true;
        }
        symlinks.push({ path: childRelPosix, target: truncateEvidence(String(target || ""), 120), broken });
        if (broken) brokenLinks.push(childRelPosix);
        continue;
      }

      if (st.isDirectory()) {
        const hidden = name.startsWith(".");
        if (hidden && !options.includeHidden && ![".github", ".vscode", ".circleci", ".gitlab"].includes(name)) {
          excluded.push({ path: childRelPosix, reason: "hidden" });
          continue;
        }
        if (!options.includeGenerated && shouldDefaultExcludeDir(name, ctx)) {
          excluded.push({ path: childRelPosix, reason: "default-exclude" });
          continue;
        }
        if (excludeGlobs.length && matchesAnyGlob(childRelPosix, excludeGlobs)) {
          excluded.push({ path: childRelPosix, reason: "exclude-pattern" });
          continue;
        }
        if (options.respectGitignore && matchIgnoreRules(childRelPosix, true, ignoreData.rules)) {
          excluded.push({ path: childRelPosix, reason: "gitignore" });
          continue;
        }
        if (includeGlobs.length && !matchesAnyGlob(childRelPosix, includeGlobs)) {
          // Still traverse directories unless they themselves don't match — for include filters,
          // we traverse all dirs but only keep matching files.
        }
        stack.push({ rel: childRel, depth: depth + 1 });
        continue;
      }

      if (!st.isFile()) {
        specials.push({ path: childRelPosix, type: "special" });
        continue;
      }

      const hiddenFile = name.startsWith(".");
      const allowedDot = (
        name === ".gitignore" ||
        name === ".mc0deignore" ||
        name === ".editorconfig" ||
        name === ".npmignore" ||
        name === ".gitattributes" ||
        name.startsWith(".env") ||
        name === ".nvmrc" ||
        name === ".node-version" ||
        name === ".prettierrc" ||
        name === ".eslintrc" ||
        name.startsWith(".eslintrc.") ||
        name === ".babelrc"
      );
      if (hiddenFile && !options.includeHidden && !allowedDot) {
        excluded.push({ path: childRelPosix, reason: "hidden" });
        continue;
      }
      if (excludeGlobs.length && matchesAnyGlob(childRelPosix, excludeGlobs)) {
        excluded.push({ path: childRelPosix, reason: "exclude-pattern" });
        continue;
      }
      if (options.respectGitignore && matchIgnoreRules(childRelPosix, false, ignoreData.rules)) {
        excluded.push({ path: childRelPosix, reason: "gitignore" });
        continue;
      }
      if (includeGlobs.length && !matchesAnyGlob(childRelPosix, includeGlobs)) {
        excluded.push({ path: childRelPosix, reason: "include-filter" });
        continue;
      }

      budget.filesSeen += 1;
      if (budget.filesSeen > budget.maxFiles) {
        markLimit(budget, "max-files");
        break;
      }

      const ext = path.extname(name).toLowerCase();
      files.push({
        path: childRelPosix,
        abs: childAbs,
        name,
        ext,
        size: st.size,
        depth,
        mtimeMs: st.mtimeMs,
      });
    }
    if (rel && !sawEntry && !budget.incompleteReasons.includes("max-entries")) {
      emptyDirs.push(rel.split(path.sep).join("/"));
    }
  }

  return {
    files,
    dirs,
    skipped,
    excluded,
    symlinks,
    brokenLinks,
    specials,
    emptyDirs,
    caseMap,
    maxDepthSeen,
    ignoreSources: ignoreData.sources,
    ignoreRuleCount: ignoreData.rules.length,
    ctx,
  };
}

function detectTechnologies(projectRoot, tree, budget) {
  const evidence = [];
  const techs = new Set();
  const fileSet = new Set(tree.files.map((f) => f.path));
  const has = (p) => fileSet.has(p);

  const add = (name, conf, why) => {
    techs.add(name);
    evidence.push({ technology: name, confidence: conf, evidence: why });
  };

  let pkg = null;
  if (has("package.json")) {
    try {
      const read = readFileSafe(path.join(projectRoot, "package.json"), projectRoot, budget);
      const parsed = tryParseJson(read.buffer.toString("utf8"));
      if (parsed.ok) {
        pkg = parsed.value;
        add("Node.js", "high", "package.json present");
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        const scripts = pkg.scripts || {};
        if (pkg.types || pkg.typings || has("tsconfig.json") || tree.files.some((f) => f.ext === ".ts" || f.ext === ".tsx")) {
          add("TypeScript", "high", "TypeScript config or sources");
        }
        if (deps.react || deps["react-dom"]) add("React", "high", "react dependency");
        if (deps.next || has("next.config.js") || has("next.config.mjs") || has("next.config.ts")) add("Next.js", "high", "next config/dependency");
        if (deps.vue || has("vue.config.js")) add("Vue", "high", "vue dependency/config");
        if (deps.nuxt || has("nuxt.config.js") || has("nuxt.config.ts")) add("Nuxt", "high", "nuxt config/dependency");
        if (deps["@angular/core"]) add("Angular", "high", "@angular/core dependency");
        if (deps.svelte || has("svelte.config.js")) add("Svelte", "high", "svelte dependency/config");
        if (deps["@sveltejs/kit"]) add("SvelteKit", "high", "@sveltejs/kit dependency");
        if (deps.astro || has("astro.config.mjs") || has("astro.config.js")) add("Astro", "high", "astro config/dependency");
        if (deps.express) add("Express", "high", "express dependency");
        if (deps.vite || has("vite.config.js") || has("vite.config.ts") || has("vite.config.mjs")) add("Vite", "high", "vite config/dependency");
        if (deps.electron) add("Electron", "high", "electron dependency");
        if (pkg.bin) add("npm CLI package", "high", "package.json bin field");
        if (
          !pkg.bin &&
          !deps.react &&
          !deps.vue &&
          !deps.next &&
          !deps.express &&
          !deps.electron &&
          tree.files.some((f) => f.ext === ".html" || f.ext === ".htm") &&
          tree.files.some((f) => f.ext === ".js" || f.ext === ".mjs" || f.ext === ".cjs")
        ) {
          add("Browser JavaScript", "low", "HTML + JS without SPA framework markers");
        }
      } else {
        add("Node.js", "medium", "package.json present but malformed");
      }
    } catch {
      add("Node.js", "low", "package.json present but unreadable");
    }
  }

  if (has("composer.json") || tree.files.some((f) => f.ext === ".php")) {
    add("PHP", "medium", "composer.json or PHP sources");
  }
  if (has("composer.json")) {
    try {
      const read = readFileSafe(path.join(projectRoot, "composer.json"), projectRoot, budget);
      const parsed = tryParseJson(read.buffer.toString("utf8"));
      if (parsed.ok && parsed.value && parsed.value.require && parsed.value.require["laravel/framework"]) {
        add("Laravel", "high", "laravel/framework in composer.json");
      }
      add("Composer-managed project", "high", "composer.json");
    } catch {
      /* ignore */
    }
  }

  // WordPress plugin/theme detection via headers
  let wpPlugin = null;
  let wpTheme = null;
  for (const f of tree.files) {
    if (f.ext === ".php" && f.size < budget.maxFileRead && f.size > 0) {
      try {
        const read = readFileSafe(f.abs, projectRoot, budget, { maxBytes: 16 * 1024 });
        const head = read.buffer.toString("utf8");
        if (/Plugin Name:\s*.+/i.test(head)) {
          const name = (head.match(/Plugin Name:\s*(.+)/i) || [])[1];
          wpPlugin = { file: f.path, name: truncateEvidence(String(name || "").trim(), 80) };
          add("WordPress plugin", "high", `Plugin header in ${f.path}`);
          break;
        }
      } catch {
        /* ignore */
      }
    }
  }
  if (has("style.css")) {
    try {
      const read = readFileSafe(path.join(projectRoot, "style.css"), projectRoot, budget, { maxBytes: 16 * 1024 });
      const head = read.buffer.toString("utf8");
      if (/Theme Name:\s*.+/i.test(head)) {
        const name = (head.match(/Theme Name:\s*(.+)/i) || [])[1];
        const block = has("theme.json") || has("templates/index.html");
        wpTheme = {
          file: "style.css",
          name: truncateEvidence(String(name || "").trim(), 80),
          kind: block ? "block" : "classic",
        };
        add(block ? "WordPress block theme" : "WordPress theme", "high", "style.css theme header");
      }
    } catch {
      /* ignore */
    }
  }
  if (has("wp-config.php") || has("wp-settings.php")) add("WordPress installation", "high", "wp-config/wp-settings present");

  if (has("pyproject.toml") || has("requirements.txt") || has("setup.py") || has("setup.cfg") || tree.files.some((f) => f.ext === ".py")) {
    add("Python", "medium", "Python packaging or sources");
  }
  if (has("manage.py") || tree.files.some((f) => f.path.endsWith("django/__init__.py"))) add("Django", "medium", "manage.py or django package");
  if (tree.files.some((f) => f.name === "app.py" || f.name === "wsgi.py")) {
    // weak flask signal — only if flask in requirements
  }
  if (has("requirements.txt")) {
    try {
      const read = readFileSafe(path.join(projectRoot, "requirements.txt"), projectRoot, budget, { maxBytes: 256 * 1024 });
      const txt = read.buffer.toString("utf8").toLowerCase();
      if (txt.includes("flask")) add("Flask", "high", "flask in requirements.txt");
      if (txt.includes("fastapi")) add("FastAPI", "high", "fastapi in requirements.txt");
      if (txt.includes("django")) add("Django", "high", "django in requirements.txt");
    } catch {
      /* ignore */
    }
  }
  if (has("pyproject.toml")) {
    try {
      const read = readFileSafe(path.join(projectRoot, "pyproject.toml"), projectRoot, budget, { maxBytes: 256 * 1024 });
      const txt = read.buffer.toString("utf8").toLowerCase();
      if (txt.includes("fastapi")) add("FastAPI", "medium", "fastapi mentioned in pyproject.toml");
      if (txt.includes("flask")) add("Flask", "medium", "flask mentioned in pyproject.toml");
      if (txt.includes("django")) add("Django", "medium", "django mentioned in pyproject.toml");
      add("Python package", "medium", "pyproject.toml");
    } catch {
      /* ignore */
    }
  }

  if (has("go.mod")) add("Go", "high", "go.mod");
  if (has("Cargo.toml")) add("Rust", "high", "Cargo.toml");
  if (has("pom.xml") || tree.files.some((f) => f.name === "build.gradle" || f.name === "build.gradle.kts")) add("Java", "high", "Maven/Gradle build file");
  if (tree.files.some((f) => f.ext === ".kt" || f.ext === ".kts")) add("Kotlin", "medium", "Kotlin sources");
  if (tree.files.some((f) => f.ext === ".csproj" || f.ext === ".sln" || f.ext === ".cs")) add(".NET", "medium", ".NET project files");
  if (has("Gemfile")) add("Ruby", "high", "Gemfile");
  if (has("Dockerfile") || has("docker-compose.yml") || has("compose.yml") || has("docker-compose.yaml")) add("Docker", "high", "Docker configuration");
  if (tree.files.some((f) => f.ext === ".sh" || f.ext === ".bash") && techs.size === 0) add("Shell script project", "low", "shell scripts without other manifests");

  const htmlFiles = tree.files.filter((f) => f.ext === ".html" || f.ext === ".htm");
  if (htmlFiles.length && !techs.has("Node.js") && !techs.has("PHP") && !techs.has("WordPress plugin") && !techs.has("WordPress theme") && !techs.has("WordPress block theme")) {
    add("Static HTML/CSS website", "medium", "HTML files without app manifests");
  }

  if (has("pnpm-workspace.yaml") || has("lerna.json") || has("nx.json") || (pkg && pkg.workspaces)) {
    add("Monorepo", "medium", "workspace configuration");
  }

  if (techs.size === 0) add("Unknown", "low", "No strong technology markers detected");

  // Project kind heuristic for release mode
  let projectKind = "generic";
  if (techs.has("npm CLI package")) projectKind = "cli";
  else if (techs.has("WordPress plugin")) projectKind = "wordpress-plugin";
  else if (techs.has("WordPress theme") || techs.has("WordPress block theme")) projectKind = "wordpress-theme";
  else if (techs.has("Static HTML/CSS website")) projectKind = "website";
  else if (techs.has("Node.js") && pkg && pkg.main) projectKind = "library";
  else if (techs.has("Node.js")) projectKind = "node-app";
  else if (techs.has("Python")) projectKind = "python";
  else if (techs.has("PHP")) projectKind = "php";

  return { technologies: [...techs], evidence, packageJson: pkg, wpPlugin, wpTheme, projectKind };
}

function classifyFileRole(file) {
  const p = file.path.toLowerCase();
  const n = file.name.toLowerCase();
  if (/(^|\/)(test|tests|__tests__|spec)(\/|$)/.test(p) || /\.(test|spec)\./.test(n) || n.endsWith(".test.js") || n.endsWith(".spec.ts")) return "test";
  if ([".md", ".txt", ".rst", ".adoc"].includes(file.ext) || n.startsWith("readme") || n.startsWith("changelog") || n.startsWith("license") || n === "contributing.md" || n === "security.md") return "docs";
  if (["package.json","package-lock.json","pnpm-lock.yaml","yarn.lock","composer.json","composer.lock","tsconfig.json","jsconfig.json","pyproject.toml","requirements.txt","cargo.toml","go.mod","dockerfile","docker-compose.yml","compose.yml",".editorconfig",".gitignore",".npmignore",".env.example"].includes(n) || n.endsWith(".config.js") || n.endsWith(".config.mjs") || n.endsWith(".config.ts") || n.endsWith(".yml") || n.endsWith(".yaml") || n.endsWith(".toml") || n.endsWith(".xml") || n.endsWith(".json")) return "config";
  if ([".png",".jpg",".jpeg",".gif",".webp",".ico",".bmp",".avif",".woff",".woff2",".ttf",".eot",".otf",".mp4",".webm",".mp3",".wav",".pdf",".zip",".gz",".tgz",".7z",".rar",".exe",".dll",".so",".dylib"].includes(file.ext)) return "binary";
  if ([".js",".mjs",".cjs",".jsx",".ts",".tsx",".vue",".svelte",".php",".py",".go",".rs",".java",".kt",".cs",".rb",".css",".scss",".sass",".less",".html",".htm",".sh",".bash"].includes(file.ext)) return "source";
  return "other";
}

function looksBinary(buffer) {
  const n = Math.min(buffer.length, 8000);
  if (n === 0) return false;
  let weird = 0;
  for (let i = 0; i < n; i++) {
    const b = buffer[i];
    if (b === 0) return true;
    if (b < 7 || (b > 13 && b < 32)) weird += 1;
  }
  return weird / n > 0.3;
}

function countPhysicalLines(buffer) {
  if (!buffer.length) return 0;
  let lines = 1;
  for (let i = 0; i < buffer.length; i++) if (buffer[i] === 10) lines += 1;
  return lines;
}

function collectStatistics(tree, projectRoot, budget, detection) {
  const extCounts = new Map();
  let sourceFiles = 0, configFiles = 0, docFiles = 0, testFiles = 0, binaryFiles = 0, emptyFiles = 0;
  let totalSize = 0;
  let approxLines = 0;
  const largest = [];
  const dirSizes = new Map();

  for (const f of tree.files) {
    totalSize += f.size;
    const role = classifyFileRole(f);
    if (role === "source") sourceFiles += 1;
    else if (role === "config") configFiles += 1;
    else if (role === "docs") docFiles += 1;
    else if (role === "test") testFiles += 1;
    else if (role === "binary") binaryFiles += 1;
    if (f.size === 0) emptyFiles += 1;
    const ext = f.ext || "(none)";
    extCounts.set(ext, (extCounts.get(ext) || 0) + 1);
    largest.push({ path: f.path, size: f.size });
    const top = f.path.split("/")[0] || ".";
    dirSizes.set(top, (dirSizes.get(top) || 0) + f.size);

    if (role === "source" || role === "test" || role === "config" || role === "docs") {
      if (f.size > 0 && f.size <= budget.maxFileRead && !isSensitiveBasename(f.name)) {
        if (!checkDeadline(budget)) break;
        try {
          const read = readFileSafe(f.abs, projectRoot, budget);
          if (!looksBinary(read.buffer)) approxLines += countPhysicalLines(read.buffer);
        } catch {
          /* skip */
        }
      }
    }
  }

  largest.sort((a, b) => b.size - a.size);
  const largestFiles = largest.slice(0, DEFAULTS.maxLargestFiles);
  const largestDirs = [...dirSizes.entries()].sort((a, b) => b[1] - a[1]).slice(0, 15).map(([p, size]) => ({ path: p, size }));
  const extensions = [...extCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, DEFAULTS.maxExtBuckets).map(([ext, count]) => ({ ext, count }));

  const name = (detection.packageJson && detection.packageJson.name) ||
    (detection.wpPlugin && detection.wpPlugin.name) ||
    (detection.wpTheme && detection.wpTheme.name) ||
    path.basename(projectRoot);

  return {
    projectName: stripControlChars(String(name)),
    projectKind: detection.projectKind,
    technologies: detection.technologies,
    totalFilesDiscovered: tree.files.length + tree.excluded.filter((e) => e.reason !== "export-target").length,
    filesInspected: tree.files.length,
    directoriesInspected: tree.dirs.length + 1,
    filesExcluded: tree.excluded.length,
    filesSkipped: tree.skipped.length,
    totalIncludedBytes: totalSize,
    sourceFiles,
    configFiles,
    documentationFiles: docFiles,
    testFiles,
    binaryFiles,
    emptyFiles,
    emptyDirectories: tree.emptyDirs.length,
    extensions,
    largestFiles,
    largestDirectories: largestDirs,
    approximatePhysicalLines: approxLines,
    maxDirectoryDepth: tree.maxDepthSeen,
    lineCountNote: "approximate physical lines from bounded UTF-8 reads of text-like files; not executable LOC",
  };
}

function auditStructure(tree, detection, findings, mode) {
  const fileSet = new Set(tree.files.map((f) => f.path));
  // Empty files (with intentional exceptions)
  for (const f of tree.files) {
    if (f.size !== 0) continue;
    if (f.name === "__init__.py" || f.name === ".gitkeep" || f.name === ".keep") continue;
    findings.add({
      id: "PA-STRUCT-001",
      category: "Project Structure",
      severity: "LOW",
      title: "Empty file",
      explanation: "File has zero bytes. Empty Python __init__.py and .gitkeep placeholders are ignored.",
      path: f.path,
      recommendation: "Remove unused empty files or add intentional content.",
      confidence: "high",
    });
  }

  for (const d of tree.emptyDirs) {
    findings.add({
      id: "PA-STRUCT-002",
      category: "Project Structure",
      severity: "INFO",
      title: "Empty directory",
      explanation: "Directory contains no entries. Some frameworks require empty folders; verify intent.",
      path: d,
      recommendation: "Add a .gitkeep if the directory must be preserved, or remove it if unused.",
      confidence: "medium",
    });
  }

  if (tree.maxDepthSeen >= 20) {
    findings.add({
      id: "PA-STRUCT-003",
      category: "Project Structure",
      severity: "MEDIUM",
      title: "Deeply nested directories",
      explanation: `Observed directory depth ${tree.maxDepthSeen}, which may hurt navigability.`,
      path: null,
      recommendation: "Consider flattening deep package hierarchies where practical.",
      confidence: "medium",
    });
  }

  // Temp / backup / conflict artifacts
  for (const f of tree.files) {
    const n = f.name;
    if (/\.(swp|swo|bak|tmp|orig)$/i.test(n) || n === ".DS_Store" || n === "Thumbs.db" || n === "desktop.ini" || /^npm-debug\.log/i.test(n) || /^yarn-error\.log/i.test(n)) {
      findings.add({
        id: "PA-HYGIENE-001",
        category: "Repository Hygiene",
        severity: "LOW",
        title: "Development or OS artifact present",
        explanation: "Temporary, backup, or OS metadata files usually should not ship with source.",
        path: f.path,
        recommendation: "Delete the artifact and ensure ignore rules cover it.",
        confidence: "high",
      });
    }
    if (/\.(zip|tar|tgz|rar|7z)$/i.test(n) && !f.path.includes("/")) {
      findings.add({
        id: "PA-HYGIENE-002",
        category: "Repository Hygiene",
        severity: "MEDIUM",
        title: "Archive at project root",
        explanation: "Root-level archives are often accidental distribution leftovers.",
        path: f.path,
        recommendation: "Move archives out of the project root before release.",
        confidence: "medium",
      });
    }
  }

  for (const link of tree.brokenLinks) {
    findings.add({
      id: "PA-STRUCT-004",
      category: "Project Structure",
      severity: "MEDIUM",
      title: "Broken symbolic link",
      explanation: "Symlink target appears missing (identified without following into traversal).",
      path: link,
      recommendation: "Repair or remove the broken link.",
      confidence: "high",
    });
  }

  // Case-insensitive collisions
  const inv = new Map();
  for (const [lower, actual] of tree.caseMap.entries()) {
    if (!inv.has(lower)) inv.set(lower, []);
    inv.get(lower).push(actual);
  }
  // Rebuild from files only for collision among included files
  const lowerFiles = new Map();
  for (const f of tree.files) {
    const k = f.path.toLowerCase();
    if (!lowerFiles.has(k)) lowerFiles.set(k, []);
    lowerFiles.get(k).push(f.path);
  }
  // Also check basename collisions in same directory with different case — already same path on case-sensitive FS as different paths
  const byDirLower = new Map();
  for (const f of tree.files) {
    const dir = f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : "";
    const key = (dir + "/" + f.name).toLowerCase();
    if (!byDirLower.has(key)) byDirLower.set(key, []);
    byDirLower.get(key).push(f.path);
  }
  for (const [k, arr] of byDirLower.entries()) {
    const uniq = [...new Set(arr)];
    if (uniq.length > 1) {
      findings.add({
        id: "PA-STRUCT-005",
        category: "Project Structure",
        severity: "HIGH",
        title: "Case-insensitive path collision",
        explanation: `Multiple paths differ only by case: ${uniq.join(", ")}`,
        path: uniq[0],
        evidence: uniq.join(" | "),
        recommendation: "Rename files so paths are unique on case-insensitive filesystems.",
        confidence: "high",
      });
    }
  }

  for (const f of tree.files) {
    const reason = hasNonportableName(f.name);
    if (reason) {
      findings.add({
        id: "PA-STRUCT-006",
        category: "Project Structure",
        severity: "MEDIUM",
        title: "Potentially nonportable filename",
        explanation: reason,
        path: f.path,
        recommendation: "Rename to avoid Windows reserved names and trailing spaces/periods.",
        confidence: "high",
      });
    }
  }

  // Missing expected dirs by kind
  if (detection.projectKind === "node-app" || detection.projectKind === "library" || detection.projectKind === "cli") {
    const hasSrc = tree.dirs.some((d) => d.path === "src" || d.path === "lib") || tree.files.some((f) => f.path.startsWith("src/") || f.path.startsWith("lib/"));
    const hasIndex = [...fileSet].some((p) => /^(index|main|app|server)\.(js|cjs|mjs|ts)$/.test(p) || /^src\/(index|main|app)\.(js|cjs|mjs|ts)$/.test(p));
    if (!hasSrc && !hasIndex && mode !== "quick") {
      findings.add({
        id: "PA-STRUCT-007",
        category: "Project Structure",
        severity: "INFO",
        title: "No conventional source entry layout detected",
        explanation: "Node projects often use src/, lib/, or a root entry file. Absence is not always a problem.",
        recommendation: "Confirm the intended entry layout for this package.",
        confidence: "low",
      });
    }
  }
}

function auditMergeConflictsAndEncoding(tree, projectRoot, budget, findings, mode) {
  if (mode === "quick") return;
  for (const f of tree.files) {
    if (!checkDeadline(budget)) return;
    const role = classifyFileRole(f);
    if (!["source", "config", "docs", "test"].includes(role)) continue;
    if (f.size === 0 || f.size > Math.min(budget.maxFileRead, 512 * 1024)) continue;
    if (isSensitiveBasename(f.name)) continue;
    try {
      const read = readFileSafe(f.abs, projectRoot, budget);
      if (looksBinary(read.buffer)) {
        if ([".js", ".ts", ".json", ".md", ".css", ".html", ".php", ".py"].includes(f.ext)) {
          findings.add({
            id: "PA-FILE-001",
            category: "File Health",
            severity: "MEDIUM",
            title: "Unexpected binary content in text-like file",
            explanation: "File extension suggests text, but content looks binary.",
            path: f.path,
            recommendation: "Verify the file is not corrupted or misnamed.",
            confidence: "medium",
          });
        }
        continue;
      }
      // UTF-8 validation caveat: Node buffer toString replaces invalid sequences
      const text = read.buffer.toString("utf8");
      if (text.includes("\uFFFD") && read.buffer.includes(0xef) === false) {
        // Replacement char present — may be invalid UTF-8; soft signal
        const buf = read.buffer;
        let invalid = false;
        try {
          const dec = new TextDecoder("utf-8", { fatal: true });
          dec.decode(buf);
        } catch {
          invalid = true;
        }
        if (invalid) {
          findings.add({
            id: "PA-FILE-002",
            category: "File Health",
            severity: "LOW",
            title: "Invalid UTF-8 sequences",
            explanation: "File is not valid UTF-8 (TextDecoder fatal mode). Encoding may be intentional.",
            path: f.path,
            recommendation: "Confirm expected encoding for this file.",
            confidence: "medium",
          });
        }
      }
      if (/^<<<<<<< /m.test(text) && /^>>>>>>> /m.test(text)) {
        findings.add({
          id: "PA-HYGIENE-003",
          category: "Repository Hygiene",
          severity: "HIGH",
          title: "Merge conflict markers detected",
          explanation: "Unresolved conflict markers remain in the file.",
          path: f.path,
          recommendation: "Resolve the merge conflict and remove marker lines before release.",
          confidence: "high",
        });
      }
      const lines = countPhysicalLines(read.buffer);
      if (role === "source" && lines >= DEFAULTS.excessiveLines) {
        findings.add({
          id: "PA-FILE-003",
          category: "File Health",
          severity: "LOW",
          title: "Very large source file (line count)",
          explanation: `Approximately ${lines} physical lines (threshold ${DEFAULTS.excessiveLines}).`,
          path: f.path,
          recommendation: "Consider splitting large modules for maintainability.",
          confidence: "medium",
        });
      }
    } catch (err) {
      if (err.code === "ERR_READ_BUDGET") {
        markLimit(budget, "max-total-read");
        return;
      }
      findings.add({
        id: "PA-FILE-004",
        category: "File Health",
        severity: "LOW",
        title: "Unreadable file during content inspection",
        explanation: sanitizeCliMessage(err.message, projectRoot),
        path: f.path,
        recommendation: "Check permissions and file type.",
        confidence: "medium",
      });
    }
  }
}

function auditFileSizes(tree, options, findings) {
  for (const f of tree.files) {
    if (f.size >= options.largeFileThreshold) {
      const role = classifyFileRole(f);
      const sev = role === "source" || role === "config" ? "MEDIUM" : "INFO";
      findings.add({
        id: "PA-FILE-005",
        category: "File Health",
        severity: sev,
        title: "Large file",
        explanation: `Size ${formatBytes(f.size)} exceeds threshold ${formatBytes(options.largeFileThreshold)}. Large media is not inherently a defect.`,
        path: f.path,
        recommendation: role === "source" ? "Review whether this source/config file should be split or stored differently." : "Confirm large assets are intentional and appropriately distributed.",
        confidence: "high",
      });
    }
    if (/\.(log)$/i.test(f.name) && f.size > 1024 * 1024) {
      findings.add({
        id: "PA-FILE-006",
        category: "File Health",
        severity: "MEDIUM",
        title: "Large log file",
        explanation: `Log file is ${formatBytes(f.size)}.`,
        path: f.path,
        recommendation: "Remove logs from the project tree and ignore them.",
        confidence: "high",
      });
    }
  }
}

function fileExistsInTree(tree, relPosix) {
  return tree.files.some((f) => f.path === relPosix);
}

function resolveLocalRef(projectRoot, tree, ref) {
  if (!ref || typeof ref !== "string") return { ok: false, reason: "non-string" };
  if (ref.startsWith("http://") || ref.startsWith("https://") || ref.startsWith("git+") || ref.startsWith("npm:")) {
    return { ok: true, external: true };
  }
  let cleaned = ref.replace(/^file:/, "");
  if (cleaned.startsWith("./") || cleaned.startsWith("../") || cleaned.startsWith("/") || !cleaned.includes(":")) {
    const abs = path.resolve(projectRoot, cleaned);
    if (!isPathInside(projectRoot, abs)) return { ok: false, reason: "outside-project", path: "<outside-project>" };
    const rel = relativeDisplayPath(abs, projectRoot);
    // Check tree first; also lstat without following
    if (fileExistsInTree(tree, rel)) return { ok: true, path: rel };
    try {
      const st = fs.lstatSync(abs);
      if (st.isSymbolicLink()) return { ok: false, reason: "symlink", path: rel };
      if (st.isFile() || st.isDirectory()) return { ok: true, path: rel, outsideTree: true };
    } catch {
      return { ok: false, reason: "missing", path: rel };
    }
  }
  return { ok: true, external: true };
}

function auditNodePackage(projectRoot, tree, detection, findings, mode, budget) {
  if (!detection.technologies.includes("Node.js") && !fileExistsInTree(tree, "package.json")) return;
  const pkgPath = path.join(projectRoot, "package.json");
  let raw;
  try {
    raw = readFileSafe(pkgPath, projectRoot, budget);
  } catch (err) {
    findings.add({
      id: "PA-NODE-000",
      category: "Configuration",
      severity: "HIGH",
      title: "Unable to read package.json",
      explanation: sanitizeCliMessage(err.message, projectRoot),
      path: "package.json",
      recommendation: "Ensure package.json is a readable regular file.",
      confidence: "high",
    });
    return;
  }
  const parsed = tryParseJson(raw.buffer.toString("utf8"));
  if (!parsed.ok) {
    findings.add({
      id: "PA-NODE-001",
      category: "Configuration",
      severity: "CRITICAL",
      title: "Malformed package.json",
      explanation: truncateEvidence(parsed.error),
      path: "package.json",
      recommendation: "Fix JSON syntax before packaging or installing.",
      confidence: "high",
    });
    return;
  }
  const pkg = parsed.value;
  if (!pkg || typeof pkg !== "object" || Array.isArray(pkg)) {
    findings.add({
      id: "PA-NODE-001",
      category: "Configuration",
      severity: "CRITICAL",
      title: "package.json root must be an object",
      path: "package.json",
      recommendation: "Use a JSON object as the package manifest root.",
      confidence: "high",
    });
    return;
  }

  if (mode === "quick") {
    if (!pkg.name) {
      findings.add({
        id: "PA-NODE-002",
        category: "Configuration",
        severity: "MEDIUM",
        title: "Missing package name",
        path: "package.json",
        recommendation: "Set a valid npm package name when publishing; private apps may omit it.",
        confidence: "high",
      });
    }
    return;
  }

  if (pkg.version != null && !/^\d+\.\d+\.\d+([.-].+)?$/.test(String(pkg.version))) {
    findings.add({
      id: "PA-NODE-003",
      category: "Configuration",
      severity: "MEDIUM",
      title: "Unusual version format",
      explanation: `version=${truncateEvidence(pkg.version)}`,
      path: "package.json",
      recommendation: "Prefer semver X.Y.Z for published packages.",
      confidence: "medium",
    });
  }

  const checkEntry = (field, value, severity = "HIGH") => {
    if (value == null || value === "") return;
    if (typeof value !== "string") {
      findings.add({
        id: "PA-NODE-004",
        category: "Configuration",
        severity: "MEDIUM",
        title: `package.json ${field} should be a string`,
        path: "package.json",
        recommendation: `Correct the type of "${field}".`,
        confidence: "high",
      });
      return;
    }
    const res = resolveLocalRef(projectRoot, tree, value);
    if (!res.ok && !res.external) {
      findings.add({
        id: "PA-NODE-005",
        category: "Configuration",
        severity,
        title: `Declared ${field} entry does not exist`,
        explanation: `Referenced path ${res.path || value} is missing.`,
        path: "package.json",
        evidence: String(value),
        recommendation: `Correct the ${field} entry or restore the referenced file before distributing the package.`,
        confidence: "high",
      });
    }
  };

  checkEntry("main", pkg.main);
  checkEntry("module", pkg.module);
  checkEntry("types", pkg.types);
  checkEntry("typings", pkg.typings);

  if (pkg.bin) {
    const bins = typeof pkg.bin === "string" ? { [pkg.name || "cli"]: pkg.bin } : pkg.bin;
    if (bins && typeof bins === "object") {
      for (const [cmd, target] of Object.entries(bins)) {
        if (typeof target !== "string") continue;
        const res = resolveLocalRef(projectRoot, tree, target);
        if (!res.ok) {
          findings.add({
            id: "PA-NODE-006",
            category: "Configuration",
            severity: "CRITICAL",
            title: "CLI bin target missing",
            explanation: `Command "${stripControlChars(cmd)}" points to missing file.`,
            path: "package.json",
            evidence: String(target),
            recommendation: "Fix bin mapping or restore the executable entry file.",
            confidence: "high",
          });
        } else if (res.path) {
          try {
            const read = readFileSafe(path.join(projectRoot, res.path), projectRoot, budget, { maxBytes: 256 });
            const text = read.buffer.toString("utf8");
            if (!text.startsWith("#!")) {
              findings.add({
                id: "PA-NODE-007",
                category: "Configuration",
                severity: "MEDIUM",
                title: "CLI entry missing shebang",
                explanation: "Executable entry files usually start with #!/usr/bin/env node",
                path: res.path,
                recommendation: "Add a Node shebang to the bin entry file.",
                confidence: "high",
              });
            }
            if (process.platform !== "win32") {
              try {
                const st = fs.lstatSync(path.join(projectRoot, res.path));
                const mode = st.mode & 0o111;
                if (!mode) {
                  findings.add({
                    id: "PA-NODE-008",
                    category: "Configuration",
                    severity: "LOW",
                    title: "CLI entry not marked executable",
                    explanation: "No execute bits set on the bin target (Unix platforms).",
                    path: res.path,
                    recommendation: "chmod +x the bin entry for local execution; npm bin linking also applies mode on publish.",
                    confidence: "medium",
                  });
                }
              } catch {
                /* ignore */
              }
            }
          } catch {
            /* ignore */
          }
        }
      }
    }
  }

  // exports — local targets only; wildcards unverified
  if (pkg.exports != null) {
    const visitExports = (node, trail) => {
      if (typeof node === "string") {
        if (node.includes("*")) {
          findings.add({
            id: "PA-NODE-009",
            category: "Configuration",
            severity: "INFO",
            title: "Wildcard package exports unverified",
            explanation: `Export pattern ${truncateEvidence(node)} was not expanded.`,
            path: "package.json",
            recommendation: "Manually verify wildcard export targets.",
            confidence: "low",
          });
          return;
        }
        const res = resolveLocalRef(projectRoot, tree, node);
        if (!res.ok && !res.external) {
          findings.add({
            id: "PA-NODE-010",
            category: "Configuration",
            severity: "HIGH",
            title: "exports target missing",
            explanation: `Export ${trail} -> ${res.path || node}`,
            path: "package.json",
            evidence: String(node),
            recommendation: "Fix exports paths before publishing.",
            confidence: "high",
          });
        }
        return;
      }
      if (node && typeof node === "object") {
        for (const [k, v] of Object.entries(node)) visitExports(v, `${trail}.${k}`);
      }
    };
    visitExports(pkg.exports, "exports");
  }

  // files field referenced existence is soft
  if (Array.isArray(pkg.files)) {
    for (const entry of pkg.files) {
      if (typeof entry !== "string" || entry.includes("*")) continue;
      const res = resolveLocalRef(projectRoot, tree, entry);
      if (!res.ok && !res.external) {
        findings.add({
          id: "PA-NODE-011",
          category: "Configuration",
          severity: "MEDIUM",
          title: "package.json files entry missing",
          explanation: `Listed path ${res.path || entry} does not exist.`,
          path: "package.json",
          recommendation: "Update the files allowlist.",
          confidence: "high",
        });
      }
    }
  }

  // dependency hygiene
  const depFields = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
  const seen = new Map();
  for (const field of depFields) {
    const block = pkg[field];
    if (block == null) continue;
    if (typeof block !== "object" || Array.isArray(block)) {
      findings.add({
        id: "PA-DEP-001",
        category: "Dependency Declarations",
        severity: "HIGH",
        title: `Invalid ${field} type`,
        path: "package.json",
        recommendation: `${field} must be an object map of package→version.`,
        confidence: "high",
      });
      continue;
    }
    for (const [name, ver] of Object.entries(block)) {
      if (seen.has(name) && seen.get(name) !== field) {
        if ((seen.get(name) === "dependencies" && field === "devDependencies") || (seen.get(name) === "devDependencies" && field === "dependencies")) {
          findings.add({
            id: "PA-DEP-002",
            category: "Dependency Declarations",
            severity: "MEDIUM",
            title: "Package listed in both dependencies and devDependencies",
            explanation: stripControlChars(name),
            path: "package.json",
            recommendation: "Keep a single declaration category for each package.",
            confidence: "high",
          });
        }
      } else {
        seen.set(name, field);
      }
      if (typeof ver === "string") {
        if (ver === "*" || ver === "x" || ver === "latest") {
          findings.add({
            id: "PA-DEP-003",
            category: "Dependency Declarations",
            severity: "MEDIUM",
            title: "Wildcard or floating dependency version",
            explanation: `${stripControlChars(name)}@${stripControlChars(ver)}`,
            path: "package.json",
            recommendation: "Pin to a semver range appropriate for your release policy.",
            confidence: "high",
          });
        }
        if (ver.startsWith("file:") || ver.startsWith("./") || ver.startsWith("../")) {
          const res = resolveLocalRef(projectRoot, tree, ver);
          if (!res.ok) {
            findings.add({
              id: "PA-DEP-004",
              category: "Dependency Declarations",
              severity: "HIGH",
              title: "Missing local file dependency",
              explanation: `${stripControlChars(name)} -> ${res.path || ver}`,
              path: "package.json",
              recommendation: "Restore the local dependency path or update the declaration.",
              confidence: "high",
            });
          }
        }
      }
    }
  }

  // lockfiles
  const locks = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"].filter((p) => fileExistsInTree(tree, p) || fs.existsSync(path.join(projectRoot, p)));
  if (locks.length > 1) {
    findings.add({
      id: "PA-DEP-005",
      category: "Dependency Declarations",
      severity: "MEDIUM",
      title: "Multiple package-manager lockfiles",
      explanation: locks.join(", "),
      path: null,
      evidence: locks.join(" | "),
      recommendation: "Use a single package manager and remove unused lockfiles.",
      confidence: "high",
    });
  }
  if (pkg.packageManager && typeof pkg.packageManager === "string") {
    const pm = pkg.packageManager.split("@")[0];
    if (pm === "pnpm" && locks.includes("package-lock.json")) {
      findings.add({
        id: "PA-DEP-006",
        category: "Dependency Declarations",
        severity: "LOW",
        title: "packageManager vs lockfile mismatch signal",
        explanation: "packageManager indicates pnpm but package-lock.json is present.",
        recommendation: "Align lockfiles with the declared package manager.",
        confidence: "medium",
      });
    }
  }

  // tsconfig JSONC
  if (fileExistsInTree(tree, "tsconfig.json") || detection.technologies.includes("TypeScript")) {
    const tsp = path.join(projectRoot, "tsconfig.json");
    if (fs.existsSync(tsp)) {
      try {
        const read = readFileSafe(tsp, projectRoot, budget);
        const parsedTs = tryParseJsonc(read.buffer.toString("utf8"));
        if (!parsedTs.ok) {
          findings.add({
            id: "PA-TS-001",
            category: "Configuration",
            severity: "HIGH",
            title: "Invalid tsconfig.json",
            explanation: truncateEvidence(parsedTs.error),
            path: "tsconfig.json",
            recommendation: "Fix JSONC syntax in tsconfig.json.",
            confidence: "high",
          });
        } else {
          const cfg = parsedTs.value;
          if (cfg.extends && typeof cfg.extends === "string" && (cfg.extends.startsWith(".") || cfg.extends.startsWith("/"))) {
            const res = resolveLocalRef(projectRoot, tree, cfg.extends);
            if (!res.ok) {
              findings.add({
                id: "PA-TS-002",
                category: "Configuration",
                severity: "HIGH",
                title: "tsconfig extends target missing",
                path: "tsconfig.json",
                evidence: cfg.extends,
                recommendation: "Fix the extends path.",
                confidence: "high",
              });
            }
          }
          if (cfg.compilerOptions && cfg.compilerOptions.types && Array.isArray(cfg.compilerOptions.typeRoots)) {
            /* skip */
          }
        }
      } catch (err) {
        findings.add({
          id: "PA-TS-001",
          category: "Configuration",
          severity: "MEDIUM",
          title: "Unable to inspect tsconfig.json",
          explanation: sanitizeCliMessage(err.message, projectRoot),
          path: "tsconfig.json",
          recommendation: "Ensure tsconfig.json is readable.",
          confidence: "medium",
        });
      }
    }
  }

  if (!pkg.license && mode === "release") {
    findings.add({
      id: "PA-NODE-012",
      category: "Release Readiness",
      severity: "MEDIUM",
      title: "No license field in package.json",
      path: "package.json",
      recommendation: "Declare a license field for published packages.",
      confidence: "high",
    });
  }
  if (!pkg.engines && mode === "release" && detection.projectKind === "cli") {
    findings.add({
      id: "PA-NODE-013",
      category: "Release Readiness",
      severity: "LOW",
      title: "No engines field declared",
      path: "package.json",
      recommendation: "Declare supported Node.js engines for CLI packages.",
      confidence: "medium",
    });
  }
}

function parseWpHeaders(text) {
  const headers = {};
  const keys = [
    "Plugin Name",
    "Plugin URI",
    "Description",
    "Version",
    "Author",
    "Author URI",
    "Text Domain",
    "Domain Path",
    "Requires at least",
    "Requires PHP",
    "Network",
    "Theme Name",
    "Theme URI",
    "Template",
    "Tested up to",
    "Stable tag",
  ];
  for (const key of keys) {
    const re = new RegExp("^\\s*\\*?\\s*" + key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ":\\s*(.+)$", "im");
    const m = text.match(re);
    if (m) headers[key] = m[1].trim();
  }
  return headers;
}

function auditWordPress(projectRoot, tree, detection, findings, mode, budget) {
  if (detection.wpPlugin) {
    try {
      const read = readFileSafe(path.join(projectRoot, detection.wpPlugin.file), projectRoot, budget, { maxBytes: 64 * 1024 });
      const headers = parseWpHeaders(read.buffer.toString("utf8"));
      if (!headers["Plugin Name"]) {
        findings.add({
          id: "PA-WP-001",
          category: "Configuration",
          severity: "HIGH",
          title: "WordPress plugin header incomplete",
          path: detection.wpPlugin.file,
          recommendation: "Include a Plugin Name header.",
          confidence: "high",
        });
      }
      if (!headers.Version) {
        findings.add({
          id: "PA-WP-002",
          category: "Configuration",
          severity: "MEDIUM",
          title: "WordPress plugin missing Version header",
          path: detection.wpPlugin.file,
          recommendation: "Add a Version header.",
          confidence: "high",
        });
      }
      if (!headers["Text Domain"] && mode !== "quick") {
        findings.add({
          id: "PA-WP-003",
          category: "Configuration",
          severity: "LOW",
          title: "WordPress plugin missing Text Domain",
          path: detection.wpPlugin.file,
          recommendation: "Add Text Domain for translations.",
          confidence: "medium",
        });
      }
      // Static include refs
      if (mode !== "quick") {
        const text = read.buffer.toString("utf8");
        const includeRe = /(?:require|include)(?:_once)?\s*(?:\(\s*)?__DIR__\s*\.\s*['"]([^'"]+)['"]\s*\)?/g;
        let m;
        while ((m = includeRe.exec(text))) {
          const rel = path.posix.normalize(path.posix.join(path.posix.dirname(detection.wpPlugin.file), m[1].replace(/^\/+/, "")));
          const res = resolveLocalRef(projectRoot, tree, rel);
          if (!res.ok) {
            findings.add({
              id: "PA-WP-004",
              category: "Configuration",
              severity: "HIGH",
              title: "Plugin include target missing",
              path: detection.wpPlugin.file,
              evidence: rel,
              recommendation: "Restore the included file or fix the path.",
              confidence: "medium",
            });
          }
        }
      }
      if (fileExistsInTree(tree, "readme.txt")) {
        try {
          const rr = readFileSafe(path.join(projectRoot, "readme.txt"), projectRoot, budget, { maxBytes: 64 * 1024 });
          const rh = parseWpHeaders(rr.buffer.toString("utf8"));
          // Stable tag lives in readme readme headers style
          const stable = (rr.buffer.toString("utf8").match(/Stable tag:\s*(.+)/i) || [])[1];
          if (headers.Version && stable && headers.Version.trim() !== stable.trim()) {
            findings.add({
              id: "PA-WP-005",
              category: "Release Readiness",
              severity: "HIGH",
              title: "Plugin Version and readme Stable tag differ",
              explanation: `Version=${headers.Version}; Stable tag=${stable.trim()}`,
              path: "readme.txt",
              recommendation: "Keep plugin header Version and readme.txt Stable tag aligned.",
              confidence: "high",
            });
          }
        } catch {
          /* ignore */
        }
      } else if (mode === "release") {
        findings.add({
          id: "PA-WP-006",
          category: "Release Readiness",
          severity: "MEDIUM",
          title: "WordPress plugin missing readme.txt",
          recommendation: "Add readme.txt for WordPress.org-style distribution when applicable.",
          confidence: "medium",
        });
      }
    } catch (err) {
      findings.add({
        id: "PA-WP-000",
        category: "Configuration",
        severity: "MEDIUM",
        title: "Unable to inspect WordPress plugin main file",
        explanation: sanitizeCliMessage(err.message, projectRoot),
        path: detection.wpPlugin.file,
        recommendation: "Ensure the plugin main file is readable.",
        confidence: "medium",
      });
    }
  }

  if (detection.wpTheme) {
    try {
      const read = readFileSafe(path.join(projectRoot, "style.css"), projectRoot, budget, { maxBytes: 32 * 1024 });
      const headers = parseWpHeaders(read.buffer.toString("utf8"));
      if (!headers["Theme Name"]) {
        findings.add({
          id: "PA-WP-010",
          category: "Configuration",
          severity: "HIGH",
          title: "Theme style.css missing Theme Name",
          path: "style.css",
          recommendation: "Add Theme Name metadata.",
          confidence: "high",
        });
      }
      if (headers.Template) {
        // child theme — Template points to parent; cannot verify parent in this tree necessarily
        findings.add({
          id: "PA-WP-011",
          category: "Configuration",
          severity: "INFO",
          title: "Child theme Template declared",
          explanation: `Template=${truncateEvidence(headers.Template)}`,
          path: "style.css",
          recommendation: "Ensure the parent theme is available in the WordPress installation.",
          confidence: "high",
        });
      }
      if (detection.wpTheme.kind === "classic") {
        if (!fileExistsInTree(tree, "index.php") && !fileExistsInTree(tree, "templates/index.html")) {
          findings.add({
            id: "PA-WP-012",
            category: "Project Structure",
            severity: "HIGH",
            title: "Classic theme missing index.php",
            recommendation: "Provide index.php for classic themes.",
            confidence: "high",
          });
        }
        if (!fileExistsInTree(tree, "functions.php") && mode !== "quick") {
          findings.add({
            id: "PA-WP-013",
            category: "Project Structure",
            severity: "INFO",
            title: "No functions.php detected",
            recommendation: "Add functions.php if the classic theme needs PHP hooks.",
            confidence: "low",
          });
        }
      } else {
        if (!fileExistsInTree(tree, "templates/index.html") && mode !== "quick") {
          findings.add({
            id: "PA-WP-014",
            category: "Project Structure",
            severity: "HIGH",
            title: "Block theme missing templates/index.html",
            recommendation: "Provide templates/index.html for block themes.",
            confidence: "medium",
          });
        }
        if (fileExistsInTree(tree, "theme.json")) {
          try {
            const tj = readFileSafe(path.join(projectRoot, "theme.json"), projectRoot, budget);
            const parsed = tryParseJson(tj.buffer.toString("utf8"));
            if (!parsed.ok) {
              findings.add({
                id: "PA-WP-015",
                category: "Configuration",
                severity: "HIGH",
                title: "Invalid theme.json",
                explanation: truncateEvidence(parsed.error),
                path: "theme.json",
                recommendation: "Fix theme.json JSON syntax.",
                confidence: "high",
              });
            }
          } catch {
            /* ignore */
          }
        }
      }
      const shot = tree.files.some((f) => /^screenshot\.(png|jpe?g|webp)$/i.test(f.name));
      if (!shot && mode === "release") {
        findings.add({
          id: "PA-WP-016",
          category: "Release Readiness",
          severity: "INFO",
          title: "No theme screenshot file",
          recommendation: "Add screenshot.png for theme directories when distributing.",
          confidence: "medium",
        });
      }
    } catch (err) {
      findings.add({
        id: "PA-WP-010",
        category: "Configuration",
        severity: "MEDIUM",
        title: "Unable to inspect theme style.css",
        explanation: sanitizeCliMessage(err.message, projectRoot),
        path: "style.css",
        recommendation: "Ensure style.css is readable.",
        confidence: "medium",
      });
    }
  }
}

function auditPythonAndOthers(projectRoot, tree, detection, findings, mode, budget) {
  if (detection.technologies.includes("Python") || fileExistsInTree(tree, "pyproject.toml") || fileExistsInTree(tree, "requirements.txt")) {
    if (fileExistsInTree(tree, "requirements.txt")) {
      try {
        const read = readFileSafe(path.join(projectRoot, "requirements.txt"), projectRoot, budget, { maxBytes: 256 * 1024 });
        const lines = read.buffer.toString("utf8").split(/\r?\n/);
        for (const line of lines) {
          const t = line.trim();
          if (!t || t.startsWith("#")) continue;
          if (t.startsWith("-e ") || t.startsWith("./") || t.startsWith("../")) {
            const ref = t.replace(/^-e\s+/, "");
            const res = resolveLocalRef(projectRoot, tree, ref);
            if (!res.ok && !res.external) {
              findings.add({
                id: "PA-PY-001",
                category: "Dependency Declarations",
                severity: "HIGH",
                title: "requirements.txt local path missing",
                evidence: truncateEvidence(t),
                path: "requirements.txt",
                recommendation: "Fix or remove the local requirement path.",
                confidence: "medium",
              });
            }
          }
          if (/==\s*$/.test(t) || t.endsWith("@")) {
            findings.add({
              id: "PA-PY-002",
              category: "Dependency Declarations",
              severity: "MEDIUM",
              title: "Malformed requirements line",
              evidence: truncateEvidence(t),
              path: "requirements.txt",
              recommendation: "Fix the requirement declaration.",
              confidence: "medium",
            });
          }
        }
      } catch (err) {
        findings.add({
          id: "PA-PY-000",
          category: "Configuration",
          severity: "LOW",
          title: "Unable to read requirements.txt",
          explanation: sanitizeCliMessage(err.message, projectRoot),
          path: "requirements.txt",
          recommendation: "Ensure requirements.txt is readable.",
          confidence: "medium",
        });
      }
    }
    if (fileExistsInTree(tree, "pyproject.toml")) {
      try {
        const read = readFileSafe(path.join(projectRoot, "pyproject.toml"), projectRoot, budget, { maxBytes: 256 * 1024 });
        const text = read.buffer.toString("utf8");
        if (!/\[project\]|\[tool\./.test(text)) {
          findings.add({
            id: "PA-PY-003",
            category: "Configuration",
            severity: "INFO",
            title: "pyproject.toml lacks common tables",
            explanation: "No [project] or [tool.*] tables detected (TOML not fully parsed).",
            path: "pyproject.toml",
            recommendation: "Confirm packaging metadata is present. Full TOML validation is not implemented.",
            confidence: "low",
          });
        }
        if (/requires-python\s*=/.test(text) === false && mode === "release") {
          findings.add({
            id: "PA-PY-004",
            category: "Release Readiness",
            severity: "LOW",
            title: "No requires-python declaration observed",
            path: "pyproject.toml",
            recommendation: "Declare requires-python when publishing.",
            confidence: "low",
          });
        }
      } catch {
        /* ignore */
      }
    }
    // venv artifacts accidentally included
    for (const f of tree.files) {
      if (f.path.includes("site-packages/") || f.path.endsWith("pyvenv.cfg")) {
        findings.add({
          id: "PA-PY-005",
          category: "Repository Hygiene",
          severity: "MEDIUM",
          title: "Virtual environment artifact included",
          path: f.path,
          recommendation: "Exclude virtualenvs from source distributions.",
          confidence: "medium",
        });
        break;
      }
    }
    for (const f of tree.files) {
      if (f.ext === ".pyc" || f.path.includes("__pycache__/")) {
        findings.add({
          id: "PA-PY-006",
          category: "Repository Hygiene",
          severity: "LOW",
          title: "Python cache file present",
          path: f.path,
          recommendation: "Delete cache files and ignore __pycache__/",
          confidence: "high",
        });
      }
    }
    if (mode !== "quick") {
      const hasTests = tree.dirs.some((d) => d.path === "tests" || d.path === "test") || tree.files.some((f) => f.name.startsWith("test_") && f.ext === ".py");
      if (!hasTests) {
        findings.add({
          id: "PA-TEST-001",
          category: "Testing Infrastructure",
          severity: "INFO",
          title: "No Python tests detected",
          recommendation: "Add tests/ or pytest-style modules when appropriate.",
          confidence: "low",
        });
      }
    }
  }

  // Go / Rust light checks
  if (fileExistsInTree(tree, "go.mod")) {
    try {
      const read = readFileSafe(path.join(projectRoot, "go.mod"), projectRoot, budget, { maxBytes: 64 * 1024 });
      if (!/^\s*module\s+\S+/m.test(read.buffer.toString("utf8"))) {
        findings.add({
          id: "PA-GO-001",
          category: "Configuration",
          severity: "HIGH",
          title: "go.mod missing module line",
          path: "go.mod",
          recommendation: "Add a module declaration.",
          confidence: "high",
        });
      }
    } catch {
      /* ignore */
    }
  }
  if (fileExistsInTree(tree, "Cargo.toml")) {
    try {
      const read = readFileSafe(path.join(projectRoot, "Cargo.toml"), projectRoot, budget, { maxBytes: 64 * 1024 });
      const text = read.buffer.toString("utf8");
      if (!/\[package\]/.test(text)) {
        findings.add({
          id: "PA-RUST-001",
          category: "Configuration",
          severity: "MEDIUM",
          title: "Cargo.toml missing [package] table",
          path: "Cargo.toml",
          recommendation: "Add package metadata. Full TOML validation is not implemented.",
          confidence: "medium",
        });
      }
    } catch {
      /* ignore */
    }
  }
}

function findDocFile(tree, names) {
  const lower = names.map((n) => n.toLowerCase());
  for (const f of tree.files) {
    if (lower.includes(f.name.toLowerCase())) return f.path;
    if (f.path.toLowerCase().startsWith("docs/") && lower.includes(f.name.toLowerCase())) return f.path;
  }
  return null;
}

function auditDocumentation(projectRoot, tree, detection, findings, mode, budget) {
  const readme = findDocFile(tree, ["README.md", "README.txt", "README", "Readme.md"]);
  const license = findDocFile(tree, ["LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "LICENCE.txt", "COPYING"]);
  const changelog = findDocFile(tree, ["CHANGELOG.md", "CHANGELOG", "CHANGES.md", "HISTORY.md"]);
  const contributing = findDocFile(tree, ["CONTRIBUTING.md", "CONTRIBUTING"]);
  const security = findDocFile(tree, ["SECURITY.md", "SECURITY"]);
  const coc = findDocFile(tree, ["CODE_OF_CONDUCT.md"]);

  if (!readme) {
    findings.add({
      id: "PA-DOC-001",
      category: "Documentation",
      severity: mode === "release" ? "HIGH" : "MEDIUM",
      title: "Missing README",
      explanation: "Most shareable projects benefit from a README.",
      recommendation: "Add README.md with installation and usage notes.",
      confidence: "high",
    });
  } else {
    try {
      const read = readFileSafe(path.join(projectRoot, readme), projectRoot, budget, { maxBytes: 256 * 1024 });
      const text = read.buffer.toString("utf8");
      if (!text.trim()) {
        findings.add({
          id: "PA-DOC-002",
          category: "Documentation",
          severity: "HIGH",
          title: "README is empty",
          path: readme,
          recommendation: "Write installation and usage documentation.",
          confidence: "high",
        });
      } else {
        if (/TODO|TBD|YOUR_.+|<\s*name\s*>|lorem ipsum/i.test(text)) {
          findings.add({
            id: "PA-DOC-003",
            category: "Documentation",
            severity: "MEDIUM",
            title: "README contains template placeholders",
            path: readme,
            recommendation: "Replace placeholder text before release.",
            confidence: "medium",
          });
        }
        if (mode !== "quick") {
          const hasInstall = /install|getting started|npm i|pip install|composer require/i.test(text);
          const hasUsage = /usage|example|quick start|cli/i.test(text);
          if (!hasInstall) {
            findings.add({
              id: "PA-DOC-004",
              category: "Documentation",
              severity: "LOW",
              title: "README may lack installation instructions",
              path: readme,
              recommendation: "Document how to install or run the project.",
              confidence: "low",
            });
          }
          if (!hasUsage) {
            findings.add({
              id: "PA-DOC-005",
              category: "Documentation",
              severity: "LOW",
              title: "README may lack usage instructions",
              path: readme,
              recommendation: "Add usage examples.",
              confidence: "low",
            });
          }
          // Local markdown links
          const linkRe = /\[[^\]]*\]\(([^)]+)\)/g;
          let m;
          while ((m = linkRe.exec(text))) {
            const href = m[1].trim();
            if (!href || href.startsWith("http://") || href.startsWith("https://") || href.startsWith("mailto:") || href.startsWith("#")) continue;
            const cleaned = href.split("#")[0].split("?")[0];
            if (!cleaned) continue;
            const res = resolveLocalRef(projectRoot, tree, cleaned);
            if (!res.ok && !res.external) {
              findings.add({
                id: "PA-DOC-006",
                category: "Documentation",
                severity: "LOW",
                title: "README local link target missing",
                path: readme,
                evidence: truncateEvidence(cleaned),
                recommendation: "Fix or remove the broken local documentation link.",
                confidence: "medium",
              });
            }
          }
        }
      }
    } catch (err) {
      findings.add({
        id: "PA-DOC-000",
        category: "Documentation",
        severity: "LOW",
        title: "Unable to read README",
        explanation: sanitizeCliMessage(err.message, projectRoot),
        path: readme,
        recommendation: "Ensure README is readable.",
        confidence: "medium",
      });
    }
  }

  const needsLicense = mode === "release" || detection.projectKind === "library" || detection.projectKind === "cli" || detection.projectKind === "wordpress-plugin";
  if (!license && needsLicense) {
    findings.add({
      id: "PA-DOC-007",
      category: "Documentation",
      severity: mode === "release" ? "HIGH" : "LOW",
      title: "Missing LICENSE file",
      explanation: "Optional for private apps; recommended for distributed projects. License compatibility analysis is out of scope (see mC0de License Inspector).",
      recommendation: "Add a LICENSE file appropriate for your distribution intent.",
      confidence: "high",
    });
  }
  if (!changelog && mode === "release") {
    findings.add({
      id: "PA-DOC-008",
      category: "Documentation",
      severity: "LOW",
      title: "Missing changelog",
      recommendation: "Add CHANGELOG.md for release communication when useful.",
      confidence: "medium",
    });
  }
  if (contributing && mode === "quick") {
    /* presence is enough */
  }
  // Personal website should not be nagged for CoC
  if (!contributing && mode === "release" && detection.projectKind !== "website" && detection.projectKind !== "generic") {
    findings.add({
      id: "PA-DOC-009",
      category: "Documentation",
      severity: "INFO",
      title: "No CONTRIBUTING guide",
      recommendation: "Optional for small projects; add if accepting contributors.",
      confidence: "low",
    });
  }
  if (!security && mode === "release" && (detection.projectKind === "library" || detection.projectKind === "cli")) {
    findings.add({
      id: "PA-DOC-010",
      category: "Documentation",
      severity: "INFO",
      title: "No SECURITY policy file",
      recommendation: "Optional: add SECURITY.md for public packages.",
      confidence: "low",
    });
  }
  void coc;
}

function parseEnvKeys(text) {
  const keys = [];
  const dups = new Set();
  const seen = new Set();
  for (const line of String(text).split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const m = t.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (!m) {
      if (t.includes("=")) keys.push({ bad: true, line: truncateEvidence(t, 40) });
      continue;
    }
    const key = m[1];
    if (seen.has(key)) dups.add(key);
    seen.add(key);
    keys.push({ key });
  }
  return { keys: [...seen], dups: [...dups], malformed: keys.filter((k) => k.bad).length };
}

function auditEnvironment(projectRoot, tree, findings, mode, budget) {
  const envFiles = tree.files.filter((f) => /^\.env(\.|$)/i.test(f.name) || f.name === ".env");
  const examples = envFiles.filter((f) => isExampleEnvName(f.name));
  const secrets = envFiles.filter((f) => !isExampleEnvName(f.name));

  if (secrets.length && !examples.length && mode !== "quick") {
    findings.add({
      id: "PA-ENV-001",
      category: "Environment Configuration",
      severity: "MEDIUM",
      title: "Environment file without example/template",
      explanation: `Found ${secrets.length} env file(s) and no .env.example/.sample/.template.`,
      recommendation: "Add an example env file with keys only (no secret values).",
      confidence: "medium",
    });
  }

  // Check ignore coverage for secret env files via ignore rules already applied —
  // if a secret env is present in tree.files, it was NOT excluded.
  for (const f of secrets) {
    findings.add({
      id: "PA-ENV-002",
      category: "Environment Configuration",
      severity: "HIGH",
      title: "Environment file is included in scan (likely not ignored)",
      explanation: "A non-example environment file was not excluded by default or ignore rules. Values are never exported.",
      path: f.path,
      recommendation: "Ensure .env files are ignored by VCS and distribution ignore rules. Do not commit secrets.",
      confidence: "medium",
    });
  }

  // Compare keys between example and .env without printing values
  if (examples.length && secrets.length && mode !== "quick") {
    try {
      const ex = readFileSafe(path.join(projectRoot, examples[0].path), projectRoot, budget, { maxBytes: 64 * 1024 });
      const sec = readFileSafe(path.join(projectRoot, secrets[0].path), projectRoot, budget, { maxBytes: 64 * 1024 });
      const a = parseEnvKeys(ex.buffer.toString("utf8"));
      const b = parseEnvKeys(sec.buffer.toString("utf8"));
      // Never put key names that look like secrets into evidence excessively — aggregate counts preferred
      const missing = a.keys.filter((k) => !b.keys.includes(k));
      const extra = b.keys.filter((k) => !a.keys.includes(k));
      if (a.dups.length || b.dups.length) {
        findings.add({
          id: "PA-ENV-003",
          category: "Environment Configuration",
          severity: "MEDIUM",
          title: "Duplicate variable declarations in env files",
          explanation: `Duplicate key count example=${a.dups.length} env=${b.dups.length}`,
          recommendation: "Remove duplicate declarations.",
          confidence: "high",
        });
      }
      if (a.malformed || b.malformed) {
        findings.add({
          id: "PA-ENV-004",
          category: "Environment Configuration",
          severity: "LOW",
          title: "Malformed env declaration structure",
          explanation: `Malformed line count example=${a.malformed} env=${b.malformed}`,
          recommendation: "Use KEY=VALUE lines without stray syntax.",
          confidence: "medium",
        });
      }
      if (missing.length || extra.length) {
        findings.add({
          id: "PA-ENV-005",
          category: "Environment Configuration",
          severity: "LOW",
          title: "Env example and env file key counts differ",
          explanation: `exampleKeys=${a.keys.length} envKeys=${b.keys.length} missingFromEnv=${missing.length} extraInEnv=${extra.length}`,
          recommendation: "Align keys between example and local env templates (values never reported).",
          confidence: "medium",
        });
      }
    } catch {
      /* ignore */
    }
  }

  // Never read private keys
  for (const f of tree.files) {
    if (isSensitiveBasename(f.name) && !f.name.startsWith(".env")) {
      findings.add({
        id: "PA-ENV-006",
        category: "Environment Configuration",
        severity: "INFO",
        title: "Credential-like filename detected (content not read)",
        path: f.path,
        recommendation: "Ensure private keys and credential files are never committed or packaged.",
        confidence: "medium",
      });
    }
  }
}

function auditTestsAndBuild(projectRoot, tree, detection, findings, mode, budget) {
  if (mode === "quick") return;
  const pkg = detection.packageJson;
  let hasTestEvidence = tree.dirs.some((d) => ["test", "tests", "__tests__", "spec"].includes(d.path.split("/")[0]));
  hasTestEvidence = hasTestEvidence || tree.files.some((f) => /\.(test|spec)\./.test(f.name) || /^test_.*\.py$/.test(f.name) || f.name.endsWith("_test.go") || f.name.endsWith(".test.js"));
  if (pkg && pkg.scripts && (pkg.scripts.test || pkg.scripts["test:unit"])) hasTestEvidence = true;
  const frameworks = [];
  if (pkg) {
    const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    for (const name of ["jest", "vitest", "mocha", "playwright", "@playwright/test", "cypress"]) {
      if (deps[name]) frameworks.push(name);
    }
  }
  if (fileExistsInTree(tree, "phpunit.xml") || fileExistsInTree(tree, "phpunit.xml.dist")) frameworks.push("phpunit");
  if (fileExistsInTree(tree, "pytest.ini") || fileExistsInTree(tree, "conftest.py")) frameworks.push("pytest");

  if (!hasTestEvidence && frameworks.length === 0) {
    findings.add({
      id: "PA-TEST-002",
      category: "Testing Infrastructure",
      severity: "INFO",
      title: "No test infrastructure detected",
      explanation: "No conventional test dirs, filenames, or frameworks found. Presence is not proof tests pass.",
      recommendation: "Add tests when the project is shared or released.",
      confidence: "low",
    });
  } else {
    findings.add({
      id: "PA-TEST-003",
      category: "Testing Infrastructure",
      severity: "INFO",
      title: "Test infrastructure evidence found",
      explanation: `frameworks=${frameworks.join(",") || "conventional files/dirs"}; execution not performed`,
      recommendation: "Run the project's test suite separately; this tool does not execute tests.",
      confidence: "medium",
    });
  }

  const buildSignals = [];
  if (pkg && pkg.scripts) {
    for (const s of ["build", "compile", "dist"]) if (pkg.scripts[s]) buildSignals.push(`script:${s}`);
  }
  if (tree.files.some((f) => /webpack\.config|rollup\.config|vite\.config|esbuild/.test(f.name))) buildSignals.push("bundler-config");
  if (fileExistsInTree(tree, "Dockerfile")) buildSignals.push("dockerfile");
  if (tree.files.some((f) => f.path.startsWith(".github/workflows/") || f.path.startsWith(".gitlab-ci") || f.name === "Jenkinsfile" || f.path.startsWith(".circleci/"))) {
    buildSignals.push("ci-config");
  }
  if (!buildSignals.length && mode === "release" && detection.projectKind !== "website") {
    findings.add({
      id: "PA-BUILD-001",
      category: "Build Configuration",
      severity: "INFO",
      title: "No build/CI configuration detected",
      recommendation: "Add build or CI config if the project requires compilation or automated checks.",
      confidence: "low",
    });
  } else if (buildSignals.length) {
    findings.add({
      id: "PA-BUILD-002",
      category: "Build Configuration",
      severity: "INFO",
      title: "Build or CI configuration evidence found",
      explanation: buildSignals.join(", ") + "; builds are not executed by this tool",
      recommendation: "Verify builds in your own CI; existence of scripts is not proof of success.",
      confidence: "medium",
    });
  }
  void budget;
}

function auditReleaseReadiness(projectRoot, tree, detection, findings, mode, budget) {
  if (mode !== "release") return;
  const blockers = [];
  const note = (f) => blockers.push(f);

  if (detection.projectKind === "cli" || detection.projectKind === "library" || detection.technologies.includes("Node.js")) {
    const pkg = detection.packageJson;
    if (!pkg) {
      findings.add({
        id: "PA-REL-001",
        category: "Release Readiness",
        severity: "CRITICAL",
        title: "Release audit expected package.json",
        recommendation: "Add package.json for npm-distributed projects, or use a different project kind checklist.",
        confidence: "medium",
      });
    } else {
      if (!pkg.version) {
        findings.add({
          id: "PA-REL-002",
          category: "Release Readiness",
          severity: "CRITICAL",
          title: "Missing package version",
          path: "package.json",
          recommendation: "Set version before release.",
          confidence: "high",
        });
      }
      if (!pkg.description) {
        findings.add({
          id: "PA-REL-003",
          category: "Release Readiness",
          severity: "LOW",
          title: "Missing package description",
          path: "package.json",
          recommendation: "Add a concise description for the registry listing.",
          confidence: "high",
        });
      }
      if (pkg.private === true) {
        findings.add({
          id: "PA-REL-004",
          category: "Release Readiness",
          severity: "HIGH",
          title: "package.json private=true",
          explanation: "Private packages are blocked from npm publish.",
          path: "package.json",
          recommendation: "Clear private if intentionally publishing publicly; keep it for private apps.",
          confidence: "high",
        });
      }
      // Estimate npm pack contents without running npm pack / lifecycle scripts
      if (Array.isArray(pkg.files)) {
        findings.add({
          id: "PA-REL-005",
          category: "Release Readiness",
          severity: "INFO",
          title: "npm files allowlist present (pack estimate only)",
          explanation: `files entries=${pkg.files.length}. Exact npm pack contents are estimated only; lifecycle scripts are never executed.`,
          path: "package.json",
          recommendation: "Review the files allowlist manually before publish.",
          confidence: "medium",
        });
      } else if (!fileExistsInTree(tree, ".npmignore")) {
        findings.add({
          id: "PA-REL-006",
          category: "Release Readiness",
          severity: "MEDIUM",
          title: "No files allowlist or .npmignore",
          explanation: "Without files/.npmignore, npm may include unexpected paths. Pack is not executed here.",
          recommendation: "Add a files allowlist or .npmignore before publishing.",
          confidence: "medium",
        });
      }
    }
  }

  if (detection.projectKind === "website") {
    const index = ["index.html", "index.htm", "public/index.html", "src/index.html"].find((p) => fileExistsInTree(tree, p) || tree.files.some((f) => f.path === p));
    if (!index) {
      findings.add({
        id: "PA-REL-010",
        category: "Release Readiness",
        severity: "HIGH",
        title: "Static site missing index.html",
        recommendation: "Provide an entry HTML page.",
        confidence: "medium",
      });
    }
  }

  // Accidental artifacts already flagged; elevate count for release summary via findings list
  void note;
  void blockers;
  void budget;
}

function auditGitignorePresence(tree, findings, mode) {
  const hasGi = tree.files.some((f) => f.name === ".gitignore") || tree.ignoreSources && false;
  const has = tree.files.some((f) => f.path === ".gitignore") || tree.ignoreSources?.includes(".gitignore");
  // ignoreSources collected even if .gitignore itself might be hidden-included
  const present = has || (tree.ignoreSources || []).some((s) => s === ".gitignore" || s.endsWith("/.gitignore"));
  if (!present) {
    findings.add({
      id: "PA-HYGIENE-004",
      category: "Repository Hygiene",
      severity: mode === "release" ? "MEDIUM" : "LOW",
      title: "No .gitignore found",
      explanation: "This tool does not run git and cannot determine tracked status.",
      recommendation: "Add a .gitignore appropriate for the stack.",
      confidence: "high",
    });
  }
}

const CATEGORIES = [
  "Project Structure",
  "Configuration",
  "Documentation",
  "Repository Hygiene",
  "Dependency Declarations",
  "Environment Configuration",
  "Testing Infrastructure",
  "Build Configuration",
  "File Health",
  "Release Readiness",
];

function createCheckTracker() {
  const state = {};
  const ensure = (category) => {
    if (!state[category]) {
      state[category] = {
        category,
        examined: false,
        passed: [],
        failed: [],
        skipped: [],
        inapplicable: [],
        unverified: [],
      };
    }
    return state[category];
  };
  return {
    examine(category) {
      ensure(category).examined = true;
    },
    pass(category, checkId) {
      const s = ensure(category);
      s.examined = true;
      s.passed.push(checkId);
    },
    fail(category, checkId) {
      const s = ensure(category);
      s.examined = true;
      s.failed.push(checkId);
    },
    skip(category, checkId) {
      const s = ensure(category);
      s.examined = true;
      s.skipped.push(checkId);
    },
    inapplicable(category, checkId) {
      const s = ensure(category);
      s.examined = true;
      s.inapplicable.push(checkId);
    },
    unverified(category, checkId) {
      const s = ensure(category);
      s.examined = true;
      s.unverified.push(checkId);
    },
    /** Record a finding outcome. INFO is observational — not a passed check. */
    noteFinding(finding) {
      const s = ensure(finding.category);
      s.examined = true;
      if (finding.severity === "INFO") {
        // Do not count informational findings as passed checks
        return;
      }
      s.failed.push(finding.id);
    },
    snapshot() {
      return state;
    },
  };
}

function buildCategoryResults(findings, mode, tracker) {
  const byCat = {};
  for (const c of CATEGORIES) {
    byCat[c] = {
      category: c,
      findings: [],
      severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      status: "Not Examined",
      applicableChecks: 0,
      passedChecks: 0,
      failedChecks: 0,
      skippedChecks: 0,
      inapplicableChecks: 0,
      unverifiedChecks: 0,
      examined: false,
    };
  }
  for (const f of findings) {
    const cat = byCat[f.category] || (byCat[f.category] = {
      category: f.category,
      findings: [],
      severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      status: "Not Examined",
      applicableChecks: 0,
      passedChecks: 0,
      failedChecks: 0,
      skippedChecks: 0,
      inapplicableChecks: 0,
      unverifiedChecks: 0,
      examined: false,
    });
    cat.findings.push(f);
    if (cat.severity[f.severity] != null) cat.severity[f.severity] += 1;
  }
  const snap = tracker ? tracker.snapshot() : {};
  for (const c of Object.keys(byCat)) {
    const cat = byCat[c];
    const t = snap[c];
    if (t && t.examined) {
      cat.examined = true;
      cat.passedChecks = t.passed.length;
      cat.failedChecks = t.failed.length;
      cat.skippedChecks = t.skipped.length;
      cat.inapplicableChecks = t.inapplicable.length;
      cat.unverifiedChecks = t.unverified.length;
      // Only counts for checks the tracker actually recorded — never invent passes
      cat.applicableChecks = t.passed.length + t.failed.length + t.skipped.length + t.unverified.length;
    } else if (cat.findings.length) {
      // Findings imply the category was examined even if tracker missed a mark
      cat.examined = true;
      cat.failedChecks = cat.findings.filter((f) => f.severity !== "INFO").length;
      cat.passedChecks = 0; // INFO findings are not successful checks
      cat.applicableChecks = cat.failedChecks;
    } else {
      cat.examined = false;
      cat.status = "Not Examined";
      cat.applicableChecks = 0;
      cat.passedChecks = 0;
      cat.failedChecks = 0;
      cat.skippedChecks = 0;
      cat.inapplicableChecks = 0;
      cat.unverifiedChecks = 0;
      continue;
    }
    // Exact category status order (v1.0.4). "Healthy" requires passedChecks > 0.
    if (!cat.examined) {
      cat.status = "Not Examined";
    } else if (cat.unverifiedChecks > 0 && cat.passedChecks === 0 && cat.failedChecks === 0) {
      cat.status = "Unverified";
    } else if (cat.failedChecks > 0) {
      cat.status = "Improvements Recommended";
    } else if (cat.passedChecks > 0 && cat.failedChecks === 0) {
      cat.status = "Healthy";
    } else if (cat.applicableChecks === 0) {
      cat.status = "Examined — No Issues Detected";
    } else {
      // Examined with only skipped (etc.) and no passes/fails — not Healthy
      cat.status = "Unverified";
    }
  }
  return CATEGORIES.map((c) => byCat[c]);
}


function overallStatus(categories, incomplete, mode) {
  if (incomplete) return "Incomplete Audit";
  let worst = 0;
  for (const c of categories) {
    if (c.severity.CRITICAL) worst = Math.max(worst, 5);
    else if (c.severity.HIGH) worst = Math.max(worst, 4);
    else if (c.severity.MEDIUM) worst = Math.max(worst, 3);
    else if (c.severity.LOW) worst = Math.max(worst, 2);
  }
  if (mode === "release" && worst >= 5) return "Release Blockers Detected";
  if (worst >= 4) return "Significant Issues Detected";
  if (worst >= 2) return "Improvements Recommended";
  if (mode === "release" && worst >= 3) return "Release Blockers Detected";
  return "Healthy";
}

function buildRecommendations(findings) {
  const beforeRelease = [];
  const soon = [];
  const optional = [];
  for (const f of findings) {
    const item = {
      id: f.id,
      title: f.title,
      path: f.path,
      severity: f.severity,
      action: f.recommendation,
    };
    if (f.severity === "CRITICAL" || f.severity === "HIGH" || f.category === "Release Readiness") beforeRelease.push(item);
    else if (f.severity === "MEDIUM") soon.push(item);
    else optional.push(item);
  }
  return { beforeRelease, soon, optional };
}

function sanitizeReport(report) {
  const out = JSON.parse(JSON.stringify(report));
  const root = report.project && report.project.rootAbsolute ? report.project.rootAbsolute : null;
  const scrub = (s) => redactAbsolutePaths(s, root);
  if (out.project) {
    delete out.project.rootAbsolute;
    if (out.project.displayName) out.project.displayName = scrub(out.project.displayName);
  }
  if (out.incompleteReason) out.incompleteReason = scrub(out.incompleteReason);
  if (Array.isArray(out.incompleteReasons)) out.incompleteReasons = out.incompleteReasons.map(scrub);
  if (Array.isArray(out.findings)) {
    for (const f of out.findings) {
      if (f.explanation) f.explanation = scrub(f.explanation);
      if (f.evidence) f.evidence = scrub(f.evidence);
      if (f.recommendation) f.recommendation = scrub(f.recommendation);
    }
  }
  if (out.error) out.error = scrub(out.error);
  return out;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeJsonForScript(obj) {
  // Prevent </script> and <!-- breakthroughs in HTML-embedded JSON
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function csvProtect(value) {
  let s = String(value ?? "");
  if (/^[=+\-@]/.test(s)) s = "'" + s;
  if (/[",\r\n]/.test(s)) s = `"${s.replace(/"/g, '""')}"`;
  return s;
}

function formatTxtReport(report) {
  const lines = [];
  lines.push(`${PRODUCT} v${report.version}`);
  lines.push(`Schema: ${report.schema}`);
  lines.push(`Mode: ${report.mode}`);
  lines.push(`Generated: ${report.generatedAt}`);
  lines.push(`Duration: ${report.durationMs} ms`);
  lines.push(`Status: ${report.status}${report.completed ? "" : " (INCOMPLETE)"}`);
  if (!report.completed) lines.push(`Incomplete reasons: ${(report.incompleteReasons || []).join(", ")}`);
  lines.push(`Project: ${report.project.displayName} (${report.project.kind})`);
  lines.push(`Technologies: ${(report.technologies || []).join(", ")}`);
  lines.push("");
  lines.push("Statistics");
  const st = report.statistics || {};
  lines.push(`  Files inspected : ${st.filesInspected}`);
  lines.push(`  Dirs inspected  : ${st.directoriesInspected}`);
  lines.push(`  Excluded        : ${st.filesExcluded}`);
  lines.push(`  Skipped         : ${st.filesSkipped}`);
  lines.push(`  Included size   : ${formatBytes(st.totalIncludedBytes || 0)}`);
  lines.push(`  Approx lines    : ${st.approximatePhysicalLines} (${st.lineCountNote || "physical"})`);
  lines.push("");
  lines.push("Severity summary");
  const sev = report.severitySummary || {};
  for (const k of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) lines.push(`  ${k}: ${sev[k] || 0}`);
  lines.push("");
  lines.push("Categories");
  for (const c of report.categories || []) {
    lines.push(`  [${c.status}] ${c.category} — C${c.severity.CRITICAL}/H${c.severity.HIGH}/M${c.severity.MEDIUM}/L${c.severity.LOW}/I${c.severity.INFO}`);
  }
  lines.push("");
  lines.push("Findings");
  if (!(report.findings || []).length) lines.push("  None.");
  for (const f of report.findings || []) {
    lines.push(`  [${f.severity}] ${f.id} ${f.title}`);
    if (f.path) lines.push(`    Path: ${f.path}`);
    lines.push(`    ${f.explanation}`);
    if (f.recommendation) lines.push(`    Rec: ${f.recommendation}`);
  }
  lines.push("");
  lines.push("Recommendations");
  const rec = report.recommendations || {};
  lines.push("  Before release:");
  for (const r of rec.beforeRelease || []) lines.push(`    - ${r.id}: ${r.action}${r.path ? " (" + r.path + ")" : ""}`);
  if (!(rec.beforeRelease || []).length) lines.push("    (none)");
  lines.push("  Address soon:");
  for (const r of rec.soon || []) lines.push(`    - ${r.id}: ${r.action}${r.path ? " (" + r.path + ")" : ""}`);
  if (!(rec.soon || []).length) lines.push("    (none)");
  lines.push("  Optional:");
  for (const r of (rec.optional || []).slice(0, 30)) lines.push(`    - ${r.id}: ${r.action}${r.path ? " (" + r.path + ")" : ""}`);
  lines.push("");
  lines.push("Limitations");
  for (const L of report.limitations || []) lines.push(`  - ${L}`);
  lines.push("");
  lines.push(`Generated locally by ${PRODUCT} — ${HOMEPAGE}`);
  return lines.join("\n") + "\n";
}

function formatCsvReport(report) {
  const rows = [["rule", "severity", "category", "title", "path", "line", "confidence", "explanation", "recommendation", "evidence"]];
  for (const f of report.findings || []) {
    rows.push([f.id, f.severity, f.category, f.title, f.path || "", f.line == null ? "" : String(f.line), f.confidence || "", f.explanation || "", f.recommendation || "", f.evidence || ""]);
  }
  return rows.map((r) => r.map(csvProtect).join(",")).join("\n") + "\n";
}

function formatHtmlReport(report) {
  const safe = sanitizeReport(report);
  const sev = safe.severitySummary || {};
  const techBadges = (safe.technologies || []).map((t) => `<span class="badge">${escapeHtml(t)}</span>`).join(" ");
  const catCards = (safe.categories || [])
    .map((c) => {
      return `<article class="card" data-status="${escapeHtml(c.status)}"><h3>${escapeHtml(c.category)}</h3><p class="muted">${escapeHtml(c.status)}</p><p>C${c.severity.CRITICAL} H${c.severity.HIGH} M${c.severity.MEDIUM} L${c.severity.LOW} I${c.severity.INFO}</p></article>`;
    })
    .join("\n");
  const findingRows = (safe.findings || [])
    .map((f, idx) => {
      return `<tr data-sev="${escapeHtml(f.severity)}" data-cat="${escapeHtml(f.category)}" data-idx="${idx}">
      <td><span class="sev ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
      <td>${escapeHtml(f.id)}</td>
      <td>${escapeHtml(f.category)}</td>
      <td>${escapeHtml(f.title)}</td>
      <td class="mono">${escapeHtml(f.path || "")}</td>
      <td><button type="button" data-open="${idx}" aria-expanded="false">Details</button>
        <div class="details" id="det-${idx}" hidden>
          <p>${escapeHtml(f.explanation || "")}</p>
          <p><strong>Recommendation:</strong> ${escapeHtml(f.recommendation || "")}</p>
          ${f.evidence ? `<p class="mono muted">${escapeHtml(f.evidence)}</p>` : ""}
        </div>
      </td>
    </tr>`;
    })
    .join("\n");
  const largest = ((safe.statistics && safe.statistics.largestFiles) || [])
    .map((f) => `<li><span class="mono">${escapeHtml(f.path)}</span> — ${escapeHtml(formatBytes(f.size))}</li>`)
    .join("");
  const exts = ((safe.statistics && safe.statistics.extensions) || [])
    .slice(0, 20)
    .map((e) => `<li>${escapeHtml(e.ext)}: ${e.count}</li>`)
    .join("");
  const rec = safe.recommendations || {};
  const recHtml = (title, items) =>
    `<h3>${escapeHtml(title)}</h3><ul>${(items || []).map((r) => `<li><strong>${escapeHtml(r.id)}</strong> — ${escapeHtml(r.action)}${r.path ? ` <span class="mono">(${escapeHtml(r.path)})</span>` : ""}</li>`).join("") || "<li>(none)</li>"}</ul>`;

  const incompleteBanner = safe.completed
    ? ""
    : `<div class="banner warn" role="status"><strong>Incomplete audit.</strong> ${(safe.incompleteReasons || []).map(escapeHtml).join(", ")}. Results must not be treated as a clean bill of health.</div>`;

  const dataJson = escapeJsonForScript({
    findings: safe.findings || [],
    status: safe.status,
    completed: safe.completed,
  });

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="mc0de-report-schema" content="${escapeHtml(JSON_SCHEMA)}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(PRODUCT)} — ${escapeHtml(safe.project.displayName)}</title>
<style>
:root { --bg:#f4f7fb; --fg:#0b1b2b; --card:#fff; --muted:#5b6b7c; --line:#d7e0ea; --green:#0b8f55; --red:#b42318; --yellow:#a15c00; --cyan:#0b6e99; --navy:#071a35; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#071a35; --fg:#e8eef7; --card:#0c2340; --muted:#9bb0c7; --line:#1c3557; --green:#20e778; --red:#ff7b72; --yellow:#ffd166; --cyan:#00c2ff; }
}
* { box-sizing:border-box; }
body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; background:var(--bg); color:var(--fg); line-height:1.45; }
header { background:linear-gradient(120deg,#071a35,#0c2d55); color:#e8eef7; padding:1.25rem 1rem 1.5rem; }
header a { color:#20e778; }
h1 { margin:0.2rem 0; font-size:1.4rem; }
.wrap { max-width:1100px; margin:0 auto; padding:1rem; }
.meta { color:#b9c9db; font-size:0.92rem; }
.banner { padding:0.75rem 1rem; border-radius:8px; margin:1rem 0; background:#fff3cd; color:#5c4813; }
.banner.warn { background:#ffe2e0; color:#7a1c16; }
@media (prefers-color-scheme: dark) { .banner{background:#3a2f10;color:#ffe6a7;} .banner.warn{background:#3a1515;color:#ffc9c5;} }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:0.75rem; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:0.85rem; }
.badge { display:inline-block; padding:0.15rem 0.5rem; border-radius:999px; background:rgba(0,194,255,0.15); color:var(--cyan); margin:0.1rem; font-size:0.85rem; }
.sev { font-weight:700; font-size:0.8rem; }
.sev.CRITICAL,.sev.HIGH { color:var(--red); }
.sev.MEDIUM { color:var(--yellow); }
.sev.LOW,.sev.INFO { color:var(--cyan); }
.muted { color:var(--muted); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:0.86rem; word-break:break-all; }
table { width:100%; border-collapse:collapse; background:var(--card); }
th,td { border-bottom:1px solid var(--line); padding:0.55rem; text-align:left; vertical-align:top; }
th { font-size:0.85rem; color:var(--muted); }
controls { display:flex; flex-wrap:wrap; gap:0.5rem; margin:0.75rem 0; }
input,select,button { font:inherit; padding:0.4rem 0.55rem; border-radius:8px; border:1px solid var(--line); background:var(--card); color:var(--fg); }
button { cursor:pointer; }
footer { margin:2rem 0 1rem; color:var(--muted); }
@media print { header { background:#fff; color:#000; } .card,table { break-inside:avoid; } }
</style>
</head>
<body>
<header>
  <div class="wrap">
    <div class="meta">mC0de // Project Audit_</div>
    <h1>${escapeHtml(safe.project.displayName)}</h1>
    <div class="meta">v${escapeHtml(safe.version)} · mode ${escapeHtml(safe.mode)} · ${escapeHtml(safe.status)} · ${escapeHtml(safe.generatedAt)}</div>
    <div style="margin-top:0.6rem">${techBadges}</div>
    <p class="meta">Offline report · <a href="https://mc0de.com/">mc0de.com</a></p>
  </div>
</header>
<main class="wrap">
  ${incompleteBanner}
  <section>
    <h2>Overview</h2>
    <div class="grid">
      <article class="card"><h3>Status</h3><p>${escapeHtml(safe.status)}</p></article>
      <article class="card"><h3>Findings</h3><p>${(safe.findings || []).length}</p></article>
      <article class="card"><h3>Critical / High</h3><p>${sev.CRITICAL || 0} / ${sev.HIGH || 0}</p></article>
      <article class="card"><h3>Files inspected</h3><p>${escapeHtml(String((safe.statistics && safe.statistics.filesInspected) || 0))}</p></article>
      <article class="card"><h3>Duration</h3><p>${escapeHtml(String(safe.durationMs))} ms</p></article>
      <article class="card"><h3>Included size</h3><p>${escapeHtml(formatBytes((safe.statistics && safe.statistics.totalIncludedBytes) || 0))}</p></article>
    </div>
  </section>
  <section>
    <h2>Category health</h2>
    <div class="grid">${catCards}</div>
  </section>
  <section>
    <h2>Findings</h2>
    <div class="controls" style="display:flex;flex-wrap:wrap;gap:0.5rem;margin:0.75rem 0">
      <label>Search <input id="q" type="search" placeholder="Filter findings" aria-label="Search findings"></label>
      <label>Severity
        <select id="sev" aria-label="Severity filter">
          <option value="">All</option>
          <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option>
        </select>
      </label>
      <label>Category
        <select id="cat" aria-label="Category filter">
          <option value="">All</option>
          ${(safe.categories || []).map((c) => `<option>${escapeHtml(c.category)}</option>`).join("")}
        </select>
      </label>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Category</th><th>Title</th><th>Path</th><th>Details</th></tr></thead>
      <tbody id="findings-body">${findingRows || `<tr><td colspan="6">No findings.</td></tr>`}</tbody>
    </table>
    <noscript><p class="muted">Filters require JavaScript; all findings are listed above.</p></noscript>
  </section>
  <section>
    <h2>Largest files</h2>
    <ul>${largest || "<li>None</li>"}</ul>
    <h2>Extensions</h2>
    <ul>${exts || "<li>None</li>"}</ul>
  </section>
  <section>
    <h2>Recommendations</h2>
    ${recHtml("Address before release", rec.beforeRelease)}
    ${recHtml("Address soon", rec.soon)}
    ${recHtml("Optional improvements", (rec.optional || []).slice(0, 40))}
  </section>
  <section>
    <h2>Limitations</h2>
    <ul>${(safe.limitations || []).map((L) => `<li>${escapeHtml(L)}</li>`).join("")}</ul>
  </section>
  <footer>Generated locally by ${escapeHtml(PRODUCT)}. No data left this machine. <a href="https://mc0de.com/">mc0de.com</a></footer>
</main>
<script id="audit-data" type="application/json">${dataJson}</script>
<script>
(function(){
  var q=document.getElementById('q');
  var sev=document.getElementById('sev');
  var cat=document.getElementById('cat');
  var body=document.getElementById('findings-body');
  if(!body) return;
  function apply(){
    var qq=(q&&q.value||'').toLowerCase();
    var ss=sev&&sev.value||'';
    var cc=cat&&cat.value||'';
    var rows=body.querySelectorAll('tr');
    rows.forEach(function(tr){
      var text=tr.textContent.toLowerCase();
      var ok=(!qq||text.indexOf(qq)>=0)&&(!ss||tr.getAttribute('data-sev')===ss)&&(!cc||tr.getAttribute('data-cat')===cc);
      tr.hidden=!ok;
    });
  }
  if(q) q.addEventListener('input', apply);
  if(sev) sev.addEventListener('change', apply);
  if(cat) cat.addEventListener('change', apply);
  body.addEventListener('click', function(ev){
    var btn=ev.target.closest('button[data-open]');
    if(!btn) return;
    var id='det-'+btn.getAttribute('data-open');
    var el=document.getElementById(id);
    if(!el) return;
    var open=el.hasAttribute('hidden');
    if(open) el.removeAttribute('hidden'); else el.setAttribute('hidden','');
    btn.setAttribute('aria-expanded', open?'true':'false');
  });
})();
</script>
</body>
</html>`;
}

function defaultLimitations(mode) {
  return [
    "Static inspection only — project scripts, builds, tests, and Git commands are never executed.",
    "No vulnerability, CVE, secret-entropy, or license-compatibility analysis.",
    "gitignore support is a documented subset (wildcards, anchoring, negation, nested files) — not full git pathspec fidelity.",
    "YAML/TOML/XML are not fully parsed; unsupported checks are labeled rather than silently passed.",
    "Package inclusion for npm is estimated without running npm pack (lifecycle scripts may execute under npm pack).",
    "Symlinks are not followed; path components are lstat-validated before reads. Intermediate-symlink TOCTOU races between lstat and open are not fully eliminable on all platforms (Linux may additionally verify /proc/self/fd).",
    "Cancellation and deadlines are checked between async yields; an in-flight OS readdir/read cannot always be aborted immediately.",
    "Ignore-file discovery shares the same directory/entry/depth/read/deadline budgets as the main scan (counters are not reset).",
    "Line counts are approximate physical lines from bounded reads, not executable LOC or complexity.",
    `Audit mode: ${mode}.`,
  ];
}

const REPORT_BASENAME_RE = /^mc0de-project-audit-report\.(html|json|csv|txt)$/i;
const REPORT_SCHEMA_MARK = "mc0de-project-audit-report/v1";
const REPORT_PRODUCT_MARK = "mC0de Project Audit";

function isOurReportBasename(name) {
  return REPORT_BASENAME_RE.test(path.basename(String(name || "")));
}

function isOurTempBasename(name) {
  return /^\.mc0de-audit-tmp-/i.test(path.basename(String(name || "")));
}

/**
 * Identify a prior Project Audit export by contents (informational only).
 * Never authorizes replacement — exports never overwrite existing destinations.
 */
function verifyOurReportContents(absPath) {
  const base = path.basename(absPath);
  if (!isOurReportBasename(base)) return false;
  let st;
  try {
    st = fs.lstatSync(absPath);
  } catch {
    return false;
  }
  if (!st.isFile() || st.isSymbolicLink()) return false;
  if (st.size <= 0 || st.size > 64 * 1024 * 1024) return false;
  let fd;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    fd = fs.openSync(absPath, flags);
    const toRead = Math.min(st.size, 512 * 1024);
    const buf = Buffer.alloc(toRead);
    let offset = 0;
    while (offset < toRead) {
      const n = fs.readSync(fd, buf, offset, toRead - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    const text = buf.subarray(0, offset).toString("utf8");
    const ext = path.extname(base).toLowerCase();
    if (ext === ".json") {
      try {
        const obj = JSON.parse(text);
        return !!(obj && obj.schema === REPORT_SCHEMA_MARK && obj.product === PRODUCT && obj.version);
      } catch {
        return false;
      }
    }
    if (ext === ".txt") {
      return text.includes(REPORT_PRODUCT_MARK) && text.includes(`Schema: ${REPORT_SCHEMA_MARK}`) && /^mC0de Project Audit v/m.test(text);
    }
    if (ext === ".csv") {
      const first = text.split(/\r?\n/, 1)[0] || "";
      return first.startsWith("rule,severity,category,title,path,");
    }
    if (ext === ".html") {
      return (
        (text.includes(REPORT_PRODUCT_MARK) || text.includes("mC0de // Project Audit")) &&
        (text.includes(REPORT_SCHEMA_MARK) || text.includes('name="mc0de-report-schema"') || text.includes("audit-data"))
      );
    }
    return false;
  } catch {
    return false;
  } finally {
    if (fd != null) {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore */
      }
    }
  }
}

function verifyOurReportContentsStrict(absPath) {
  return verifyOurReportContents(absPath);
}

const FILE_EXISTS_MSG = "File exists: choose another filename or delete it yourself.";

/**
 * Exports never replace, unlink, rename-over, or truncate an existing destination.
 * Existing paths (including genuine prior reports) are refused with FILE_EXISTS_MSG.
 */
function assertSafeExportDestination(fullPath, { projectRoot }) {
  const resolved = path.resolve(fullPath);
  const base = path.basename(resolved);
  const parent = path.dirname(resolved);

  if (!fs.existsSync(parent)) {
    const e = new Error(`Output directory does not exist: ${sanitizeCliMessage(parent, projectRoot)}`);
    e.code = "ERR_OUT_DIR";
    throw e;
  }

  try {
    const pst = fs.lstatSync(parent);
    if (pst.isSymbolicLink()) {
      const e = new Error("Refusing to write into a symbolic-link output directory");
      e.code = "ERR_SYMLINK_OUT";
      throw e;
    }
  } catch (err) {
    if (err.code === "ERR_SYMLINK_OUT") throw err;
    throw err;
  }

  if (projectRoot && isPathInside(projectRoot, parent)) {
    try {
      assertContainedComponents(projectRoot, parent);
    } catch (err) {
      if (err.code === "ERR_SYMLINK" || err.code === "ERR_ESCAPE") {
        const e = new Error("Refusing export path that escapes project via symlink parents");
        e.code = "ERR_SYMLINK_OUT";
        throw e;
      }
    }
  }

  if (fs.existsSync(resolved)) {
    let st;
    try {
      st = fs.lstatSync(resolved);
    } catch (err) {
      throw err;
    }
    if (st.isDirectory()) {
      const e = new Error("Export path is a directory; provide a file path");
      e.code = "ERR_OUT_DIR";
      throw e;
    }
    const e = new Error(FILE_EXISTS_MSG);
    e.code = "ERR_EXISTS";
    throw e;
  }

  if (projectRoot && isPathInside(projectRoot, resolved) && !isOurReportBasename(base) && !isOurTempBasename(base)) {
    const e = new Error(
      `Refusing to write non-report path inside project: ${sanitizeCliMessage(base, projectRoot)}. Use a mc0de-project-audit-report.* path.`
    );
    e.code = "ERR_SOURCE_OVERWRITE";
    throw e;
  }
  return { resolved };
}

/**
 * Exclusive create only. Never replaces an existing destination.
 * Uses link(tmp→dest) (or O_EXCL open fallback). Always cleans up temps on failure.
 */
function writeFileAtomicExclusive(fullPath, content, { projectRoot } = {}) {
  const gate = assertSafeExportDestination(fullPath, { projectRoot });
  const resolved = gate.resolved;
  const dir = path.dirname(resolved);
  const tmp = path.join(
    dir,
    `.mc0de-audit-tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}-${path.basename(resolved)}`
  );
  let ownsTemp = false;
  const cleanupTmp = () => {
    if (!ownsTemp) return;
    ownsTemp = false;
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      /* ignore */
    }
  };
  try {
    const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    ownsTemp = true;
    try {
      fs.writeFileSync(fd, content, "utf8");
    } finally {
      fs.closeSync(fd);
    }

    try {
      fs.linkSync(tmp, resolved);
      cleanupTmp();
    } catch (err) {
      if (err && err.code === "EEXIST") {
        cleanupTmp();
        const e = new Error(FILE_EXISTS_MSG);
        e.code = "ERR_EXISTS";
        throw e;
      }
      if (err && (err.code === "EPERM" || err.code === "ENOTSUP" || err.code === "EXDEV")) {
        // link not supported (some Windows/FS) — fall back to O_EXCL open on destination
        try {
          const outFd = fs.openSync(resolved, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
          try {
            fs.writeFileSync(outFd, content, "utf8");
          } finally {
            fs.closeSync(outFd);
          }
          cleanupTmp();
        } catch (err2) {
          cleanupTmp();
          if (err2 && err2.code === "EEXIST") {
            const e = new Error(FILE_EXISTS_MSG);
            e.code = "ERR_EXISTS";
            throw e;
          }
          throw err2;
        }
      } else {
        cleanupTmp();
        throw err;
      }
    }
  } catch (err) {
    cleanupTmp();
    throw err;
  }
}

function resolveExportPath(output, format, projectRoot) {
  let target = output ? path.resolve(output) : path.resolve(process.cwd(), `mc0de-project-audit-report.${format}`);
  try {
    if (fs.existsSync(target) && fs.lstatSync(target).isDirectory()) {
      target = path.join(target, `mc0de-project-audit-report.${format}`);
    }
  } catch {
    /* ignore */
  }
  const base = path.basename(target);
  if (!path.extname(target) && !base.startsWith(".")) {
    target = target + "." + format;
  }
  return target;
}

function exportReport(report, options) {
  const format = options.format;
  const projectRoot = options.projectRoot;
  if (!report.completed && !options.allowPartialExport) {
    const e = new Error("Incomplete audit; pass --allow-partial-export to write report files");
    e.code = "ERR_PARTIAL";
    throw e;
  }
  let target = resolveExportPath(options.output, format, projectRoot);
  if (projectRoot && isPathInside(projectRoot, target) && !isOurReportBasename(target)) {
    const e = new Error(
      `Refusing to write non-report path inside project: ${path.basename(target)}. Use a mc0de-project-audit-report.* path.`
    );
    e.code = "ERR_SOURCE_OVERWRITE";
    throw e;
  }
  let content = "";
  if (format === "json") content = JSON.stringify(sanitizeReport(report), null, 2) + "\n";
  else if (format === "txt") content = formatTxtReport(sanitizeReport(report));
  else if (format === "csv") content = formatCsvReport(sanitizeReport(report));
  else if (format === "html") content = formatHtmlReport(report);
  else {
    const e = new Error(`Unsupported format`);
    e.code = "ERR_FORMAT";
    throw e;
  }
  writeFileAtomicExclusive(target, content, { projectRoot });
  return { path: target, bytes: Buffer.byteLength(content, "utf8") };
}


function severitySummary(findings) {
  const s = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) if (s[f.severity] != null) s[f.severity] += 1;
  return s;
}

function exitCodeForReport(report, failOn) {
  if (!report) return 1;
  if (report.fatal) return 1;
  const threshold = FAIL_ON_RANK[failOn] != null ? FAIL_ON_RANK[failOn] : FAIL_ON_RANK.medium;
  if (!report.completed) return 2;
  if (threshold === 0) return 0;
  for (const f of report.findings || []) {
    const rank = SEVERITY_RANK[f.severity] || 0;
    if (rank >= threshold) return 2;
  }
  return 0;
}

async function runAudit(projectPath, options = {}) {
  const started = performance.now();
  const mode = options.mode || "full";
  const quiet = !!options.quiet;
  const useColor = colorEnabled(options);
  const log = (...args) => {
    if (!quiet && !options.json) console.error(...args);
  };

  let projectRoot;
  try {
    projectRoot = path.resolve(projectPath || ".");
    const st = fs.lstatSync(projectRoot);
    if (st.isSymbolicLink()) {
      // Resolve the root once intentionally
      projectRoot = fs.realpathSync(projectRoot);
    } else if (!st.isDirectory()) {
      const e = new Error("Project path is not a directory");
      e.code = "ERR_PROJECT";
      throw e;
    } else {
      // Prefer realpath for the root directory only
      try {
        projectRoot = fs.realpathSync(projectRoot);
      } catch {
        /* keep resolved */
      }
    }
  } catch (err) {
    return sanitizeReport({
      schema: JSON_SCHEMA,
      version: VERSION,
      product: PRODUCT,
      generatedAt: new Date().toISOString(),
      mode,
      completed: false,
      fatal: true,
      status: "Incomplete Audit",
      error: sanitizeCliMessage(err.message),
      findings: [],
      durationMs: Math.round(performance.now() - started),
      limitations: defaultLimitations(mode),
      project: { displayName: "<invalid>", kind: "unknown" },
      technologies: [],
      exitCode: 1,
    });
  }

  const budget = createBudget({
    maxFiles: options.maxFiles ?? DEFAULTS.maxFiles,
    maxDirs: options.maxDirs ?? DEFAULTS.maxDirs,
    maxDepth: options.maxDepth ?? DEFAULTS.maxDepth,
    maxEntries: options.maxEntries ?? DEFAULTS.maxEntries,
    maxFileRead: options.maxFileRead ?? DEFAULTS.maxFileRead,
    maxTotalRead: options.maxTotalRead ?? DEFAULTS.maxTotalRead,
    largeFileThreshold: options.largeFileThreshold ?? DEFAULTS.largeFileThreshold,
    deadlineMs: (options.timeoutSec ?? DEFAULTS.timeoutSec) * 1000,
  });

  const onSigInt = () => {
    budget.cancelled = true;
    markLimit(budget, "cancelled");
  };
  process.on("SIGINT", onSigInt);

  const excludeExact = new Set();
  if (options.output) {
    try {
      excludeExact.add(path.resolve(options.output));
    } catch {
      /* ignore */
    }
  }

  try {
    log(colorize("Scanning project…", ANSI.cyan, useColor), sanitizeCliMessage(projectRoot));
    const tree = await traverseProject(
      projectRoot,
      {
        include: options.include || [],
        exclude: options.exclude || [],
        includeHidden: !!options.includeHidden,
        includeGenerated: !!options.includeGenerated,
        respectGitignore: options.respectGitignore !== false,
        ignoreFile: options.ignoreFile || null,
      },
      budget,
      excludeExact
    );
    // Attach ignore sources onto tree for hygiene check
    tree.ignoreSources = tree.ignoreSources || [];

    log(colorize(`Inspected ${tree.files.length} files, ${tree.dirs.length} dirs`, ANSI.dim, useColor));
    if (!(await maybeYield(budget, 1))) {
      /* cancelled/deadline during scan */
    }
    const detection = detectTechnologies(projectRoot, tree, budget);
    const findings = createFindingCollector(budget);
    const tracker = createCheckTracker();

    const runStage = async (label, fn) => {
      if (!checkDeadline(budget)) return;
      await maybeYield(budget, 1);
      fn();
    };

    await runStage("structure", () => {
      tracker.examine("Project Structure");
      tracker.examine("Repository Hygiene");
      auditStructure(tree, detection, findings, mode);
    });
    await runStage("sizes", () => {
      tracker.examine("File Health");
      auditFileSizes(tree, { largeFileThreshold: budget.largeFileThreshold }, findings);
    });
    await runStage("gitignore", () => {
      tracker.examine("Repository Hygiene");
      auditGitignorePresence(tree, findings, mode);
    });

    if (mode === "full" || mode === "release" || mode === "quick") {
      if (mode !== "quick") {
        await runStage("merge-encoding", () => {
          tracker.examine("File Health");
          tracker.examine("Repository Hygiene");
          auditMergeConflictsAndEncoding(tree, projectRoot, budget, findings, mode);
        });
      } else {
        tracker.unverified("File Health", "PA-FILE-CONTENT-SCAN");
        tracker.unverified("Dependency Declarations", "PA-DEP-FULL");
        tracker.unverified("Environment Configuration", "PA-ENV-FULL");
        tracker.unverified("Testing Infrastructure", "PA-TEST-FULL");
        tracker.unverified("Build Configuration", "PA-BUILD-FULL");
        // Release Readiness intentionally not examined in quick mode
      }
      await runStage("node", () => {
        tracker.examine("Configuration");
        tracker.examine("Dependency Declarations");
        if (mode === "release") tracker.examine("Release Readiness");
        auditNodePackage(projectRoot, tree, detection, findings, mode, budget);
        if (!detection.technologies.includes("Node.js") && !tree.files.some((f) => f.path === "package.json")) {
          tracker.inapplicable("Dependency Declarations", "PA-DEP-NODE");
        }
      });
      await runStage("wordpress", () => {
        tracker.examine("Configuration");
        auditWordPress(projectRoot, tree, detection, findings, mode, budget);
        if (!detection.wpPlugin && !detection.wpTheme) tracker.inapplicable("Configuration", "PA-WP-SCAN");
      });
      if (mode !== "quick") {
        await runStage("python", () => {
          tracker.examine("Configuration");
          tracker.examine("Dependency Declarations");
          tracker.examine("Repository Hygiene");
          tracker.examine("Testing Infrastructure");
          auditPythonAndOthers(projectRoot, tree, detection, findings, mode, budget);
        });
        await runStage("docs", () => {
          tracker.examine("Documentation");
          auditDocumentation(projectRoot, tree, detection, findings, mode, budget);
        });
        await runStage("env", () => {
          tracker.examine("Environment Configuration");
          auditEnvironment(projectRoot, tree, findings, mode, budget);
        });
        await runStage("tests-build", () => {
          tracker.examine("Testing Infrastructure");
          tracker.examine("Build Configuration");
          auditTestsAndBuild(projectRoot, tree, detection, findings, mode, budget);
        });
      } else {
        await runStage("docs-quick", () => {
          tracker.examine("Documentation");
          auditDocumentation(projectRoot, tree, detection, findings, mode, budget);
        });
      }
      if (mode === "release") {
        await runStage("release", () => {
          tracker.examine("Release Readiness");
          auditReleaseReadiness(projectRoot, tree, detection, findings, mode, budget);
        });
      } else if (mode === "full") {
        tracker.inapplicable("Release Readiness", "PA-REL-FULL");
      }
    }

    if (findings.truncated()) {
      findings.add({
        id: "PA-META-001",
        category: "File Health",
        severity: "INFO",
        title: "Finding list truncated",
        explanation: `More than ${DEFAULTS.maxFindings} findings were produced; list truncated.`,
        recommendation: "Narrow the scan with excludes or fix high-severity issues first.",
        confidence: "high",
      });
    }

    const list = findings.list();
    for (const f of list) tracker.noteFinding(f);
    const categories = buildCategoryResults(list, mode, tracker);
    const incomplete = budget.incomplete;
    const status = overallStatus(categories, incomplete, mode);
    const stats = collectStatistics(tree, projectRoot, budget, detection);
    stats.scanDurationMs = Math.round(performance.now() - started);

    const report = {
      schema: JSON_SCHEMA,
      version: VERSION,
      product: PRODUCT,
      homepage: HOMEPAGE,
      generatedAt: new Date().toISOString(),
      mode,
      completed: !incomplete,
      incompleteReasons: budget.incompleteReasons.slice(),
      incompleteReason: budget.incompleteReasons.join(", ") || null,
      status,
      project: {
        displayName: stats.projectName,
        kind: detection.projectKind,
        rootAbsolute: projectRoot,
        relativeRoot: ".",
      },
      technologies: detection.technologies,
      technologyEvidence: detection.evidence,
      options: {
        maxFiles: budget.maxFiles,
        maxDirs: budget.maxDirs,
        maxDepth: budget.maxDepth,
        maxFileRead: budget.maxFileRead,
        maxTotalRead: budget.maxTotalRead,
        largeFileThreshold: budget.largeFileThreshold,
        timeoutSec: (options.timeoutSec ?? DEFAULTS.timeoutSec),
        respectGitignore: options.respectGitignore !== false,
        includeHidden: !!options.includeHidden,
        includeGenerated: !!options.includeGenerated,
        failOn: options.failOn || DEFAULTS.failOn,
      },
      statistics: stats,
      exclusionSummary: {
        excluded: tree.excluded.length,
        skipped: tree.skipped.length,
        ignoreFiles: tree.ignoreSources,
        ignoreRuleCount: tree.ignoreRuleCount,
        defaultExcludes: [...DEFAULT_EXCLUDE_DIRS],
      },
      skippedSummary: tree.skipped.slice(0, 100),
      severitySummary: severitySummary(list),
      categories,
      findings: list,
      recommendations: buildRecommendations(list),
      limitations: defaultLimitations(mode),
      durationMs: Math.round(performance.now() - started),
      findingsTruncated: findings.truncated(),
    };
    report.exitCode = exitCodeForReport(report, options.failOn || DEFAULTS.failOn);
    return sanitizeReport(report);
  } catch (err) {
    return sanitizeReport({
      schema: JSON_SCHEMA,
      version: VERSION,
      product: PRODUCT,
      generatedAt: new Date().toISOString(),
      mode,
      completed: false,
      fatal: true,
      status: "Incomplete Audit",
      error: sanitizeCliMessage(err.message, projectRoot),
      findings: [],
      project: { displayName: relativeDisplayPath(projectRoot, projectRoot) || ".", kind: "unknown", rootAbsolute: projectRoot },
      technologies: [],
      durationMs: Math.round(performance.now() - started),
      limitations: defaultLimitations(mode),
      exitCode: 1,
    });
  } finally {
    process.removeListener("SIGINT", onSigInt);
  }
}

function printTerminalReport(report, useColor) {
  console.log(colorize(`Status: ${report.status}`, report.completed ? ANSI.green : ANSI.yellow, useColor));
  console.log(`Mode: ${report.mode} · Duration: ${report.durationMs} ms`);
  console.log(`Project: ${report.project.displayName} (${report.project.kind})`);
  console.log(`Technologies: ${(report.technologies || []).join(", ") || "(none)"}`);
  if (!report.completed) console.log(colorize(`Incomplete: ${(report.incompleteReasons || []).join(", ")}`, ANSI.yellow, useColor));
  const sev = report.severitySummary || {};
  console.log(
    `Findings: C${sev.CRITICAL || 0} H${sev.HIGH || 0} M${sev.MEDIUM || 0} L${sev.LOW || 0} I${sev.INFO || 0}`
  );
  console.log("");
  const top = (report.findings || []).filter((f) => f.severity !== "INFO").slice(0, 12);
  if (top.length) {
    console.log(colorize("Top findings", ANSI.bold, useColor));
    for (const f of top) {
      const col = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : f.severity === "MEDIUM" ? ANSI.yellow : ANSI.cyan;
      console.log(colorize(`  [${f.severity}] ${f.id} ${f.title}`, col, useColor) + (f.path ? ` — ${f.path}` : ""));
    }
  } else {
    console.log("No actionable findings in the top list.");
  }
  const rec = (report.recommendations && report.recommendations.beforeRelease) || [];
  if (rec.length) {
    console.log("");
    console.log(colorize("Before release", ANSI.bold, useColor));
    for (const r of rec.slice(0, 8)) console.log(`  - ${r.action}${r.path ? " (" + r.path + ")" : ""}`);
  }
  console.log("");
}

function parseArgs(argv) {
  const flags = {
    mode: null,
    output: null,
    format: null,
    include: [],
    exclude: [],
    maxFiles: DEFAULTS.maxFiles,
    maxDepth: DEFAULTS.maxDepth,
    maxDirs: DEFAULTS.maxDirs,
    maxFileRead: DEFAULTS.maxFileRead,
    maxTotalRead: DEFAULTS.maxTotalRead,
    timeoutSec: DEFAULTS.timeoutSec,
    largeFileThreshold: DEFAULTS.largeFileThreshold,
    ignoreFile: null,
    includeHidden: false,
    includeGenerated: false,
    respectGitignore: true,
    allowPartialExport: false,
    failOn: DEFAULTS.failOn,
    quiet: false,
    json: false,
    noColor: false,
    help: false,
    version: false,
  };
  const positional = [];
  const needValue = (opt, i) => {
    if (i + 1 >= argv.length || String(argv[i + 1]).startsWith("--")) {
      throw new Error(`Missing value for ${opt}`);
    }
    return argv[i + 1];
  };
  const needInt = (opt, i) => {
    const raw = needValue(opt, i);
    if (!/^-?\d+$/.test(String(raw))) throw new Error(`Invalid integer for ${opt}`);
    return Number(raw);
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") flags.help = true;
    else if (a === "--version" || a === "-v") flags.version = true;
    else if (a === "--json") flags.json = true;
    else if (a === "--quiet" || a === "-q") flags.quiet = true;
    else if (a === "--no-color") flags.noColor = true;
    else if (a === "--allow-partial-export") flags.allowPartialExport = true;
    else if (a === "--include-hidden") flags.includeHidden = true;
    else if (a === "--include-generated") flags.includeGenerated = true;
    else if (a === "--respect-gitignore") flags.respectGitignore = true;
    else if (a === "--no-gitignore") flags.respectGitignore = false;
    else if (a === "--mode") {
      flags.mode = String(needValue(a, i)).toLowerCase();
      i += 1;
    } else if (a === "--output" || a === "--out") {
      flags.output = needValue(a, i);
      i += 1;
    } else if (a === "--format") {
      flags.format = String(needValue(a, i)).toLowerCase();
      i += 1;
    } else if (a === "--include") {
      flags.include.push(needValue(a, i));
      i += 1;
    } else if (a === "--exclude") {
      flags.exclude.push(needValue(a, i));
      i += 1;
    } else if (a === "--max-files") {
      flags.maxFiles = needInt(a, i);
      i += 1;
    } else if (a === "--max-depth") {
      flags.maxDepth = needInt(a, i);
      i += 1;
    } else if (a === "--max-dirs") {
      flags.maxDirs = needInt(a, i);
      i += 1;
    } else if (a === "--max-file-size" || a === "--max-file-read") {
      flags.maxFileRead = needInt(a, i);
      i += 1;
    } else if (a === "--max-total-read") {
      flags.maxTotalRead = needInt(a, i);
      i += 1;
    } else if (a === "--timeout") {
      flags.timeoutSec = needInt(a, i);
      i += 1;
    } else if (a === "--large-file-threshold") {
      flags.largeFileThreshold = needInt(a, i);
      i += 1;
    } else if (a === "--ignore-file") {
      flags.ignoreFile = needValue(a, i);
      i += 1;
    } else if (a === "--fail-on") {
      flags.failOn = String(needValue(a, i)).toLowerCase();
      i += 1;
    } else if (a.startsWith("--")) {
      throw new Error(a === "--overwrite" ? "Unknown option: --overwrite" : "Unknown option");
    } else {
      positional.push(a);
    }
  }

  requireInt("--max-files", flags.maxFiles, { min: 1 });
  requireInt("--max-depth", flags.maxDepth, { min: 1 });
  requireInt("--max-dirs", flags.maxDirs, { min: 1 });
  requireInt("--max-file-size", flags.maxFileRead, { min: 1 });
  requireInt("--max-total-read", flags.maxTotalRead, { min: 1 });
  requireInt("--timeout", flags.timeoutSec, { min: 1 });
  requireInt("--large-file-threshold", flags.largeFileThreshold, { min: 1 });

  if (flags.mode && !["quick", "full", "release"].includes(flags.mode)) {
    throw new Error(`Unsupported mode`);
  }
  if (flags.format && !["html", "json", "csv", "txt"].includes(flags.format)) {
    throw new Error(`Unsupported format`);
  }
  if (flags.failOn && !Object.prototype.hasOwnProperty.call(FAIL_ON_RANK, flags.failOn)) {
    throw new Error(`Unsupported --fail-on value`);
  }
  if (flags.output && !flags.format && !flags.json) {
    const ext = path.extname(flags.output).toLowerCase().replace(".", "");
    if (["html", "json", "csv", "txt"].includes(ext)) flags.format = ext;
  }
  if (flags.format && !flags.output) {
    flags.output = path.join(process.cwd(), `mc0de-project-audit-report.${flags.format}`);
  }

  // Positional: [mode] [path] OR [path]
  let mode = flags.mode;
  let project = null;
  const pos = positional.slice();
  if (pos.length && ["quick", "full", "release"].includes(String(pos[0]).toLowerCase())) {
    mode = String(pos.shift()).toLowerCase();
  }
  if (pos.length) project = pos.shift();
  if (pos.length) {
    throw new Error(`Unexpected extra arguments`);
  }
  if (flags.mode && mode && flags.mode !== mode) {
    throw new Error("Contradictory mode: positional mode and --mode differ");
  }
  flags.mode = mode || flags.mode || null;
  return { flags, project };
}

function printHelp() {
  console.log(`${PRODUCT} v${VERSION}

Usage:
  node mc0de-project-audit.cjs
  node mc0de-project-audit.cjs [quick|full|release] [path]
  node mc0de-project-audit.cjs [path] --mode <quick|full|release>

Options:
  --mode <quick|full|release>
  --output <path>          Report output file or directory
  --format <html|json|csv|txt>
  --include <pattern>      Repeatable include glob (posix-like)
  --exclude <pattern>      Repeatable exclude glob
  --max-files <n>          Default ${DEFAULTS.maxFiles}
  --max-depth <n>          Default ${DEFAULTS.maxDepth}
  --max-file-size <bytes>  Per-file content read cap (default ${DEFAULTS.maxFileRead})
  --max-total-read <bytes> Cumulative content read cap (default ${DEFAULTS.maxTotalRead})
  --timeout <seconds>      Audit deadline (default ${DEFAULTS.timeoutSec})
  --large-file-threshold <bytes>  Default ${DEFAULTS.largeFileThreshold}
  --ignore-file <path>     Extra ignore file (project-relative)
  --include-hidden         Include hidden files/dirs
  --include-generated      Include default-excluded generated dirs
  --respect-gitignore      Respect .gitignore (default)
  --no-gitignore           Do not apply .gitignore (still reads .mc0deignore)
  --allow-partial-export   Allow writing reports for incomplete audits
  --fail-on <critical|high|medium|low|none>  Default medium
  --quiet                  Less terminal noise
  --json                   JSON report on stdout only
  --no-color               Disable ANSI colors
  -h, --help               Show help
  -v, --version            Show version

Exit codes:
  0  Completed; no findings at/above --fail-on threshold
  1  Invalid args, fatal error, or export failure
  2  Completed with findings at/above threshold, or incomplete audit
     (--fail-on none suppresses finding-based failures but not incomplete→2)

Precedence:
  Positional mode and --mode must agree if both set. Default mode is full.
  --exclude and ignore rules apply before analysis. --include filters files kept.
  Default directory excludes apply unless --include-generated.

Privacy:
  Relative paths in reports; env values and private key contents are not exported.
  Read-only — only explicitly requested report exports are written.
`);
}

function ask(rl, question) {
  return new Promise((resolve) => rl.question(question, resolve));
}

async function interactiveMain(flags) {
  const useColor = colorEnabled(flags);
  printBanner(useColor);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    console.log("1. Quick Project Audit");
    console.log("2. Full Project Audit");
    console.log("3. Release Readiness Audit");
    console.log("4. Help and Usage");
    console.log("5. Exit");
    const choice = String(await ask(rl, "\nSelect option [1-5]: ")).trim();
    if (choice === "5" || choice.toLowerCase() === "exit") return 0;
    if (choice === "4") {
      printHelp();
      return 0;
    }
    const mode = choice === "1" ? "quick" : choice === "3" ? "release" : choice === "2" ? "full" : null;
    if (!mode) {
      console.error("Invalid selection.");
      return 1;
    }
    const p = String(await ask(rl, `Project path [.] : `)).trim() || ".";
    let format = String(await ask(rl, "Export format html|json|csv|txt|none [none]: ")).trim().toLowerCase() || "none";
    let output = null;
    if (format !== "none") {
      if (!["html", "json", "csv", "txt"].includes(format)) {
        console.error("Unsupported format.");
        return 1;
      }
      output = String(await ask(rl, `Output path [./mc0de-project-audit-report.${format}]: `)).trim() || `./mc0de-project-audit-report.${format}`;
    } else format = null;
    const report = await runAudit(p, { ...flags, mode, output, format });
    printTerminalReport(report, useColor);
    if (format && output) {
      try {
        const saved = exportReport(report, {
          format,
          output,
          allowPartialExport: flags.allowPartialExport || !report.completed ? flags.allowPartialExport : false,
          projectRoot: path.resolve(p),
        });
        console.log(colorize(`Wrote ${saved.path} (${formatBytes(saved.bytes)})`, ANSI.green, useColor));
      } catch (err) {
        console.error(sanitizeCliMessage(err.message));
        return 1;
      }
    }
    return exitCodeForReport(report, flags.failOn || DEFAULTS.failOn);
  } finally {
    rl.close();
  }
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(sanitizeCliMessage(err.message));
    process.exitCode = 1;
    return;
  }
  const { flags, project } = parsed;
  if (flags.help) {
    printHelp();
    return;
  }
  if (flags.version) {
    console.log(VERSION);
    return;
  }

  const isTTY = process.stdin.isTTY && process.stdout.isTTY;
  if (!project && !flags.mode && isTTY && !flags.json && !flags.format && !flags.output) {
    const code = await interactiveMain(flags);
    process.exitCode = code;
    return;
  }

  const mode = flags.mode || "full";
  const target = project || ".";
  const useColor = colorEnabled(flags);
  if (!flags.json && !flags.quiet) printBanner(useColor);

  const report = await runAudit(target, { ...flags, mode });
  if (flags.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else if (!flags.quiet) {
    printTerminalReport(report, useColor);
  }

  if (flags.format && flags.output) {
    try {
      let root = path.resolve(target);
      try {
        root = fs.realpathSync(root);
      } catch {
        /* ignore */
      }
      const saved = exportReport(report, {
        format: flags.format,
        output: flags.output,
        allowPartialExport: flags.allowPartialExport,
        projectRoot: root,
      });
      if (!flags.json && !flags.quiet) {
        console.log(colorize(`Wrote ${path.basename(saved.path)} (${formatBytes(saved.bytes)})`, ANSI.green, useColor));
      }
    } catch (err) {
      console.error(sanitizeCliMessage(err.message, path.resolve(target)));
      process.exitCode = 1;
      return;
    }
  }

  process.exitCode = exitCodeForReport(report, flags.failOn || DEFAULTS.failOn);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(sanitizeCliMessage(err && err.message ? err.message : String(err)));
    process.exitCode = 1;
  });
}

module.exports = {
  VERSION,
  PRODUCT,
  JSON_SCHEMA,
  DEFAULTS,
  ASCII_BANNER,
  parseArgs,
  parseJsonc,
  stripJsonc,
  tryParseJsonc,
  runAudit,
  exportReport,
  sanitizeReport,
  redactAbsolutePaths,
  sanitizeCliMessage,
  escapeHtml,
  escapeJsonForScript,
  csvProtect,
  formatTxtReport,
  formatCsvReport,
  formatHtmlReport,
  exitCodeForReport,
  globToRegExp,
  parseIgnoreContent,
  matchIgnoreRules,
  stripJsonc,
  openNoFollow,
  isPathInside,
  relativeDisplayPath,
  isSensitiveBasename,
  writeFileAtomicExclusive,
  detectTechnologies,
  traverseProject,
  createBudget,
  checkDeadline,
  markLimit,
  readFileSafe,
  createCheckTracker,
  buildCategoryResults,
  assertContainedComponents,
  assertSafeExportDestination,
  isOurReportBasename,
  verifyOurReportContents,
  verifyOurReportContentsStrict,
  iterateDirentsBounded,
  loadIgnoreFiles,
  maybeYield,
  yieldToEventLoop,
  verifyOpenedFdInside,
};
