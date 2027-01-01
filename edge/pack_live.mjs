#!/usr/bin/env node
/*
 * bootstrap v0.3 — Deterministic Live Co-Design Single-HTML Bundler (edge/pack_live.mjs)
 * Pure Node 20 stdlib · zero npm dependencies · zero timestamps · zero CDNs
 * Hard cap: dist/bootstrap-live.html <= 262,144 B (256 KiB)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import zlib from "node:zlib";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(SCRIPT_DIR, "..");

const CAP_HTML_LIVE_BYTES = 262144; // 256 KiB hard gate
const CAP_CORE_WASM_BYTES = 131072; // 128 KiB core WASM gate
const MAX_INFLATE_BYTES = 1048576;  // 1 MiB round-trip safety bound
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

const EXPECTED_CSP =
  "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; " +
  "style-src 'unsafe-inline'; connect-src 'self' https://generativelanguage.googleapis.com; " +
  "img-src data: blob:; worker-src blob:;";

const MARKERS = [
  "/*__OE_CSS__*/",
  "/*__OE_WASM_B64__*/",
  "/*__OE_META__*/",
  "/*__OE_BYOK_B64__*/",
  "/*__OE_HAL_JS__*/",
  "/*__OE_TERM_JS__*/",
  "/*__OE_CODESIGN_JS__*/",
  "/*__OE_LIVE_JS__*/",
];

// Encoded repository hygiene patterns (word-boundary flag, base64 pattern)
const FORBIDDEN_B64 = [
  [false, "bm9lbWE="],
  [false, "c292ZXJlaWdu"],
  [false, "c292cm9vdA=="],
  [false, "ZXZvbHV0aW9u"],
  [false, "dGhpbmtpbmcgZmFybQ=="],
  [false, "ZGVzay9mYXJt"],
  [false, "ZGVzay9zcGVj"],
  [true, "cjItZDA="],
  [true, "c2Nhcg=="],
  [false, "ZGFlbW9u"],
  [true, "UygwWzEtOV18MVswLTldfDIwKQ=="],
];

const FORBIDDEN_RES = FORBIDDEN_B64.map(([wordBound, b64]) => {
  const pat = Buffer.from(b64, "base64").toString("ascii");
  return new RegExp(wordBound ? `\\b${pat}\\b` : pat, "i");
});

const SECRET_RES = [
  { name: "AQ key literal", re: /\bAQ\.[A-Za-z0-9_.-]{20,}/ },
  { name: "AIza key literal", re: /\bAIza[A-Za-z0-9_-]{20,}/ },
];

const EXTERNAL_CDN_RES = [
  { name: "google fonts", re: /fonts\.google(?:apis|static)\.com/i },
  { name: "cdn host", re: /\b(?:unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com)\b/i },
];

function fail(msg) {
  process.stderr.write(`pack_live.mjs: error: ${msg}\n`);
  process.exit(1);
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function normalizeText(raw) {
  return raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n").trim();
}

function countOccurrences(haystack, needle) {
  let count = 0;
  let pos = 0;
  while ((pos = haystack.indexOf(needle, pos)) !== -1) {
    count += 1;
    pos += needle.length;
  }
  return count;
}

function replaceUniqueLiteral(template, marker, value) {
  const count = countOccurrences(template, marker);
  if (count !== 1) {
    fail(`template marker ${marker} expected 1 occurrence, found ${count}`);
  }
  return template.split(marker).join(value);
}

function safeJsonInline(obj) {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function guardClosingTag(content, tagName, label) {
  const re = new RegExp(`</${tagName}\\b`, "i");
  const match = re.exec(content);
  if (match) {
    const line = content.slice(0, match.index).split("\n").length;
    fail(`${label}:${line}: raw </${tagName}> sequence would terminate inline HTML element`);
  }
}

/* Strip JS comments, indentation, blank lines, and token-safe horizontal spaces without mutating strings, templates, or regexes. */
function compactJs(source) {
  const src = source.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const n = src.length;
  const REGEX_KW = new Set([
    "return", "throw", "case", "delete", "void", "typeof",
    "instanceof", "in", "of", "new", "else", "do", "yield", "await",
  ]);
  const REGEX_PREV = new Set([
    "(", "[", "{", ",", ";", ":", "!", "&", "|", "?",
    "=", "+", "-", "*", "%", "^", "~", "<", ">",
  ]);
  const isWordChar = (c) => c !== undefined && /[A-Za-z0-9_$]/.test(c);
  const needSpace = (prev, next) => {
    if (!prev || !next || prev.kind === "nl" || next.kind === "nl") return false;
    const pc = prev.text[prev.text.length - 1];
    const nc = next.text[0];
    if (isWordChar(pc) && isWordChar(nc)) return true;
    if ((pc === "+" && nc === "+") || (pc === "-" && nc === "-")) return true;
    if (pc === "/" && (nc === "/" || nc === "*")) return true;
    if (pc === "*" && nc === "/") return true;
    if (prev.kind === "num" && nc === ".") return true;
    if (pc === "<" && next.text.startsWith("!--")) return true;
    if (prev.text === "-" && next.text === "->") return true;
    return false;
  };

  let out = "";
  let prev = null;
  let pendingNl = false;
  let i = 0;
  let canRegex = true;

  const emitTok = (tok) => {
    if (tok.kind === "nl") {
      if (prev !== null) pendingNl = true;
      return;
    }
    if (pendingNl) {
      out += "\n";
      pendingNl = false;
      prev = { kind: "nl", text: "\n" };
    } else if (needSpace(prev, tok)) {
      out += " ";
    }
    out += tok.text;
    prev = tok;
  };

  while (i < n) {
    const ch = src[i];
    if (ch === "\n") {
      emitTok({ kind: "nl", text: "\n" });
      i += 1;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\f" || ch === "\v") {
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const q = ch;
      let j = i + 1;
      while (j < n) {
        const c = src[j];
        if (c === "\\" && j + 1 < n) { j += 2; continue; }
        j += 1;
        if (c === q) break;
      }
      emitTok({ kind: "str", text: src.slice(i, j) });
      canRegex = false;
      i = j;
      continue;
    }
    if (ch === "/" && i + 1 < n && src[i + 1] === "/") {
      while (i < n && src[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && i + 1 < n && src[i + 1] === "*") {
      let hasNl = false;
      i += 2;
      while (i + 1 < n && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") hasNl = true;
        i += 1;
      }
      i += 2;
      if (hasNl) emitTok({ kind: "nl", text: "\n" });
      continue;
    }
    if (ch === "/" && canRegex) {
      let j = i + 1;
      let inClass = false;
      while (j < n) {
        const rc = src[j];
        if (rc === "\\" && j + 1 < n) { j += 2; continue; }
        if (rc === "[") inClass = true;
        else if (rc === "]") inClass = false;
        else if (rc === "/" && !inClass) { j += 1; break; }
        j += 1;
      }
      while (j < n && /[a-z]/i.test(src[j])) j += 1;
      emitTok({ kind: "re", text: src.slice(i, j) });
      canRegex = false;
      i = j;
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_$]/.test(src[j])) j += 1;
      const word = src.slice(i, j);
      emitTok({ kind: "word", text: word });
      canRegex = REGEX_KW.has(word);
      i = j;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[0-9a-fA-FxXoObBn._]/.test(src[j])) j += 1;
      emitTok({ kind: "num", text: src.slice(i, j) });
      canRegex = false;
      i = j;
      continue;
    }
    if ((ch === "+" || ch === "-") && src[i + 1] === ch) {
      emitTok({ kind: "punct", text: ch + ch });
      canRegex = false;
      i += 2;
      continue;
    }
    emitTok({ kind: "punct", text: ch });
    canRegex = REGEX_PREV.has(ch);
    i += 1;
  }

  return out;
}

/* Strip CSS block comments and blank/indented lines without mutating quoted strings or selectors. */
function compactCss(source) {
  const src = source.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  let out = "";
  let i = 0;
  let quote = null;
  while (i < src.length) {
    const ch = src[i];
    if (quote !== null) {
      out += ch;
      if (ch === "\\" && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && i + 1 < src.length && src[i + 1] === "*") {
      i += 2;
      while (i + 1 < src.length && !(src[i] === "*" && src[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out
    .split("\n")
    .map((ln) => ln.trim())
    .filter((ln) => ln.length > 0)
    .join("\n");
}

/* Convert one ESM source into classic IIFE body + exported symbol list. */
function transformEsmModule(source, label, isOracleClient) {
  const exports = [];
  const imports = [];

  // Strip multi-line or single-line named imports from ./codesign.mjs
  let src = source.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  src = src.replace(
    /^import\s*\{([\s\S]*?)\}\s*from\s*["']\.\/codesign\.mjs["']\s*;?\s*$/gm,
    (_m, names) => {
      for (const part of names.split(",")) {
        const clean = part.trim();
        if (!clean) continue;
        const mAs = /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/.exec(clean);
        imports.push(mAs ? `${mAs[1]}: ${mAs[2]}` : clean);
      }
      return "";
    }
  );

  if (/^\s*import\s+/m.test(src)) {
    fail(`${label}: unexpected remaining ESM import statement`);
  }

  if (isOracleClient) {
    // Classic inline <script> cannot parse import.meta.url; live_bridge passes workerFactory.
    src = src.replace(
      /new\s+URL\(\s*["']\.\/byok_worker\.js["']\s*,\s*import\.meta\.url\s*\)/g,
      "null"
    );
    src = src.replace(
      /const\s+src\s*=\s*opts\.workerUrl\s*\|\|\s*null;\s*\n\s*worker\s*=\s*new\s+Worker\(src\);/,
      "const src = opts.workerUrl || null;\n        if (!src) return null;\n        worker = new Worker(src);"
    );
  }

  if (/\bimport\.meta\b/.test(src)) {
    fail(`${label}: remaining import.meta reference incompatible with classic script`);
  }

  // Strip export { ... }; blocks
  src = src.replace(/^export\s*\{([\s\S]*?)\}\s*;?\s*$/gm, (_m, names) => {
    for (const part of names.split(",")) {
      const clean = part.trim();
      if (!clean) continue;
      const mAs = /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/.exec(clean);
      if (mAs) exports.push(`${mAs[2]}: ${mAs[1]}`);
      else exports.push(clean);
    }
    return "";
  });

  // Rewrite export [async] function / const / let / var
  src = src.replace(
    /^export\s+(async\s+)?function\s+([A-Za-z_$][\w$]*)/gm,
    (_m, asyncKw, name) => {
      exports.push(name);
      return `${asyncKw || ""}function ${name}`;
    }
  );
  src = src.replace(
    /^export\s+(const|let|var)\s+([A-Za-z_$][\w$]*)/gm,
    (_m, kw, name) => {
      exports.push(name);
      return `${kw} ${name}`;
    }
  );

  if (/^\s*export\b/m.test(src)) {
    fail(`${label}: unexpected remaining ESM export statement`);
  }

  const uniqueExports = [...new Set(exports)];
  const body = compactJs(src);
  return { imports, exports: uniqueExports, body };
}

function buildCodesignBundle(codesignSrc, oracleSrc, codesignPath, oraclePath) {
  const cs = transformEsmModule(codesignSrc, codesignPath, false);
  const oc = transformEsmModule(oracleSrc, oraclePath, true);
  if (cs.exports.length === 0) fail("codesign.mjs produced 0 exports");
  if (oc.exports.length === 0) fail("oracle_client.mjs produced 0 exports");

  const importLine = oc.imports.length > 0
    ? `const { ${oc.imports.join(", ")} } = _cs;\n`
    : "";

  const bundle =
    `(function () {\n"use strict";\n` +
    `const _cs = (function () {\n${cs.body}\nreturn { ${cs.exports.join(", ")} };\n})();\n` +
    `const _oc = (function () {\n${importLine}${oc.body}\nreturn { ${oc.exports.join(", ")} };\n})();\n` +
    `globalThis.__OE_CODESIGN__ = Object.assign({}, _cs, _oc);\n` +
    `})();`;

  return bundle;
}

function parseArgs(argv) {
  const opts = {
    out: path.join(ROOT, "dist", "bootstrap-live.html"),
    wasm: path.join(ROOT, "build", "libbootstrap-core.wasm"),
    template: path.join(ROOT, "edge", "template_live.html"),
    hal: path.join(ROOT, "web", "hal_browser.js"),
    term: path.join(ROOT, "web", "rdc1_term.js"),
    css: path.join(ROOT, "web", "rdc1_style.css"),
    codesign: path.join(ROOT, "edge", "codesign.mjs"),
    oracle: path.join(ROOT, "edge", "oracle_client.mjs"),
    byok: path.join(ROOT, "edge", "byok_worker.js"),
    live: path.join(ROOT, "edge", "live_bridge.js"),
    check: false,
    allowLargeWasm: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--check") {
      opts.check = true;
    } else if (arg === "--allow-large-wasm") {
      opts.allowLargeWasm = true;
    } else if (
      arg === "--out" || arg === "--wasm" || arg === "--template" ||
      arg === "--hal" || arg === "--term" || arg === "--css" ||
      arg === "--codesign" || arg === "--oracle" || arg === "--byok" ||
      arg === "--live"
    ) {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) fail(`missing value for ${arg}`);
      opts[arg.slice(2)] = path.resolve(process.cwd(), next);
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      process.stdout.write(
        "Usage: node edge/pack_live.mjs [--out <path>] [--check]\n" +
        "       [--wasm <path>] [--template <path>] [--hal <path>]\n" +
        "       [--term <path>] [--css <path>] [--codesign <path>]\n" +
        "       [--oracle <path>] [--byok <path>] [--live <path>]\n"
      );
      process.exit(0);
    } else {
      fail(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

function readRequired(filePath, label, binary) {
  if (!fs.existsSync(filePath)) fail(`missing ${label}: ${filePath}`);
  return binary ? fs.readFileSync(filePath) : fs.readFileSync(filePath, "utf8");
}

function extractInlineScripts(html) {
  const scripts = [];
  const rx = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = rx.exec(html)) !== null) {
    scripts.push({ attrs: m[1], body: m[2] });
  }
  return scripts;
}

function verifyHtmlOutput(html, htmlBuf, wasmBuf, wasmSha256, byokBuf, byokSha256, metaExpected) {
  if (htmlBuf.length > CAP_HTML_LIVE_BYTES) {
    fail(`HTML bundle ${htmlBuf.length} B exceeds hard cap ${CAP_HTML_LIVE_BYTES} B (256 KiB)`);
  }

  for (const marker of MARKERS) {
    if (html.includes(marker)) {
      fail(`unreplaced template marker remained in output: ${marker}`);
    }
  }

  if (!html.includes(`content="${EXPECTED_CSP}"`)) {
    fail("strict live Content-Security-Policy meta tag missing or altered");
  }
  if (/'unsafe-eval'/i.test(html)) {
    fail("forbidden 'unsafe-eval' detected in output bundle");
  }
  if (!html.includes('<div id="oe-root"></div>')) {
    fail('missing <div id="oe-root"></div> mount container');
  }
  if (/<script\b[^>]*\bsrc\s*=/i.test(html)) {
    fail("forbidden external <script src=...> tag detected");
  }
  if (/<link\b[^>]*\brel\s*=\s*["']?stylesheet/i.test(html)) {
    fail("forbidden external stylesheet <link> detected");
  }

  const scripts = extractInlineScripts(html);
  const scriptCloses = (html.match(/<\/script>/gi) || []).length;
  if (scripts.length !== 6 || scriptCloses !== 6) {
    fail(`expected exactly 6 inline <script> blocks, found open=${scripts.length} close=${scriptCloses}`);
  }
  for (let i = 0; i < scripts.length; i += 1) {
    if (/\btype\s*=\s*["']?module/i.test(scripts[i].attrs)) {
      fail(`script #${i} must be classic inline script (not module)`);
    }
    try {
      new vm.Script(scripts[i].body, { filename: `bootstrap-live.html#script-${i}` });
    } catch (err) {
      fail(`inline script #${i} syntax error: ${err.message}`);
    }
  }

  const styleOpens = (html.match(/<style\b/gi) || []).length;
  const styleCloses = (html.match(/<\/style>/gi) || []).length;
  if (styleOpens !== 1 || styleCloses !== 1) {
    fail(`expected exactly 1 inline <style> block, found open=${styleOpens} close=${styleCloses}`);
  }

  for (const { name, re } of EXTERNAL_CDN_RES) {
    const m = re.exec(html);
    if (m) fail(`forbidden ${name} detected near offset ${m.index}: ${m[0]}`);
  }

  const masked = html
    .replace(/(window\.__OE_WASM_B64__\s*=\s*")[A-Za-z0-9+/=]+(")/, "$1<WASM_B64>$2")
    .replace(/(window\.__OE_BYOK_B64__\s*=\s*")[A-Za-z0-9+/=]+(")/, "$1<BYOK_B64>$2");

  for (const { name, re } of SECRET_RES) {
    const m = re.exec(masked);
    if (m) fail(`secret pattern (${name}) detected near offset ${m.index}`);
  }

  for (const re of FORBIDDEN_RES) {
    const m = re.exec(masked);
    if (m) fail(`hygiene violation detected in output bundle near offset ${m.index}`);
  }

  // Round-trip verify WASM deflate-raw payload
  const wasmMatch = /window\.__OE_WASM_B64__\s*=\s*"([A-Za-z0-9+/=]+)"\s*;/.exec(html);
  if (!wasmMatch) fail("missing window.__OE_WASM_B64__ literal");
  const wasmDec = zlib.inflateRawSync(Buffer.from(wasmMatch[1], "base64"), {
    maxOutputLength: MAX_INFLATE_BYTES,
  });
  if (wasmDec.length !== wasmBuf.length || sha256Hex(wasmDec) !== wasmSha256) {
    fail("round-trip WASM mismatch");
  }

  // Round-trip verify BYOK worker deflate-raw payload
  const byokMatch = /window\.__OE_BYOK_B64__\s*=\s*"([A-Za-z0-9+/=]+)"\s*;/.exec(html);
  if (!byokMatch) fail("missing window.__OE_BYOK_B64__ literal");
  const byokDec = zlib.inflateRawSync(Buffer.from(byokMatch[1], "base64"), {
    maxOutputLength: MAX_INFLATE_BYTES,
  });
  if (byokDec.length !== byokBuf.length || sha256Hex(byokDec) !== byokSha256) {
    fail("round-trip BYOK worker mismatch");
  }
  try {
    new vm.Script(byokDec.toString("utf8"), { filename: "bootstrap-live.html#byok-worker" });
  } catch (err) {
    fail(`inflated BYOK worker syntax error: ${err.message}`);
  }

  // Verify embedded metadata literal
  const metaMatch = /window\.__OE_META__\s*=\s*(\{[^\n;]*\})\s*;/.exec(html);
  if (!metaMatch) fail("missing window.__OE_META__ JSON literal");
  const parsedMeta = JSON.parse(metaMatch[1]);
  for (const [k, v] of Object.entries(metaExpected)) {
    if (parsedMeta[k] !== v) fail(`metadata mismatch for ${k}`);
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  const wasmBuf = readRequired(opts.wasm, "WASM core", true);
  if (wasmBuf.length < WASM_MAGIC.length || !wasmBuf.subarray(0, 8).equals(WASM_MAGIC)) {
    fail(`invalid WASM v1 magic header in ${opts.wasm}`);
  }
  if (!opts.allowLargeWasm && wasmBuf.length > CAP_CORE_WASM_BYTES) {
    fail(`WASM core ${wasmBuf.length} B exceeds cap ${CAP_CORE_WASM_BYTES} B (128 KiB)`);
  }

  const templateRaw = readRequired(opts.template, "live template HTML", false)
    .replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const halJs = compactJs(readRequired(opts.hal, "HAL JS", false));
  const termJs = compactJs(readRequired(opts.term, "terminal JS", false));
  const css = compactCss(readRequired(opts.css, "stylesheet CSS", false));
  const codesignSrc = readRequired(opts.codesign, "codesign.mjs", false);
  const oracleSrc = readRequired(opts.oracle, "oracle_client.mjs", false);
  const byokSrc = compactJs(readRequired(opts.byok, "byok_worker.js", false));
  const liveBridge = compactJs(readRequired(opts.live, "live_bridge.js", false));

  if (!halJs || !termJs || !byokSrc || !liveBridge) {
    fail("one or more required JS inputs are empty");
  }

  const codesignBundle = buildCodesignBundle(codesignSrc, oracleSrc, opts.codesign, opts.oracle);

  guardClosingTag(halJs, "script", opts.hal);
  guardClosingTag(termJs, "script", opts.term);
  guardClosingTag(codesignBundle, "script", "codesign+oracle_client bundle");
  guardClosingTag(liveBridge, "script", opts.live);
  guardClosingTag(css, "style", opts.css);

  const wasmSha256 = sha256Hex(wasmBuf);
  const wasmDeflate = zlib.deflateRawSync(wasmBuf, { level: 9 });
  const wasmB64 = wasmDeflate.toString("base64");

  const byokBuf = Buffer.from(byokSrc, "utf8");
  const byokSha256 = sha256Hex(byokBuf);
  const byokDeflate = zlib.deflateRawSync(byokBuf, { level: 9 });
  const byokB64 = byokDeflate.toString("base64");

  const meta = {
    version: "0.3.0",
    mode: "live-codesign",
    wasmRawBytes: wasmBuf.length,
    wasmDeflateBytes: wasmDeflate.length,
    wasmSha256,
    byokRawBytes: byokBuf.length,
    byokDeflateBytes: byokDeflate.length,
    byokSha256,
    epoch: 0,
  };
  const metaJson = safeJsonInline(meta);

  let html = templateRaw;
  html = replaceUniqueLiteral(html, "/*__OE_CSS__*/", css);
  html = replaceUniqueLiteral(html, "/*__OE_WASM_B64__*/", wasmB64);
  html = replaceUniqueLiteral(html, "/*__OE_META__*/", metaJson);
  html = replaceUniqueLiteral(html, "/*__OE_BYOK_B64__*/", byokB64);
  html = replaceUniqueLiteral(html, "/*__OE_HAL_JS__*/", halJs);
  html = replaceUniqueLiteral(html, "/*__OE_TERM_JS__*/", termJs);
  html = replaceUniqueLiteral(html, "/*__OE_CODESIGN_JS__*/", codesignBundle);
  html = replaceUniqueLiteral(html, "/*__OE_LIVE_JS__*/", liveBridge);
  if (!html.endsWith("\n")) html += "\n";

  const htmlBuf = Buffer.from(html, "utf8");
  verifyHtmlOutput(html, htmlBuf, wasmBuf, wasmSha256, byokBuf, byokSha256, meta);

  const htmlSha256 = sha256Hex(htmlBuf);
  const headroom = CAP_HTML_LIVE_BYTES - htmlBuf.length;

  const stats =
    `wasmRaw=${wasmBuf.length}B wasmDeflate=${wasmDeflate.length}B ` +
    `byokRaw=${byokBuf.length}B byokB64=${byokB64.length}B ` +
    `codesign=${Buffer.byteLength(codesignBundle, "utf8")}B ` +
    `liveBridge=${Buffer.byteLength(liveBridge, "utf8")}B ` +
    `html=${htmlBuf.length}B headroom=${headroom}B ` +
    `htmlSha256=${htmlSha256}`;

  if (opts.check) {
    if (fs.existsSync(opts.out)) {
      const diskBuf = fs.readFileSync(opts.out);
      if (Buffer.compare(diskBuf, htmlBuf) !== 0) {
        fail(`on-disk ${opts.out} differs from deterministic build (${sha256Hex(diskBuf)} vs ${htmlSha256})`);
      }
      process.stdout.write(`OK check ${opts.out}: match byte-identical ${stats}\n`);
    } else {
      process.stdout.write(`OK check (in-memory; ${opts.out} not present): ${stats}\n`);
    }
    return;
  }

  fs.mkdirSync(path.dirname(opts.out), { recursive: true });
  fs.writeFileSync(opts.out, htmlBuf);
  process.stdout.write(`OK wrote ${opts.out}: ${stats}\n`);
}

main();
