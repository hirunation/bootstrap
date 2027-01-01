#!/usr/bin/env node
/*
 * bootstrap v0.1 — Deterministic Single-HTML Bundler (web/pack.mjs)
 * Pure Node 20 stdlib · zero npm dependencies · zero timestamps · zero CDNs
 * Hard CI cap: dist/bootstrap.html <= 262,144 B (256 KiB)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(SCRIPT_DIR, "..");

const CAP_HTML_BASE_BYTES = 262144; // 256 KiB hard gate
const CAP_CORE_WASM_BYTES = 131072; // 128 KiB core WASM gate
const MAX_INFLATE_BYTES = 1048576;  // 1 MiB round-trip safety bound
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

const EXPECTED_CSP =
  "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; " +
  "style-src 'unsafe-inline'; connect-src 'none'; img-src data: blob:; worker-src blob:;";

const MARKERS = [
  "/*__OE_CSS__*/",
  "/*__OE_WASM_B64__*/",
  "/*__OE_META__*/",
  "/*__OE_HAL_JS__*/",
  "/*__OE_TERM_JS__*/",
];

// Encoded repository hygiene patterns (word-boundary flag, base64 pattern)
const FORBIDDEN_B64 = [
  [false, "bm9lbWE="],
  [false, "c292ZXJlaWdu"],
  [false, "c292cm9vdA=="],
  [false, "ZXZvbHV0aW9u"],
  [false, "dGhpbmtpbmcgZmFybQ=="],
  [false, "ZGVzay9mYXJt"],
  [true, "cjItZDA="],
  [true, "c2Nhcg=="],
  [false, "ZGFlbW9u"],
  [true, "UygwWzEtOV18MVswLTldfDIwKQ=="],
];

const FORBIDDEN_RES = FORBIDDEN_B64.map(([wordBound, b64]) => {
  const pat = Buffer.from(b64, "base64").toString("ascii");
  return new RegExp(wordBound ? `\\b${pat}\\b` : pat, "i");
});

const EXTERNAL_URL_RES = [
  { name: "external scheme", re: /(?:https?|wss?|ftp):\/\//i },
  { name: "loopback host", re: /\blocal(?:host)\b/i },
  { name: "loopback ipv4", re: /\b127\.0\.0\.1\b/ },
  { name: "google fonts", re: /fonts\.google(?:apis|static)\.com/i },
  { name: "cdn host", re: /\b(?:unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com)\b/i },
];

function fail(msg) {
  process.stderr.write(`pack.mjs: error: ${msg}\n`);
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

function parseArgs(argv) {
  const opts = {
    out: path.join(ROOT, "dist", "bootstrap.html"),
    wasm: path.join(ROOT, "build", "libbootstrap-core.wasm"),
    template: path.join(ROOT, "web", "template.html"),
    hal: path.join(ROOT, "web", "hal_browser.js"),
    term: path.join(ROOT, "web", "rdc1_term.js"),
    css: path.join(ROOT, "web", "rdc1_style.css"),
    check: false,
    allowLargeWasm: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--check") {
      opts.check = true;
    } else if (arg === "--allow-large-wasm") {
      opts.allowLargeWasm = true;
    } else if (arg === "--out" || arg === "--wasm" || arg === "--template" ||
               arg === "--hal" || arg === "--term" || arg === "--css") {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        fail(`missing value for ${arg}`);
      }
      const key = arg.slice(2);
      opts[key] = path.resolve(process.cwd(), next);
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      process.stdout.write(
        "Usage: node web/pack.mjs [--out <path>] [--check]\n" +
        "       [--wasm <path>] [--template <path>] [--hal <path>]\n" +
        "       [--term <path>] [--css <path>] [--allow-large-wasm]\n"
      );
      process.exit(0);
    } else {
      fail(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

function readRequired(filePath, label, binary) {
  if (!fs.existsSync(filePath)) {
    fail(`missing ${label}: ${filePath}`);
  }
  return binary ? fs.readFileSync(filePath) : fs.readFileSync(filePath, "utf8");
}

function verifyHtmlOutput(html, htmlBuf, wasmBuf, wasmSha256, metaExpected) {
  if (htmlBuf.length > CAP_HTML_BASE_BYTES) {
    fail(
      `HTML bundle ${htmlBuf.length} B exceeds hard cap ${CAP_HTML_BASE_BYTES} B (256 KiB)`
    );
  }

  for (const marker of MARKERS) {
    if (html.includes(marker)) {
      fail(`unreplaced template marker remained in output: ${marker}`);
    }
  }

  if (!html.includes(`content="${EXPECTED_CSP}"`)) {
    fail("strict inline-only Content-Security-Policy meta tag missing or altered");
  }

  if (!html.includes('<div id="oe-root"></div>')) {
    fail("missing <div id=\"oe-root\"></div> mount container");
  }

  const scriptOpens = (html.match(/<script\b/gi) || []).length;
  const scriptCloses = (html.match(/<\/script>/gi) || []).length;
  if (scriptOpens !== 3 || scriptCloses !== 3) {
    fail(`expected exactly 3 inline <script> blocks, found open=${scriptOpens} close=${scriptCloses}`);
  }

  const styleOpens = (html.match(/<style\b/gi) || []).length;
  const styleCloses = (html.match(/<\/style>/gi) || []).length;
  if (styleOpens !== 1 || styleCloses !== 1) {
    fail(`expected exactly 1 inline <style> block, found open=${styleOpens} close=${styleCloses}`);
  }

  for (const { name, re } of EXTERNAL_URL_RES) {
    const m = re.exec(html);
    if (m) {
      fail(`forbidden ${name} detected in output bundle near offset ${m.index}: ${m[0]}`);
    }
  }

  for (const re of FORBIDDEN_RES) {
    const m = re.exec(html);
    if (m) {
      fail(`hygiene violation detected in output bundle near offset ${m.index}`);
    }
  }

  // Round-trip verify embedded WASM base64 deflate-raw payload against input WASM
  const b64Matches = [...html.matchAll(/window\.__OE_WASM_B64__\s*=\s*"([A-Za-z0-9+/=]+)"\s*;/g)];
  if (b64Matches.length !== 1) {
    fail(`expected 1 embedded window.__OE_WASM_B64__ literal, found ${b64Matches.length}`);
  }
  const embeddedB64 = b64Matches[0][1];
  const embeddedDeflate = Buffer.from(embeddedB64, "base64");
  if (embeddedDeflate.toString("base64") !== embeddedB64) {
    fail("embedded base64 payload is not canonical RFC 4648 base64");
  }
  const roundTrip = zlib.inflateRawSync(embeddedDeflate, {
    maxOutputLength: MAX_INFLATE_BYTES,
  });
  const roundTripSha256 = sha256Hex(roundTrip);
  if (roundTrip.length !== wasmBuf.length ||
      roundTripSha256 !== wasmSha256 ||
      Buffer.compare(roundTrip, wasmBuf) !== 0) {
    fail(
      `round-trip WASM mismatch: got len=${roundTrip.length} sha256=${roundTripSha256}, ` +
      `expected len=${wasmBuf.length} sha256=${wasmSha256}`
    );
  }

  // Verify embedded metadata block parses cleanly and stays deterministic
  const metaMatch = /window\.__OE_META__\s*=\s*(\{[^\n;]*\})\s*;/.exec(html);
  if (!metaMatch) {
    fail("missing or malformed window.__OE_META__ JSON literal");
  }
  const parsedMeta = JSON.parse(metaMatch[1]);
  for (const [k, v] of Object.entries(metaExpected)) {
    if (parsedMeta[k] !== v) {
      fail(`metadata mismatch for ${k}: got ${String(parsedMeta[k])}, expected ${String(v)}`);
    }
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

  const templateRaw = readRequired(opts.template, "template HTML", false).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const halJs = normalizeText(readRequired(opts.hal, "HAL JS", false));
  const termJs = normalizeText(readRequired(opts.term, "terminal JS", false));
  const css = normalizeText(readRequired(opts.css, "stylesheet CSS", false));

  if (halJs.length === 0) fail("HAL JS is empty");
  if (termJs.length === 0) fail("terminal JS is empty");

  guardClosingTag(halJs, "script", opts.hal);
  guardClosingTag(termJs, "script", opts.term);
  guardClosingTag(css, "style", opts.css);

  const wasmSha256 = sha256Hex(wasmBuf);
  const wasmDeflate = zlib.deflateRawSync(wasmBuf, { level: 9 });
  const wasmB64 = wasmDeflate.toString("base64");

  const meta = {
    version: "0.1.0",
    wasmRawBytes: wasmBuf.length,
    wasmDeflateBytes: wasmDeflate.length,
    wasmSha256,
    epoch: 0,
  };
  const metaJson = safeJsonInline(meta);

  let html = templateRaw;
  html = replaceUniqueLiteral(html, "/*__OE_CSS__*/", css);
  html = replaceUniqueLiteral(html, "/*__OE_WASM_B64__*/", wasmB64);
  html = replaceUniqueLiteral(html, "/*__OE_META__*/", metaJson);
  html = replaceUniqueLiteral(html, "/*__OE_HAL_JS__*/", halJs);
  html = replaceUniqueLiteral(html, "/*__OE_TERM_JS__*/", termJs);
  if (!html.endsWith("\n")) {
    html += "\n";
  }

  const htmlBuf = Buffer.from(html, "utf8");
  verifyHtmlOutput(html, htmlBuf, wasmBuf, wasmSha256, meta);

  const htmlSha256 = sha256Hex(htmlBuf);
  const headroom = CAP_HTML_BASE_BYTES - htmlBuf.length;

  if (opts.check) {
    if (fs.existsSync(opts.out)) {
      const diskBuf = fs.readFileSync(opts.out);
      if (Buffer.compare(diskBuf, htmlBuf) !== 0) {
        fail(
          `on-disk ${opts.out} (${diskBuf.length} B, sha256=${sha256Hex(diskBuf)}) ` +
          `differs from deterministic build (${htmlBuf.length} B, sha256=${htmlSha256})`
        );
      }
      process.stdout.write(
        `OK check ${opts.out}: match byte-identical ` +
        `wasmRaw=${wasmBuf.length}B wasmDeflate=${wasmDeflate.length}B b64=${wasmB64.length}B ` +
        `css=${css.length}B hal=${halJs.length}B term=${termJs.length}B ` +
        `html=${htmlBuf.length}B headroom=${headroom}B ` +
        `wasmSha256=${wasmSha256} htmlSha256=${htmlSha256}\n`
      );
    } else {
      process.stdout.write(
        `OK check (in-memory; ${opts.out} not present): ` +
        `wasmRaw=${wasmBuf.length}B wasmDeflate=${wasmDeflate.length}B b64=${wasmB64.length}B ` +
        `css=${css.length}B hal=${halJs.length}B term=${termJs.length}B ` +
        `html=${htmlBuf.length}B headroom=${headroom}B ` +
        `wasmSha256=${wasmSha256} htmlSha256=${htmlSha256}\n`
      );
    }
    return;
  }

  fs.mkdirSync(path.dirname(opts.out), { recursive: true });
  fs.writeFileSync(opts.out, htmlBuf);

  process.stdout.write(
    `OK wrote ${opts.out}: ` +
    `wasmRaw=${wasmBuf.length}B wasmDeflate=${wasmDeflate.length}B b64=${wasmB64.length}B ` +
    `css=${css.length}B hal=${halJs.length}B term=${termJs.length}B ` +
    `html=${htmlBuf.length}B headroom=${headroom}B ` +
    `wasmSha256=${wasmSha256} htmlSha256=${htmlSha256}\n`
  );
}

main();
