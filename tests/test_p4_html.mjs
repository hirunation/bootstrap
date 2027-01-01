#!/usr/bin/env node
/**
 * bootstrap v0.1 — Phase P4 Single-HTML Audit (K4 + K7 + Quine + Hygiene)
 * Pure Node.js 20 stdlib. Zero external dependencies.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import zlib from "node:zlib";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WEB_DIR = path.join(ROOT, "web");
const HTML_PATH = path.join(ROOT, "dist", "bootstrap.html");
const WASM_PATH = path.join(ROOT, "build", "libbootstrap-core.wasm");
const HAL_PATH = path.join(WEB_DIR, "hal_browser.js");
const TERM_PATH = path.join(WEB_DIR, "rdc1_term.js");
const SELF_PATH = path.join(ROOT, "tests", "test_p4_html.mjs");

const CAP_HTML_BYTES = 262144;       // 256 KiB hard cap
const CAP_HAL_BYTES = 4608;          // 4.5 KiB raw
const CAP_TERM_BYTES = 34816;        // 34 KiB raw
const INFLATE_CAP_BYTES = 16 * 1024 * 1024; // 16 MiB BOE bomb cap
const BOMB_RAW_BYTES = 20 * 1024 * 1024;    // 20 MiB zero payload
const BOMB_COMPRESSED_MAX = 65536;   // expect ~20 KiB deflate-raw level 9

const ALLOWED_ROOTS = new Set([
  "ctl",
  "ns",
  "clu",
  "net",
  "key",
  "proof",
  "proc",
  "mem",
  "snap",
  "synth",
  "bios",
]);

const KNOWN_ROGUE_ROOTS_RE =
  /(?:^|[\s"'`(=,:])\/(dev|etc|var|tmp|usr|bin|sbin|home|root|opt|sys|mnt|srv|lib|dag|state|vfs)(?:\/|(?=[\s"'`),;:\]]))/g;

// Encoded hygiene patterns: [wordBoundary, base64Pattern]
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

const FORBIDDEN_RES = FORBIDDEN_B64.map(([isWord, b64]) => {
  const pat = Buffer.from(b64, "base64").toString("ascii");
  return new RegExp(isWord ? `\\b${pat}\\b` : pat, "i");
});

const TEXT_EXTS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".css",
  ".html",
  ".htm",
  ".json",
  ".md",
  ".txt",
  ".svg",
]);

function relPath(p) {
  return path.relative(ROOT, p).split(path.sep).join("/");
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function pass(msg) {
  console.log(`[PASS] ${msg}`);
}

function fail(msg) {
  console.error(`[FAIL] ${msg}`);
}

function collectWebTextFiles() {
  const out = [];
  if (!fs.existsSync(WEB_DIR)) return out;
  const walk = (dir) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name, "en")
    );
    for (const ent of entries) {
      if (ent.name === "node_modules" || ent.name === ".git") continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile() && TEXT_EXTS.has(path.extname(ent.name).toLowerCase())) {
        const raw = fs.readFileSync(full);
        if (!raw.includes(0)) out.push(full);
      }
    }
  };
  walk(WEB_DIR);
  return out;
}

function maskWasmB64Payload(text) {
  return text.replace(
    /(__OE_WASM_B64__\s*=\s*['"])[A-Za-z0-9+/=]+(['"])/g,
    "$1<WASM_B64>$2"
  );
}

function stripJsComments(code) {
  let out = "";
  let i = 0;
  const n = code.length;
  let quote = null;
  while (i < n) {
    const ch = code[i];
    if (quote !== null) {
      out += ch;
      if (ch === "\\" && i + 1 < n) {
        out += code[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && i + 1 < n && code[i + 1] === "/") {
      while (i < n && code[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && i + 1 < n && code[i + 1] === "*") {
      i += 2;
      while (i + 1 < n && !(code[i] === "*" && code[i + 1] === "/")) {
        if (code[i] === "\n") out += "\n";
        i += 1;
      }
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function parseMetaTags(html) {
  const tags = [];
  const rx = /<meta\b([^>]*)>/gi;
  let m;
  while ((m = rx.exec(html)) !== null) {
    const attrs = {};
    const attrRx = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
    let am;
    while ((am = attrRx.exec(m[1])) !== null) {
      attrs[am[1].toLowerCase()] = am[2] ?? am[3] ?? am[4] ?? "";
    }
    tags.push(attrs);
  }
  return tags;
}

function extractInlineScripts(html) {
  const scripts = [];
  const rx = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = rx.exec(html)) !== null) {
    const rawAttrs = m[1];
    const hasSrc = /\bsrc\s*=/i.test(rawAttrs);
    const typeMatch = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(rawAttrs);
    const type = (typeMatch?.[1] ?? typeMatch?.[2] ?? typeMatch?.[3] ?? "").trim().toLowerCase();
    scripts.push({ rawAttrs, hasSrc, type, body: m[2] });
  }
  return scripts;
}

function checkSizeCaps() {
  let ok = true;
  const specs = [
    ["dist/bootstrap.html", HTML_PATH, CAP_HTML_BYTES],
    ["web/hal_browser.js", HAL_PATH, CAP_HAL_BYTES],
    ["web/rdc1_term.js", TERM_PATH, CAP_TERM_BYTES],
  ];
  const summary = [];
  for (const [label, filePath, cap] of specs) {
    if (!fs.existsSync(filePath)) {
      fail(`size: missing ${label}`);
      ok = false;
      continue;
    }
    const sz = fs.statSync(filePath).size;
    if (sz <= 0) {
      fail(`size: ${label} is empty`);
      ok = false;
      continue;
    }
    if (sz > cap) {
      fail(`size: ${label} is ${sz} B > cap ${cap} B (+${sz - cap} B)`);
      ok = false;
    } else {
      summary.push(`${label}=${sz}/${cap}B`);
    }
  }
  if (ok) {
    pass(`size_caps: ${summary.join(", ")}`);
  }
  return ok;
}

function checkCspAndZeroNetwork(htmlText, webFiles) {
  let ok = true;

  const metas = parseMetaTags(htmlText);
  const cspMeta = metas.find((a) => (a["http-equiv"] || "").toLowerCase() === "content-security-policy");
  if (!cspMeta || !cspMeta.content) {
    fail("k4_csp: missing <meta http-equiv=\"Content-Security-Policy\" content=\"...\">");
    ok = false;
  } else {
    const csp = cspMeta.content;
    if (!/(?:^|;)\s*connect-src\s+'none'(?:\s*;|$)/i.test(csp)) {
      fail(`k4_csp: CSP missing connect-src 'none' (got: ${csp})`);
      ok = false;
    }
    if (/(?:^|[\s;])'unsafe-eval'(?:[\s;]|$)/i.test(csp)) {
      fail(`k4_csp: CSP must not contain 'unsafe-eval' (got: ${csp})`);
      ok = false;
    }
    if (/https?:\/\/|wss?:\/\/|localhost:/i.test(csp)) {
      fail(`k4_csp: CSP contains external URL or localhost (got: ${csp})`);
      ok = false;
    }
  }

  if (/<script\b[^>]*\bsrc\s*=/i.test(htmlText)) {
    fail("k4_net: found forbidden <script src=...> in dist/bootstrap.html");
    ok = false;
  }
  const linkRx = /<link\b[^>]*>/gi;
  let lm;
  while ((lm = linkRx.exec(htmlText)) !== null) {
    if (/\brel\s*=\s*(?:"[^"]*\bstylesheet\b[^"]*"|'[^']*\bstylesheet\b[^']*'|stylesheet\b)/i.test(lm[0])) {
      fail(`k4_net: found forbidden stylesheet link in dist/bootstrap.html: ${lm[0]}`);
      ok = false;
    }
  }

  const scanTargets = [
    ["dist/bootstrap.html", maskWasmB64Payload(htmlText)],
    ...webFiles.map((fp) => [relPath(fp), fs.readFileSync(fp, "utf8")]),
  ];

  const bannedRules = [
    ["http://", /http:\/\//i],
    ["https://", /https:\/\//i],
    ["ws://", /ws:\/\//i],
    ["wss://", /wss:\/\//i],
    ["localhost:", /localhost:/i],
    ["SharedArrayBuffer", /\bSharedArrayBuffer\b/],
    ["Atomics", /\bAtomics\b/],
    ["fetch(", /\bfetch\s*\(/],
  ];

  for (const [label, content] of scanTargets) {
    const lines = content.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const [name, rx] of bannedRules) {
        if (rx.test(line)) {
          fail(`k4_net: forbidden ${name} in ${label}:${i + 1}`);
          ok = false;
        }
      }
    }
  }

  if (ok) {
    pass(`k4_csp_zero_net: CSP connect-src 'none', 0 external tags/URLs/SAB/Atomics/fetch across dist + ${webFiles.length} web files`);
  }
  return ok;
}

function checkK7BannedArtifacts(htmlText, webFiles) {
  let ok = true;
  const targets = [
    ["dist/bootstrap.html", maskWasmB64Payload(htmlText), true],
    ...webFiles.map((fp) => [
      relPath(fp),
      fs.readFileSync(fp, "utf8"),
      path.basename(fp) !== "pack.mjs",
    ]),
  ];

  const patternRules = [
    ["CBOR", /\bcbor\b/i],
    ["IEEE_CRC32_POLY", /(?:0x)?edb88320/i],
    ["IEEE_CRC32_DEC", /\b3988292384\b/],
    ["10.42.", /\b10\.42\./],
    ["localhost:", /localhost:/i],
    ["data:image/png", /data:image\/png/i],
    ["data:image/raster", /data:image\/(?:jpe?g|webp|gif|bmp)/i],
  ];

  const quotedRootRe = /(["'`])\/([a-z][a-z0-9_-]*)(?=\/|["'`,;\s:?#)])/g;

  for (const [label, rawContent, strictRootCheck] of targets) {
    const lines = rawContent.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const [name, rx] of patternRules) {
        if (rx.test(line)) {
          fail(`k7_audit: banned ${name} in ${label}:${i + 1}`);
          ok = false;
        }
      }
    }

    let rootScanText = rawContent;
    if (label.endsWith(".js") || label.endsWith(".mjs")) {
      rootScanText = stripJsComments(rawContent);
    } else if (label.endsWith(".html")) {
      rootScanText = rawContent.replace(/<!--[\s\S]*?-->/g, (s) => s.replace(/[^\n]/g, " "));
      const inlineScripts = extractInlineScripts(rootScanText);
      rootScanText = inlineScripts.map((s) => stripJsComments(s.body)).join("\n");
    }

    if (strictRootCheck) {
      const rsLines = rootScanText.split("\n");
      for (let i = 0; i < rsLines.length; i += 1) {
        const line = rsLines[i];
        quotedRootRe.lastIndex = 0;
        let qm;
        while ((qm = quotedRootRe.exec(line)) !== null) {
          const seg = qm[2];
          if (!ALLOWED_ROOTS.has(seg)) {
            fail(`k7_audit: rogue root mount '/${seg}' in ${label}:${i + 1}`);
            ok = false;
          }
        }
        KNOWN_ROGUE_ROOTS_RE.lastIndex = 0;
        let rm;
        while ((rm = KNOWN_ROGUE_ROOTS_RE.exec(line)) !== null) {
          fail(`k7_audit: rogue root prefix '/${rm[1]}' in ${label}:${i + 1}`);
          ok = false;
        }
      }
    } else {
      const rsLines = rootScanText.split("\n");
      for (let i = 0; i < rsLines.length; i += 1) {
        const line = rsLines[i];
        KNOWN_ROGUE_ROOTS_RE.lastIndex = 0;
        let rm;
        while ((rm = KNOWN_ROGUE_ROOTS_RE.exec(line)) !== null) {
          fail(`k7_audit: rogue root prefix '/${rm[1]}' in ${label}:${i + 1}`);
          ok = false;
        }
      }
    }
  }

  if (ok) {
    pass("k7_audit: 0 CBOR, 0 IEEE CRC32, 0 10.42.*, 0 localhost:*, 0 rogue roots, 0 data:image/png");
  }
  return ok;
}

function checkQuineIntegrity(htmlText) {
  let ok = true;
  const requiredMarkers = [
    ["<!doctype html>", /<!doctype\s+html>/i],
    ["<html>", /<html\b/i],
    ["</html>", /<\/html>/i],
    ["<head>", /<head\b/i],
    ["</head>", /<\/head>/i],
    ["<body>", /<body\b/i],
    ["</body>", /<\/body>/i],
    ["oe-root mount", /id\s*=\s*["']oe-root["']/i],
  ];
  for (const [name, rx] of requiredMarkers) {
    if (!rx.test(htmlText)) {
      fail(`quine: missing ${name} in dist/bootstrap.html`);
      ok = false;
    }
  }

  const scripts = extractInlineScripts(htmlText);
  if (scripts.length === 0) {
    fail("quine: zero inline <script> blocks found in dist/bootstrap.html");
    ok = false;
  }

  let jsChecked = 0;
  for (let i = 0; i < scripts.length; i += 1) {
    const s = scripts[i];
    if (s.hasSrc) {
      fail(`quine: script #${i} has forbidden src attribute`);
      ok = false;
      continue;
    }
    if (s.type && s.type !== "text/javascript" && s.type !== "application/javascript") {
      if (s.type === "module") {
        fail(`quine: script #${i} uses type="module" (classic inline script required for file://)`);
        ok = false;
      }
      continue;
    }
    try {
      new vm.Script(s.body, { filename: `dist/bootstrap.html#script-${i}` });
      // Also confirm classic Function parse parity
      new Function(s.body);
      jsChecked += 1;
    } catch (err) {
      fail(`quine: inline script #${i} JS syntax error: ${err.message}`);
      ok = false;
    }
  }

  if (jsChecked === 0) {
    fail("quine: no executable inline JS scripts validated");
    ok = false;
  }

  if (ok) {
    pass(`quine_integrity: valid HTML shell, oe-root mounted, ${jsChecked} inline JS block(s) parsed cleanly`);
  }
  return ok;
}

function loadHalSandbox(streamStats = null) {
  const halCode = fs.readFileSync(HAL_PATH, "utf8");
  const noop = () => {};
  const WrappedDecompressionStream = streamStats
    ? class TrackedDecompressionStream extends DecompressionStream {
        constructor(format) {
          super(format);
          const origGetReader = this.readable.getReader.bind(this.readable);
          this.readable.getReader = (...args) => {
            const reader = origGetReader(...args);
            const origRead = reader.read.bind(reader);
            const origCancel = reader.cancel.bind(reader);
            reader.read = async () => {
              const res = await origRead();
              if (!res.done && res.value) {
                streamStats.bytes += res.value.byteLength;
                streamStats.chunks += 1;
              }
              return res;
            };
            reader.cancel = (...cArgs) => {
              streamStats.cancelled = true;
              return origCancel(...cArgs);
            };
            return reader;
          };
        }
      }
    : DecompressionStream;
  const ctxObj = {
    DecompressionStream: WrappedDecompressionStream,
    CompressionStream,
    ReadableStream,
    WritableStream,
    TransformStream,
    Response,
    Headers,
    Blob,
    URL,
    TextDecoder,
    TextEncoder,
    AbortController,
    AbortSignal,
    WebAssembly,
    atob,
    btoa,
    crypto,
    performance,
    console: { log: noop, warn: noop, error: noop, info: noop, debug: noop },
    setTimeout,
    clearTimeout,
    queueMicrotask,
    Uint8Array,
    Int8Array,
    Uint16Array,
    Int16Array,
    Uint32Array,
    Int32Array,
    BigInt64Array,
    BigUint64Array,
    ArrayBuffer,
    DataView,
    Error,
    TypeError,
    RangeError,
    Promise,
    Map,
    Set,
    Math,
    Number,
    String,
    Boolean,
    Object,
    Array,
    JSON,
    location: { protocol: "file:", href: "file:///bootstrap.html", hash: "" },
    navigator: { hardwareConcurrency: 4 },
    document: {
      getElementById: () => null,
      createElement: () => ({ style: {}, setAttribute: noop, appendChild: noop }),
    },
    addEventListener: noop,
    removeEventListener: noop,
  };
  ctxObj.globalThis = ctxObj;
  ctxObj.window = ctxObj;
  ctxObj.self = ctxObj;
  const ctx = vm.createContext(ctxObj);
  vm.runInContext(halCode, ctx, { filename: "web/hal_browser.js" });
  const oehal = ctx.OEHAL || ctx.window.OEHAL || ctx.globalThis.OEHAL;
  return oehal;
}

async function checkWasmRoundtripAndBomb(htmlText) {
  let ok = true;

  if (!fs.existsSync(WASM_PATH)) {
    fail(`wasm_rt: missing ${relPath(WASM_PATH)}`);
    return false;
  }
  const coreBytes = fs.readFileSync(WASM_PATH);
  const coreSha = sha256Hex(coreBytes);

  const b64Match =
    /(?:window\.|globalThis\.|(?:const|let|var)\s+)?__OE_WASM_B64__\s*=\s*(['"])([A-Za-z0-9+/=]+)\1/.exec(
      htmlText
    );
  if (!b64Match) {
    fail("wasm_rt: __OE_WASM_B64__ assignment not found in dist/bootstrap.html");
    return false;
  }
  const b64 = b64Match[2];
  const compressed = new Uint8Array(Buffer.from(b64, "base64"));
  if (compressed.byteLength === 0) {
    fail("wasm_rt: decoded __OE_WASM_B64__ is empty");
    return false;
  }

  // Optional metadata cross-check if window.__OE_META__ is present
  const metaMatch = /(?:window\.|globalThis\.)?__OE_META__\s*=\s*(\{[^\n;]*\})\s*;?/.exec(htmlText);
  if (metaMatch) {
    try {
      const meta = vm.runInNewContext(`(${metaMatch[1]})`, Object.create(null));
      if (meta.epoch !== 0) {
        fail(`wasm_rt: __OE_META__.epoch=${meta.epoch} != 0`);
        ok = false;
      }
      if (meta.wasmSha256 && meta.wasmSha256 !== coreSha) {
        fail(`wasm_rt: __OE_META__.wasmSha256 mismatch (${meta.wasmSha256} != ${coreSha})`);
        ok = false;
      }
      if (typeof meta.wasmRawBytes === "number" && meta.wasmRawBytes !== coreBytes.length) {
        fail(`wasm_rt: __OE_META__.wasmRawBytes=${meta.wasmRawBytes} != ${coreBytes.length}`);
        ok = false;
      }
      if (typeof meta.wasmDeflateBytes === "number" && meta.wasmDeflateBytes !== compressed.byteLength) {
        fail(`wasm_rt: __OE_META__.wasmDeflateBytes=${meta.wasmDeflateBytes} != ${compressed.byteLength}`);
        ok = false;
      }
    } catch (err) {
      fail(`wasm_rt: failed parsing __OE_META__: ${err.message}`);
      ok = false;
    }
  }

  let oehal;
  try {
    oehal = loadHalSandbox();
  } catch (err) {
    fail(`wasm_rt: failed loading web/hal_browser.js in VM sandbox: ${err.message}`);
    return false;
  }
  if (!oehal || typeof oehal.inflateCapped !== "function") {
    fail("wasm_rt: OEHAL.inflateCapped function not exported by web/hal_browser.js");
    return false;
  }

  // Roundtrip inflate via OEHAL.inflateCapped
  let inflated;
  try {
    inflated = await oehal.inflateCapped(compressed, INFLATE_CAP_BYTES);
  } catch (err) {
    fail(`wasm_rt: OEHAL.inflateCapped(__OE_WASM_B64__) threw: ${err.message}`);
    return false;
  }
  const inflatedBytes =
    inflated instanceof Uint8Array
      ? inflated
      : ArrayBuffer.isView(inflated)
        ? new Uint8Array(inflated.buffer, inflated.byteOffset, inflated.byteLength)
        : inflated instanceof ArrayBuffer
          ? new Uint8Array(inflated)
          : null;
  if (!inflatedBytes) {
    fail("wasm_rt: OEHAL.inflateCapped did not return binary view/ArrayBuffer");
    return false;
  }

  const validWasm = WebAssembly.validate(inflatedBytes);
  const inflatedSha = sha256Hex(inflatedBytes);
  if (!validWasm) {
    fail("wasm_rt: WebAssembly.validate(inflated) returned false");
    ok = false;
  }
  if (inflatedSha !== coreSha) {
    fail(`wasm_rt: SHA-256 mismatch inflated=${inflatedSha} core=${coreSha}`);
    ok = false;
  }
  if (ok) {
    pass(
      `wasm_roundtrip: b64=${b64.length}ch -> deflate=${compressed.byteLength}B -> wasm=${inflatedBytes.byteLength}B, valid=true, sha256=${inflatedSha.slice(0, 16)}`
    );
  }

  // Real deflate-raw bomb: 20 MiB zeros -> ~20 KiB compressed
  let bomb;
  {
    const zeros = Buffer.alloc(BOMB_RAW_BYTES, 0);
    bomb = new Uint8Array(zlib.deflateRawSync(zeros, { level: 9 }));
  }
  if (bomb.byteLength >= BOMB_COMPRESSED_MAX) {
    fail(`boe_bomb: generated bomb too large (${bomb.byteLength} B >= ${BOMB_COMPRESSED_MAX} B)`);
    return false;
  }

  const bombStats = { bytes: 0, chunks: 0, cancelled: false };
  const bombHal = loadHalSandbox(bombStats);
  let bombThrew = false;
  let bombErrMsg = "";
  let bombResolvedLen = -1;
  try {
    const out = await bombHal.inflateCapped(bomb, INFLATE_CAP_BYTES);
    bombResolvedLen = out?.byteLength ?? -2;
  } catch (err) {
    bombThrew = true;
    bombErrMsg = `${err?.code ?? ""} ${err?.message ?? String(err)}`.trim();
  }

  if (!bombThrew) {
    fail(`boe_bomb: expected BOE_BOMB abort, but inflateCapped resolved (len=${bombResolvedLen})`);
    return false;
  }
  if (!/BOE_BOMB/.test(bombErrMsg)) {
    fail(`boe_bomb: threw unexpected error without BOE_BOMB marker: ${bombErrMsg}`);
    return false;
  }
  if (bombStats.bytes <= 0 || bombStats.bytes >= BOMB_RAW_BYTES || bombStats.bytes > INFLATE_CAP_BYTES + 1048576) {
    fail(
      `boe_bomb: stream did not abort promptly at 16MiB cap (read=${bombStats.bytes} B across ${bombStats.chunks} chunks, cancelled=${bombStats.cancelled})`
    );
    return false;
  }
  if (!bombStats.cancelled) {
    fail(`boe_bomb: reader.cancel() was not called on 16MiB abort (read=${bombStats.bytes} B)`);
    return false;
  }

  // Confirm small-cap mid-stream abort stops well below 1 MiB
  const smallStats = { bytes: 0, chunks: 0, cancelled: false };
  const smallHal = loadHalSandbox(smallStats);
  let smallThrew = false;
  try {
    await smallHal.inflateCapped(bomb, 131072);
  } catch (err) {
    smallThrew = /BOE_BOMB/.test(`${err?.code ?? ""} ${err?.message ?? String(err)}`);
  }
  if (!smallThrew || !smallStats.cancelled || smallStats.bytes > 524288) {
    fail(
      `boe_bomb: 128 KiB cap failed mid-stream abort (threw=${smallThrew}, cancelled=${smallStats.cancelled}, read=${smallStats.bytes} B)`
    );
    return false;
  }

  pass(
    `boe_bomb: ${bomb.byteLength}B -> 20MiB bomb aborted mid-stream with BOE_BOMB (16MiB cap: read=${bombStats.bytes}B/${bombStats.chunks}ch cancelled=true; 128KiB cap: read=${smallStats.bytes}B/${smallStats.chunks}ch cancelled=true)`
  );
  return ok;
}

function checkHygiene(webFiles) {
  let ok = true;
  const targets = [...webFiles, SELF_PATH];
  if (fs.existsSync(HTML_PATH)) targets.push(HTML_PATH);

  let scanned = 0;
  for (const fp of targets) {
    if (!fs.existsSync(fp)) continue;
    const raw = fs.readFileSync(fp);
    const label = relPath(fp);
    if (raw.includes(0)) continue;
    const text = raw.toString("utf8");
    scanned += 1;

    if (fp !== HTML_PATH) {
      if (raw.includes(Buffer.from("\r\n"))) {
        fail(`hygiene: CRLF line ending in ${label}`);
        ok = false;
      }
      if (text.length > 0 && !text.endsWith("\n")) {
        fail(`hygiene: missing trailing newline in ${label}`);
        ok = false;
      }
    }

    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const rx of FORBIDDEN_RES) {
        const m = rx.exec(line);
        if (m) {
          fail(`hygiene: forbidden term in ${label}:${i + 1} (len=${m[0].length})`);
          ok = false;
        }
      }
    }
  }

  if (ok) {
    pass(`hygiene: 0 forbidden terms across ${scanned} file(s)`);
  }
  return ok;
}

async function main() {
  const webFiles = collectWebTextFiles();
  const results = [];

  results.push(["size_caps", checkSizeCaps()]);

  if (fs.existsSync(HTML_PATH)) {
    const htmlText = fs.readFileSync(HTML_PATH, "utf8");
    results.push(["k4_csp_zero_net", checkCspAndZeroNetwork(htmlText, webFiles)]);
    results.push(["k7_audit", checkK7BannedArtifacts(htmlText, webFiles)]);
    results.push(["quine_integrity", checkQuineIntegrity(htmlText)]);
    results.push(["wasm_roundtrip_and_bomb", await checkWasmRoundtripAndBomb(htmlText)]);
  } else {
    fail(`missing ${relPath(HTML_PATH)} (run make html first)`);
    results.push(["k4_csp_zero_net", false]);
    results.push(["k7_audit", false]);
    results.push(["quine_integrity", false]);
    results.push(["wasm_roundtrip_and_bomb", false]);
  }

  results.push(["hygiene", checkHygiene(webFiles)]);

  const passed = results.filter(([, v]) => v).length;
  const total = results.length;
  console.log(`=== P4 HTML/K4/K7 GATES: ${passed}/${total} passed ===`);
  process.exitCode = passed === total ? 0 : 1;
}

main().catch((err) => {
  fail(`unexpected error: ${err.stack || err.message}`);
  process.exit(1);
});
