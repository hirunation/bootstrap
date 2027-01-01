#!/usr/bin/env node
/**
 * bootstrap v0.1 — Phase P5 Edge & Security Compliance Gates (G1-G7 + Hygiene)
 * Pure Node.js 20 stdlib. Zero external dependencies.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import zlib from "node:zlib";

import {
  CSP_PROFILES,
  DECIDE_LADDER,
  DEFAULT_POW_BITS,
  EMIT_LADDER,
  blake3Hash,
  createEdgeServer,
  leadingZeroBits,
  redactSecrets,
  solvePow,
} from "../edge/server.mjs";

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EDGE_DIR = path.join(ROOT, "edge");
const WEB_DIR = path.join(ROOT, "web");
const DOCS_DIR = path.join(ROOT, "docs");
const BYOK_WORKER_PATH = path.join(EDGE_DIR, "byok_worker.js");
const PREFIX_PATH = path.join(EDGE_DIR, "prefix_v1.json");
const SERVER_PATH = path.join(EDGE_DIR, "server.mjs");
const K6_PATH = path.join(ROOT, "tests", "test_k6_tokens.mjs");
const SELF_PATH = path.join(ROOT, "tests", "test_p5_edge_gates.mjs");
const HTML_PATH = path.join(ROOT, "dist", "bootstrap.html");
const CLI_BIN = path.join(ROOT, "build", "bin", "bootstrap");
const CORE_WASM = path.join(ROOT, "build", "libbootstrap-core.wasm");
const P3_WASM = path.join(ROOT, "build", "libbootstrap-p3.wasm");
const HAL_JS = path.join(WEB_DIR, "hal_browser.js");

const CAP_BYOK_GZ_BYTES = 3072; // <= 3 KiB gzip-9 wire cap
const DELTA_TOK_CAP = 60;

// Constructed dynamically so self-scans stay 100% clean.
const SENTINEL_KEY = ["AQ", "TEST_SENTINEL_DO_NOT_ECHO_999"].join(".");
const KEY_PATTERNS = [
  ["AQ_KEY", new RegExp(["A", "Q", "\\.", "[A-Za-z0-9_-]{12,}"].join(""))],
  ["AIZA_KEY", new RegExp(["A", "Iza", "[0-9A-Za-z_-]{20,}"].join(""))],
  ["SK_KEY", new RegExp(["s", "k-", "[A-Za-z0-9_-]{20,}"].join(""))],
];
const DEP_MODEL_PATTERNS = [
  ["gem4a", new RegExp(["gemini", "4", "argon"].join("-"), "i")],
  ["gem25", new RegExp(["gemini", "2\\.5"].join("-") + "-", "i")],
  ["gem20", new RegExp(["gemini", "2\\.0"].join("-") + "-", "i")],
  ["gem15", new RegExp(["gemini", "1\\.5"].join("-") + "-", "i")],
];
const DEPRECATED_FIELDS = [
  "cached_content",
  "response_mime_type",
  "response_modalities",
];
const FORBIDDEN_BYOK_STORAGE = [
  "localStorage",
  "sessionStorage",
  "indexedDB",
  "document.cookie",
];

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

const SKIP_DIRS = new Set(["node_modules", ".git", "__pycache__", "build"]);

function rel(p) {
  return path.relative(ROOT, p).split(path.sep).join("/");
}

function pass(msg) {
  console.log(`[PASS] ${msg}`);
}

function fail(msg) {
  console.error(`[FAIL] ${msg}`);
}

function walkTextFiles(entryPath, out = []) {
  if (!fs.existsSync(entryPath)) return out;
  const st = fs.statSync(entryPath);
  if (st.isFile()) {
    const raw = fs.readFileSync(entryPath);
    if (!raw.includes(0)) out.push(entryPath);
    return out;
  }
  if (!st.isDirectory()) return out;
  const ents = fs.readdirSync(entryPath, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name, "en")
  );
  for (const ent of ents) {
    if (SKIP_DIRS.has(ent.name)) continue;
    walkTextFiles(path.join(entryPath, ent.name), out);
  }
  return out;
}

async function listenLocal(opts = {}) {
  const server = createEdgeServer(opts);
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const close = () => new Promise((resolve) => server.close(() => resolve()));
  return { server, baseUrl, close };
}

async function getChallengeAndSolve(baseUrl, bitsOverride = null) {
  const chRes = await fetch(`${baseUrl}/api/challenge`);
  if (chRes.status !== 200) {
    throw new Error(`challenge status=${chRes.status}`);
  }
  const chJson = await chRes.json();
  const bits = bitsOverride ?? chJson.bits ?? DEFAULT_POW_BITS;
  const solved = solvePow(chJson.challenge, bits);
  return { chJson, solved };
}

async function postOracle(baseUrl, route, body, headers = {}, query = "") {
  const res = await fetch(`${baseUrl}/api/oracle/${route}${query}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

function powHeaders(solved) {
  return {
    "x-bootstrap-pow-challenge": solved.challenge,
    "x-bootstrap-pow-nonce": solved.nonce,
  };
}

function runSubprocess(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd: opts.cwd || ROOT,
      env: opts.env || process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
    child.on("error", reject);
    child.on("close", (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

function loadByokWorkerSandbox(fetchImpl) {
  const code = fs.readFileSync(BYOK_WORKER_PATH, "utf8");
  let handler = null;
  const posted = [];
  const ctxObj = {
    fetch: fetchImpl,
    TextEncoder,
    TextDecoder,
    AbortSignal,
    URL,
    Uint8Array,
    Set,
    Array,
    Object,
    String,
    Number,
    JSON,
    Math,
    Promise,
    Error,
    addEventListener: (ev, fn) => {
      if (ev === "message") handler = fn;
    },
    postMessage: (msg) => {
      posted.push(msg);
    },
  };
  ctxObj.self = ctxObj;
  ctxObj.globalThis = ctxObj;
  vm.runInNewContext(code, ctxObj, { filename: "edge/byok_worker.js" });
  const rpc = async (msg) => {
    const before = posted.length;
    handler({ data: msg });
    for (let i = 0; i < 200; i += 1) {
      if (posted.length > before) return posted[posted.length - 1];
      await new Promise((r) => setImmediate(r));
    }
    throw new Error(`byok_worker timed out on ${msg.type}`);
  };
  return { rpc };
}

async function pickFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const addr = s.address();
      const port = addr && typeof addr === "object" ? addr.port : 0;
      s.close(() => resolve(port));
    });
  });
}

async function testChildServerNoKeyEcho() {
  const port = await pickFreePort();
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [SERVER_PATH], {
      cwd: ROOT,
      env: {
        ...process.env,
        HOST: "127.0.0.1",
        PORT: String(port),
        GEMINI_API_KEY: SENTINEL_KEY,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const finish = (ok, detail) => {
      if (settled) return;
      settled = true;
      child.kill("SIGTERM");
      resolve({ ok, detail, stdout, stderr });
    };
    const timer = setTimeout(() => finish(false, "child server startup timeout"), 5000);
    child.stdout.on("data", async (chunk) => {
      stdout += chunk.toString("utf8");
      const line = stdout.split("\n").find((l) => l.trim().startsWith("{"));
      if (!line || settled) return;
      try {
        const meta = JSON.parse(line);
        const boundPort = meta.port && meta.port > 0 ? meta.port : port;
        const hRes = await fetch(`http://127.0.0.1:${boundPort}/api/health`);
        const hText = await hRes.text();
        clearTimeout(timer);
        const leaked = stdout.includes(SENTINEL_KEY) || stderr.includes(SENTINEL_KEY) || hText.includes(SENTINEL_KEY);
        finish(!leaked && hRes.status === 200, leaked ? "sentinel key echoed by subprocess" : `health=${hRes.status}`);
      } catch (err) {
        clearTimeout(timer);
        finish(false, err.message);
      }
    });
    child.stderr.on("data", (chunk) => { stderr += chunk.toString("utf8"); });
    child.on("error", (err) => {
      clearTimeout(timer);
      finish(false, err.message);
    });
  });
}

function hasDeprecatedFields(obj) {
  const hits = [];
  const visit = (v, prefix) => {
    if (!v || typeof v !== "object") return;
    if (Array.isArray(v)) {
      v.forEach((item, idx) => visit(item, `${prefix}[${idx}]`));
      return;
    }
    for (const [k, val] of Object.entries(v)) {
      if (DEPRECATED_FIELDS.includes(k)) hits.push(`${prefix}${k}`);
      visit(val, `${prefix}${k}.`);
    }
  };
  visit(obj, "");
  return hits;
}

async function runG1() {
  let ok = true;
  const targets = [
    path.join(ROOT, "README.md"),
    path.join(ROOT, "Makefile"),
    DOCS_DIR,
    path.join(ROOT, "include"),
    path.join(ROOT, "src"),
    path.join(ROOT, "lean"),
    WEB_DIR,
    EDGE_DIR,
    path.join(ROOT, "tests"),
    HTML_PATH,
  ];
  const files = [];
  for (const t of targets) walkTextFiles(t, files);
  const uniqFiles = [...new Set(files)];

  for (const fp of uniqFiles) {
    const text = fs.readFileSync(fp, "utf8");
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      for (const [name, rx] of KEY_PATTERNS) {
        if (rx.test(lines[i])) {
          fail(`G1: ${name} pattern matched in ${rel(fp)}:${i + 1}`);
          ok = false;
        }
      }
    }
  }

  // Test redactSecrets directly
  const redacted = redactSecrets(`err ${SENTINEL_KEY} Bearer ${SENTINEL_KEY}`, SENTINEL_KEY);
  if (redacted.includes(SENTINEL_KEY)) {
    fail("G1: redactSecrets failed to strip sentinel key");
    ok = false;
  }

  // Test in-process server with fake sentinel key + throwing mock client
  const mockFail = {
    decisions: {
      create: async () => { throw new Error(`upstream rejected ${SENTINEL_KEY}`); },
    },
    interactions: {
      create: async () => { throw new Error(`upstream rejected ${SENTINEL_KEY}`); },
    },
  };
  const srv = await listenLocal({ apiKey: SENTINEL_KEY, aiClient: mockFail, powBits: DEFAULT_POW_BITS });
  try {
    const hText = await (await fetch(`${srv.baseUrl}/api/health`)).text();
    const cText = await (await fetch(`${srv.baseUrl}/api/challenge`)).text();
    const qText = await (await fetch(`${srv.baseUrl}/api/health?api_key=${encodeURIComponent(SENTINEL_KEY)}`)).text();
    const noPow = await postOracle(srv.baseUrl, "emit", { mode: 2 });
    const { solved } = await getChallengeAndSolve(srv.baseUrl);
    const errRes = await postOracle(srv.baseUrl, "emit", { mode: 2 }, powHeaders(solved));
    const blobs = [
      ["health", hText],
      ["challenge", cText],
      ["query_reject", qText],
      ["pow_reject", noPow.text],
      ["upstream_error", errRes.text],
      ["edgeMeta", JSON.stringify(srv.server.edgeMeta)],
    ];
    for (const [label, txt] of blobs) {
      if (txt.includes(SENTINEL_KEY)) {
        fail(`G1: sentinel key echoed in ${label}`);
        ok = false;
      }
    }
  } finally {
    await srv.close();
  }

  // Test CLI subprocess stdout/stderr/health with GEMINI_API_KEY sentinel
  const childRes = await testChildServerNoKeyEcho();
  if (!childRes.ok) {
    fail(`G1: subprocess sentinel check failed: ${childRes.detail}`);
    ok = false;
  }

  if (ok) {
    pass(`G1 zero_leaked_keys: scanned ${uniqFiles.length} file(s), 0 key patterns, 0 sentinel echoes (in-proc + subprocess)`);
  }
  return ok;
}

function runG2() {
  let ok = true;
  const files = [];
  walkTextFiles(EDGE_DIR, files);
  walkTextFiles(WEB_DIR, files);
  if (fs.existsSync(SELF_PATH)) files.push(SELF_PATH);
  const uniq = [...new Set(files)];

  for (const fp of uniq) {
    const lines = fs.readFileSync(fp, "utf8").split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      for (const [label, rx] of DEP_MODEL_PATTERNS) {
        if (rx.test(lines[i])) {
          fail(`G2: deprecated model (${label}) in ${rel(fp)}:${i + 1}`);
          ok = false;
        }
      }
    }
  }

  for (const m of [...DECIDE_LADDER, ...EMIT_LADDER]) {
    for (const [label, rx] of DEP_MODEL_PATTERNS) {
      if (rx.test(m)) {
        fail(`G2: deprecated model (${label}) in exported ladder: ${m}`);
        ok = false;
      }
    }
  }

  if (fs.existsSync(PREFIX_PATH)) {
    const pJson = JSON.parse(fs.readFileSync(PREFIX_PATH, "utf8"));
    for (const m of [...(pJson.decideModels || []), ...(pJson.emitModels || [])]) {
      for (const [label, rx] of DEP_MODEL_PATTERNS) {
        if (rx.test(m)) {
          fail(`G2: deprecated model (${label}) in edge/prefix_v1.json: ${m}`);
          ok = false;
        }
      }
    }
  }

  if (ok) {
    pass(`G2 zero_deprecated_models: scanned ${uniq.length} file(s) + ladders + prefix_v1.json, 0 deprecated models`);
  }
  return ok;
}

async function runG3() {
  let ok = true;
  const calls = [];
  const mockAi = {
    decisions: {
      create: async (req) => {
        calls.push({ kind: "decide", req });
        return { model: DECIDE_LADDER[0], answers: { route: { type: "choice", choice: "opt0", confidence: 0.91 } } };
      },
    },
    interactions: {
      create: async (req) => {
        calls.push({ kind: "emit", req });
        return { model: EMIT_LADDER[0], output_text: "@D1 00000001\n~ p.cfl dt=1000ms\n" };
      },
    },
  };

  const srv = await listenLocal({ aiClient: mockAi });
  try {
    const health = await (await fetch(`${srv.baseUrl}/api/health`)).json();
    if (health.storeFalse !== true) {
      fail(`G3: /api/health storeFalse=${health.storeFalse} (expected true)`);
      ok = false;
    }
    for (const mode of [0, 1, 2, 3]) {
      const { solved } = await getChallengeAndSolve(srv.baseUrl);
      const r = await postOracle(
        srv.baseUrl,
        "emit",
        { mode, input: `g3-mode-${mode}`, witness: { code: 0x80, domain: 2, objId: mode, actual: 2, limit: 1, need: 1, digestLo: 0x10 + mode } },
        powHeaders(solved),
      );
      if (r.status !== 200 || r.json?.store !== false) {
        fail(`G3: emit mode=${mode} status=${r.status} body.store=${r.json?.store}`);
        ok = false;
      }
    }
  } finally {
    await srv.close();
  }

  const emitCalls = calls.filter((c) => c.kind === "emit");
  if (emitCalls.length !== 4) {
    fail(`G3: expected 4 interactions.create calls, saw ${emitCalls.length}`);
    ok = false;
  }
  for (let i = 0; i < emitCalls.length; i += 1) {
    const req = emitCalls[i].req;
    if (req.store !== false) {
      fail(`G3: emit call #${i} missing store:false (got ${String(req.store)})`);
      ok = false;
    }
    const bad = hasDeprecatedFields(req);
    if (bad.length > 0) {
      fail(`G3: emit call #${i} contains deprecated fields: ${bad.join(", ")}`);
      ok = false;
    }
  }

  // Also verify BYOK worker posts store:false with zero deprecated fields
  const workerCalls = [];
  const worker = loadByokWorkerSandbox(async (url, init) => {
    workerCalls.push({ url, body: JSON.parse(init.body) });
    return {
      ok: true,
      status: 200,
      json: async () => ({ id: "int-1", model: EMIT_LADDER[0], output_text: "@D1 1234\n= p.safe 1\n" }),
    };
  });
  await worker.rpc({ id: 1, type: "set_key", apiKey: SENTINEL_KEY });
  const wRes = await worker.rpc({ id: 2, type: "emit", input: "g3-byok-emit" });
  await worker.rpc({ id: 3, type: "wipe" });
  if (!wRes.ok || wRes.store !== false || workerCalls.length !== 1 || workerCalls[0].body.store !== false) {
    fail(`G3: byok_worker emit failed store:false audit (calls=${workerCalls.length}, store=${workerCalls[0]?.body?.store})`);
    ok = false;
  } else {
    const badW = hasDeprecatedFields(workerCalls[0].body);
    if (badW.length > 0) {
      fail(`G3: byok_worker emit contains deprecated fields: ${badW.join(", ")}`);
      ok = false;
    }
  }

  if (ok) {
    pass(`G3 store_false_mandatory: ${emitCalls.length} proxy emit mode(s) + 1 BYOK worker emit all store:false, 0 deprecated fields`);
  }
  return ok;
}

async function runG4() {
  let ok = true;
  let upstreamCalls = 0;
  const mockAi = {
    decisions: {
      create: async () => {
        upstreamCalls += 1;
        return { model: DECIDE_LADDER[0], answers: { gate: { type: "noul", noul: 0.94, confidence: 0.94 } } };
      },
    },
    interactions: {
      create: async () => {
        upstreamCalls += 1;
        return { model: EMIT_LADDER[0], output_text: "@D1 cafe0001\n~ n.e0 R=200K B=4K shape=1\n" };
      },
    },
  };

  // Layers 1-3: PoW rejection, valid 12-bit PoW accept, replay rejection, LRU cache hit
  const srv = await listenLocal({ aiClient: mockAi, powBits: 12, ipLimit: 30, globalBurst: 30 });
  try {
    // Missing PoW on both routes
    const missD = await postOracle(srv.baseUrl, "decide", { kind: 0, input: "safe check" });
    const missE = await postOracle(srv.baseUrl, "emit", { mode: 2, input: "repair" });
    if (![403, 429].includes(missD.status) || ![403, 429].includes(missE.status)) {
      fail(`G4: missing PoW not rejected (decide=${missD.status}, emit=${missE.status})`);
      ok = false;
    }

    // Forged challenge + wrong nonce
    const forged = await postOracle(srv.baseUrl, "emit", { mode: 2, input: "forged" }, {
      "x-bootstrap-pow-challenge": "v1.ffffffffff.deadbeefdeadbeef.000000000000000000000000",
      "x-bootstrap-pow-nonce": "0",
    });
    const { chJson } = await getChallengeAndSolve(srv.baseUrl);
    const badNonce = await postOracle(srv.baseUrl, "decide", { kind: 0, input: "bad" }, {
      "x-bootstrap-pow-challenge": chJson.challenge,
      "x-bootstrap-pow-nonce": "definitely-wrong-nonce-xyz",
    });
    if (![403, 429].includes(forged.status) || ![403, 429].includes(badNonce.status)) {
      fail(`G4: invalid PoW not rejected (forged=${forged.status}, badNonce=${badNonce.status})`);
      ok = false;
    }
    if (upstreamCalls !== 0) {
      fail(`G4: rejected PoW leaked ${upstreamCalls} upstream calls`);
      ok = false;
    }

    // Valid 12-bit BLAKE3 PoW accepted
    const s1 = await getChallengeAndSolve(srv.baseUrl);
    const lz = leadingZeroBits(blake3Hash(`${s1.solved.challenge}:${s1.solved.nonce}`));
    if (lz < 12) {
      fail(`G4: solved PoW has only ${lz} leading zero bits (< 12)`);
      ok = false;
    }
    const decideReq = { kind: 0, input: "safe proof transition" };
    const okD = await postOracle(srv.baseUrl, "decide", decideReq, powHeaders(s1.solved));
    if (okD.status !== 200 || okD.headers.get("x-bootstrap-provenance") !== "LIVE_GEMINI") {
      fail(`G4: valid PoW decide failed (status=${okD.status}, prov=${okD.headers.get("x-bootstrap-provenance")})`);
      ok = false;
    }
    const callsAfterFirst = upstreamCalls;

    // Replay of same challenge must be rejected
    const replay = await postOracle(srv.baseUrl, "decide", decideReq, powHeaders(s1.solved));
    if (![403, 429].includes(replay.status)) {
      fail(`G4: replayed PoW challenge not rejected (status=${replay.status})`);
      ok = false;
    }

    // Identical request with fresh PoW must return CACHE_HIT with 0 extra upstream calls
    const s2 = await getChallengeAndSolve(srv.baseUrl);
    const hitD = await postOracle(srv.baseUrl, "decide", decideReq, powHeaders(s2.solved));
    if (
      hitD.status !== 200 ||
      hitD.headers.get("x-bootstrap-provenance") !== "CACHE_HIT" ||
      hitD.json?.cached !== true ||
      upstreamCalls !== callsAfterFirst
    ) {
      fail(`G4: LRU cache miss/mismatch (status=${hitD.status}, prov=${hitD.headers.get("x-bootstrap-provenance")}, calls=${upstreamCalls}/${callsAfterFirst})`);
      ok = false;
    }

    // Emit valid PoW + repeat cache hit
    const s3 = await getChallengeAndSolve(srv.baseUrl);
    const emitReq = { mode: 2, input: "repair cfl dt=1000ms" };
    const okE = await postOracle(srv.baseUrl, "emit", emitReq, powHeaders(s3.solved));
    const s4 = await getChallengeAndSolve(srv.baseUrl);
    const hitE = await postOracle(srv.baseUrl, "emit", emitReq, powHeaders(s4.solved));
    if (
      okE.status !== 200 ||
      hitE.status !== 200 ||
      hitE.headers.get("x-bootstrap-provenance") !== "CACHE_HIT"
    ) {
      fail(`G4: emit valid/cache sequence failed (okE=${okE.status}, hitE=${hitE.status}/${hitE.headers.get("x-bootstrap-provenance")})`);
      ok = false;
    }
  } finally {
    await srv.close();
  }

  // Layer 4: Per-IP sliding window limit -> 429
  const ipSrv = await listenLocal({ aiClient: null, powBits: 4, ipLimit: 3, ipWindowMs: 60_000 });
  try {
    const statuses = [];
    let sawRetryAfter = false;
    for (let i = 0; i < 4; i += 1) {
      const { solved } = await getChallengeAndSolve(ipSrv.baseUrl, 4);
      const r = await postOracle(ipSrv.baseUrl, "decide", { kind: 0, input: `ip-${i}` }, powHeaders(solved));
      statuses.push(r.status);
      if (r.status === 429 && r.headers.get("retry-after")) sawRetryAfter = true;
    }
    if (statuses[0] !== 200 || statuses[1] !== 200 || statuses[2] !== 200 || statuses[3] !== 429 || !sawRetryAfter) {
      fail(`G4: per-IP limiter did not trip 429 with Retry-After on 4th req (statuses=${statuses.join(",")}, retryAfter=${sawRetryAfter})`);
      ok = false;
    }
  } finally {
    await ipSrv.close();
  }

  // Layer 5: Global token bucket -> 429
  const bkSrv = await listenLocal({
    aiClient: mockAi,
    powBits: 4,
    ipLimit: 20,
    globalBurst: 2,
    globalRefillPerSec: 0.01,
  });
  try {
    const statuses = [];
    let sawRetryAfter = false;
    for (let i = 0; i < 3; i += 1) {
      const { solved } = await getChallengeAndSolve(bkSrv.baseUrl, 4);
      const r = await postOracle(bkSrv.baseUrl, "emit", { mode: 2, input: `bucket-unique-${i}` }, powHeaders(solved));
      statuses.push(r.status);
      if (r.status === 429 && r.headers.get("retry-after")) sawRetryAfter = true;
    }
    if (statuses[0] !== 200 || statuses[1] !== 200 || statuses[2] !== 429 || !sawRetryAfter) {
      fail(`G4: global token bucket did not trip 429 with Retry-After (statuses=${statuses.join(",")}, retryAfter=${sawRetryAfter})`);
      ok = false;
    }
  } finally {
    await bkSrv.close();
  }

  if (ok) {
    pass("G4 quota_shield: 12b BLAKE3 PoW reject/accept/replay, CACHE_HIT single-flight, per-IP 429 & token-bucket 429");
  }
  return ok;
}

async function runG5() {
  let ok = true;
  const expectedProfiles = {
    "strict-offline": (csp) => /connect-src\s+'none'(?:\s*;|$)/i.test(csp),
    "edge-proxy": (csp) => /connect-src\s+'self'(?:\s*;|$)/i.test(csp),
    "byok-worker": (csp) => /connect-src\s+https:\/\/generativelanguage\.googleapis\.com(?:\s*;|$)/i.test(csp),
    "dev-local": (csp) => /connect-src\s+'self'\s+http:\/\/127\.0\.0\.1:\*(?:\s*;|$)/i.test(csp),
  };

  const srv = await listenLocal();
  try {
    for (const [name, checkConnect] of Object.entries(expectedProfiles)) {
      if (!Object.hasOwn(CSP_PROFILES, name)) {
        fail(`G5: missing CSP profile '${name}'`);
        ok = false;
        continue;
      }
      const res = await fetch(`${srv.baseUrl}/api/health?csp=${encodeURIComponent(name)}`);
      const csp = res.headers.get("content-security-policy") || "";
      if (res.status !== 200 || !csp) {
        fail(`G5: profile '${name}' returned status=${res.status} csp='${csp}'`);
        ok = false;
        continue;
      }
      if (!/default-src\s+'none'/i.test(csp)) {
        fail(`G5: profile '${name}' missing default-src 'none': ${csp}`);
        ok = false;
      }
      if (!/'wasm-unsafe-eval'/i.test(csp)) {
        fail(`G5: profile '${name}' missing 'wasm-unsafe-eval': ${csp}`);
        ok = false;
      }
      if (/(?:^|[\s;])'unsafe-eval'(?:[\s;]|$)/i.test(csp)) {
        fail(`G5: profile '${name}' must not allow 'unsafe-eval': ${csp}`);
        ok = false;
      }
      if (!checkConnect(csp)) {
        fail(`G5: profile '${name}' connect-src mismatch: ${csp}`);
        ok = false;
      }
    }
  } finally {
    await srv.close();
  }

  // Audit edge/byok_worker.js gzip-9 cap & zero persistent storage APIs
  let byokGzLen = -1;
  if (!fs.existsSync(BYOK_WORKER_PATH)) {
    fail("G5: missing edge/byok_worker.js");
    ok = false;
  } else {
    const raw = fs.readFileSync(BYOK_WORKER_PATH);
    const text = raw.toString("utf8");
    byokGzLen = zlib.gzipSync(raw, { level: 9 }).length;
    if (byokGzLen > CAP_BYOK_GZ_BYTES) {
      fail(`G5: edge/byok_worker.js gzip-9=${byokGzLen}B > cap ${CAP_BYOK_GZ_BYTES}B`);
      ok = false;
    }
    for (const sym of FORBIDDEN_BYOK_STORAGE) {
      const rx = new RegExp(`\\b${sym.replace(".", "\\.")}\\b`);
      if (rx.test(text)) {
        fail(`G5: edge/byok_worker.js references forbidden storage API '${sym}'`);
        ok = false;
      }
    }
    const worker = loadByokWorkerSandbox(async () => { throw new Error("unexpected_fetch"); });
    const st0 = await worker.rpc({ id: 1, type: "status" });
    await worker.rpc({ id: 2, type: "set_key", apiKey: SENTINEL_KEY });
    const st1 = await worker.rpc({ id: 3, type: "status" });
    await worker.rpc({ id: 4, type: "wipe" });
    const st2 = await worker.rpc({ id: 5, type: "status" });
    if (st0.hasKey !== false || st1.hasKey !== true || st2.hasKey !== false || JSON.stringify(st1).includes(SENTINEL_KEY)) {
      fail(`G5: byok_worker RAM key lifecycle failed (${JSON.stringify({ st0: st0.hasKey, st1: st1.hasKey, st2: st2.hasKey })})`);
      ok = false;
    }
  }

  if (ok) {
    pass(`G5 csp_and_byok: 4/4 strict CSP profiles verified; byok_worker.js gz9=${byokGzLen}/${CAP_BYOK_GZ_BYTES}B, 0 persistence APIs`);
  }
  return ok;
}

async function runG6() {
  let ok = true;

  // 1) Offline server must return OFFLINE_SEED (never LIVE_GEMINI)
  const offSrv = await listenLocal({ apiKey: "", aiClient: null });
  try {
    const s1 = await getChallengeAndSolve(offSrv.baseUrl);
    const d = await postOracle(offSrv.baseUrl, "decide", { kind: 0, input: "safe" }, powHeaders(s1.solved));
    const s2 = await getChallengeAndSolve(offSrv.baseUrl);
    const e = await postOracle(offSrv.baseUrl, "emit", { mode: 2, input: "repair" }, powHeaders(s2.solved));
    for (const [lbl, r] of [["decide", d], ["emit", e]]) {
      if (r.status !== 200 || r.headers.get("x-bootstrap-provenance") !== "OFFLINE_SEED" || r.json?.provenance !== "OFFLINE_SEED") {
        fail(`G6: offline ${lbl} wrong provenance (status=${r.status}, hdr=${r.headers.get("x-bootstrap-provenance")}, body=${r.json?.provenance})`);
        ok = false;
      }
    }
  } finally {
    await offSrv.close();
  }

  // 2) Live mock returns LIVE_GEMINI on miss, CACHE_HIT on repeat
  const liveSrv = await listenLocal({
    aiClient: {
      decisions: {
        create: async () => ({ model: DECIDE_LADDER[0], answers: { gate: { type: "noul", noul: 0.9, confidence: 0.9 } } }),
      },
      interactions: {
        create: async () => ({ model: EMIT_LADDER[0], output_text: "@D1 a1b2c3d4\n= p.safe 1\n" }),
      },
    },
  });
  try {
    const req = { mode: 2, input: "g6-live-check" };
    const s1 = await getChallengeAndSolve(liveSrv.baseUrl);
    const miss = await postOracle(liveSrv.baseUrl, "emit", req, powHeaders(s1.solved));
    const s2 = await getChallengeAndSolve(liveSrv.baseUrl);
    const hit = await postOracle(liveSrv.baseUrl, "emit", req, powHeaders(s2.solved));
    if (miss.status !== 200 || miss.headers.get("x-bootstrap-provenance") !== "LIVE_GEMINI" || miss.json?.provenance !== "LIVE_GEMINI") {
      fail(`G6: live miss provenance mismatch (hdr=${miss.headers.get("x-bootstrap-provenance")}, body=${miss.json?.provenance})`);
      ok = false;
    }
    if (hit.status !== 200 || hit.headers.get("x-bootstrap-provenance") !== "CACHE_HIT" || hit.json?.provenance !== "CACHE_HIT") {
      fail(`G6: live repeat provenance mismatch (hdr=${hit.headers.get("x-bootstrap-provenance")}, body=${hit.json?.provenance})`);
      ok = false;
    }
  } finally {
    await liveSrv.close();
  }

  // 3) Upstream failure falls back honestly to OFFLINE_SEED
  const failSrv = await listenLocal({
    aiClient: {
      decisions: { create: async () => { throw new Error("boom"); } },
      interactions: { create: async () => { throw new Error("boom"); } },
    },
  });
  try {
    const s1 = await getChallengeAndSolve(failSrv.baseUrl);
    const fd = await postOracle(failSrv.baseUrl, "decide", { kind: 0, input: "safe" }, powHeaders(s1.solved));
    const s2 = await getChallengeAndSolve(failSrv.baseUrl);
    const fe = await postOracle(failSrv.baseUrl, "emit", { mode: 2, input: "repair" }, powHeaders(s2.solved));
    for (const [lbl, r] of [["decide", fd], ["emit", fe]]) {
      if (r.headers.get("x-bootstrap-provenance") !== "OFFLINE_SEED" || r.json?.provenance !== "OFFLINE_SEED") {
        fail(`G6: upstream fail ${lbl} did not fall back honestly to OFFLINE_SEED (hdr=${r.headers.get("x-bootstrap-provenance")})`);
        ok = false;
      }
    }
  } finally {
    await failSrv.close();
  }

  // 4) BYOK worker with no key returns OFFLINE_SEED
  const worker = loadByokWorkerSandbox(async () => { throw new Error("offline"); });
  const wOff = await worker.rpc({ id: 1, type: "decide", input: "safe" });
  if (wOff.provenance !== "OFFLINE_SEED") {
    fail(`G6: byok_worker without key returned provenance=${wOff.provenance}`);
    ok = false;
  }

  if (ok) {
    pass("G6 honest_provenance: OFFLINE_SEED offline, LIVE_GEMINI miss, CACHE_HIT repeat, OFFLINE_SEED on upstream failure & keyless BYOK");
  }
  return ok;
}

async function compileBkIrWasm(bkirText) {
  const wb = fs.readFileSync(P3_WASM);
  const mem = new WebAssembly.Memory({ initial: 64 });
  const noop = () => 0;
  const stub = () => -38;
  const inst = await WebAssembly.instantiate(wb, {
    env: { memory: mem },
    b: {
      oe_ring_kick: noop,
      oe_host_clock: () => 0n,
      oe_host_entropy: stub,
      oe_host_log_trap: noop,
      oe_host_wait: () => -11,
      oe_host_net_io: stub,
      oe_host_persist_io: stub,
      oe_host_synth_rpc: stub,
      oe_host_present: stub,
      oe_host_submod: stub,
    },
  });
  const ex = inst.instance.exports;
  const u8 = new Uint8Array(mem.buffer);
  const dv = new DataView(mem.buffer);
  const base = 3 * 1024 * 1024;
  const irOff = base;
  const bromOff = base + 8192;
  const lenOff = base + 32768;
  const errOff = base + 32800;
  const witOff = base + 32832;
  u8.fill(0, base, base + 33000);
  const encoded = new TextEncoder().encode(bkirText);
  u8.set(encoded, irOff);
  const rc = ex.oe_bkc_compile(irOff, encoded.length, bromOff, 16384, lenOff, errOff, witOff);
  return {
    rc,
    bromLen: dv.getUint32(lenOff, true),
    errCode: dv.getUint32(errOff, true),
    bsvCode: dv.getUint16(errOff + 12, true),
  };
}

async function runG7() {
  let ok = true;

  // 1) Drive F1..F5 through live local 127.0.0.1 oracle proxy (/decide + /emit)
  const scenarios = [
    { id: "F1", kind: 1, options: ["repair", "abort"], mode: 2, witness: { code: 0x50, domain: 6, objId: 0, actual: 100, limit: 200, need: 200, digestLo: 0x1111 } },
    { id: "F2", kind: 1, options: ["allow shaped mesh", "escalate"], mode: 0, witness: null },
    { id: "F3", kind: 1, options: ["fuse a7 safe", "unsafe bypass"], mode: 3, witness: { code: 0x40, domain: 3, objId: 0, actual: 96, limit: 64, need: 18, digestLo: 0x3333 } },
    { id: "F4", kind: 0, input: "fork teleport safe proof", mode: 1, witness: null },
    { id: "F5", kind: 1, options: ["patch cfl dt=1000ms", "unsafe dt"], mode: 2, witness: { code: 0x80, domain: 2, objId: 1, actual: 2500, limit: 1000, need: 1000, digestLo: 0x5555 } },
  ];

  const srv = await listenLocal({ apiKey: "", aiClient: null });
  const emitted = {};
  try {
    for (const sc of scenarios) {
      const sd = await getChallengeAndSolve(srv.baseUrl);
      const dec = await postOracle(
        srv.baseUrl,
        "decide",
        { kind: sc.kind, options: sc.options, input: sc.input || `${sc.id} check`, witness: sc.witness || undefined },
        powHeaders(sd.solved),
      );
      if (dec.status !== 200 || dec.json?.ok !== true || dec.json?.outputTokens !== 0) {
        fail(`G7: ${sc.id} /api/oracle/decide failed (status=${dec.status}, outTok=${dec.json?.outputTokens})`);
        ok = false;
      }
      const se = await getChallengeAndSolve(srv.baseUrl);
      const em = await postOracle(
        srv.baseUrl,
        "emit",
        { mode: sc.mode, witness: sc.witness || undefined, ctx: { ctxHash: "00001234abcd5678" } },
        powHeaders(se.solved),
      );
      if (em.status !== 200 || em.json?.ok !== true || typeof em.json?.bkir !== "string" || !em.json.bkir.trim()) {
        fail(`G7: ${sc.id} /api/oracle/emit failed (status=${em.status})`);
        ok = false;
        continue;
      }
      emitted[sc.id] = em.json;
      if ((sc.mode === 2 || sc.mode === 3) && (!em.json.bkir.startsWith("@D1 ") || em.json.estTokens > DELTA_TOK_CAP)) {
        fail(`G7: ${sc.id} delta emit invalid (start='${em.json.bkir.slice(0, 12)}', estTok=${em.json.estTokens})`);
        ok = false;
      }
    }
  } finally {
    await srv.close();
  }

  // 2) Verify WASM bkc + bsv_cert_check on canonical prefix example & live-proxied cold-genesis BK-IR
  if (!fs.existsSync(P3_WASM)) {
    fail("G7: missing build/libbootstrap-p3.wasm");
    ok = false;
  } else {
    if (fs.existsSync(PREFIX_PATH)) {
      const pJson = JSON.parse(fs.readFileSync(PREFIX_PATH, "utf8"));
      const exJm = pJson.examples?.coldGenesisJm;
      if (typeof exJm === "string" && exJm.length > 0) {
        const res = await compileBkIrWasm(exJm);
        if (res.rc !== 0 || res.bsvCode !== 0 || res.bromLen <= 0) {
          fail(`G7: WASM bkc/bsv rejected prefix_v1 coldGenesisJm (rc=${res.rc}, bsv=0x${res.bsvCode.toString(16)}, err=${res.errCode})`);
          ok = false;
        }
      }
    }
    for (const id of ["F2", "F4"]) {
      if (emitted[id]?.bkir) {
        const res = await compileBkIrWasm(emitted[id].bkir);
        if (res.rc !== 0 || res.bsvCode !== 0 || res.bromLen <= 0) {
          fail(`G7: WASM bkc/bsv rejected /api/oracle/emit ${id} (rc=${res.rc}, bsv=0x${res.bsvCode.toString(16)}, err=${res.errCode})`);
          ok = false;
        }
      }
    }
  }

  // 3) Verify native build/bin/bootstrap --demo all passes F1..F5
  if (!fs.existsSync(CLI_BIN)) {
    fail("G7: missing build/bin/bootstrap");
    ok = false;
  } else {
    const cli = await runSubprocess(CLI_BIN, ["--demo", "all"]);
    const requiredLines = ["[F1 CEGAR] PASS", "[F2 MESH]  PASS", "[F3 CLU]   PASS", "[F4 FORK]  PASS", "[F5 FLAB]  PASS"];
    const missing = requiredLines.filter((ln) => !cli.stdout.includes(ln));
    if (cli.code !== 0 || missing.length > 0 || !cli.stdout.includes("5/5 flagships verified")) {
      fail(`G7: native CLI --demo all failed (code=${cli.code}, missing=${missing.join("; ")})`);
      ok = false;
    }
  }

  // 4) Verify OEHAL + libbootstrap-core.wasm smoke check for F1..F5
  if (!fs.existsSync(CORE_WASM) || !fs.existsSync(HAL_JS)) {
    fail("G7: missing build/libbootstrap-core.wasm or web/hal_browser.js");
    ok = false;
  } else {
    const OEHAL = require(HAL_JS);
    const wb = fs.readFileSync(CORE_WASM);
    const oe = await OEHAL.createOE(new Uint8Array(wb.buffer, wb.byteOffset, wb.byteLength), {
      tClkNs: 1000,
      enclave16: 0,
    });
    const bootRes = await oe.boot(OEHAL.DEFAULT_SEED, 512);
    if (bootRes.rc !== 0 || bootRes.report.biosUnmounted !== 1 || bootRes.report.domBootCleared !== 1) {
      fail(`G7: OEHAL boot failed (rc=${bootRes.rc})`);
      ok = false;
    }
    let prev = 0;
    for (const id of ["f1", "f2", "f3", "f4", "f5"]) {
      const full = oe.cmd(`demo ${id}`);
      const delta = full.slice(prev).trim();
      prev = full.length;
      if (!delta.includes("PASS")) {
        fail(`G7: OEHAL WASM demo ${id} did not PASS: ${delta}`);
        ok = false;
      }
    }
  }

  if (ok) {
    pass("G7 e2e_f1_f5: 5/5 oracle decide+emit, WASM bkc+bsv PASS, native CLI 5/5 PASS, OEHAL WASM F1..F5 PASS");
  }
  return ok;
}

function runHygiene() {
  let ok = true;
  const targets = [
    EDGE_DIR,
    K6_PATH,
    SELF_PATH,
    path.join(ROOT, "README.md"),
    DOCS_DIR,
  ];
  const files = [];
  for (const t of targets) walkTextFiles(t, files);
  const uniq = [...new Set(files)];

  for (const fp of uniq) {
    const raw = fs.readFileSync(fp);
    const text = raw.toString("utf8");
    const label = rel(fp);
    if (fp === SELF_PATH || fp.startsWith(EDGE_DIR + path.sep) || fp === K6_PATH) {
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
      for (const rx of FORBIDDEN_RES) {
        const m = rx.exec(lines[i]);
        if (m) {
          fail(`hygiene: forbidden term in ${label}:${i + 1} (len=${m[0].length})`);
          ok = false;
        }
      }
    }
  }

  if (ok) {
    pass(`hygiene: 0 forbidden terms across ${uniq.length} file(s)`);
  }
  return ok;
}

async function main() {
  const results = [
    ["G1_zero_leaked_keys", await runG1()],
    ["G2_zero_deprecated_models", runG2()],
    ["G3_store_false", await runG3()],
    ["G4_quota_shield", await runG4()],
    ["G5_csp_and_byok", await runG5()],
    ["G6_honest_provenance", await runG6()],
    ["G7_e2e_f1_f5", await runG7()],
    ["hygiene", runHygiene()],
  ];
  const passed = results.filter(([, v]) => v).length;
  console.log(`=== P5 EDGE GATES (G1-G7 + HYGIENE): ${passed}/${results.length} passed ===`);
  process.exitCode = passed === results.length ? 0 : 1;
}

main().catch((err) => {
  fail(`unexpected error: ${err.stack || err.message}`);
  process.exit(1);
});
