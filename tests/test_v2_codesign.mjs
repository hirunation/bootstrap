#!/usr/bin/env node
/**
 * bootstrap v0.2 — Comprehensive Co-Design Gates (V1-V8)
 * Pure Node.js 20 stdlib. Zero external dependencies.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import zlib from "node:zlib";

import {
  BKIR_DJ_SCHEMA,
  BKIR_JM_SCHEMA,
  buildAdversarialProbeBkir,
  createTokenLedger,
  getExpectedRepairDelta,
  projectZeroTokenBkir,
} from "../edge/codesign.mjs";
import {
  createOracleClient,
  runLiveCegarDemo,
  runSpeculativeTournament,
  runTwoStrokeSynth,
  writeOracleCmd,
} from "../edge/oracle_client.mjs";
import {
  DEFAULT_POW_BITS,
  EMIT_LADDER,
  createEdgeServer,
  solvePow,
} from "../edge/server.mjs";

const require = createRequire(import.meta.url);
const OEHAL = require("../web/hal_browser.js");

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WASM_PATH = path.join(ROOT, "build", "libbootstrap-core.wasm");
const HTML_BASE_PATH = path.join(ROOT, "dist", "bootstrap.html");
const HTML_LIVE_PATH = path.join(ROOT, "dist", "bootstrap-live.html");
const BYOK_WORKER_PATH = path.join(ROOT, "edge", "byok_worker.js");
const CLI_LIVE_PATH = path.join(ROOT, "edge", "cli_live.mjs");

const CAP_HTML_BYTES = 262144; // 256 KiB
const CAP_BYOK_GZ_BYTES = 3072; // 3 KiB
const DELTA_TOK_CAP = 60;
const BLN1_MAGIC = 0x314e4c42; // "BLN1" LE
const BSW1_MAGIC = 0x31575342; // "BSW1" LE
const BLN_ACT_CEGAR_REPAIR = 2;
const ALLOWED_API_ORIGIN = "https://generativelanguage.googleapis.com";

// Split-literal patterns so this test file stays self-clean under V8.
const DEPRECATED_FIELDS = [
  ["temp", "erature"].join(""),
  ["top", "_p"].join(""),
  ["cached", "_content"].join(""),
  ["response", "_mime_type"].join(""),
  ["response", "_modalities"].join(""),
];

const SECRET_PATTERNS = [
  ["AQ_TOK", new RegExp(["A", "Q", "\\.", "[A-Za-z0-9_-]{12,}"].join(""))],
  ["AIZA_TOK", new RegExp(["A", "Iza", "[0-9A-Za-z_-]{20,}"].join(""))],
  ["SK_TOK", new RegExp(["s", "k-", "[A-Za-z0-9_-]{20,}"].join(""))],
  ["GHP_TOK", new RegExp(["g", "hp_", "[A-Za-z0-9]{20,}"].join(""))],
  ["AKIA_TOK", new RegExp(["A", "KIA", "[0-9A-Z]{16}"].join(""))],
];

const DEP_MODEL_PATTERNS = [
  ["gem4a", new RegExp(["gemini", "4", "argon"].join("-"), "i")],
  ["gem25", new RegExp(["gemini", "2\\.5"].join("-") + "-", "i")],
  ["gem20", new RegExp(["gemini", "2\\.0"].join("-") + "-", "i")],
  ["gem15", new RegExp(["gemini", "1\\.5"].join("-") + "-", "i")],
  ["gem10", new RegExp(["gemini", "1\\.0"].join("-") + "-", "i")],
  ["gemPro", new RegExp(["gemini", "pro"].join("-"), "i")],
  ["gemFlashLegacy", new RegExp(["gemini", "flash"].join("-"), "i")],
];

const PERSIST_APIS = [
  ["local", "Storage"].join(""),
  ["session", "Storage"].join(""),
  ["indexed", "DB"].join(""),
  ["document", ".cookie"].join(""),
  ["window", ".caches"].join(""),
  ["globalThis", ".caches"].join(""),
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

const V2_HYGIENE_FILES = [
  "src/wasm/b_abi_exports.c",
  "web/hal_browser.js",
  "web/rdc1_term.js",
  "edge/codesign.mjs",
  "edge/prefix_v1.json",
  "edge/server.mjs",
  "edge/Dockerfile",
  "edge/byok_worker.js",
  "edge/oracle_client.mjs",
  "edge/live_bridge.js",
  "edge/template_live.html",
  "edge/pack_live.mjs",
  "edge/cli_live.mjs",
  "tests/test_v2_codesign.mjs",
  "Makefile",
];

const VALID_BKIR_S = [
  "@1 d1l",
  "C u0 A1 g64 m4096",
  "N ring(3,10000B,1024B->50000B@1000us)",
  "K w0 ^net:tx+rx,^clu:u0",
  "P D<=200ms B<=16KB",
  "",
].join("\n");

const VALID_BKIR_JM = JSON.stringify({
  v: 1,
  d: "d1l",
  c: ["u0=LUT:crc32c_t8 g=64 m=256"],
  n: "ring(4,2M,4K->100M@100u)",
  k: ["w0=^net:tx+rx,^clu:u0,^mem:32K"],
  s: ["/clu/p<+u0", "/net/m->n0", "/proof/s|=bnc_ok"],
  p: ["D<=2ms", "B<=64K", "no_esc", "tot_clu"],
  w: "boot(0)|EVAL(u0)|SEAL",
});

function pass(tag, detail) {
  console.log(`[PASS] ${tag} ${detail}`);
}

function fail(tag, detail) {
  console.error(`[FAIL] ${tag} ${detail}`);
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function bytesToHex(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i += 1) {
    s += (u8[i] | 256).toString(16).slice(1);
  }
  return s;
}

function estimateLocalTokens(text) {
  const s = String(text ?? "");
  const parts = s.trim().split(/\s+/).filter(Boolean);
  let tok = 0;
  for (const p of parts) {
    tok += Math.max(1, Math.ceil(p.length / 4));
  }
  return tok;
}

function readKernelState(oe) {
  const repOff = oe.exports.oe_arena_ctl(5, 0, 0);
  const u8 = new Uint8Array(oe.memory.buffer);
  const dv = new DataView(oe.memory.buffer);
  const bootCount = dv.getUint32(repOff + 12, true);
  const witnessCount = dv.getUint32(repOff + 20, true);
  const epoch = dv.getBigUint64(repOff + 96, true);
  const rootId = bytesToHex(u8.subarray(repOff + 144, repOff + 176));
  const pcr0 = bytesToHex(u8.subarray(repOff + 288, repOff + 320));
  const linBuf = oe.readLineage();
  const ldv = new DataView(linBuf.buffer, linBuf.byteOffset, linBuf.byteLength);
  const linMagic = linBuf.byteLength >= 8 ? ldv.getUint32(0, true) : 0;
  const linCount = linMagic === BLN1_MAGIC ? ldv.getUint16(6, true) : 0;
  const actions = [];
  for (let i = 0; i < linCount; i += 1) {
    const off = 64 + i * 256;
    if (off + 34 <= linBuf.byteLength) actions.push(linBuf[off + 33]);
  }
  return { bootCount, witnessCount, epoch, rootId, pcr0, linMagic, linCount, actions };
}

async function bootFreshOE() {
  const wasmBytes = fs.readFileSync(WASM_PATH);
  const oe = await OEHAL.createOE(wasmBytes);
  const bootInfo = await oe.boot();
  assert(bootInfo && bootInfo.rc === 0, `oe.boot() failed rc=${bootInfo?.rc}`);
  return oe;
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

async function getPowHeaders(baseUrl) {
  const chRes = await fetch(`${baseUrl}/api/challenge`);
  assert(chRes.status === 200, `GET /api/challenge status=${chRes.status}`);
  const ch = await chRes.json();
  const bits = Number.isInteger(ch.bits) ? ch.bits : DEFAULT_POW_BITS;
  const solved = solvePow(ch.challenge, bits);
  return {
    "x-bootstrap-pow-challenge": solved.challenge,
    "x-bootstrap-pow-nonce": solved.nonce,
  };
}

async function postJson(baseUrl, urlPath, body, headers = {}) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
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

function findDeprecatedKeys(obj, prefix = "") {
  const hits = [];
  if (!obj || typeof obj !== "object") return hits;
  if (Array.isArray(obj)) {
    obj.forEach((v, i) => hits.push(...findDeprecatedKeys(v, `${prefix}[${i}].`)));
    return hits;
  }
  for (const [k, v] of Object.entries(obj)) {
    if (DEPRECATED_FIELDS.includes(k)) hits.push(`${prefix}${k}`);
    hits.push(...findDeprecatedKeys(v, `${prefix}${k}.`));
  }
  return hits;
}

function writeOracleChunked(oe, payload, chunkSize = 1024) {
  const enc = new TextEncoder();
  const bytes = enc.encode(payload);
  oe.attach();
  let resp = oe.call9px(4, 1, "/synth/oracle", 2);
  assert(resp.op !== 255, `9PX walk /synth/oracle failed err=${resp.err}`);
  resp = oe.call9px(6, 2, 0, 0, 0, 3);
  assert(resp.op !== 255, `9PX open /synth/oracle failed err=${resp.err}`);
  try {
    for (let off = 0; off < bytes.length; off += chunkSize) {
      const slice = bytes.subarray(off, Math.min(bytes.length, off + chunkSize));
      resp = oe.call9px(12, 2, slice, off);
      assert(resp.op !== 255, `9PX write off=${off} failed err=${resp.err}`);
    }
    const r = oe.call9px(10, 2, 0, 0, 4096);
    assert(r.op !== 255, `9PX read /synth/oracle failed err=${r.err}`);
    const dv = new DataView(r.fast.buffer, r.fast.byteOffset, r.fast.byteLength);
    const n = dv.getUint32(0, true);
    const raw = new TextDecoder().decode(r.body.subarray(0, n)).replace(/\0+$/, "").trim();
    return JSON.parse(raw);
  } finally {
    oe.call9px(14, 2);
  }
}

function parseMetaTags(html) {
  const tags = [];
  const rx = /<meta\b([^>]*)>/gi;
  let m;
  while ((m = rx.exec(html)) !== null) {
    const attrs = {};
    const arx = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
    let am;
    while ((am = arx.exec(m[1])) !== null) {
      attrs[am[1].toLowerCase()] = am[2] ?? am[3] ?? am[4] ?? "";
    }
    tags.push(attrs);
  }
  return tags;
}

function extractScripts(html) {
  const out = [];
  const rx = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = rx.exec(html)) !== null) {
    const rawAttrs = m[1];
    const hasSrc = /\bsrc\s*=/i.test(rawAttrs);
    const typeM = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(rawAttrs);
    const idM = /\bid\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(rawAttrs);
    out.push({
      rawAttrs,
      hasSrc,
      type: (typeM?.[1] ?? typeM?.[2] ?? typeM?.[3] ?? "").trim().toLowerCase(),
      id: (idM?.[1] ?? idM?.[2] ?? idM?.[3] ?? "").trim(),
      body: m[2],
    });
  }
  return out;
}

function runCli(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_LIVE_PATH, ...args], {
      cwd: ROOT,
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

function maskWasmB64(htmlText) {
  return htmlText.replace(
    /(__OE_WASM_B64__\s*=\s*['"])[A-Za-z0-9+/=]+(['"])/g,
    "$1<WASM_B64>$2"
  );
}

/* ── Gate V1: Real WASM /synth/oracle CDP Live Protocol ─────────────────────── */
async function gateV1() {
  const oe = await bootFreshOE();

  // P: valid dry-run must not mutate epoch, lineage, or rootId
  const s0 = readKernelState(oe);
  const pRes = writeOracleCmd(oe, `P:${VALID_BKIR_S}`);
  const s1 = readKernelState(oe);
  assert(pRes.op === "P" && pRes.ok === 1 && pRes.rc === 0 && pRes.bsv === 0, `P: failed ${JSON.stringify(pRes)}`);
  assert(s1.epoch === s0.epoch, `P: mutated epoch ${s0.epoch} -> ${s1.epoch}`);
  assert(s1.linCount === s0.linCount, `P: mutated lineage ${s0.linCount} -> ${s1.linCount}`);
  assert(s1.rootId === s0.rootId, `P: mutated rootId`);

  // C: valid BK-IR/S compiles, proves, live-boots, updates root/PCR0, increments BLN1
  const cS = writeOracleCmd(oe, `C:${VALID_BKIR_S}`);
  const s2 = readKernelState(oe);
  assert(cS.op === "C" && cS.ok === 1 && cS.rc === 0 && cS.bsv === 0 && cS.brom > 0, `C: BK-IR/S failed ${JSON.stringify(cS)}`);
  assert(s2.epoch > s1.epoch, `C: BK-IR/S did not advance epoch`);
  assert(s2.linCount === s1.linCount + 1, `C: BK-IR/S lineage expected ${s1.linCount + 1}, got ${s2.linCount}`);
  assert(s2.pcr0 !== s1.pcr0 || s2.rootId !== s1.rootId, `C: BK-IR/S did not update PCR0/rootId`);

  // C: valid BK-IR/J+M compiles, proves, live-boots, updates PCR0/rootId, increments BLN1
  const cJ = writeOracleCmd(oe, `C:${VALID_BKIR_JM}`);
  const s3 = readKernelState(oe);
  assert(cJ.op === "C" && cJ.ok === 1 && cJ.rc === 0 && cJ.bsv === 0 && cJ.brom > 0, `C: BK-IR/J+M failed ${JSON.stringify(cJ)}`);
  assert(s3.epoch > s2.epoch, `C: BK-IR/J+M did not advance epoch`);
  assert(s3.linCount === s2.linCount + 1, `C: BK-IR/J+M lineage expected ${s2.linCount + 1}, got ${s3.linCount}`);
  assert(s3.pcr0 !== s2.pcr0 || s3.rootId !== s2.rootId, `C: BK-IR/J+M did not update PCR0/rootId`);

  // C: invalid BNC probe fails closed, boot_on_fail=0, exports real 48 B witness + base hex
  const bncProbe = buildAdversarialProbeBkir("4-node ring", "bnc");
  const badBnc = writeOracleCmd(oe, `C:${bncProbe}`);
  const s4 = readKernelState(oe);
  assert(badBnc.ok === 0 && badBnc.bsv === 0x50, `C: invalid bnc probe unexpected ${JSON.stringify(badBnc)}`);
  assert(s4.bootCount === s3.bootCount, `C: invalid probe mutated bootCount (${s3.bootCount} -> ${s4.bootCount})`);
  assert(s4.epoch === s3.epoch, `C: invalid probe mutated epoch`);
  assert(/^[0-9a-f]{4,16}$/i.test(String(badBnc.base || "")), `C: missing base hex in ${JSON.stringify(badBnc)}`);
  const witBytes = oe.readFile("/proof/witness", 128);
  assert(witBytes.byteLength === 48, `/proof/witness expected 48 B, got ${witBytes.byteLength}`);
  const witDv = new DataView(witBytes.buffer, witBytes.byteOffset, witBytes.byteLength);
  assert(witDv.getUint32(0, true) === BSW1_MAGIC, `/proof/witness bad magic`);
  assert(witDv.getUint16(4, true) === 0x50, `/proof/witness code expected 0x50, got 0x${witDv.getUint16(4, true).toString(16)}`);

  // D: @D1 text delta heals staged BROM1, re-proves, live-boots, appends BLN1 repair record
  const textDelta = getExpectedRepairDelta("bnc", badBnc.base);
  const dText = writeOracleCmd(oe, `D:${textDelta}`);
  const s5 = readKernelState(oe);
  assert(dText.op === "D" && dText.ok === 1 && dText.rc === 0 && dText.bsv === 0, `D: @D1 failed ${JSON.stringify(dText)}`);
  assert(s5.epoch > s4.epoch, `D: @D1 did not advance epoch`);
  assert(s5.linCount === s4.linCount + 1, `D: @D1 lineage did not increment`);
  assert(s5.actions[s5.actions.length - 1] === BLN_ACT_CEGAR_REPAIR, `D: @D1 BLN1 action != CEGAR_REPAIR`);

  // D: BK-IR/D-J JSON delta heals a staged CAP probe
  const capProbe = buildAdversarialProbeBkir("4-node ring", "cap");
  const badCap = writeOracleCmd(oe, `C:${capProbe}`);
  assert(badCap.ok === 0 && badCap.bsv === 0x20, `C: invalid cap probe unexpected ${JSON.stringify(badCap)}`);
  const s6 = readKernelState(oe);
  const jsonDelta = JSON.stringify({ v: 1, b: badCap.base, d: ["^ k.w0 -net:raw"] });
  const dJson = writeOracleCmd(oe, `D:${jsonDelta}`);
  const s7 = readKernelState(oe);
  assert(dJson.op === "D" && dJson.ok === 1 && dJson.rc === 0 && dJson.bsv === 0, `D: BK-IR/D-J failed ${JSON.stringify(dJson)}`);
  assert(s7.epoch > s6.epoch, `D: BK-IR/D-J did not advance epoch`);
  assert(s7.linCount === s6.linCount + 1, `D: BK-IR/D-J lineage did not increment`);
  assert(s7.actions[s7.actions.length - 1] === BLN_ACT_CEGAR_REPAIR, `D: BK-IR/D-J BLN1 action != CEGAR_REPAIR`);

  // Chunked / > 2 KiB P: payload (both single writeOracleCmd and offset-chunked 9PX Twrite)
  const paddedBody = `${VALID_BKIR_S}${"\n".repeat(2200)}`;
  const paddedCmd = `P:${paddedBody}`;
  assert(paddedCmd.length > 2048, `padded P: payload too small (${paddedCmd.length})`);
  const pBig = writeOracleCmd(oe, paddedCmd);
  assert(pBig.op === "P" && pBig.ok === 1 && pBig.rc === 0 && pBig.bsv === 0, `>2KiB P: failed ${JSON.stringify(pBig)}`);
  const pChunked = writeOracleChunked(oe, paddedCmd, 1024);
  assert(pChunked.op === "P" && pChunked.ok === 1 && pChunked.rc === 0 && pChunked.bsv === 0, `chunked P: failed ${JSON.stringify(pChunked)}`);

  return `wasm_cdp_live: P/C/D/@D1/BK-IR-DJ + 48B wit + ${paddedCmd.length}B chunked P: ok`;
}

/* ── Gate V2: 8-Question 0-Output-Token Decisions API Synthesis ─────────────── */
async function gateV2() {
  const { baseUrl, close } = await listenLocal({ apiKey: "" });
  try {
    const oe = await bootFreshOE();
    const s0 = readKernelState(oe);
    const client = createOracleClient({ mode: "edge", edgeUrl: baseUrl });
    const ledger = createTokenLedger();
    const res = await runTwoStrokeSynth(oe, client, "4-node low-latency ring", { ledger });
    const s1 = readKernelState(oe);

    assert(res.ok === true, `runTwoStrokeSynth failed: ${JSON.stringify(res.wasmResult)}`);
    assert(res.decisions?.questionCount === 8, `expected questionCount=8, got ${res.decisions?.questionCount}`);
    assert(res.decisions?.outputTokens === 0, `expected outputTokens=0, got ${res.decisions?.outputTokens}`);
    assert(res.decisions?.answers?.topology?.choice === "ring", `expected topology=ring, got ${res.decisions?.answers?.topology?.choice}`);
    assert(res.path === "zero_token", `expected path=zero_token, got ${res.path}`);
    assert(res.wasmResult?.ok === 1 && res.wasmResult?.rc === 0 && res.wasmResult?.bsv === 0, `WASM boot mismatch: ${JSON.stringify(res.wasmResult)}`);
    assert(s1.linCount === s0.linCount + 1, `lineage did not increment (${s0.linCount} -> ${s1.linCount})`);

    // Sample matrix of projectZeroTokenBkir compiled cleanly through real WASM P:
    const topos = ["chain", "ring", "star", "mesh"];
    const clus = ["light", "crypto", "dsp", "fused"];
    const lats = ["ultra_low", "low", "balanced", "throughput"];
    const secs = ["strict_airgap", "least_priv", "mesh_txrx", "field_sensor"];
    let checked = 0;
    for (let i = 0; i < 4; i += 1) {
      for (let j = 0; j < 4; j += 1) {
        const answers = {
          topology: { choice: topos[i] },
          clu_profile: { choice: clus[(i + j) % 4] },
          latency_class: { choice: lats[j] },
          security_posture: { choice: secs[(i * 2 + j) % 4] },
        };
        const goal = `${2 + i}-node ${topos[i]} ${clus[(i + j) % 4]}`;
        const bkir = projectZeroTokenBkir(goal, answers);
        const pr = writeOracleCmd(oe, `P:${bkir}`);
        assert(pr.ok === 1 && pr.rc === 0 && pr.bsv === 0, `matrix[${i},${j}] (${goal}) failed: ${JSON.stringify(pr)}`);
        checked += 1;
      }
    }

    return `zero_tok_decisions: 8q 0-out-tok ring ok + ${checked}/${checked} matrix P: proofs ok`;
  } finally {
    await close();
  }
}

/* ── Gate V3: Schema-Locked Interactions & 4-Probe Witness-Driven CEGAR ─────── */
async function gateV3() {
  // Part A: Mock aiClient verifies request hygiene, schemas, thinking_level, seed & 400 retry
  const captured = [];
  let triggerSchemaReject = false;
  const mockAi = {
    decisions: {
      create: async (req) => ({
        model: req.model,
        answers: { topology: { choice: "ring" } },
      }),
    },
    interactions: {
      create: async (req) => {
        captured.push(req);
        if (triggerSchemaReject && req.response_format) {
          throw Object.assign(new Error("unsupported response_format schema"), { status: 400 });
        }
        const isDelta = req.response_format?.schema === BKIR_DJ_SCHEMA;
        const text = isDelta
          ? JSON.stringify({ v: 1, b: "1234abcd", d: ["~ n.e0 R=100M@200u"] })
          : VALID_BKIR_JM;
        return { model: req.model, output_text: text };
      },
    },
  };

  const mockSrv = await listenLocal({ aiClient: mockAi });
  try {
    const modeChecks = [
      { mode: 0, think: "low", expectSchema: BKIR_JM_SCHEMA },
      { mode: 1, think: "low", expectSchema: null },
      { mode: 2, think: "minimal", expectSchema: null },
      { mode: 3, think: "minimal", expectSchema: null },
      { mode: 4, think: "minimal", expectSchema: BKIR_DJ_SCHEMA },
    ];
    for (const mc of modeChecks) {
      const before = captured.length;
      const hdrs = await getPowHeaders(mockSrv.baseUrl);
      const r = await postJson(
        mockSrv.baseUrl,
        "/api/oracle/emit",
        { mode: mc.mode, input: `schema-check-mode-${mc.mode}` },
        hdrs
      );
      assert(r.status === 200 && r.json?.ok === true, `mode ${mc.mode} emit failed status=${r.status}`);
      assert(captured.length === before + 1, `mode ${mc.mode} expected 1 upstream call`);
      const req = captured[captured.length - 1];
      assert(req.store === false, `mode ${mc.mode} missing store===false`);
      const depHits = findDeprecatedKeys(req);
      assert(depHits.length === 0, `mode ${mc.mode} deprecated fields: ${depHits.join(",")}`);
      assert(req.generation_config?.thinking_level === mc.think, `mode ${mc.mode} thinking_level=${req.generation_config?.thinking_level} != ${mc.think}`);
      assert(Number.isInteger(req.generation_config?.seed) && req.generation_config.seed >= 0, `mode ${mc.mode} missing integer seed`);
      if (mc.expectSchema) {
        assert(Boolean(req.response_format?.schema), `mode ${mc.mode} missing response_format JSON Schema`);
        assert(JSON.stringify(req.response_format.schema) === JSON.stringify(mc.expectSchema), `mode ${mc.mode} schema mismatch`);
        assert(r.json.schemaLocked === true, `mode ${mc.mode} expected schemaLocked=true`);
      } else {
        assert(!req.response_format, `mode ${mc.mode} unexpected response_format`);
      }
    }

    // HTTP 400 mentioning response_format retries ONCE without response_format
    triggerSchemaReject = true;
    const beforeRetry = captured.length;
    const retryHdrs = await getPowHeaders(mockSrv.baseUrl);
    const rr = await postJson(
      mockSrv.baseUrl,
      "/api/oracle/emit",
      { mode: 0, input: "schema-fallback-retry-test" },
      retryHdrs
    );
    assert(rr.status === 200 && rr.json?.ok === true, `schema retry failed status=${rr.status}`);
    assert(rr.json.schemaLocked === false, `expected schemaLocked=false after 400 fallback`);
    assert(captured.length === beforeRetry + 2, `expected exactly 2 calls on 400 retry, got ${captured.length - beforeRetry}`);
    assert(Boolean(captured[beforeRetry].response_format), `retry call #1 should include response_format`);
    assert(!captured[beforeRetry + 1].response_format, `retry call #2 must omit response_format`);
  } finally {
    await mockSrv.close();
  }

  // Part B: Live witness-driven CEGAR across all 4 adversarial probes (bnc, cap, cfl, clu)
  const offlineSrv = await listenLocal({ apiKey: "" });
  try {
    const oe = await bootFreshOE();
    const client = createOracleClient({ mode: "edge", edgeUrl: offlineSrv.baseUrl });
    const probes = [
      ["bnc", 0x50],
      ["cap", 0x20],
      ["cfl", 0x80],
      ["clu", 0x40],
    ];
    const summary = [];
    for (const [kind, expBsv] of probes) {
      const res = await runLiveCegarDemo(oe, client, "sensor link", { faultKind: kind });
      assert(res.ok === true, `CEGAR ${kind} failed: ${JSON.stringify(res.finalResult)}`);
      assert(res.rejectWitness?.ok === 0 && res.rejectWitness?.bsv === expBsv, `CEGAR ${kind} expected reject 0x${expBsv.toString(16)}, got ${JSON.stringify(res.rejectWitness)}`);
      assert(res.bootOnFail === 0, `CEGAR ${kind} bootOnFail=${res.bootOnFail} != 0`);
      const patchTok = estimateLocalTokens(res.repairPatch);
      assert(patchTok > 0 && patchTok <= DELTA_TOK_CAP, `CEGAR ${kind} patch tokens=${patchTok} > ${DELTA_TOK_CAP}`);
      assert(res.finalResult?.rc === 0 && res.finalResult?.bsv === 0, `CEGAR ${kind} finalResult invalid: ${JSON.stringify(res.finalResult)}`);
      assert(res.lineageIncremented === true, `CEGAR ${kind} lineage did not increment`);
      summary.push(`${kind}=0x${expBsv.toString(16)}(${patchTok}t)`);
    }
    return `schema_locked_cegar: store:false + retry ok + ${summary.join(" ")}`;
  } finally {
    await offlineSrv.close();
  }
}

/* ── Gate V4: Speculative 3-Way Proof Tournament ────────────────────────────── */
async function gateV4() {
  const { baseUrl, close } = await listenLocal({ apiKey: "" });
  try {
    const oe = await bootFreshOE();
    const baseClient = createOracleClient({ mode: "edge", edgeUrl: baseUrl });
    const decideCalls = [];
    const spyClient = {
      ...baseClient,
      decideBatch: async (input, qs, opts) => {
        const res = await baseClient.decideBatch(input, qs, opts);
        decideCalls.push({ keys: Object.keys(qs || {}), res });
        return res;
      },
    };

    const res = await runSpeculativeTournament(oe, spyClient, "fast airgap mesh");
    assert(res.ok === true, `tournament failed: ${JSON.stringify(res.bootResult)}`);
    assert(Array.isArray(res.provenMetrics) && res.provenMetrics.length === 3, `expected 3 proven candidates`);
    for (const m of res.provenMetrics) {
      assert(m.proof?.op === "P" && m.ok === 1 && m.bsv === 0 && m.brom > 0, `candidate ${m.id} failed P: ${JSON.stringify(m)}`);
    }
    const tournCall = decideCalls.find((c) => c.keys.includes("winner"));
    assert(tournCall, `missing batched tournament Decisions call`);
    assert(
      ["winner", "score_0", "score_1", "score_2"].every((k) => tournCall.keys.includes(k)),
      `tournament Decisions keys mismatch: ${tournCall.keys.join(",")}`
    );
    assert(tournCall.res.outputTokens === 0, `tournament Decisions outputTokens=${tournCall.res.outputTokens} != 0`);
    assert(res.winner && res.bootResult?.ok === 1 && res.bootResult?.rc === 0 && res.bootResult?.bsv === 0, `winner boot failed: ${JSON.stringify(res.bootResult)}`);
    assert(res.bootResult?.op === "C", `winner boot op expected 'C', got '${res.bootResult?.op}'`);

    return `speculative_tournament: 3x P: ok + 1x batched 0-tok decide -> winner=${res.winner.id}`;
  } finally {
    await close();
  }
}

/* ── Gate V5: Unified Host, Metrics, /api/oracle/count PoW & 429 Breaker ──── */
async function gateV5() {
  // Part A: Unified HTML host, metrics, and PoW-gated token counter
  const srv = await listenLocal({ apiKey: "", liveHtmlPath: HTML_LIVE_PATH });
  try {
    const homeRes = await fetch(`${srv.baseUrl}/`);
    assert(homeRes.status === 200, `GET / status=${homeRes.status}`);
    const ct = homeRes.headers.get("content-type") || "";
    assert(ct.toLowerCase().includes("text/html"), `GET / content-type=${ct}`);
    const csp = homeRes.headers.get("content-security-policy") || "";
    assert(csp.length > 0 && !csp.includes("'unsafe-eval'"), `GET / bad CSP=${csp}`);
    assert(homeRes.headers.get("x-content-type-options") === "nosniff", `missing nosniff header`);
    assert(homeRes.headers.get("referrer-policy") === "no-referrer", `missing no-referrer header`);
    assert(homeRes.headers.get("cross-origin-resource-policy") === "same-origin", `missing CORP same-origin header`);
    assert(homeRes.headers.get("cache-control") === "no-store", `missing cache-control no-store`);
    const bodyBuf = Buffer.from(await homeRes.arrayBuffer());
    const diskBuf = fs.readFileSync(HTML_LIVE_PATH);
    assert(bodyBuf.equals(diskBuf), `GET / body != dist/bootstrap-live.html`);

    const metRes = await fetch(`${srv.baseUrl}/api/metrics`);
    assert(metRes.status === 200, `GET /api/metrics status=${metRes.status}`);
    const metText = await metRes.text();
    const met = JSON.parse(metText);
    assert(met.ok === true, `metrics ok != true`);
    assert(met.tokenSavings?.zeroOutputTokens === 0, `metrics zeroOutputTokens != 0`);
    assert(met.circuits && typeof met.circuits === "object", `metrics missing circuits`);
    for (const [name, rx] of SECRET_PATTERNS) {
      assert(!rx.test(metText), `metrics leaked secret pattern ${name}`);
    }

    const noPow = await postJson(srv.baseUrl, "/api/oracle/count", { text: VALID_BKIR_S });
    assert(noPow.status === 403, `POST /api/oracle/count without PoW expected 403, got ${noPow.status}`);
    const powHdrs = await getPowHeaders(srv.baseUrl);
    const withPow = await postJson(srv.baseUrl, "/api/oracle/count", { text: VALID_BKIR_S }, powHdrs);
    assert(withPow.status === 200 && withPow.json?.ok === true && Number.isFinite(withPow.json?.tokens), `POST /api/oracle/count with PoW failed: ${withPow.status} ${withPow.text}`);
  } finally {
    await srv.close();
  }

  // Part B: Per-model 429 circuit breaker failover + skip on subsequent call
  const modelCalls = new Map();
  const mockBreakerAi = {
    decisions: {
      create: async (req) => ({ model: req.model, answers: {} }),
    },
    interactions: {
      create: async (req) => {
        modelCalls.set(req.model, (modelCalls.get(req.model) || 0) + 1);
        if (req.model === EMIT_LADDER[0]) {
          throw Object.assign(new Error("rate_limit_exceeded"), { status: 429 });
        }
        return { model: req.model, output_text: VALID_BKIR_JM };
      },
    },
  };
  const brkSrv = await listenLocal({ aiClient: mockBreakerAi, circuitCooldownMs: 60000 });
  try {
    const h1 = await getPowHeaders(brkSrv.baseUrl);
    const r1 = await postJson(brkSrv.baseUrl, "/api/oracle/emit", { mode: 0, input: "breaker-req-1" }, h1);
    assert(r1.status === 200 && r1.json?.ok === true, `breaker req1 failed status=${r1.status}`);
    assert(r1.json.model === EMIT_LADDER[1], `breaker req1 expected failover to ${EMIT_LADDER[1]}, got ${r1.json.model}`);
    assert(modelCalls.get(EMIT_LADDER[0]) === 1, `expected model #1 calls=1, got ${modelCalls.get(EMIT_LADDER[0])}`);
    assert(modelCalls.get(EMIT_LADDER[1]) === 1, `expected model #2 calls=1, got ${modelCalls.get(EMIT_LADDER[1])}`);

    const mRes = await fetch(`${brkSrv.baseUrl}/api/metrics`);
    const mJson = await mRes.json();
    assert(mJson.circuits?.[EMIT_LADDER[0]]?.state === "open", `expected ${EMIT_LADDER[0]} circuit open`);

    const h2 = await getPowHeaders(brkSrv.baseUrl);
    const r2 = await postJson(brkSrv.baseUrl, "/api/oracle/emit", { mode: 0, input: "breaker-req-2" }, h2);
    assert(r2.status === 200 && r2.json?.ok === true, `breaker req2 failed status=${r2.status}`);
    assert(r2.json.model === EMIT_LADDER[1], `breaker req2 expected ${EMIT_LADDER[1]}, got ${r2.json.model}`);
    assert(modelCalls.get(EMIT_LADDER[0]) === 1, `breaker failed to skip model #1 (calls=${modelCalls.get(EMIT_LADDER[0])})`);
    assert(modelCalls.get(EMIT_LADDER[1]) === 2, `expected model #2 calls=2, got ${modelCalls.get(EMIT_LADDER[1])}`);
  } finally {
    await brkSrv.close();
  }

  return `unified_host_metrics_breaker: / headers ok, /api/metrics ok, count PoW 403/200, 429 breaker 1->1 skip ok`;
}

/* ── Gate V6: Dual-Bundle Invariants & BYOK Worker Wire Budget ────────────── */
async function gateV6() {
  // dist/bootstrap-live.html checks
  assert(fs.existsSync(HTML_LIVE_PATH), `missing dist/bootstrap-live.html`);
  const liveBuf = fs.readFileSync(HTML_LIVE_PATH);
  assert(liveBuf.length <= CAP_HTML_BYTES, `dist/bootstrap-live.html ${liveBuf.length}B > ${CAP_HTML_BYTES}B`);
  const liveText = liveBuf.toString("utf8");
  const liveMasked = maskWasmB64(liveText);

  for (const tagId of ["oe-byok", "oe-codesign", "oe-live"]) {
    assert(
      liveText.includes(`id="${tagId}"`) || liveText.includes(`id='${tagId}'`),
      `dist/bootstrap-live.html missing embedded #${tagId}`
    );
  }
  assert(!liveMasked.includes("'unsafe-eval'"), `dist/bootstrap-live.html contains 'unsafe-eval'`);
  assert(!/<script\b[^>]*\bsrc\s*=/i.test(liveMasked), `dist/bootstrap-live.html has <script src=...>`);
  assert(!/<link\b[^>]*\bhref\s*=/i.test(liveMasked), `dist/bootstrap-live.html has <link href=...>`);
  assert(!/<img\b[^>]*\bsrc\s*=\s*["']?https?:/i.test(liveMasked), `dist/bootstrap-live.html has external <img src=...>`);

  const urlRx = /https?:\/\/[^\s"'<>);]+/gi;
  let um;
  while ((um = urlRx.exec(liveMasked)) !== null) {
    const u = um[0];
    assert(u.startsWith(ALLOWED_API_ORIGIN), `dist/bootstrap-live.html unexpected external URL: ${u}`);
  }

  const liveScripts = extractScripts(liveText);
  let liveParsed = 0;
  for (let i = 0; i < liveScripts.length; i += 1) {
    const sc = liveScripts[i];
    assert(!sc.hasSrc, `dist/bootstrap-live.html script #${i} has src attribute`);
    if (sc.type && sc.type !== "text/javascript" && sc.type !== "application/javascript") {
      continue;
    }
    new vm.Script(sc.body, { filename: `dist/bootstrap-live.html#script-${i}` });
    liveParsed += 1;
  }
  assert(liveParsed > 0, `dist/bootstrap-live.html had 0 parsed JS <script> blocks`);

  // dist/bootstrap.html strict offline checks
  assert(fs.existsSync(HTML_BASE_PATH), `missing dist/bootstrap.html`);
  const baseBuf = fs.readFileSync(HTML_BASE_PATH);
  assert(baseBuf.length <= CAP_HTML_BYTES, `dist/bootstrap.html ${baseBuf.length}B > ${CAP_HTML_BYTES}B`);
  const baseText = baseBuf.toString("utf8");
  const baseMetas = parseMetaTags(baseText);
  const baseCsp = baseMetas.find((a) => (a["http-equiv"] || "").toLowerCase() === "content-security-policy")?.content || "";
  assert(/(?:^|;)\s*connect-src\s+'none'(?:\s*;|$)/i.test(baseCsp), `dist/bootstrap.html missing connect-src 'none' (got: ${baseCsp})`);
  const baseMasked = maskWasmB64(baseText);
  assert(!/http:\/\//i.test(baseMasked), `dist/bootstrap.html contains http://`);
  assert(!/https:\/\//i.test(baseMasked), `dist/bootstrap.html contains https://`);
  assert(!/\bfetch\s*\(/i.test(baseMasked), `dist/bootstrap.html contains fetch(`);

  // edge/byok_worker.js gzip-9 wire cap + zero persistence APIs
  const workerBuf = fs.readFileSync(BYOK_WORKER_PATH);
  const workerGz = zlib.gzipSync(workerBuf, { level: 9 });
  assert(workerGz.length <= CAP_BYOK_GZ_BYTES, `edge/byok_worker.js gz=${workerGz.length}B > ${CAP_BYOK_GZ_BYTES}B`);
  const workerText = workerBuf.toString("utf8");
  for (const api of PERSIST_APIS) {
    assert(!workerText.includes(api), `edge/byok_worker.js uses persistence API: ${api}`);
  }

  return `dual_bundle_invariants: live=${liveBuf.length}B (${liveParsed} scripts), offline=${baseBuf.length}B, byok_gz=${workerGz.length}B`;
}

/* ── Gate V7: CLI Live Bridge Subcommands ─────────────────────────────────── */
async function gateV7() {
  const cases = [
    ["synth", "4-node low-latency ring", "--json"],
    ["cegar", "sensor link", "--fault", "bnc", "--json"],
    ["tournament", "fast airgap mesh", "--json"],
    ["calibrate", "--json"],
  ];
  for (const args of cases) {
    const r = await runCli(args);
    assert(r.code === 0, `cli_live ${args.join(" ")} exit=${r.code} stderr=${r.stderr.trim()}`);
    let parsed;
    try {
      parsed = JSON.parse(r.stdout);
    } catch (err) {
      throw new Error(`cli_live ${args[0]} invalid JSON: ${err.message} stdout=${r.stdout.slice(0, 200)}`);
    }
    assert(parsed && parsed.ok === true, `cli_live ${args[0]} returned ok=${parsed?.ok}: ${r.stdout.slice(0, 200)}`);
  }
  return `cli_live_bridge: 4/4 subcommands exit 0 + valid JSON ok:true`;
}

/* ── Gate V8: Hygiene, Zero Secrets, Zero Deprecated Models/Fields ────────── */
async function gateV8() {
  const missing = [];
  const hits = [];
  for (const relPath of V2_HYGIENE_FILES) {
    const full = path.join(ROOT, relPath);
    if (!fs.existsSync(full)) {
      missing.push(relPath);
      continue;
    }
    const text = fs.readFileSync(full, "utf8");
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      const ln = lines[i];
      for (const rx of FORBIDDEN_RES) {
        if (rx.test(ln)) hits.push(`${relPath}:${i + 1} forbidden_term`);
      }
      for (const [name, rx] of SECRET_PATTERNS) {
        if (rx.test(ln)) hits.push(`${relPath}:${i + 1} secret:${name}`);
      }
      for (const [name, rx] of DEP_MODEL_PATTERNS) {
        if (rx.test(ln)) hits.push(`${relPath}:${i + 1} dep_model:${name}`);
      }
      for (const field of DEPRECATED_FIELDS) {
        const frx = new RegExp(`\\b${field}\\b`);
        if (frx.test(ln)) hits.push(`${relPath}:${i + 1} dep_field:${field}`);
      }
    }
  }
  assert(missing.length === 0, `missing v0.2 files: ${missing.join(", ")}`);
  assert(hits.length === 0, `hygiene hits (${hits.length}): ${hits.slice(0, 12).join("; ")}`);
  return `hygiene_zero_secrets_deprecated: ${V2_HYGIENE_FILES.length} files, 0 forbidden, 0 secrets, 0 deprecated`;
}

/* ── Runner ───────────────────────────────────────────────────────────────── */
async function main() {
  const gates = [
    ["V1", gateV1],
    ["V2", gateV2],
    ["V3", gateV3],
    ["V4", gateV4],
    ["V5", gateV5],
    ["V6", gateV6],
    ["V7", gateV7],
    ["V8", gateV8],
  ];
  let passed = 0;
  for (const [id, fn] of gates) {
    try {
      const msg = await fn();
      pass(id, msg);
      passed += 1;
    } catch (err) {
      fail(id, err?.message || String(err));
    }
  }
  console.log(`=== V0.2 CO-DESIGN GATES (V1-V8): ${passed}/${gates.length} passed ===`);
  if (passed !== gates.length) process.exit(1);
}

main().catch((err) => {
  console.error(`[FAIL] fatal: ${err?.message || err}`);
  process.exit(1);
});
