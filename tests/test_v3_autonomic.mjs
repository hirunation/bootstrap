#!/usr/bin/env node
/**
 * bootstrap v0.3 — Comprehensive Autonomic Gates (A1-A6)
 * Pure Node.js 20 stdlib. Zero external dependencies.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import vm from "node:vm";
import zlib from "node:zlib";

import {
  buildMorphCandidates,
  buildMorphDecisionBatch,
  createTokenLedger,
  explainBswWitness,
  summarizeKernelSpec,
} from "../edge/codesign.mjs";
import {
  createOracleClient,
  runAutonomicMorph,
  runTwoStrokeSynth,
  writeOracleCmd,
} from "../edge/oracle_client.mjs";
import {
  DECIDE_LADDER,
  EMIT_LADDER,
  createEdgeServer,
} from "../edge/server.mjs";

const require = createRequire(import.meta.url);
const OEHAL = require("../web/hal_browser.js");

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WASM_CORE_PATH = path.join(ROOT, "build", "libbootstrap-core.wasm");
const WASM_P3_PATH = path.join(ROOT, "build", "libbootstrap-p3.wasm");
const PREFIX_PATH = path.join(ROOT, "edge", "prefix_v1.json");
const BYOK_WORKER_PATH = path.join(ROOT, "edge", "byok_worker.js");
const START_LIVE_PATH = path.join(ROOT, "edge", "start_live.mjs");
const ENV_EXAMPLE_PATH = path.join(ROOT, ".env.example");
const HTML_LIVE_PATH = path.join(ROOT, "dist", "bootstrap-live.html");
const CLI_LIVE_PATH = path.join(ROOT, "edge", "cli_live.mjs");
const EDGE_PKG_PATH = path.join(ROOT, "edge", "package.json");
const GENAI_ESM_PATH = path.join(
  ROOT,
  "edge",
  "node_modules",
  "@google",
  "genai",
  "dist",
  "node",
  "index.mjs"
);

const CAP_HTML_BYTES = 262144; // 256 KiB
const CAP_BYOK_GZ_BYTES = 3072; // 3 KiB
const BLN1_MAGIC = 0x314e4c42; // "BLN1" LE
const BLN_ACT_CEGAR_REPAIR = 2;
const ALLOWED_API_ORIGIN = "https://generativelanguage.googleapis.com";

const EXPECTED_DECIDE_FIRST = "models/gemini-decision-1";
const EXPECTED_EMIT_FIRST = "gemini-4-hydrogen";

// Split-literal patterns so this test file stays self-clean under A6.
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

const V3_HYGIENE_FILES = [
  "edge/codesign.mjs",
  "edge/prefix_v1.json",
  "edge/server.mjs",
  "edge/byok_worker.js",
  "edge/oracle_client.mjs",
  "edge/start_live.mjs",
  ".env.example",
  "web/rdc1_term.js",
  "edge/live_bridge.js",
  "edge/template_live.html",
  "edge/pack_live.mjs",
  "edge/cli_live.mjs",
  "tests/test_v3_autonomic.mjs",
  "Makefile",
];

function pass(tag, detail) {
  console.log(`[PASS] ${tag} ${detail}`);
}

function fail(tag, detail) {
  console.error(`[FAIL] ${tag} ${detail}`);
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function readKernelState(oe) {
  const repOff = oe.exports.oe_arena_ctl(5, 0, 0);
  const dv = new DataView(oe.memory.buffer);
  const bootCount = dv.getUint32(repOff + 12, true);
  const epoch = dv.getBigUint64(repOff + 96, true);
  const linBuf = oe.readLineage();
  const ldv = new DataView(linBuf.buffer, linBuf.byteOffset, linBuf.byteLength);
  const linMagic = linBuf.byteLength >= 8 ? ldv.getUint32(0, true) : 0;
  const linCount = linMagic === BLN1_MAGIC ? ldv.getUint16(6, true) : 0;
  const actions = [];
  for (let i = 0; i < linCount; i += 1) {
    const off = 64 + i * 256;
    if (off + 34 <= linBuf.byteLength) actions.push(linBuf[off + 33]);
  }
  return { bootCount, epoch, linMagic, linCount, actions };
}

async function bootFreshOE(wasmPath = WASM_CORE_PATH) {
  assert(fs.existsSync(wasmPath), `missing WASM binary at ${wasmPath}`);
  const wasmBytes = fs.readFileSync(wasmPath);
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
  const close = () =>
    new Promise((resolve) => {
      server.close(() => resolve());
      if (typeof server.closeIdleConnections === "function") server.closeIdleConnections();
    });
  return { server, baseUrl, close };
}

function maskWasmB64(htmlText) {
  return htmlText.replace(
    /(__OE_WASM_B64__\s*=\s*['"])[A-Za-z0-9+/=]+(['"])/g,
    "$1<WASM_B64>$2"
  );
}

function extractScripts(html) {
  const out = [];
  const rx = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = rx.exec(html)) !== null) {
    const rawAttrs = m[1];
    const hasSrc = /\bsrc\s*=/i.test(rawAttrs);
    const typeM = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(rawAttrs);
    out.push({
      hasSrc,
      type: (typeM?.[1] ?? typeM?.[2] ?? typeM?.[3] ?? "").trim().toLowerCase(),
      body: m[2],
    });
  }
  return out;
}

function runNode(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, {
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

function parseJsStringArrayDecl(source, name) {
  const rx = new RegExp(`const\\s+${name}\\s*=\\s*(\\[[\\s\\S]*?\\]);`);
  const m = rx.exec(source);
  assert(m, `missing ${name} array declaration in edge/byok_worker.js`);
  const arr = vm.runInNewContext(m[1], Object.create(null));
  assert(Array.isArray(arr), `${name} did not evaluate to an array`);
  return arr;
}

function assertNonEmptyExplanation(ex, expectedHex) {
  assert(ex && typeof ex === "object", `explainBswWitness(${expectedHex}) returned non-object`);
  for (const field of ["codeHex", "title", "plainEnglish", "whyItMatters", "suggestedFix"]) {
    assert(
      typeof ex[field] === "string" && ex[field].trim().length > 0,
      `explainBswWitness(${expectedHex}).${field} empty or non-string`
    );
  }
  assert(
    ex.codeHex.toLowerCase() === expectedHex.toLowerCase(),
    `explainBswWitness(${expectedHex}) codeHex=${ex.codeHex}`
  );
}

/* ── Gate A1: Installed @google/genai SDK & Free-Tier Ladders ─────────────── */
async function gateA1() {
  // server.mjs ladders
  assert(
    Array.isArray(DECIDE_LADDER) && DECIDE_LADDER[0] === EXPECTED_DECIDE_FIRST,
    `server DECIDE_LADDER[0]=${DECIDE_LADDER?.[0]} != ${EXPECTED_DECIDE_FIRST}`
  );
  assert(
    Array.isArray(EMIT_LADDER) && EMIT_LADDER[0] === EXPECTED_EMIT_FIRST,
    `server EMIT_LADDER[0]=${EMIT_LADDER?.[0]} != ${EXPECTED_EMIT_FIRST}`
  );

  // prefix_v1.json ladders
  const prefix = JSON.parse(fs.readFileSync(PREFIX_PATH, "utf8"));
  assert(
    Array.isArray(prefix.decideModels) && prefix.decideModels[0] === EXPECTED_DECIDE_FIRST,
    `prefix_v1 decideModels[0]=${prefix.decideModels?.[0]} != ${EXPECTED_DECIDE_FIRST}`
  );
  assert(
    Array.isArray(prefix.emitModels) && prefix.emitModels[0] === EXPECTED_EMIT_FIRST,
    `prefix_v1 emitModels[0]=${prefix.emitModels?.[0]} != ${EXPECTED_EMIT_FIRST}`
  );

  // byok_worker.js ladders
  const workerSrc = fs.readFileSync(BYOK_WORKER_PATH, "utf8");
  const wDecide = parseJsStringArrayDecl(workerSrc, "DECIDE_LADDER");
  const wEmit = parseJsStringArrayDecl(workerSrc, "EMIT_LADDER");
  assert(
    wDecide[0] === EXPECTED_DECIDE_FIRST,
    `byok_worker DECIDE_LADDER[0]=${wDecide[0]} != ${EXPECTED_DECIDE_FIRST}`
  );
  assert(
    wEmit[0] === EXPECTED_EMIT_FIRST,
    `byok_worker EMIT_LADDER[0]=${wEmit[0]} != ${EXPECTED_EMIT_FIRST}`
  );

  // Dynamic import of installed @google/genai SDK (dummy key, zero network calls)
  let sdkMod;
  if (fs.existsSync(GENAI_ESM_PATH)) {
    sdkMod = await import(pathToFileURL(GENAI_ESM_PATH).href);
  } else {
    const edgeReq = createRequire(EDGE_PKG_PATH);
    sdkMod = await import(pathToFileURL(edgeReq.resolve("@google/genai")).href);
  }
  const GoogleGenAI = sdkMod?.GoogleGenAI || sdkMod?.default?.GoogleGenAI;
  assert(typeof GoogleGenAI === "function", "@google/genai missing GoogleGenAI constructor");
  const ai = new GoogleGenAI({ apiKey: "dummy-offline-test-key" });
  assert(typeof ai.decisions?.create === "function", "GoogleGenAI missing decisions.create");
  assert(typeof ai.interactions?.create === "function", "GoogleGenAI missing interactions.create");
  assert(typeof ai.models?.countTokens === "function", "GoogleGenAI missing models.countTokens");

  return `sdk_and_free_tier_ladders: server/prefix/byok=${EXPECTED_DECIDE_FIRST}+${EXPECTED_EMIT_FIRST}, @google/genai ok`;
}

/* ── Gate A2: Autonomic Morph x3 (spike, flood, breach) & Safe Ballot ─────── */
async function gateA2() {
  const { baseUrl, close } = await listenLocal({ apiKey: "" });
  try {
    const client = createOracleClient({ mode: "edge", edgeUrl: baseUrl });

    // 1. spike
    const oeSpike = await bootFreshOE();
    const sSp0 = readKernelState(oeSpike);
    const lSp = createTokenLedger();
    const sp = await runAutonomicMorph(oeSpike, client, "spike", "zero alert drops", { ledger: lSp });
    const sSp1 = readKernelState(oeSpike);
    assert(sp.ok === true, `spike morph failed: ${JSON.stringify(sp.bootResult)}`);
    assert(sp.outputTokens === 0, `spike outputTokens=${sp.outputTokens} != 0`);
    assert(sp.unsafeExecuted === 0, `spike unsafeExecuted=${sp.unsafeExecuted} != 0`);
    assert(
      Array.isArray(sp.provenMetrics) && sp.provenMetrics.length === 3,
      `spike expected 3 proven candidates, got ${sp.provenMetrics?.length}`
    );
    assert(
      sp.provenMetrics.every((m) => m.ok === 1 && m.bsv === 0),
      `spike ballot had non-proven candidate`
    );
    assert(
      sp.bootResult?.rc === 0 && sp.bootResult?.bsv === 0 && sp.bootResult?.ok === 1,
      `spike boot failed: ${JSON.stringify(sp.bootResult)}`
    );
    assert(
      sSp1.epoch > sSp0.epoch,
      `spike did not advance epoch: ${sSp0.epoch} -> ${sSp1.epoch}`
    );
    assert(
      sSp1.linCount === sSp0.linCount + 1,
      `spike lineage expected ${sSp0.linCount + 1}, got ${sSp1.linCount}`
    );
    assert(
      sSp1.bootCount === sSp0.bootCount,
      `spike unexpected bootCount delta: ${sSp0.bootCount} -> ${sSp1.bootCount}`
    );

    // 2. flood
    const oeFlood = await bootFreshOE();
    const sFl0 = readKernelState(oeFlood);
    const lFl = createTokenLedger();
    const fl = await runAutonomicMorph(oeFlood, client, "flood", "stable physics wave", { ledger: lFl });
    const sFl1 = readKernelState(oeFlood);
    assert(fl.ok === true, `flood morph failed: ${JSON.stringify(fl.bootResult)}`);
    assert(fl.outputTokens === 0, `flood outputTokens=${fl.outputTokens} != 0`);
    assert(fl.unsafeExecuted === 0, `flood unsafeExecuted=${fl.unsafeExecuted} != 0`);
    assert(
      fl.rejectWitness?.ok === 0 && Number(fl.rejectWitness?.bsv) === 0x80,
      `flood expected CFL reject 0x80, got ${JSON.stringify(fl.rejectWitness)}`
    );
    if (fl.rejectWitness?.boot_on_fail !== undefined) {
      assert(Number(fl.rejectWitness.boot_on_fail) === 0, `flood boot_on_fail=${fl.rejectWitness.boot_on_fail} != 0`);
    }
    assert(
      sFl1.epoch > sFl0.epoch,
      `flood did not advance epoch: ${sFl0.epoch} -> ${sFl1.epoch}`
    );
    assert(
      sFl1.linCount === sFl0.linCount + 1,
      `flood lineage expected ${sFl0.linCount + 1}, got ${sFl1.linCount}`
    );
    assert(
      sFl1.bootCount === sFl0.bootCount,
      `flood reject mutated bootCount: ${sFl0.bootCount} -> ${sFl1.bootCount}`
    );
    assert(
      fl.bootResult?.rc === 0 && fl.bootResult?.bsv === 0 && fl.bootResult?.ok === 1,
      `flood boot failed: ${JSON.stringify(fl.bootResult)}`
    );
    const fb = oeFlood.readFile("/mem/fb", 1024);
    assert(fb && fb.byteLength > 0, `flood /mem/fb empty (byteLength=${fb?.byteLength})`);

    // 3. breach
    const oeBreach = await bootFreshOE();
    const sBr0 = readKernelState(oeBreach);
    const lBr = createTokenLedger();
    const br = await runAutonomicMorph(oeBreach, client, "breach", "least privilege lock", { ledger: lBr });
    const sBr1 = readKernelState(oeBreach);
    assert(br.ok === true, `breach morph failed: ${JSON.stringify(br.bootResult)}`);
    assert(br.unsafeExecuted === 0, `breach unsafeExecuted=${br.unsafeExecuted} != 0`);
    assert(
      br.rejectWitness?.ok === 0 && Number(br.rejectWitness?.bsv) === 0x20,
      `breach expected cap reject 0x20, got ${JSON.stringify(br.rejectWitness)}`
    );
    assert(Number(br.bootOnFail) === 0, `breach bootOnFail=${br.bootOnFail} != 0`);
    assert(
      br.bootResult?.rc === 0 && br.bootResult?.bsv === 0 && br.bootResult?.ok === 1,
      `breach repair D: failed: ${JSON.stringify(br.bootResult)}`
    );
    assert(br.lineageIncremented === true, `breach lineageIncremented != true`);
    assert(
      sBr1.linCount > sBr0.linCount,
      `breach lineage did not increment (${sBr0.linCount} -> ${sBr1.linCount})`
    );
    assert(
      sBr1.actions[sBr1.actions.length - 1] === BLN_ACT_CEGAR_REPAIR,
      `breach BLN1 last action != CEGAR_REPAIR`
    );

    // 4. buildMorphDecisionBatch strictly excludes any unsafe candidate
    const mixed = [
      { id: "safe_one", label: "Safe One", profile: "least_priv", ok: 1, bsv: 0, brom: 512, tok: 80, d_ns: 1000, buf: 1024, clus: 1, cfl: 0 },
      { id: "bad_cap", label: "Bad Cap", profile: "unsafe", ok: 0, bsv: 0x20, brom: 512, tok: 70, d_ns: 900, buf: 1024, clus: 1, cfl: 0 },
      { id: "bad_cfl_nonzero", label: "Bad CFL", profile: "unsafe", ok: 1, bsv: 0x80, brom: 600, tok: 75, d_ns: 950, buf: 1024, clus: 1, cfl: 1 },
      { id: "bad_bnc", label: "Bad BNC", profile: "unsafe", ok: 0, bsv: 0x50, brom: 500, tok: 60, d_ns: 800, buf: 1024, clus: 1, cfl: 0 },
    ];
    const ballot = buildMorphDecisionBatch("spike", "zero alert drops", mixed);
    const ballotIds = Object.keys(ballot.winner?.criteria || {});
    assert(
      ballotIds.length === 1 && ballotIds[0] === "safe_one",
      `buildMorphDecisionBatch leaked unsafe candidates: ${ballotIds.join(",")}`
    );
    let threwOnAllUnsafe = false;
    try {
      buildMorphDecisionBatch("spike", "balanced", mixed.slice(1));
    } catch {
      threwOnAllUnsafe = true;
    }
    assert(threwOnAllUnsafe, "buildMorphDecisionBatch must throw when zero proven candidates remain");

    return `autonomic_morph_x3: spike(0t,3q) flood(0t,0x80,fb=${fb.byteLength}B) breach(0x20->D:,lin ${sBr0.linCount}->${sBr1.linCount}) + safe_ballot ok`;
  } finally {
    await close();
  }
}

/* ── Gate A3: Clarity Explanations, Topology Parsing & 9/9 P3 Proofs ──────── */
async function gateA3() {
  // Plain-English witness explanations
  for (const [code, hex] of [
    [0x20, "0x20"],
    [0x40, "0x40"],
    [0x50, "0x50"],
    [0x80, "0x80"],
    [0x00, "0x00"],
  ]) {
    assertNonEmptyExplanation(explainBswWitness(code), hex);
  }

  // Topology parser across ring/star/mesh/chain in both BK-IR/J+M and BK-IR/S
  const topoCases = [
    {
      name: "jm_ring",
      bkir: JSON.stringify({
        v: 1,
        d: "d1l",
        c: ["u0=LUT:crc32c_t8 g=64 m=256"],
        n: "ring(4,2M,4K->100M@100u)",
        k: ["w0=^net:tx+rx,^clu:u0,^mem:32K"],
        s: ["/clu/p<+u0", "/net/m->n0", "/proof/s|=bnc_ok"],
        p: ["D<=2ms", "B<=64K", "no_esc", "tot_clu"],
        w: "boot(0)|EVAL(u0)|SEAL",
      }),
      topology: "ring",
      nodeCount: 4,
      airgap: false,
      cflEnabled: false,
    },
    {
      name: "jm_star_cfl",
      bkir: JSON.stringify({
        v: 1,
        d: "d1l",
        m: ["sw=DSP:swe2d_hll dx=10 dt=1/4 g=981/100 hmax=12"],
        c: ["u0=DSP:swe2d_hll g=2048 m=16K"],
        n: "star(5,1M,2K->200M@50u)",
        k: ["w0=^net:tx,^clu:u0,^mem:64K"],
        s: ["/sim/h->u0", "/proof/cfl|=4*dt^2*g*h<=dx^2"],
        p: ["D<=1ms", "B<=64K", "no_esc", "tot_clu"],
        w: "boot(0)|EVAL(u0)|SEAL",
      }),
      topology: "star",
      nodeCount: 5,
      airgap: false,
      cflEnabled: true,
    },
    {
      name: "s_mesh",
      bkir: [
        "@1 d1l",
        "C u0 A1 g64 m4096",
        "N mesh(6,10000B,1024B->50000B@1000us)",
        "K w0 ^net:tx+rx,^clu:u0",
        "P D<=200ms B<=16KB",
      ].join("\n"),
      topology: "mesh",
      nodeCount: 6,
      airgap: false,
      cflEnabled: false,
    },
    {
      name: "s_chain_airgap_cfl",
      bkir: [
        "@1 d1l",
        "M sw=DSP:swe2d_hll dx=10 dt=1/4",
        "C u0 DSP:swe2d_hll g=2048 m=16K",
        "N chain(3,1M,2K->100M@100u)",
        "K ag ^net:none,^clu:u0",
        "S /sim/h->u0; /net/ext:-*; /proof/cfl|=4*dt^2*g*h<=dx^2",
        "P D<=2ms B<=32KB airgap no_esc",
      ].join("\n"),
      topology: "chain",
      nodeCount: 3,
      airgap: true,
      cflEnabled: true,
    },
  ];
  for (const tc of topoCases) {
    const sum = summarizeKernelSpec(tc.bkir);
    assert(sum.topology === tc.topology, `${tc.name} topology=${sum.topology} != ${tc.topology}`);
    assert(sum.nodeCount === tc.nodeCount, `${tc.name} nodeCount=${sum.nodeCount} != ${tc.nodeCount}`);
    assert(sum.airgap === tc.airgap, `${tc.name} airgap=${sum.airgap} != ${tc.airgap}`);
    assert(sum.cflEnabled === tc.cflEnabled, `${tc.name} cflEnabled=${sum.cflEnabled} != ${tc.cflEnabled}`);
  }

  // All 9/9 buildMorphCandidates compile cleanly through real build/libbootstrap-p3.wasm
  const oeP3 = await bootFreshOE(WASM_P3_PATH);
  let total = 0;
  let passed = 0;
  for (const sc of ["spike", "flood", "breach"]) {
    const cands = buildMorphCandidates(sc, "balanced");
    assert(Array.isArray(cands) && cands.length === 3, `expected 3 morph candidates for ${sc}`);
    for (const c of cands) {
      total += 1;
      const pr = writeOracleCmd(oeP3, `P:${c.bkir}`);
      assert(
        pr.ok === 1 && pr.rc === 0 && Number(pr.bsv) === 0,
        `libbootstrap-p3.wasm P: failed for ${sc}/${c.id}: ${JSON.stringify(pr)}`
      );
      passed += 1;
    }
  }
  assert(total === 9 && passed === 9, `expected 9/9 morph candidates, got ${passed}/${total}`);

  return `clarity_and_topology: 5 BSW1 explains, 4x(J+M/S) topos, ${passed}/${total} libbootstrap-p3 P: ok`;
}

/* ── Gate A4: Timing & Yield Ledger Across Synth + Morph ──────────────────── */
async function gateA4() {
  const { baseUrl, close } = await listenLocal({ apiKey: "" });
  try {
    const oe = await bootFreshOE();
    const client = createOracleClient({ mode: "edge", edgeUrl: baseUrl });
    const ledger = createTokenLedger();

    const sRes = await runTwoStrokeSynth(oe, client, "4-node low-latency ring", { ledger });
    assert(sRes.ok === true, `runTwoStrokeSynth failed: ${JSON.stringify(sRes.wasmResult)}`);
    const mRes = await runAutonomicMorph(oe, client, "spike", "zero alert drops", { ledger });
    assert(mRes.ok === true, `runAutonomicMorph(spike) failed: ${JSON.stringify(mRes.bootResult)}`);

    const snap = ledger.snapshot();
    assert(Number.isFinite(snap.apiMs) && snap.apiMs >= 0, `invalid apiMs=${snap.apiMs}`);
    assert(Number.isFinite(snap.wasmProofMs) && snap.wasmProofMs >= 0, `invalid wasmProofMs=${snap.wasmProofMs}`);
    assert(Number.isFinite(snap.bootMs) && snap.bootMs >= 0, `invalid bootMs=${snap.bootMs}`);
    assert(snap.worldsBooted >= 2, `expected worldsBooted>=2, got ${snap.worldsBooted}`);
    assert(snap.unsafeExecuted === 0, `expected unsafeExecuted===0, got ${snap.unsafeExecuted}`);
    assert(Number.isFinite(snap.tokensPerWorld), `non-finite tokensPerWorld=${snap.tokensPerWorld}`);
    assert(Number.isFinite(snap.savedVsJsonRatio), `non-finite savedVsJsonRatio=${snap.savedVsJsonRatio}`);

    return `timing_and_yield_ledger: api=${snap.apiMs}ms proof=${snap.wasmProofMs}ms boot=${snap.bootMs}ms worlds=${snap.worldsBooted} tok/w=${snap.tokensPerWorld} saved=${snap.savedVsJsonRatio}x`;
  } finally {
    await close();
  }
}

/* ── Gate A5: Live UI Bundle, CLI Morph Subcommands, .env & start_live ────── */
async function gateA5() {
  // 1. dist/bootstrap-live.html audit
  assert(fs.existsSync(HTML_LIVE_PATH), "missing dist/bootstrap-live.html");
  const liveBuf = fs.readFileSync(HTML_LIVE_PATH);
  assert(liveBuf.length <= CAP_HTML_BYTES, `dist/bootstrap-live.html ${liveBuf.length}B > ${CAP_HTML_BYTES}B`);
  const liveText = liveBuf.toString("utf8");
  const liveMasked = maskWasmB64(liveText);

  assert(!liveMasked.includes("'unsafe-eval'"), "dist/bootstrap-live.html contains 'unsafe-eval'");
  assert(!/<script\b[^>]*\bsrc\s*=/i.test(liveMasked), "dist/bootstrap-live.html has <script src=...>");
  assert(!/<link\b[^>]*\bhref\s*=/i.test(liveMasked), "dist/bootstrap-live.html has <link href=...>");
  assert(!/<img\b[^>]*\bsrc\s*=\s*["']?https?:/i.test(liveMasked), "dist/bootstrap-live.html has external <img src=...>");

  const urlRx = /https?:\/\/[^\s"'<>);]+/gi;
  let um;
  while ((um = urlRx.exec(liveMasked)) !== null) {
    assert(um[0].startsWith(ALLOWED_API_ORIGIN), `unexpected external URL: ${um[0]}`);
  }

  for (const marker of [
    "oe-topo-box",
    "oe-story-banner",
    "Synth 0-Tok",
    "Live CEGAR",
    "3-Way Tournament",
    "Flood Surge",
    "bootstrap v0.3",
    "oe-cmd-input",
    "oe-byok-key",
  ]) {
    assert(liveText.includes(marker), `dist/bootstrap-live.html missing marker: ${marker}`);
  }
  const hasSpikeLabel =
    liveText.includes("10× Spike") ||
    liveText.includes("10\\u00d7 Spike") ||
    liveText.includes("10x Spike") ||
    liveText.includes("Spike");
  assert(hasSpikeLabel, "dist/bootstrap-live.html missing Spike label");

  const liveScripts = extractScripts(liveText);
  let parsedCount = 0;
  for (let i = 0; i < liveScripts.length; i += 1) {
    const sc = liveScripts[i];
    assert(!sc.hasSrc, `inline script #${i} has src attribute`);
    if (sc.type && sc.type !== "text/javascript" && sc.type !== "application/javascript") continue;
    new vm.Script(sc.body, { filename: `dist/bootstrap-live.html#script-${i}` });
    parsedCount += 1;
  }
  assert(parsedCount > 0, "no inline JS <script> blocks parsed");

  // 2. CLI morph spike/flood/breach --json
  for (const sc of ["spike", "flood", "breach"]) {
    const r = await runNode([CLI_LIVE_PATH, "morph", sc, "--json"]);
    assert(r.code === 0, `cli_live morph ${sc} exit=${r.code} stderr=${r.stderr.trim()}`);
    let parsed;
    try {
      parsed = JSON.parse(r.stdout);
    } catch (err) {
      throw new Error(`cli_live morph ${sc} invalid JSON: ${err.message} stdout=${r.stdout.slice(0, 200)}`);
    }
    assert(parsed?.ok === true, `cli_live morph ${sc} ok=${parsed?.ok}`);
    assert(parsed?.scenario === sc, `cli_live morph ${sc} scenario=${parsed?.scenario}`);
    assert(parsed?.unsafeExecuted === 0, `cli_live morph ${sc} unsafeExecuted=${parsed?.unsafeExecuted}`);
    assert(parsed?.bootResult?.rc === 0 && parsed?.bootResult?.bsv === 0, `cli_live morph ${sc} bad bootResult`);
  }

  // 3. .env.example exists with zero real key values
  assert(fs.existsSync(ENV_EXAMPLE_PATH), "missing .env.example");
  const envText = fs.readFileSync(ENV_EXAMPLE_PATH, "utf8");
  for (const [name, rx] of SECRET_PATTERNS) {
    assert(!rx.test(envText), `.env.example leaked secret pattern ${name}`);
  }
  for (const rawLine of envText.split(/\r?\n/)) {
    const ln = rawLine.trim();
    if (!ln || ln.startsWith("#")) continue;
    const m = /^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(ln);
    if (m && /KEY|TOKEN|SECRET/i.test(m[1])) {
      assert(m[2].trim() === "", `.env.example has non-empty secret assignment for ${m[1]}`);
    }
  }

  // 4. edge/start_live.mjs syntax check
  assert(fs.existsSync(START_LIVE_PATH), "missing edge/start_live.mjs");
  const chk = await runNode(["--check", START_LIVE_PATH]);
  assert(chk.code === 0, `node --check edge/start_live.mjs failed: ${chk.stderr.trim()}`);

  // 5. edge/byok_worker.js gzip-9 wire budget
  const workerGz = zlib.gzipSync(fs.readFileSync(BYOK_WORKER_PATH), { level: 9 });
  assert(workerGz.length <= CAP_BYOK_GZ_BYTES, `byok_worker.js gz=${workerGz.length}B > ${CAP_BYOK_GZ_BYTES}B`);

  return `live_ui_and_cli_morph: live=${liveBuf.length}B (${parsedCount} scripts), byok_gz=${workerGz.length}B, 3/3 cli morph ok, .env.example+start_live ok`;
}

/* ── Gate A6: Hygiene, Zero Secrets, Zero Deprecated Models/Fields ────────── */
async function gateA6() {
  const missing = [];
  const hits = [];
  for (const relPath of V3_HYGIENE_FILES) {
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
  assert(missing.length === 0, `missing v0.3 files: ${missing.join(", ")}`);
  assert(hits.length === 0, `hygiene hits (${hits.length}): ${hits.slice(0, 12).join("; ")}`);
  return `hygiene_zero_secrets_deprecated: ${V3_HYGIENE_FILES.length} files, 0 forbidden, 0 secrets, 0 deprecated`;
}

/* ── Runner ───────────────────────────────────────────────────────────────── */
async function main() {
  const gates = [
    ["A1", gateA1],
    ["A2", gateA2],
    ["A3", gateA3],
    ["A4", gateA4],
    ["A5", gateA5],
    ["A6", gateA6],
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
  console.log(`=== V0.3 AUTONOMIC GATES (A1-A6): ${passed}/${gates.length} passed ===`);
  if (passed !== gates.length) process.exit(1);
}

main().catch((err) => {
  console.error(`[FAIL] fatal: ${err?.message || err}`);
  process.exit(1);
});
