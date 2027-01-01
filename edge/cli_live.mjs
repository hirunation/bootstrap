#!/usr/bin/env node
/*
 * bootstrap v0.2 — Native Live CLI Bridge & Calibration Runner
 * Pure zero-dependency Node 20 ESM CLI bridging build/libbootstrap-core.wasm
 * via web/hal_browser.js, edge/codesign.mjs, edge/oracle_client.mjs, and edge/server.mjs.
 *
 * Subcommands:
 *   node edge/cli_live.mjs synth "<goal>" [--gen] [--json]
 *   node edge/cli_live.mjs cegar "<goal>" [--fault bnc|cap|cfl|clu] [--json]
 *   node edge/cli_live.mjs tournament "<goal>" [--json]
 *   node edge/cli_live.mjs calibrate [--json]
 *   node edge/cli_live.mjs morph <spike|flood|breach> [priority] [--json]
 *
 * Options:
 *   --edge <url>          Connect to a running edge proxy URL (http:// or https://)
 *   --mode edge|offline   Oracle transport mode (default: in-process loopback edge)
 *   --gen                 Force Stroke 2 generative BK-IR/J+M synthesis (synth)
 *   --fault <kind>        Adversarial probe fault: bnc|cap|cfl|clu (cegar, default: bnc)
 *   --json                Emit machine-readable JSON on stdout
 *   -h, --help            Print usage and exit 0
 */

import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  buildAdversarialProbeBkir,
  createTokenLedger,
  estimateJsonBaselineTokens,
  getExpectedRepairDelta,
  projectZeroTokenBkir,
  summarizeKernelSpec,
} from './codesign.mjs';
import {
  createOracleClient,
  createSynthRpcHandler,
  runAutonomicMorph,
  runLiveCegarDemo,
  runSpeculativeTournament,
  runTwoStrokeSynth,
  writeOracleCmd,
} from './oracle_client.mjs';
import { createEdgeServer } from './server.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const WASM_PATH = path.join(REPO_ROOT, 'build', 'libbootstrap-core.wasm');
const PREFIX_PATH = path.join(__dirname, 'prefix_v1.json');

const require = createRequire(import.meta.url);
const hal = require('../web/hal_browser.js');

const VALID_SUBCOMMANDS = new Set(['synth', 'cegar', 'tournament', 'calibrate', 'morph']);
const VALID_MODES = new Set(['edge', 'offline']);
const VALID_FAULTS = new Set(['bnc', 'cap', 'cfl', 'clu']);
const VALID_MORPH_SCENARIOS = new Set(['spike', 'flood', 'breach']);
const DEFAULT_MORPH_PRIORITIES = Object.freeze({
  spike: 'zero alert drops',
  flood: 'stable physics wave',
  breach: 'least privilege lock',
});
const FORBIDDEN_QUERY_KEYS = new Set(['key', 'api_key', 'apikey', 'token', 'secret']);

const MATRIX_TOPOLOGIES = ['chain', 'ring', 'star', 'mesh'];
const MATRIX_CLU_PROFILES = ['light', 'crypto', 'dsp', 'fused'];
const MATRIX_LATENCIES = ['ultra_low', 'low', 'balanced', 'throughput'];
const MATRIX_SECURITIES = ['strict_airgap', 'least_priv', 'mesh_txrx', 'field_sensor'];

const EXPECTED_PROBE_BSV = Object.freeze({
  bnc: 0x50,
  cap: 0x20,
  cfl: 0x80,
  clu: 0x40,
});

function usageText() {
  return [
    'bootstrap v0.3 live CLI bridge',
    '',
    'Usage:',
    '  node edge/cli_live.mjs synth "<goal>" [--gen] [--edge <url> | --mode edge|offline] [--json]',
    '  node edge/cli_live.mjs cegar "<goal>" [--fault bnc|cap|cfl|clu] [--edge <url> | --mode edge|offline] [--json]',
    '  node edge/cli_live.mjs tournament "<goal>" [--edge <url> | --mode edge|offline] [--json]',
    '  node edge/cli_live.mjs calibrate [--edge <url> | --mode edge|offline] [--json]',
    '  node edge/cli_live.mjs morph <spike|flood|breach> [priority] [--edge <url> | --mode edge|offline] [--json]',
    '',
    'Notes:',
    '  Default mode launches an in-process loopback edge server on 127.0.0.1:0',
    '  using GEMINI_API_KEY when set (never logged), or OFFLINE_SEED otherwise.',
  ].join('\n');
}

class CliUsageError extends Error {
  constructor(message) {
    super(message);
    this.exitCode = 2;
  }
}

function validateEdgeUrl(raw) {
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new CliUsageError(`invalid --edge URL: ${raw}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new CliUsageError(`--edge URL must use http: or https: protocol`);
  }
  for (const k of parsed.searchParams.keys()) {
    if (FORBIDDEN_QUERY_KEYS.has(k.toLowerCase())) {
      throw new CliUsageError('--edge URL must not include key or token query parameters');
    }
  }
  return parsed.toString().replace(/\/+$/, '');
}

function parseArgs(argv) {
  const opts = {
    command: null,
    goal: '',
    scenario: '',
    priority: '',
    edgeUrl: null,
    mode: null,
    forceGenerative: false,
    faultKind: 'bnc',
    json: false,
    help: false,
  };

  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
      return opts;
    }
    if (arg === '--json') {
      opts.json = true;
      continue;
    }
    if (arg === '--gen') {
      opts.forceGenerative = true;
      continue;
    }
    if (arg === '--edge') {
      if (i + 1 >= argv.length) throw new CliUsageError('missing value for --edge');
      opts.edgeUrl = validateEdgeUrl(argv[++i]);
      continue;
    }
    if (arg.startsWith('--edge=')) {
      opts.edgeUrl = validateEdgeUrl(arg.slice('--edge='.length));
      continue;
    }
    if (arg === '--mode') {
      if (i + 1 >= argv.length) throw new CliUsageError('missing value for --mode');
      const m = argv[++i].trim().toLowerCase();
      if (!VALID_MODES.has(m)) throw new CliUsageError(`invalid --mode: ${m} (expected edge|offline)`);
      opts.mode = m;
      continue;
    }
    if (arg.startsWith('--mode=')) {
      const m = arg.slice('--mode='.length).trim().toLowerCase();
      if (!VALID_MODES.has(m)) throw new CliUsageError(`invalid --mode: ${m} (expected edge|offline)`);
      opts.mode = m;
      continue;
    }
    if (arg === '--fault') {
      if (i + 1 >= argv.length) throw new CliUsageError('missing value for --fault');
      const f = argv[++i].trim().toLowerCase();
      if (!VALID_FAULTS.has(f)) throw new CliUsageError(`invalid --fault: ${f} (expected bnc|cap|cfl|clu)`);
      opts.faultKind = f;
      continue;
    }
    if (arg.startsWith('--fault=')) {
      const f = arg.slice('--fault='.length).trim().toLowerCase();
      if (!VALID_FAULTS.has(f)) throw new CliUsageError(`invalid --fault: ${f} (expected bnc|cap|cfl|clu)`);
      opts.faultKind = f;
      continue;
    }
    if (arg.startsWith('-')) {
      throw new CliUsageError(`unknown option: ${arg}`);
    }
    positionals.push(arg);
  }

  if (positionals.length === 0) {
    throw new CliUsageError('missing subcommand (expected synth|cegar|tournament|calibrate|morph)');
  }
  const cmd = positionals[0].trim().toLowerCase();
  if (!VALID_SUBCOMMANDS.has(cmd)) {
    throw new CliUsageError(`unknown subcommand: ${cmd} (expected synth|cegar|tournament|calibrate|morph)`);
  }
  opts.command = cmd;

  if (opts.mode === 'offline' && opts.edgeUrl) {
    throw new CliUsageError('cannot combine --mode offline with --edge <url>');
  }
  if (cmd === 'morph') {
    const scenario = (positionals[1] || '').trim().toLowerCase();
    if (!VALID_MORPH_SCENARIOS.has(scenario)) {
      throw new CliUsageError(`invalid morph scenario: ${scenario || '(missing)'} (expected spike|flood|breach)`);
    }
    opts.scenario = scenario;
    const rawPriority = positionals.slice(2).join(' ').trim();
    opts.priority = rawPriority || DEFAULT_MORPH_PRIORITIES[scenario];
  } else {
    opts.goal = positionals.slice(1).join(' ').trim();
    if (cmd !== 'calibrate' && !opts.goal) {
      throw new CliUsageError(`subcommand "${cmd}" requires a non-empty "<goal>" argument`);
    }
  }
  return opts;
}

function readBootCount(oe) {
  try {
    if (oe?.exports?.oe_arena_ctl && oe?.memory) {
      const repOff = oe.exports.oe_arena_ctl(5, 0, 0);
      if (repOff >= 0 && repOff + 16 <= oe.memory.buffer.byteLength) {
        return new DataView(oe.memory.buffer).getUint32(repOff + 12, true);
      }
    }
  } catch {
    /* ignore */
  }
  return null;
}

function hexBsv(code) {
  const n = Number(code ?? 0) >>> 0;
  return `0x${n.toString(16)}`;
}

function ratioNum(baseline, actual) {
  const b = Number(baseline);
  const a = Number(actual);
  if (!Number.isFinite(b) || !Number.isFinite(a) || a <= 0) return 0;
  return Number((b / a).toFixed(2));
}

function loadPrefixJson() {
  return JSON.parse(fs.readFileSync(PREFIX_PATH, 'utf8'));
}

async function startLoopbackServer() {
  const server = createEdgeServer({ apiKey: process.env.GEMINI_API_KEY || '' });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });
  const addr = server.address();
  const port = addr && typeof addr === 'object' ? addr.port : 0;
  return { server, edgeUrl: `http://127.0.0.1:${port}` };
}

async function stopLoopbackServer(server) {
  if (!server) return;
  await new Promise((resolve) => {
    server.close(() => resolve());
    if (typeof server.closeIdleConnections === 'function') server.closeIdleConnections();
  });
}

async function runWithRuntime(opts, fn) {
  if (!fs.existsSync(WASM_PATH)) {
    throw new Error(`missing WASM core at ${WASM_PATH}`);
  }
  let server = null;
  let client = null;
  try {
    let clientMode = 'edge';
    let edgeUrl = opts.edgeUrl || '';
    let endpointLabel = 'external-edge';

    if (opts.mode === 'offline') {
      clientMode = 'offline';
      edgeUrl = '';
      endpointLabel = 'offline';
    } else if (!edgeUrl) {
      const started = await startLoopbackServer();
      server = started.server;
      edgeUrl = started.edgeUrl;
      endpointLabel = 'loopback';
    }

    const prefix = loadPrefixJson();
    const prefixId = typeof prefix.id === 'string' && prefix.id ? prefix.id : 'bootstrap.prefix.v1';

    client = createOracleClient({
      mode: clientMode,
      edgeUrl,
      prefixId,
    });

    const wasmBytes = fs.readFileSync(WASM_PATH);
    const oe = await hal.createOE(wasmBytes, {
      synthRpc: createSynthRpcHandler(client),
    });
    const boot = await oe.boot();
    if (!boot || boot.rc !== 0) {
      throw new Error(`libbootstrap-core.wasm boot failed with rc=${boot ? boot.rc : 'unknown'}`);
    }

    return await fn({ oe, client, prefix, prefixId, endpointLabel });
  } finally {
    if (client && typeof client.terminate === 'function') {
      await client.terminate().catch(() => {});
    }
    await stopLoopbackServer(server);
  }
}

async function cmdSynth(ctx, opts) {
  const { oe, client, endpointLabel } = ctx;
  const ledger = createTokenLedger();
  const res = await runTwoStrokeSynth(oe, client, opts.goal, {
    forceGenerative: opts.forceGenerative,
    ledger,
  });
  const snap = ledger.snapshot();
  const wr = res.wasmResult || {};
  const rc = Number(wr.rc ?? -1);
  const bsv = Number(wr.bsv ?? 0);
  const ok = Boolean(res.ok && wr.ok === 1 && rc === 0 && bsv === 0);

  return {
    ok,
    command: 'synth',
    goal: opts.goal,
    mode: client.getMode(),
    endpoint: endpointLabel,
    path: res.path,
    provenance: res.provenance,
    repairRounds: res.repairRounds,
    rc,
    bsv,
    brom: Number(wr.brom ?? 0),
    tok: Number(wr.tok ?? 0),
    root: wr.root ?? null,
    pcr0: wr.pcr0 ?? null,
    cga: wr.cga ?? null,
    epoch: wr.epoch ?? null,
    lineage: wr.lineage ?? null,
    outputTokens: snap.outputTokens,
    inputTokens: snap.inputTokens,
    jsonBaselineTokens: snap.jsonBaselineTokens,
    tokensSaved: snap.tokensSaved,
    compressionRatio: snap.compressionRatio,
    zeroTokenRatio: snap.zeroTokenRatio,
    decisionQuestions: snap.decisionQuestions,
    bkir: res.bkir,
  };
}

async function cmdCegar(ctx, opts) {
  const { oe, client, endpointLabel } = ctx;
  const ledger = createTokenLedger();
  const res = await runLiveCegarDemo(oe, client, opts.goal, {
    faultKind: opts.faultKind,
    ledger,
  });
  const snap = ledger.snapshot();
  const rej = res.rejectWitness || {};
  const fin = res.finalResult || {};
  const patchText = res.repairPatch || '';
  const patchBytes = Buffer.byteLength(patchText, 'utf8');
  const patchTokens = Number(fin.tok ?? 0);

  return {
    ok: Boolean(res.ok),
    command: 'cegar',
    goal: opts.goal,
    faultKind: res.faultKind,
    mode: client.getMode(),
    endpoint: endpointLabel,
    provenance: res.provenance,
    reject: {
      ok: Number(rej.ok ?? 0),
      rc: Number(rej.rc ?? -1),
      bsv: Number(rej.bsv ?? 0),
      bsvHex: hexBsv(rej.bsv),
      dsl: rej.dsl ?? '',
      base: rej.base ?? '',
      bootOnFail: Number(res.bootOnFail ?? 0),
    },
    repair: {
      patch: patchText,
      bytes: patchBytes,
      tokens: patchTokens,
      outputTokens: snap.outputTokens,
    },
    final: {
      ok: Number(fin.ok ?? 0),
      rc: Number(fin.rc ?? -1),
      bsv: Number(fin.bsv ?? 0),
      brom: Number(fin.brom ?? 0),
      tok: Number(fin.tok ?? 0),
      root: fin.root ?? null,
      cga: fin.cga ?? null,
      epoch: fin.epoch ?? null,
      lineage: fin.lineage ?? null,
    },
    lineageBefore: res.lineageBefore,
    lineageAfter: res.lineageAfter,
    lineageIncremented: Boolean(res.lineageIncremented),
    jsonBaselineTokens: snap.jsonBaselineTokens,
    tokensSaved: snap.tokensSaved,
    compressionRatio: snap.compressionRatio,
  };
}

async function cmdTournament(ctx, opts) {
  const { oe, client, endpointLabel } = ctx;
  const ledger = createTokenLedger();
  const res = await runSpeculativeTournament(oe, client, opts.goal, { ledger });
  const snap = ledger.snapshot();
  const boot = res.bootResult || {};
  const answers = res.tournamentAnswers || {};

  const candidates = (res.provenMetrics || []).map((m, idx) => {
    const scoreEntry = answers[`score_${idx}`];
    return {
      id: m.id,
      label: m.label,
      profile: m.profile,
      ok: m.ok,
      bsv: m.bsv,
      brom: m.brom,
      tok: m.tok,
      d_ns: m.d_ns,
      buf: m.buf,
      clus: m.clus,
      cfl: m.cfl,
      decisionScore: typeof scoreEntry?.score === 'number' ? scoreEntry.score : null,
      decisionConfidence: typeof scoreEntry?.confidence === 'number' ? scoreEntry.confidence : null,
    };
  });

  const winner = res.winner
    ? { id: res.winner.id, label: res.winner.label, profile: res.winner.profile }
    : null;

  return {
    ok: Boolean(res.ok),
    command: 'tournament',
    goal: opts.goal,
    mode: client.getMode(),
    endpoint: endpointLabel,
    provenance: res.provenance,
    candidates,
    winner,
    decisions: {
      choice: answers.winner?.choice ?? null,
      confidence: typeof answers.winner?.confidence === 'number' ? answers.winner.confidence : null,
      outputTokens: 0,
      scores: candidates.map((c) => ({ id: c.id, score: c.decisionScore })),
    },
    boot: {
      ok: Number(boot.ok ?? 0),
      rc: Number(boot.rc ?? -1),
      bsv: Number(boot.bsv ?? 0),
      brom: Number(boot.brom ?? 0),
      tok: Number(boot.tok ?? 0),
      root: boot.root ?? null,
      cga: boot.cga ?? null,
      epoch: boot.epoch ?? null,
      lineage: boot.lineage ?? null,
    },
    outputTokens: snap.outputTokens,
    jsonBaselineTokens: snap.jsonBaselineTokens,
    tokensSaved: snap.tokensSaved,
    compressionRatio: snap.compressionRatio,
  };
}

function summarizeProvenance(provs) {
  const list = provs.filter(Boolean);
  if (list.length === 0) return 'OFFLINE_SEED';
  if (list.every((p) => p === 'LIVE_GEMINI')) return 'LIVE_GEMINI';
  if (list.every((p) => p === 'LIVE_GEMINI' || p === 'CACHE_HIT')) return 'CACHE_HIT';
  return 'OFFLINE_SEED';
}

async function cmdCalibrate(ctx) {
  const { oe, client, prefix, prefixId, endpointLabel } = ctx;
  const provs = [];

  const sysRes = await client.countTokens(String(prefix.systemInstruction || ''), 0);
  provs.push(sysRes.provenance);
  const sysTokens = Number(sysRes.tokens ?? 0);

  const examples = prefix.examples && typeof prefix.examples === 'object' ? prefix.examples : {};
  const exampleResults = {};
  let examplesOk = true;

  const coldEx = String(examples.coldGenesisJm || '');
  const coldCompile = coldEx ? writeOracleCmd(oe, `C:${coldEx}`) : { ok: 0, rc: -1, bsv: 0 };
  const coldCount = await client.countTokens(coldEx, 0);
  provs.push(coldCount.provenance);
  const coldBase = Number(coldCount.jsonBaselineTokens ?? estimateJsonBaselineTokens(coldEx, 0));
  const coldOk = Boolean(coldEx && coldCompile.ok === 1 && coldCompile.rc === 0 && Number(coldCompile.bsv ?? 0) === 0);
  if (!coldOk) examplesOk = false;
  exampleResults.coldGenesisJm = {
    ok: coldOk,
    rc: Number(coldCompile.rc ?? -1),
    bsv: Number(coldCompile.bsv ?? 0),
    brom: Number(coldCompile.brom ?? 0),
    tokens: Number(coldCount.tokens ?? 0),
    jsonBaselineTokens: coldBase,
    ratio: ratioNum(coldBase, coldCount.tokens),
    provenance: coldCount.provenance,
  };

  for (const [name, rawExample] of Object.entries(examples)) {
    if (name === 'coldGenesisJm') continue;
    const text = String(rawExample || '');
    const reset = writeOracleCmd(oe, `C:${coldEx}`);
    const probeBase = writeOracleCmd(oe, 'D:@D1 00000000\n= p.safe 1');
    const activeBase = typeof probeBase.base === 'string' && probeBase.base ? probeBase.base : '';
    const rebased = activeBase ? text.replace(/^@D1\s+[0-9a-fA-F]+/, `@D1 ${activeBase}`) : text;
    const applied = reset.ok === 1 && activeBase ? writeOracleCmd(oe, `D:${rebased}`) : { ok: 0, rc: -1, bsv: 0 };
    const cnt = await client.countTokens(text, 2);
    provs.push(cnt.provenance);
    const baseTok = Number(cnt.jsonBaselineTokens ?? estimateJsonBaselineTokens(text, 2));
    const ok = Boolean(applied.ok === 1 && applied.rc === 0 && Number(applied.bsv ?? 0) === 0);
    if (!ok) examplesOk = false;
    exampleResults[name] = {
      ok,
      rc: Number(applied.rc ?? -1),
      bsv: Number(applied.bsv ?? 0),
      brom: Number(applied.brom ?? 0),
      tokens: Number(cnt.tokens ?? 0),
      jsonBaselineTokens: baseTok,
      ratio: ratioNum(baseTok, cnt.tokens),
      provenance: cnt.provenance,
    };
  }

  // Verify full 4x4x4x4 algebraic projection matrix through real WASM P:
  let matrixTotal = 0;
  let matrixPassed = 0;
  const matrixFailures = [];
  for (const topology of MATRIX_TOPOLOGIES) {
    for (const clu_profile of MATRIX_CLU_PROFILES) {
      for (const latency_class of MATRIX_LATENCIES) {
        for (const security_posture of MATRIX_SECURITIES) {
          matrixTotal += 1;
          const bkir = projectZeroTokenBkir(`${topology} ${clu_profile} ${security_posture}`, {
            topology,
            clu_profile,
            latency_class,
            security_posture,
          });
          const res = writeOracleCmd(oe, `P:${bkir}`);
          if (res.ok === 1 && Number(res.bsv ?? 0) === 0) {
            matrixPassed += 1;
          } else {
            matrixFailures.push({
              topology,
              clu_profile,
              latency_class,
              security_posture,
              rc: Number(res.rc ?? -1),
              bsv: Number(res.bsv ?? 0),
            });
          }
        }
      }
    }
  }
  const matrixPass = matrixTotal > 0 && matrixPassed === matrixTotal;

  // Check cold compression ratios via /api/oracle/count on representative projected kernels
  const ringProj = projectZeroTokenBkir('4-node low-latency ring', {
    topology: 'ring',
    clu_profile: 'light',
    latency_class: 'low',
    security_posture: 'least_priv',
  });
  const fieldProj = projectZeroTokenBkir('field sensor shallow water', {
    topology: 'star',
    clu_profile: 'dsp',
    latency_class: 'balanced',
    security_posture: 'field_sensor',
  });
  const ringCount = await client.countTokens(ringProj, 0);
  const fieldCount = await client.countTokens(fieldProj, 0);
  provs.push(ringCount.provenance, fieldCount.provenance);

  const ringRatio = ratioNum(ringCount.jsonBaselineTokens, ringCount.tokens);
  const fieldRatio = ratioNum(fieldCount.jsonBaselineTokens, fieldCount.tokens);
  const coldList = [exampleResults.coldGenesisJm.ratio, ringRatio, fieldRatio];
  const coldRatios = {
    coldGenesisJm: exampleResults.coldGenesisJm.ratio,
    projectedRing: ringRatio,
    projectedField: fieldRatio,
    min: Math.min(...coldList),
    max: Math.max(...coldList),
    avg: Number((coldList.reduce((a, b) => a + b, 0) / coldList.length).toFixed(2)),
  };

  // Verify all 4 adversarial probes reject cleanly (no boot) and repair cleanly in real WASM
  const probeReports = [];
  let probesPassed = 0;
  for (const kind of ['bnc', 'cap', 'cfl', 'clu']) {
    const bootBefore = readBootCount(oe);
    const probeBkir = buildAdversarialProbeBkir('calibration probe', kind);
    const rej = writeOracleCmd(oe, `C:${probeBkir}`);
    const bootAfter = readBootCount(oe);
    const bootOnFail = bootBefore !== null && bootAfter !== null ? bootAfter - bootBefore : 0;
    const expectedBsv = EXPECTED_PROBE_BSV[kind];
    const rejOk = Boolean(
      rej.ok === 0 &&
      Number(rej.bsv ?? 0) === expectedBsv &&
      bootOnFail === 0 &&
      typeof rej.base === 'string' &&
      rej.base.length >= 4
    );

    let fin = { ok: 0, rc: -1, bsv: 0, tok: 0 };
    let patch = '';
    if (rejOk) {
      patch = getExpectedRepairDelta(kind, rej.base);
      fin = writeOracleCmd(oe, `D:${patch}`);
    }
    const fixOk = Boolean(fin.ok === 1 && fin.rc === 0 && Number(fin.bsv ?? 0) === 0);
    const probeOk = rejOk && fixOk;
    if (probeOk) probesPassed += 1;

    probeReports.push({
      kind,
      ok: probeOk,
      rejectBsv: Number(rej.bsv ?? 0),
      rejectBsvHex: hexBsv(rej.bsv),
      expectedBsvHex: hexBsv(expectedBsv),
      bootOnFail,
      base: rej.base ?? '',
      repairTokens: Number(fin.tok ?? 0),
      finalRc: Number(fin.rc ?? -1),
      finalBsv: Number(fin.bsv ?? 0),
    });
  }
  const cegarProbesPass = probesPassed === 4;

  const provenance = summarizeProvenance(provs);
  const ok = Boolean(examplesOk && matrixPass && cegarProbesPass && sysTokens > 0);

  return {
    ok,
    command: 'calibrate',
    mode: client.getMode(),
    endpoint: endpointLabel,
    provenance,
    prefixId,
    sysTokens,
    coldRatios,
    examplesOk,
    examples: exampleResults,
    matrixPass,
    matrix: { passed: matrixPassed, total: matrixTotal, failures: matrixFailures },
    cegarProbesPass,
    cegarProbes: { passed: probesPassed, total: 4, probes: probeReports },
    totalOutputTokens: 0,
  };
}

async function cmdMorph(ctx, opts) {
  const { oe, client, endpointLabel } = ctx;
  const ledger = createTokenLedger();
  const res = await runAutonomicMorph(oe, client, opts.scenario, opts.priority, { ledger });
  const snap = ledger.snapshot();
  const boot = res.bootResult || {};
  const specSummary = res.specSummary || (res.winner?.bkir ? summarizeKernelSpec(res.winner.bkir) : null);
  const unsafeBlocked = Number(snap.unsafeBlocked ?? (res.rejectWitness && res.rejectWitness.ok === 0 ? 1 : 0));
  const unsafeExecuted = Number(res.unsafeExecuted ?? 0);
  const winner = res.winner
    ? {
        id: res.winner.id,
        label: res.winner.label,
        profile: res.winner.profile,
        ...(res.winner.bkir ? { bkir: res.winner.bkir } : {}),
      }
    : null;
  const provenMetrics = (res.provenMetrics || []).map((m) => ({
    id: m.id,
    label: m.label,
    profile: m.profile,
    ok: m.ok,
    bsv: m.bsv,
    brom: m.brom,
    tok: m.tok,
    d_ns: m.d_ns,
    buf: m.buf,
    clus: m.clus,
    cfl: m.cfl,
  }));
  const bootResult = {
    ok: Number(boot.ok ?? 0),
    rc: Number(boot.rc ?? -1),
    bsv: Number(boot.bsv ?? 0),
    brom: Number(boot.brom ?? 0),
    tok: Number(boot.tok ?? 0),
    root: boot.root ?? null,
    cga: boot.cga ?? null,
    epoch: boot.epoch ?? null,
    lineage: boot.lineage ?? null,
  };

  return {
    ok: Boolean(res.ok),
    command: 'morph',
    scenario: res.scenario,
    priority: res.priority,
    mode: client.getMode(),
    endpoint: endpointLabel,
    provenance: res.provenance,
    winner,
    provenMetrics,
    explanation: res.explanation || null,
    specSummary,
    rejectWitness: res.rejectWitness || null,
    repairPatch: res.repairPatch || null,
    unsafeBlocked,
    unsafeExecuted,
    outputTokens: Number(res.outputTokens ?? snap.outputTokens ?? 0),
    timings: res.timings || {
      apiMs: snap.apiMs,
      wasmProofMs: snap.wasmProofMs,
      bootMs: snap.bootMs,
    },
    bootResult,
    ledger: snap,
  };
}

function formatHuman(res) {
  if (res.command === 'synth') {
    const lines = [
      `[synth] ok=${res.ok} path=${res.path} provenance=${res.provenance} mode=${res.mode}(${res.endpoint})`,
      `  proof:   rc=${res.rc} bsv=${res.bsv} brom=${res.brom}B tok=${res.tok} epoch=${res.epoch} lineage=${res.lineage}`,
      `  id:      root=${res.root} cga=${res.cga}`,
      `  tokens:  output=${res.outputTokens} baseline=${res.jsonBaselineTokens} saved=${res.tokensSaved} ratio=${res.compressionRatio}x zeroTokRatio=${res.zeroTokenRatio} decideQ=${res.decisionQuestions}`,
    ];
    if (res.repairRounds > 0) lines.push(`  cegar:   repairRounds=${res.repairRounds}`);
    return lines.join('\n');
  }

  if (res.command === 'cegar') {
    const r = res.reject;
    const p = res.repair;
    const f = res.final;
    return [
      `[cegar] ok=${res.ok} fault=${res.faultKind} provenance=${res.provenance} mode=${res.mode}(${res.endpoint})`,
      `  reject:  bsv=${r.bsv} (${r.bsvHex}) base=${r.base} bootOnFail=${r.bootOnFail} dsl="${r.dsl}"`,
      `  repair:  bytes=${p.bytes} tokens=${p.tokens} outTokens=${p.outputTokens}`,
      ...p.patch.split('\n').filter(Boolean).map((ln) => `           ${ln}`),
      `  final:   rc=${f.rc} bsv=${f.bsv} brom=${f.brom}B epoch=${f.epoch} lineage=${res.lineageBefore} -> ${res.lineageAfter}`,
    ].join('\n');
  }

  if (res.command === 'tournament') {
    const lines = [
      `[tournament] ok=${res.ok} winner=${res.winner ? `${res.winner.id} (${res.winner.profile})` : 'none'} provenance=${res.provenance} mode=${res.mode}(${res.endpoint})`,
      `  candidates (WASM P: proof metrics):`,
    ];
    for (const c of res.candidates) {
      const scoreStr = c.decisionScore !== null ? c.decisionScore.toFixed(3) : 'n/a';
      lines.push(
        `    ${c.id.padEnd(14)} profile=${c.profile.padEnd(13)} ok=${c.ok} bsv=${c.bsv} brom=${c.brom}B tok=${c.tok} d_ns=${c.d_ns} buf=${c.buf}B clus=${c.clus} cfl=${c.cfl} score=${scoreStr}`
      );
    }
    const b = res.boot;
    lines.push(
      `  decisions: choice=${res.decisions.choice} conf=${res.decisions.confidence} outputTokens=${res.decisions.outputTokens}`,
      `  boot:      ok=${b.ok} rc=${b.rc} bsv=${b.bsv} brom=${b.brom}B tok=${b.tok} root=${b.root} cga=${b.cga} epoch=${b.epoch} lineage=${b.lineage}`,
      `  tokens:    output=${res.outputTokens} baseline=${res.jsonBaselineTokens} saved=${res.tokensSaved} ratio=${res.compressionRatio}x`
    );
    return lines.join('\n');
  }

  if (res.command === 'calibrate') {
    const cr = res.coldRatios;
    const lines = [
      `[calibrate] ok=${res.ok} mode=${res.mode}(${res.endpoint}) provenance=${res.provenance} prefixId=${res.prefixId}`,
      `  prefix:   sysTokens=${res.sysTokens} examplesOk=${res.examplesOk} totalOutputTokens=${res.totalOutputTokens}`,
      `  cold:     coldGenesisJm=${cr.coldGenesisJm}x ring=${cr.projectedRing}x field=${cr.projectedField}x (min=${cr.min}x avg=${cr.avg}x max=${cr.max}x)`,
      `  matrix:   pass=${res.matrixPass} (${res.matrix.passed}/${res.matrix.total})`,
      `  probes:   pass=${res.cegarProbesPass} (${res.cegarProbes.passed}/${res.cegarProbes.total})`,
    ];
    for (const p of res.cegarProbes.probes) {
      lines.push(
        `    ${p.kind.padEnd(4)} ok=${p.ok} reject=${p.rejectBsvHex} (exp ${p.expectedBsvHex}) bootOnFail=${p.bootOnFail} repairTok=${p.repairTokens} finalRc=${p.finalRc} finalBsv=${p.finalBsv}`
      );
    }
    return lines.join('\n');
  }

  if (res.command === 'morph') {
    const b = res.bootResult || {};
    const t = res.timings || {};
    const s = res.specSummary || null;
    const ex = res.explanation || null;
    const winLabel = res.winner ? `${res.winner.id} (${res.winner.label || res.winner.profile})` : 'none';
    const lines = [
      `[morph] ok=${res.ok} scenario=${res.scenario} priority="${res.priority}" provenance=${res.provenance} mode=${res.mode}(${res.endpoint})`,
      `  winner:  ${winLabel}`,
    ];
    if (res.rejectWitness || ex) {
      const codeHex = ex?.codeHex || hexBsv(res.rejectWitness?.bsv);
      const title = ex?.title ? ` ${ex.title}` : '';
      lines.push(`  reject:  ${codeHex}${title}`);
      if (ex?.plainEnglish) lines.push(`           ${ex.plainEnglish}`);
      if (ex?.whyItMatters) lines.push(`           why: ${ex.whyItMatters}`);
      if (ex?.suggestedFix) lines.push(`           fix: ${ex.suggestedFix}`);
    }
    lines.push(
      `  safety:  unsafeBlocked=${res.unsafeBlocked} unsafeExecuted=${res.unsafeExecuted} outputTokens=${res.outputTokens}`,
      `  timings: apiMs=${Number(t.apiMs ?? 0).toFixed(3)} wasmProofMs=${Number(t.wasmProofMs ?? 0).toFixed(3)} bootMs=${Number(t.bootMs ?? 0).toFixed(3)}`
    );
    if (s) {
      lines.push(
        `  topo:    ${s.topology}(${s.nodeCount}) rate=${s.rateLabel || 'n/a'} delay=${s.delayLabel || 'n/a'} buf=${s.bufLabel || 'n/a'} airgap=${s.airgap} cfl=${s.cflEnabled}`
      );
    }
    if (Array.isArray(res.provenMetrics) && res.provenMetrics.length > 0) {
      lines.push('  ballot:');
      for (const m of res.provenMetrics) {
        lines.push(
          `    ${m.id.padEnd(18)} profile=${String(m.profile).padEnd(13)} ok=${m.ok} bsv=${m.bsv} brom=${m.brom}B tok=${m.tok}`
        );
      }
    }
    lines.push(
      `  boot:    rc=${b.rc} bsv=${b.bsv} root=${b.root} lineage=${b.lineage}`
    );
    return lines.join('\n');
  }

  return JSON.stringify(res, null, 2);
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`error: ${err.message}\n\n${usageText()}\n`);
    process.exit(err.exitCode || 2);
  }

  if (opts.help) {
    process.stdout.write(`${usageText()}\n`);
    process.exit(0);
  }

  let result;
  try {
    result = await runWithRuntime(opts, async (ctx) => {
      if (opts.command === 'synth') return cmdSynth(ctx, opts);
      if (opts.command === 'cegar') return cmdCegar(ctx, opts);
      if (opts.command === 'tournament') return cmdTournament(ctx, opts);
      if (opts.command === 'morph') return cmdMorph(ctx, opts);
      return cmdCalibrate(ctx);
    });
  } catch (err) {
    if (opts.json) {
      process.stdout.write(`${JSON.stringify({ ok: false, command: opts.command, error: err.message })}\n`);
    } else {
      process.stderr.write(`error: ${err.message}\n`);
    }
    process.exit(1);
  }

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatHuman(result)}\n`);
  }
  process.exit(result.ok ? 0 : 1);
}

main();
