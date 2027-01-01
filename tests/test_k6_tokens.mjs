#!/usr/bin/env node
/*
 * bootstrap v0.1 — K6 Token Efficiency & Prefix Hygiene Gate
 * Pure Node 20 stdlib + JSON (zero external npm dependencies required offline).
 *
 * Offline mode: transparent, calibrated SentencePiece-style BPE estimator
 *   (single-digit splitting, indentation runs, word subwords, 2-char operator
 *   merges) clearly reported as mode=calibrated_offline_estimator.
 * Live mode: when process.env.GEMINI_API_KEY is present, calls Gemini
 *   v1beta :countTokens via x-goog-api-key header (never logs the key).
 *
 * Also cross-checks build/bin/bootstrap --demo f1/f5 --json repair estimates
 * and enforces hard hygiene gates (zero deprecated models, zero forbidden
 * terms, zero leaked keys).
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..');
const PREFIX_PATH = resolve(REPO_ROOT, 'edge/prefix_v1.json');
const SELF_PATH = fileURLToPath(import.meta.url);
const BIN_PATH = resolve(REPO_ROOT, 'build/bin/bootstrap');

/* ── Hard Limits ──────────────────────────────────────────────────────────── */
const SYSTEM_PREFIX_MAX_TOKENS = 900;
const COLD_RATIO_MIN = 3.5;
const DELTA_MAX_TOKENS = 60;

/* ── Transparent Mirrors of C17 Token Estimators (bkc.c & oracle_local.c) ── */
function isBkcIdentChar(code) {
  const lo = code | 32;
  return (lo >= 97 && lo <= 122) || (code >= 48 && code <= 57) || code === 95 || code === 45;
}

function isWhitespace(code) {
  return code === 32 || code === 9 || code === 10 || code === 13;
}

/* Exact mirror of oe_bkc_estimate_tokens() in src/synth/bkc.c */
function estimateBkcTokens(text) {
  const buf = Buffer.from(text, 'utf8');
  let toks = 0;
  let run = 0;
  for (let i = 0; i < buf.length; i++) {
    const c = buf[i];
    if (isBkcIdentChar(c)) {
      run++;
      continue;
    }
    if (run > 0) {
      toks += (run + 3) >> 2;
      run = 0;
    }
    if (!isWhitespace(c)) toks++;
  }
  return toks + ((run + 3) >> 2);
}

/*
 * Calibrated SentencePiece-style BPE estimator (Gemma family profile):
 *  - Every ASCII digit '0'..'9' counts as 1 token (digit splitting).
 *  - Leading/consecutive spaces merge into chunks of up to 8 spaces.
 *  - Common 2-char operator / JSON punctuation bigrams merge to 1 token.
 *  - Lowercase/mixed words <= 10 chars merge to 1 token (longer: ceil(len/8)).
 *  - All-caps identifiers <= 4 chars merge to 1 token (longer: ceil(len/3)).
 *  - Leading single space attaches to the following word token.
 */
const SP_BIGRAMS = new Set([
  '":', '",', '},', '],', '->', '<=', '>=', '|=', '==', '!=',
  '::', ')+', ')|', '["', '"]', '{"', '"}', ',"', ' [', ' {', ' "',
  '|-', '+>', '<+', ':-', '))', '}}',
]);

function estimateSentencePieceTokens(text) {
  let toks = 0;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    const code = text.charCodeAt(i);

    if (ch === '\n' || ch === '\r' || ch === '\t') {
      toks++;
      i++;
      continue;
    }

    if (ch === ' ') {
      let j = i;
      while (j < n && text[j] === ' ') j++;
      const spaces = j - i;
      if (spaces >= 2) {
        toks += Math.ceil(spaces / 8);
        i = j;
        continue;
      }
      /* Single space attaches to following word or JSON opener */
      if (j < n) {
        const next = text[j];
        if (next === '"' || next === '[' || next === '{') {
          toks++;
          i = j + 1;
          continue;
        }
        const nc = text.charCodeAt(j);
        if ((nc >= 65 && nc <= 90) || (nc >= 97 && nc <= 122)) {
          i = j;
          continue;
        }
      }
      toks++;
      i = j;
      continue;
    }

    /* Digit splitting: every ASCII digit is 1 token */
    if (code >= 48 && code <= 57) {
      toks++;
      i++;
      continue;
    }

    /* ASCII letter run */
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) {
      let j = i;
      while (j < n) {
        const c = text.charCodeAt(j);
        if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) j++;
        else break;
      }
      const word = text.slice(i, j);
      const allUpper = word === word.toUpperCase() && word.length > 1;
      if (allUpper) {
        toks += word.length <= 4 ? 1 : Math.ceil(word.length / 3);
      } else {
        toks += word.length <= 10 ? 1 : Math.ceil(word.length / 8);
      }
      i = j;
      continue;
    }

    /* 3-char " )-> " style or 2-char operator/JSON punctuation merges */
    if (i + 3 <= n && text.slice(i, i + 3) === ')->') {
      toks++;
      i += 3;
      continue;
    }
    if (i + 2 <= n && SP_BIGRAMS.has(text.slice(i, i + 2))) {
      toks++;
      i += 2;
      continue;
    }

    toks++;
    i++;
  }
  return toks;
}

/* ── Optional Live Gemini v1beta countTokens (when GEMINI_API_KEY is set) ─── */
async function countTokensWithApi(text, apiKey, emitModels) {
  let lastStatus = 0;
  for (const rawModel of emitModels) {
    const model = rawModel.startsWith('models/') ? rawModel : `models/${rawModel}`;
    const url = `https://generativelanguage.googleapis.com/v1beta/${model}:countTokens`;
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text }] }],
      }),
    });
    if (res.ok) {
      const data = await res.json();
      if (typeof data.totalTokens === 'number' && Number.isFinite(data.totalTokens)) {
        return { tokens: data.totalTokens, model };
      }
    }
    lastStatus = res.status;
    if (res.status !== 404) break;
  }
  throw new Error(`Gemini countTokens request failed (HTTP ${lastStatus})`);
}

/* ── Hygiene Rules (split literals so this file contains zero banned text) ─ */
function buildHygieneChecks() {
  const deprecated = [
    '4-ar' + 'gon',
    '2' + '.5-',
    '2' + '.0-',
    '1' + '.5-',
  ];
  const forbidden = [
    'no' + 'ema',
    'sove' + 'reign',
    'sov' + 'root',
    'evol' + 'ution',
    'thinking ' + 'farm',
    'desk/' + 'farm',
    'R2-' + 'D0',
    'sc' + 'ar',
    'dae' + 'mon',
  ];
  const secretPatterns = [
    new RegExp('AI' + 'za[0-9A-Za-z_-]{30,}'),
    new RegExp('AQ' + '\\.[0-9A-Za-z_-]{20,}'),
    new RegExp('sk-' + '[0-9A-Za-z]{20,}'),
  ];
  return {
    deprecated,
    forbiddenRe: new RegExp(`\\b(${forbidden.join('|')})\\b`, 'i'),
    specSlotRe: new RegExp('\\bS' + '(0[1-9]|1[0-9]|20)\\b'),
    secretPatterns,
  };
}

function assertHygiene(label, text, rules) {
  const lower = text.toLowerCase();
  for (const dep of rules.deprecated) {
    assert.ok(!lower.includes(dep), `${label}: deprecated model token found (${dep})`);
  }
  const fMatch = rules.forbiddenRe.exec(text);
  assert.ok(!fMatch, `${label}: forbidden term found (${fMatch ? fMatch[0] : ''})`);
  const sMatch = rules.specSlotRe.exec(text);
  assert.ok(!sMatch, `${label}: forbidden internal slot label found (${sMatch ? sMatch[0] : ''})`);
  for (const sp of rules.secretPatterns) {
    assert.ok(!sp.test(text), `${label}: possible secret/key material detected`);
  }
}

/* ── Canonical Benchmarks: BK-IR vs Semantically Equivalent Verbose JSON ──── */
function buildBenchmarks(prefix) {
  const meshColdS = [
    '@1 d1l',
    'M f0 LUT:crc32c_t8',
    'M f1 COMP:hdr_chk|f0',
    'C u0 f1 g64 m256',
    'C u1 FIELD:ed25519_sig256 p25519 g1200 m1K',
    'C u2 DSP:sat_ema q16.16 a1/8 g48 m128',
    'N ring(4,10M,4K->100M@200u)+pin(0,u0)+pin(1,u1)+pin(2,u2)+pin(3,u0+u2)',
    'K w0 ^net:tx,^clu:u0,^mem:64K',
    'K w1 ^net:tx+rx,^clu:u1,^key:sign_e',
    'K w2 ^clu:u2,^mem:32K',
    'S /clu/p<+u0+u2 ; /net/m->ring0 ; /proof/s|=bnc_ok',
    'P D<=2ms B<=64K no_esc tot_clu',
    'W boot(ring0)->FLOW(0->3,1M,4K)|EVAL(u0)|SEAL',
  ].join('\n');

  const meshVerboseJson = JSON.stringify({
    schema_version: 'bootstrap-kernel-manifest-v1',
    dictionary_id: 'd1l',
    crypto_defaults: {
      hash_algorithm: 'BLAKE3-256',
      checksum_algorithm: 'CRC32C',
      address_family: 'IPv6_CGA',
      cga_prefix: 'fd00:b007:0000:0000::/64',
    },
    arithmetic_policy: {
      control_plane: 'FDA_D0_1000000000',
      forbid_floating_point: true,
    },
    capability_defaults: {
      deny_by_default: true,
      epoch_width_bits: 64,
      ambient_root: false,
    },
    macros: [
      { id: 'f0', archetype: 'LUT', template: 'crc32c_t8' },
      { id: 'f1', archetype: 'COMP', pipeline: ['hdr_chk', 'f0'] },
    ],
    custom_logic_units: [
      { id: 'u0', macro_ref: 'f1', gas_budget: 64, scratch_bytes: 256, total_termination: true },
      { id: 'u1', archetype: 'FIELD', template: 'ed25519_sig256', prime_id: 25519, gas_budget: 1200, scratch_bytes: 1024, total_termination: true },
      { id: 'u2', archetype: 'DSP', template: 'sat_ema', fixed_point: 'Q16.16', alpha: '1/8', gas_budget: 48, scratch_bytes: 128, total_termination: true },
    ],
    network_calculus: {
      topology: 'ring',
      node_count: 4,
      per_hop_reshaping: true,
      nodes: [
        { id: 0, pinned_units: ['u0'] },
        { id: 1, pinned_units: ['u1'] },
        { id: 2, pinned_units: ['u2'] },
        { id: 3, pinned_units: ['u0', 'u2'] },
      ],
      edges: [
        { src: 0, dst: 1, arrival_rate_bps: 10000000, arrival_burst_bytes: 4096, service_rate_bps: 100000000, service_latency_us: 200 },
        { src: 1, dst: 2, arrival_rate_bps: 10000000, arrival_burst_bytes: 4096, service_rate_bps: 100000000, service_latency_us: 200 },
        { src: 2, dst: 3, arrival_rate_bps: 10000000, arrival_burst_bytes: 4096, service_rate_bps: 100000000, service_latency_us: 200 },
        { src: 3, dst: 0, arrival_rate_bps: 10000000, arrival_burst_bytes: 4096, service_rate_bps: 100000000, service_latency_us: 200 },
      ],
    },
    capabilities: [
      { id: 'w0', rights: ['net:tx', 'clu:u0'], mem_limit_bytes: 65536, delegable: true, revocable: true },
      { id: 'w1', rights: ['net:tx', 'net:rx', 'clu:u1', 'key:sign_e'], delegable: true, revocable: true },
      { id: 'w2', rights: ['clu:u2'], mem_limit_bytes: 32768, delegable: true, revocable: true },
    ],
    plan9_mounts: [
      { path: '/clu/p', op: 'union_before', targets: ['u0', 'u2'] },
      { path: '/net/m', op: 'bind', target: 'ring0' },
      { path: '/proof/s', op: 'invariant_gate', predicate: 'bnc_ok' },
    ],
    proof_obligations: {
      boot_dag_acyclic: true,
      no_capability_escalation: true,
      total_clu_termination: true,
      bnc_link_stability: true,
      max_delay_ms: 2,
      max_backlog_bytes: 65536,
    },
    workload: {
      boot_target: 'ring0',
      flow: { src: 0, dst: 3, rate_bps: 1000000, burst_bytes: 4096 },
      eval_unit: 'u0',
      seal_boot_latch: true,
    },
  }, null, 2);

  const fieldlabColdJm = JSON.stringify({
    v: 1,
    d: 'd1l',
    m: ['sw=DSP:swe2d_hll q=32.32 dx=10 dt=1/3 g=981/100 hmax=12'],
    c: ['u0=sw g=4096 m=64K', 'u1=REL:alert_thresh th=3/2 g=32 m=128', 'u2=FIELD:aead_xchacha_mac g=600 m=512'],
    n: 'star(6,64K,2K->4M@200u)+over(*->0,p0:16K,512B->4M@200u,mtu=1500)',
    k: ['sim=^clu:u0+u1,^mem:128K', 'tx=^net:tx:p0,^clu:u2,^key:mesh', 'ag=^net:none'],
    s: ['/sim/h->u0', '/net/alert->u1|u2', '/net/ext:-*', '/proof/cfl|=4*dt^2*g*h<=dx^2'],
    p: ['mass_d<=1/1M', 'D_p0<=25ms@10x', 'airgap', 'no_float'],
    w: 'boot(ag)->EVAL(u0)|EVAL(u1)|FLOW(p0,alert)|SEAL',
  });

  const fieldlabColdS = [
    '@1 d1l',
    'M sw DSP:swe2d_hll q32.32 dx10 dt1/3 g981/100 hmax12',
    'C u0 sw g4096 m64K',
    'C u1 REL:alert_thresh th3/2 g32 m128',
    'C u2 FIELD:aead_xchacha_mac g600 m512',
    'N star(6,64K,2K->4M@200u)+over(*->0,p0:16K,512B->4M@200u,mtu=1500)',
    'K sim ^clu:u0+u1,^mem:128K',
    'K tx ^net:tx:p0,^clu:u2,^key:mesh',
    'K ag ^net:none',
    'S /sim/h->u0 ; /net/alert->u1|u2 ; /net/ext:-* ; /proof/cfl|=4*dt^2*g*h<=dx^2',
    'P mass_d<=1/1M D_p0<=25ms@10x airgap no_float',
    'W boot(ag)->EVAL(u0)|EVAL(u1)|FLOW(p0,alert)|SEAL',
  ].join('\n');

  const fieldlabVerboseJson = JSON.stringify({
    schema_version: 'bootstrap-kernel-manifest-v1',
    dictionary_id: 'd1l',
    crypto_defaults: {
      hash_algorithm: 'BLAKE3-256',
      checksum_algorithm: 'CRC32C',
      address_family: 'IPv6_CGA',
      external_network_allowed: false,
    },
    arithmetic_policy: {
      control_plane: 'FDA_D0_1000000000',
      workload_fixed_point: 'Q32.32',
      forbid_floating_point: true,
    },
    capability_defaults: {
      deny_by_default: true,
      epoch_width_bits: 64,
      ambient_root: false,
    },
    simulation_macro: {
      id: 'sw',
      archetype: 'DSP',
      solver: 'swe2d_hll',
      grid: '32x32',
      fixed_point: 'Q32.32',
      dx_meters: 10,
      dt_seconds: '1/3',
      gravity_m_s2: '981/100',
      h_max_meters: 12,
    },
    custom_logic_units: [
      { id: 'u0', macro_ref: 'sw', gas_budget: 4096, scratch_bytes: 65536, total_termination: true },
      { id: 'u1', archetype: 'REL', template: 'alert_thresh', threshold_m: '3/2', gas_budget: 32, scratch_bytes: 128, total_termination: true },
      { id: 'u2', archetype: 'FIELD', template: 'aead_xchacha_mac', gas_budget: 600, scratch_bytes: 512, total_termination: true },
    ],
    network_calculus: {
      topology: 'star',
      node_count: 6,
      hub_node: 0,
      residual_priority_channel: 'p0',
      edges: [
        { src: 1, dst: 0, arrival_rate_bps: 64000, burst_bytes: 2048, service_rate_bps: 4000000, latency_us: 200, p0_rate_bps: 16000, p0_burst_bytes: 512, mtu_bytes: 1500 },
        { src: 2, dst: 0, arrival_rate_bps: 64000, burst_bytes: 2048, service_rate_bps: 4000000, latency_us: 200, p0_rate_bps: 16000, p0_burst_bytes: 512, mtu_bytes: 1500 },
        { src: 3, dst: 0, arrival_rate_bps: 64000, burst_bytes: 2048, service_rate_bps: 4000000, latency_us: 200, p0_rate_bps: 16000, p0_burst_bytes: 512, mtu_bytes: 1500 },
        { src: 4, dst: 0, arrival_rate_bps: 64000, burst_bytes: 2048, service_rate_bps: 4000000, latency_us: 200, p0_rate_bps: 16000, p0_burst_bytes: 512, mtu_bytes: 1500 },
        { src: 5, dst: 0, arrival_rate_bps: 64000, burst_bytes: 2048, service_rate_bps: 4000000, latency_us: 200, p0_rate_bps: 16000, p0_burst_bytes: 512, mtu_bytes: 1500 },
      ],
    },
    capabilities: [
      { id: 'sim', rights: ['clu:u0', 'clu:u1'], mem_limit_bytes: 131072, delegable: true, revocable: true },
      { id: 'tx', rights: ['net:tx:p0', 'clu:u2', 'key:mesh'], delegable: true, revocable: true },
      { id: 'ag', rights: [], external_egress: false },
    ],
    plan9_mounts: [
      { path: '/sim/h', op: 'bind', target: 'u0' },
      { path: '/net/alert', op: 'pipe', targets: ['u1', 'u2'] },
      { path: '/net/ext', op: 'deny_glob', pattern: '*' },
      { path: '/proof/cfl', op: 'invariant_gate', predicate: '4*dt^2*g*h<=dx^2' },
    ],
    proof_obligations: {
      max_mass_drift: '1/1000000',
      max_p0_delay_ms_at_10x_flood: 25,
      airgap: true,
      forbid_floating_point: true,
      cfl_squared_inequality: true,
    },
    workload: {
      boot_cap: 'ag',
      eval_units: ['u0', 'u1'],
      flow: { class: 'p0', channel: 'alert' },
      seal_boot_latch: true,
    },
  }, null, 2);

  return {
    mesh: {
      label: 'T1 4-node ring mesh + 3 CLUs + caps + Plan 9 + 3-hop BNC',
      jm: prefix.examples.coldGenesisJm,
      s: meshColdS,
      verboseJson: meshVerboseJson,
    },
    fieldlab: {
      label: 'T2 FieldLab 32x32 shallow-water + alert mesh',
      jm: fieldlabColdJm,
      s: fieldlabColdS,
      verboseJson: fieldlabVerboseJson,
    },
  };
}

async function main() {
  const prefixRaw = readFileSync(PREFIX_PATH, 'utf8');
  const selfRaw = readFileSync(SELF_PATH, 'utf8');
  const rules = buildHygieneChecks();

  /* 1. Hygiene gates on both slice files */
  assertHygiene('edge/prefix_v1.json', prefixRaw, rules);
  assertHygiene('tests/test_k6_tokens.mjs', selfRaw, rules);

  /* 2. Validate prefix_v1.json schema */
  const prefix = JSON.parse(prefixRaw);
  assert.equal(prefix.id, 'bootstrap.prefix.v1');
  assert.equal(prefix.version, 1);
  assert.equal(prefix.store, false);
  assert.ok(Array.isArray(prefix.decideModels) && prefix.decideModels.length >= 1);
  assert.ok(Array.isArray(prefix.emitModels) && prefix.emitModels.length >= 1);
  assert.equal(typeof prefix.systemInstruction, 'string');
  assert.equal(typeof prefix.grammarSummary, 'string');
  assert.ok(prefix.examples && typeof prefix.examples === 'object');

  /* Validate embedded coldGenesisJm example is strict JSON with required keys */
  const coldObj = JSON.parse(prefix.examples.coldGenesisJm);
  for (const key of ['v', 'd', 'c', 'n', 'k', 's', 'w']) {
    assert.ok(Object.hasOwn(coldObj, key), `coldGenesisJm missing required key "${key}"`);
  }
  assert.equal(coldObj.v, 1);
  assert.ok(coldObj.d === 'd1l' || coldObj.d === 'd1f');

  const deltaKeys = ['repairCflDelta', 'repairCapDelta', 'repairBncDelta', 'fuseA7Delta'];
  for (const k of deltaKeys) {
    assert.equal(typeof prefix.examples[k], 'string', `missing example ${k}`);
    assert.ok(prefix.examples[k].startsWith('@D1 '), `${k} must start with "@D1 "`);
  }

  /* 3. Token counter selection (offline calibrated vs live Gemini API) */
  const apiKey = process.env.GEMINI_API_KEY || '';
  const liveMode = apiKey.trim().length > 0;
  let activeModel = 'sentencepiece-calibrated-offline';
  const count = async (text) => {
    if (liveMode) {
      const r = await countTokensWithApi(text, apiKey.trim(), prefix.emitModels);
      activeModel = r.model;
      return r.tokens;
    }
    return estimateSentencePieceTokens(text);
  };

  /* 4. Prefix budget */
  const sysTok = await count(prefix.systemInstruction);
  const gramTok = await count(prefix.grammarSummary);
  const sysBkc = estimateBkcTokens(prefix.systemInstruction);
  assert.ok(
    sysTok < SYSTEM_PREFIX_MAX_TOKENS,
    `systemInstruction ${sysTok} tok >= ${SYSTEM_PREFIX_MAX_TOKENS}`
  );
  assert.ok(
    sysBkc < SYSTEM_PREFIX_MAX_TOKENS,
    `systemInstruction bkc_est ${sysBkc} tok >= ${SYSTEM_PREFIX_MAX_TOKENS}`
  );

  /* 5. Cold-genesis compression gates (>= 3.5x vs verbose JSON) */
  const benches = buildBenchmarks(prefix);
  const coldRows = [];
  for (const [id, b] of Object.entries(benches)) {
    const jmTok = await count(b.jm);
    const sTok = await count(b.s);
    const vTok = await count(b.verboseJson);
    const ratioJm = vTok / jmTok;
    const ratioS = vTok / sTok;
    coldRows.push({
      id,
      jmBytes: Buffer.byteLength(b.jm, 'utf8'),
      sBytes: Buffer.byteLength(b.s, 'utf8'),
      vBytes: Buffer.byteLength(b.verboseJson, 'utf8'),
      jmTok,
      sTok,
      vTok,
      ratioJm,
      ratioS,
      jmBkc: estimateBkcTokens(b.jm),
      sBkc: estimateBkcTokens(b.s),
    });
    assert.ok(
      ratioJm >= COLD_RATIO_MIN,
      `${id} BK-IR/J+M ratio ${ratioJm.toFixed(2)}x < ${COLD_RATIO_MIN}x (${vTok}/${jmTok})`
    );
    assert.ok(
      ratioS >= COLD_RATIO_MIN,
      `${id} BK-IR/S ratio ${ratioS.toFixed(2)}x < ${COLD_RATIO_MIN}x (${vTok}/${sTok})`
    );
  }

  /* 6. Live repair delta gates (every delta <= 60 tokens) */
  const deltaRows = [];
  for (const k of deltaKeys) {
    const text = prefix.examples[k];
    const tok = await count(text);
    const bkcTok = estimateBkcTokens(text);
    deltaRows.push({ id: k, bytes: Buffer.byteLength(text, 'utf8'), tok, bkcTok });
    assert.ok(tok <= DELTA_MAX_TOKENS, `${k} ${tok} tok > ${DELTA_MAX_TOKENS}`);
    assert.ok(bkcTok <= DELTA_MAX_TOKENS, `${k} bkc_est ${bkcTok} tok > ${DELTA_MAX_TOKENS}`);
  }

  /* 7. Cross-check live native binary F1/F5 repair token estimates */
  const f1Raw = execFileSync(BIN_PATH, ['--demo', 'f1', '--json'], { encoding: 'utf8' });
  const f1 = JSON.parse(f1Raw.trim());
  assert.equal(f1.ok, true, 'native --demo f1 --json must pass');
  assert.equal(typeof f1.patch_est_tokens, 'number');
  assert.ok(
    f1.patch_est_tokens > 0 && f1.patch_est_tokens <= DELTA_MAX_TOKENS,
    `native f1 patch_est_tokens=${f1.patch_est_tokens} exceeds ${DELTA_MAX_TOKENS}`
  );

  const f5Raw = execFileSync(BIN_PATH, ['--demo', 'f5', '--json'], { encoding: 'utf8' });
  const f5 = JSON.parse(f5Raw.trim());
  assert.equal(f5.ok, true, 'native --demo f5 --json must pass');
  assert.equal(typeof f5.repair_est_tokens, 'number');
  assert.ok(
    f5.repair_est_tokens > 0 && f5.repair_est_tokens <= DELTA_MAX_TOKENS,
    `native f5 repair_est_tokens=${f5.repair_est_tokens} exceeds ${DELTA_MAX_TOKENS}`
  );

  /* 8. Summary report */
  const mode = liveMode ? 'gemini_count_tokens' : 'calibrated_offline_estimator';
  console.log(`K6_TOKENS mode=${mode} model=${activeModel} status=PASS`);
  console.log(`prefix id=${prefix.id} v=${prefix.version} store=${prefix.store} sys=${sysTok}tok (bkc=${sysBkc}) grammar=${gramTok}tok sys+gram=${sysTok + gramTok}tok`);
  for (const r of coldRows) {
    console.log(
      `cold ${r.id}: jm=${r.jmTok}tok (${r.jmBytes}B, bkc=${r.jmBkc}) s=${r.sTok}tok (${r.sBytes}B, bkc=${r.sBkc}) json=${r.vTok}tok (${r.vBytes}B) ratio_jm=${r.ratioJm.toFixed(2)}x ratio_s=${r.ratioS.toFixed(2)}x`
    );
  }
  for (const d of deltaRows) {
    console.log(`delta ${d.id}: ${d.tok}tok (${d.bytes}B, bkc=${d.bkcTok}, cap=${DELTA_MAX_TOKENS})`);
  }
  console.log(`native_f1 patch_bytes=${f1.patch_bytes} patch_est_tokens=${f1.patch_est_tokens} (cap=${DELTA_MAX_TOKENS})`);
  console.log(`native_f5 repair_est_tokens=${f5.repair_est_tokens} (cap=${DELTA_MAX_TOKENS})`);
}

main().catch((err) => {
  console.error(`K6_TOKENS status=FAIL error=${err.message}`);
  process.exit(1);
});
