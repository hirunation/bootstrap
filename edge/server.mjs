/*
 * bootstrap v0.2 — Stateless Two-Stroke GeminiOracle Edge Proxy & Unified Host
 * Stroke 1: Decisions API (0 output tokens, up to 16 batched questions)
 * Stroke 2: Interactions API (store: false, schema-locked BK-IR/J+M & BK-IR/D-J)
 * Quota shield: 12-bit BLAKE3 PoW · token bucket · per-IP cap · LRU cache · per-model breaker
 * Zero external deps required offline; @google/genai loads dynamically only when live key is active.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BKIR_DJ_SCHEMA,
  BKIR_JM_SCHEMA,
  estimateJsonBaselineTokens,
  getExpectedRepairDelta,
  sanitizeBkirOutput,
} from './codesign.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DECIDE_LADDER = Object.freeze(['models/gemini-decision-1', 'models/gemini-decision-2']);
export const EMIT_LADDER = Object.freeze([
  'gemini-4-hydrogen',
  'gemini-3.8-flash',
  'gemini-3.5-flash-lite',
  'gemini-helium',
]);
export const CSP_PROFILES = Object.freeze({
  'strict-offline': "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'none'; img-src data: blob:; worker-src blob:;",
  'edge-proxy': "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self'; img-src data: blob:; worker-src blob:;",
  'byok-worker': "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src https://generativelanguage.googleapis.com; img-src data: blob:; worker-src blob:;",
  'dev-local': "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self' http://127.0.0.1:*; img-src data: blob:; worker-src blob:;",
});
export const DEFAULT_POW_BITS = 12;

const MAX_BODY_BYTES = 32768;
const MAX_CHALLENGE_LEN = 128;
const MAX_NONCE_LEN = 64;
const MAX_USED_CHALLENGES = 8192;
const MAX_IP_ENTRIES = 4096;
const MAX_DECIDE_QUESTIONS = 16;
const DEFAULT_CIRCUIT_COOLDOWN_MS = 60_000;
const DEFAULT_PREFIX = [
  'bootstrap.prefix.v1: Emit only minimal valid BK-IR or BK-IR/D delta text.',
  'Never output markdown fences or prose outside BK-IR directives.',
  'Preserve capability monotonicity, Plan 9 hermeticity, CLU gas bounds, BNC D0=10^9, and CFL stability.',
].join('\n');
const PROV_CODE = Object.freeze({ OFFLINE_SEED: 0, CACHE_HIT: 1, LIVE_GEMINI: 2 });
const NEG_KW = ['hostile', 'escape', 'escalate', 'unsafe', 'tamper', 'forbid', 'bypass', 'leak', 'overflow', 'fail'];
const POS_KW = ['repair', 'patch', 'fuse', 'a7', 'cfl', 'safe', 'local', 'commit', 'allow', 'proof', 'ok', 'pass', 'drain', 'bisim'];
const NEG_WORD_RE = new RegExp(`\\b(?:${NEG_KW.join('|')})\\b`, 'i');
const POS_WORD_RE = new RegExp(`\\b(?:${POS_KW.join('|')})\\b`, 'i');
const GEN_TRIGGER_RE = /\b(?:custom|novel|generative|freeform|free-form|synthesize\s+custom|exotic)\b/i;
const MORPH_PRIORITY_RES = Object.freeze({
  gas: /\b(?:gas|fus(?:e|ed|ion)|a7|enclave)\b/i,
  latency: /\b(?:latency|ultra[-_\s]?low|ultra|star|fast|50u)\b/i,
  airgap: /\b(?:air[-\s]?gap(?:ped)?|strict_airgap|lock|isolated)\b/i,
  drop: /\b(?:shed|minimal|airgap_shed|chain|drop)\b/i,
  wave: /\b(?:wave|flood|cfl|dsp|swe2d|stable)\b/i,
  throughput: /\b(?:wide|pipe|throughput|burst|ring)\b/i,
  balanced: /\b(?:ring|balanced|wide_pipe|least_priv)\b/i,
});
function extractPriorityKey(qDef, inputText) {
  const mInstr = /\bpriority\s*=\s*([a-z0-9_-]+)/i.exec(String(qDef?.instructions ?? ''));
  if (mInstr) return mInstr[1].toLowerCase();
  const s = String(inputText ?? '');
  const mJson = /"priority"\s*:\s*"([a-z0-9_-]+)"/i.exec(s);
  if (mJson) return mJson[1].toLowerCase();
  const mKv = /\bpriority\s*[:=]\s*([a-z0-9_-]+)/i.exec(s);
  if (mKv) return mKv[1].toLowerCase();
  return '';
}
function priorityMatchAxis(priorityKey) {
  const p = String(priorityKey ?? '').toLowerCase();
  if (!p) return '';
  if (/^(?:gas|low[-_\s]?gas|energy|clu|fused)$/.test(p)) return 'gas';
  if (/^(?:lat|latency|ultra[-_\s]?low|fast|speed|sub[-_\s]?ms)$/.test(p)) return 'latency';
  if (/^(?:air[-\s]?gap(?:ped)?|lock|isolated|privacy|no[-_\s]?net|security)$/.test(p)) return 'airgap';
  if (/^(?:drop|shed|load[-_\s]?shed|throttle|minimal)$/.test(p)) return 'drop';
  if (/^(?:wave|flood|cfl|damp(?:ing|ed)?|hydro|swe2d|sim)$/.test(p)) return 'wave';
  if (/^(?:throughput|wide|pipe|burst|bandwidth|capacity|spike)$/.test(p)) return 'throughput';
  if (/^(?:balanced|ring|compat|least[-_\s]?priv)$/.test(p)) return 'balanced';
  return '';
}
const OPTION_KEY_RES = Object.freeze({
  ultra_low: /\b(?:ultra[-_\s]?low|sub[-_\s]?ms|sub[-_\s]?milli)\b/i,
  strict_airgap: /\b(?:air[-\s]?gap(?:ped)?|no[-\s]?net|isolated)\b/i,
  field_sensor: /\b(?:field(?:lab)?|sensor|swe2d|shallow[-\s]?water|cfl)\b/i,
  mesh_txrx: /\b(?:tx\+rx|bidirectional|peer[-\s]?to[-\s]?peer)\b/i,
  crypto: /\b(?:crypto|ed25519|aead|sign(?:ature)?|mac)\b/i,
  dsp: /\b(?:dsp|ema|filter|swe2d|shallow)\b/i,
  fused: /\b(?:fus(?:e|ed|ion)|a7|superop)\b/i,
  light: /\b(?:light|crc32c|lut)\b/i,
  a7_fused: /\b(?:gas|low[-_\s]?gas|fus(?:e|ed|ion)|a7)\b/i,
  airgap_shed: /\b(?:air[-\s]?gap(?:ped)?|drop|shed|minimal)\b/i,
  wide_pipe: /\b(?:throughput|wide|pipe|burst|bandwidth|spike)\b/i,
  cfl_stable_ring: /\b(?:wave|flood|cfl|damp(?:ing|ed)?|stable|dsp)\b/i,
  sensor_star: /\b(?:lat(?:ency)?|ultra[-_\s]?low|sub[-_\s]?ms|sensor|star)\b/i,
  airgap_field: /\b(?:air[-\s]?gap(?:ped)?|drop|shed|isolated)\b/i,
  strict_airgap_lock: /\b(?:air[-\s]?gap(?:ped)?|drop|shed|lock|isolated)\b/i,
  fused_enclave: /\b(?:gas|low[-_\s]?gas|fus(?:e|ed|ion)|a7|enclave)\b/i,
});
const escapeRe = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const optionKeyMatchesInput = (key, inputText) => {
  const lk = String(key ?? '').toLowerCase();
  if (!lk || /^opt\d+$/.test(lk) || !inputText) return false;
  if (Object.hasOwn(OPTION_KEY_RES, lk)) return OPTION_KEY_RES[lk].test(inputText);
  const full = new RegExp(`\\b${escapeRe(lk)}\\b`, 'i');
  if (full.test(inputText)) return true;
  if (lk.includes('_')) {
    const parts = lk.split('_').filter((p) => p.length >= 3);
    if (parts.length > 0 && parts.every((p) => new RegExp(`\\b${escapeRe(p)}\\b`, 'i').test(inputText))) return true;
  }
  return false;
};
const INVERTED_NOUL_KW = ['unsafe', 'hostile', 'escape', 'escalate', 'tamper', 'violation', 'violat', 'exceed', 'overflow', 'fail', 'reject', 'abort', 'blocked', 'harm'];
const SP_BIGRAMS = new Set([
  '":', '",', '},', '],', '->', '<=', '>=', '|=', '==', '!=',
  '::', ')+', ')|', '["', '"]', '{"', '"}', ',"', ' [', ' {', ' "',
  '|-', '+>', '<+', ':-', '))', '}}',
]);

/* ── Pure-JS BLAKE3-256 (v1.0 aligned with src/crypto/blake3.c) ───────────── */
const B3_IV = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
const B3_PERM = new Uint8Array([2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]);
const enc = new TextEncoder();
const ror = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
const b3g = (s, a, b, c, d, mx, my) => {
  s[a] = (s[a] + s[b] + mx) >>> 0; s[d] = ror(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;      s[b] = ror(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) >>> 0; s[d] = ror(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;      s[b] = ror(s[b] ^ s[c], 7);
};
function b3Compress(cv, blk, blen, ctr, fl) {
  const m = new Uint32Array(16), s = new Uint32Array(16), p = new Uint32Array(16);
  for (let i = 0, o = 0; i < 16; i++, o += 4) {
    m[i] = (blk[o] | (blk[o + 1] << 8) | (blk[o + 2] << 16) | (blk[o + 3] << 24)) >>> 0;
  }
  s.set(cv, 0); s.set(B3_IV.subarray(0, 4), 8);
  s[12] = ctr >>> 0; s[13] = Math.floor(ctr / 0x100000000) >>> 0; s[14] = blen >>> 0; s[15] = fl >>> 0;
  for (let r = 0; r < 7; r++) {
    b3g(s, 0, 4, 8, 12, m[0], m[1]); b3g(s, 1, 5, 9, 13, m[2], m[3]);
    b3g(s, 2, 6, 10, 14, m[4], m[5]); b3g(s, 3, 7, 11, 15, m[6], m[7]);
    b3g(s, 0, 5, 10, 15, m[8], m[9]); b3g(s, 1, 6, 11, 12, m[10], m[11]);
    b3g(s, 2, 7, 8, 13, m[12], m[13]); b3g(s, 3, 4, 9, 14, m[14], m[15]);
    if (r < 6) { for (let i = 0; i < 16; i++) p[i] = m[B3_PERM[i]]; m.set(p); }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i++) out[i] = (s[i] ^ s[i + 8]) >>> 0;
  return out;
}
const w2b = (w) => {
  const b = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const v = w[i];
    b[i * 4] = v & 255; b[i * 4 + 1] = (v >>> 8) & 255; b[i * 4 + 2] = (v >>> 16) & 255; b[i * 4 + 3] = (v >>> 24) & 255;
  }
  return b;
};
const b3Parent = (left, right, fl = 4) => {
  const p = new Uint8Array(64); p.set(left, 0); p.set(right, 32);
  return w2b(b3Compress(B3_IV, p, 64, 0, fl));
};
export function blake3Hash(input) {
  const data = input instanceof Uint8Array ? input : enc.encode(String(input));
  const stack = [], blk = new Uint8Array(64);
  let pos = 0, ci = 0;
  while (data.length - pos > 1024) {
    let cv = B3_IV;
    for (let b = 0; b < 16; b++) {
      blk.set(data.subarray(pos + b * 64, pos + (b + 1) * 64));
      cv = b3Compress(cv, blk, 64, ci, (b === 0 ? 1 : 0) | (b === 15 ? 2 : 0));
    }
    pos += 1024; ci += 1;
    let cur = w2b(cv), tc = ci;
    while ((tc & 1) === 0 && stack.length > 0) { cur = b3Parent(stack.pop(), cur, 4); tc = Math.floor(tc / 2); }
    stack.push(cur);
  }
  let rem = data.length - pos, cv = B3_IV, bi = 0;
  while (rem > 64) { blk.set(data.subarray(pos, pos + 64)); cv = b3Compress(cv, blk, 64, ci, bi === 0 ? 1 : 0); pos += 64; rem -= 64; bi++; }
  blk.fill(0); if (rem > 0) blk.set(data.subarray(pos));
  const fl = (bi === 0 ? 1 : 0) | 2;
  if (stack.length === 0) return w2b(b3Compress(cv, blk, rem, ci, fl | 8));
  let cur = w2b(b3Compress(cv, blk, rem, ci, fl));
  while (stack.length > 1) cur = b3Parent(stack.pop(), cur, 4);
  return b3Parent(stack.pop(), cur, 12);
}

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export function leadingZeroBits(bytes) {
  let z = 0;
  for (let i = 0; i < bytes.length; i++) {
    const v = bytes[i];
    if (v === 0) { z += 8; continue; }
    for (let bit = 7; bit >= 0; bit--) { if ((v & (1 << bit)) === 0) z++; else return z; }
  }
  return z;
}
export function verifyPow(challenge, nonce, bits = DEFAULT_POW_BITS) {
  if (typeof challenge !== 'string' || !challenge || challenge.length > MAX_CHALLENGE_LEN) return false;
  const ns = typeof nonce === 'number' && Number.isFinite(nonce) ? String(nonce) : nonce;
  if (typeof ns !== 'string' || !ns || ns.length > MAX_NONCE_LEN) return false;
  const req = Number.isInteger(bits) && bits >= 0 && bits <= 64 ? bits : DEFAULT_POW_BITS;
  return leadingZeroBits(blake3Hash(`${challenge}:${ns}`)) >= req;
}
export function solvePow(challenge, bits = DEFAULT_POW_BITS, maxIters = 1 << 24) {
  const req = Number.isInteger(bits) && bits >= 0 && bits <= 32 ? bits : DEFAULT_POW_BITS;
  for (let i = 0; i < maxIters; i++) {
    const nonce = String(i), d = blake3Hash(`${challenge}:${nonce}`);
    if (leadingZeroBits(d) >= req) return { challenge, nonce, bits: req, hashHex: toHex(d) };
  }
  throw new Error('pow_search_exhausted');
}
export function redactSecrets(text, apiKey = '') {
  let out = String(text ?? '');
  if (apiKey && apiKey.length >= 4) out = out.split(apiKey).join('[REDACTED]');
  return out.replace(/\b(?:AQ|AIza)[A-Za-z0-9._-]{8,}\b/g, '[REDACTED]').replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]');
}

/* ── Helpers, Prefix Loader & Quota Shield Primitives ──────────────────────── */
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const clamp = (v, lo, hi, fb = lo) => (Number.isFinite(Number(v)) ? Math.max(lo, Math.min(hi, Number(v))) : fb);
const clamp01 = (v, fb = 0.5) => clamp(v, 0, 1, fb);
const round4 = (v) => Math.round(v * 10000) / 10000;
const round3 = (v) => Math.round(v * 1000) / 1000;
const hasKw = (s, list) => { const lo = String(s ?? '').toLowerCase(); return list.some((k) => lo.includes(k)); };
const countKw = (s, list) => { const lo = String(s ?? '').toLowerCase(); return list.reduce((n, k) => n + (lo.includes(k) ? 1 : 0), 0); };
const stableStr = (v) => Array.isArray(v)
  ? `[${v.map((x) => (x === undefined ? 'null' : stableStr(x))).join(',')}]`
  : isObj(v) ? `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${stableStr(v[k])}`).join(',')}}` : JSON.stringify(v);

function deriveSeed(input, explicitSeed) {
  if (Number.isInteger(explicitSeed) && explicitSeed >= 0) return explicitSeed & 0x7fffffff;
  const h = blake3Hash(input);
  return ((h[0] | (h[1] << 8) | (h[2] << 16) | (h[3] << 24)) >>> 0) & 0x7fffffff;
}
function normalizeMode(raw) {
  return Number.isInteger(raw) && raw >= 0 && raw <= 4 ? raw : 2;
}
function thinkingLevelForMode(mode) {
  return mode === 0 || mode === 1 ? 'low' : 'minimal';
}
function schemaForMode(mode) {
  if (mode === 0) return BKIR_JM_SCHEMA;
  if (mode === 4) return BKIR_DJ_SCHEMA;
  return null;
}
function httpStatusOf(err) {
  if (Number.isInteger(err?.status)) return err.status;
  if (Number.isInteger(err?.statusCode)) return err.statusCode;
  if (Number.isInteger(err?.code)) return err.code;
  if (Number.isInteger(err?.response?.status)) return err.response.status;
  const m = /\b(400|401|403|404|429|500|502|503|504)\b/.exec(String(err?.message ?? ''));
  return m ? Number(m[1]) : 0;
}
function isSchemaRejection(err) {
  if (httpStatusOf(err) !== 400) return false;
  const msg = String(err?.message ?? '').toLowerCase();
  return msg.includes('schema') || msg.includes('response_format') || msg.includes('response format');
}
function isCircuitTripStatus(status) {
  return status === 429 || status === 503;
}

function loadPrefix(override) {
  if (typeof override === 'string' && override.trim()) return { id: 'custom', version: 'custom', text: override };
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(__dirname, 'prefix_v1.json'), 'utf8'));
    const text = ['systemInstruction', 'system_instruction', 'system', 'prefix', 'text']
      .map((k) => raw[k])
      .find((v) => typeof v === 'string' && v) || DEFAULT_PREFIX;
    const id = typeof raw.id === 'string' && raw.id ? raw.id : 'bootstrap.prefix.v1';
    const version = typeof raw.id === 'string' && raw.id ? raw.id
      : typeof raw.version === 'string' && raw.version ? raw.version
      : Number.isFinite(raw.version) ? `bootstrap.prefix.v${raw.version}` : 'bootstrap.prefix.v1';
    return { id, version, text };
  } catch {
    return { id: 'bootstrap.prefix.v1', version: 'bootstrap.prefix.v1', text: DEFAULT_PREFIX };
  }
}

function resolveLiveHtmlPath(explicitPath) {
  if (typeof explicitPath === 'string' && explicitPath.trim()) {
    const p = path.resolve(explicitPath);
    try { return fs.statSync(p).isFile() ? p : null; } catch { return null; }
  }
  const envPath = process.env.LIVE_HTML_PATH;
  if (typeof envPath === 'string' && envPath.trim()) {
    const p = path.resolve(envPath);
    try { return fs.statSync(p).isFile() ? p : null; } catch { return null; }
  }
  const candidates = [
    path.resolve(__dirname, '../dist/bootstrap-live.html'),
    path.resolve(__dirname, 'dist/bootstrap-live.html'),
  ];
  for (const p of candidates) {
    try { if (fs.statSync(p).isFile()) return p; } catch { /* continue */ }
  }
  return null;
}

class TokenBucket {
  constructor(cap, rate, nowFn) {
    this.cap = Math.max(1, cap); this.rate = Math.max(0.01, rate);
    this.tok = this.cap; this.last = nowFn(); this.now = nowFn;
  }
  take(cost = 1) {
    const t = this.now();
    this.tok = Math.min(this.cap, this.tok + Math.max(0, (t - this.last) / 1000) * this.rate);
    this.last = t;
    if (this.tok >= cost) { this.tok -= cost; return { ok: true, retry: 0 }; }
    return { ok: false, retry: Math.max(1, Math.ceil((cost - this.tok) / this.rate)) };
  }
}
class IpWindow {
  constructor(lim, winMs, nowFn) {
    this.lim = Math.max(1, lim); this.winMs = Math.max(1000, winMs);
    this.now = nowFn; this.m = new Map();
  }
  allow(ip, scale = 1) {
    const t = this.now(), cut = t - this.winMs, cap = Math.max(1, Math.floor(this.lim * scale));
    const arr = (this.m.get(ip) || []).filter((x) => x > cut);
    if (!this.m.has(ip) && this.m.size >= MAX_IP_ENTRIES) this.m.delete(this.m.keys().next().value);
    this.m.delete(ip);
    if (arr.length >= cap) {
      this.m.set(ip, arr);
      return { ok: false, retry: Math.ceil(Math.max(1000, arr[0] + this.winMs - t) / 1000) };
    }
    arr.push(t); this.m.set(ip, arr); return { ok: true, retry: 0 };
  }
}
class LruCache {
  constructor(max, ttlMs, nowFn) {
    this.max = Math.max(1, max); this.ttl = Math.max(1000, ttlMs);
    this.now = nowFn; this.m = new Map();
  }
  get(k) {
    const e = this.m.get(k);
    if (!e) return null;
    if (this.now() >= e.exp) { this.m.delete(k); return null; }
    this.m.delete(k); this.m.set(k, e); return e.v;
  }
  set(k, v) {
    this.m.delete(k);
    if (this.m.size >= this.max) this.m.delete(this.m.keys().next().value);
    this.m.set(k, { v, exp: this.now() + this.ttl });
  }
  get size() { return this.m.size; }
}
class CircuitBreakerMap {
  constructor(models, cooldownMs, nowFn, getApiKey) {
    this.cooldownMs = Math.max(1000, Number.isFinite(cooldownMs) ? cooldownMs : DEFAULT_CIRCUIT_COOLDOWN_MS);
    this.now = nowFn;
    this.getApiKey = getApiKey;
    this.entries = new Map();
    for (const m of models) this.ensure(m);
  }
  ensure(model) {
    let e = this.entries.get(model);
    if (!e) {
      e = { state: 'closed', openUntilMs: 0, failures: 0, lastStatus: 0, lastError: '' };
      this.entries.set(model, e);
    }
    return e;
  }
  isOpen(model) {
    const e = this.ensure(model);
    if (e.state !== 'open') return false;
    if (this.now() >= e.openUntilMs) {
      e.state = 'closed';
      e.openUntilMs = 0;
      return false;
    }
    return true;
  }
  recordSuccess(model) {
    const e = this.ensure(model);
    e.state = 'closed';
    e.openUntilMs = 0;
    e.failures = 0;
    e.lastStatus = 200;
    e.lastError = '';
  }
  recordFailure(model, err) {
    const e = this.ensure(model);
    const status = httpStatusOf(err);
    e.failures += 1;
    e.lastStatus = status;
    e.lastError = redactSecrets(err?.message ?? 'upstream_error', this.getApiKey()).slice(0, 160);
    if (isCircuitTripStatus(status)) {
      e.state = 'open';
      e.openUntilMs = this.now() + this.cooldownMs;
    }
  }
  snapshot() {
    const out = {};
    const t = this.now();
    for (const [model, e] of this.entries.entries()) {
      const open = e.state === 'open' && t < e.openUntilMs;
      out[model] = {
        state: open ? 'open' : 'closed',
        openUntilMs: open ? e.openUntilMs : 0,
        failures: e.failures,
        lastStatus: e.lastStatus,
        lastError: redactSecrets(e.lastError, this.getApiKey()).slice(0, 160),
      };
    }
    return out;
  }
}

/* ── Calibrated Token Estimator & Verbose JSON Baseline ────────────────────── */
function estTokens(text) {
  const s = String(text ?? '');
  let toks = 0, i = 0;
  const n = s.length;
  while (i < n) {
    const ch = s[i], code = s.charCodeAt(i);
    if (ch === '\n' || ch === '\r' || ch === '\t') { toks++; i++; continue; }
    if (ch === ' ') {
      let j = i;
      while (j < n && s[j] === ' ') j++;
      const spaces = j - i;
      if (spaces >= 2) { toks += Math.ceil(spaces / 8); i = j; continue; }
      if (j < n) {
        const next = s[j], nc = s.charCodeAt(j);
        if (next === '"' || next === '[' || next === '{') { toks++; i = j + 1; continue; }
        if ((nc >= 65 && nc <= 90) || (nc >= 97 && nc <= 122)) { i = j; continue; }
      }
      toks++; i = j; continue;
    }
    if (code >= 48 && code <= 57) { toks++; i++; continue; }
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) {
      let j = i;
      while (j < n) {
        const c = s.charCodeAt(j);
        if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) j++;
        else break;
      }
      const word = s.slice(i, j);
      const allUpper = word === word.toUpperCase() && word.length > 1;
      toks += allUpper ? (word.length <= 4 ? 1 : Math.ceil(word.length / 3)) : (word.length <= 10 ? 1 : Math.ceil(word.length / 8));
      i = j; continue;
    }
    if (i + 3 <= n && s.slice(i, i + 3) === ')->') { toks++; i += 3; continue; }
    if (i + 2 <= n && SP_BIGRAMS.has(s.slice(i, i + 2))) { toks++; i += 2; continue; }
    toks++; i++;
  }
  return toks;
}

/* ── Deterministic Offline Fallback & Request/Response Shaping ─────────────── */
function probeKindForCode(code) {
  const c = Number(code) >>> 0;
  if (c === 0x20 || c === 0x22) return 'cap';
  if (c >= 0x40 && c <= 0x45) return 'clu';
  if (c >= 0x50 && c <= 0x55) return 'bnc';
  if (c === 0x80) return 'cfl';
  return null;
}
function offlineDeltaLine(code, baseHex = '00000000') {
  const kind = probeKindForCode(code);
  if (kind) return getExpectedRepairDelta(kind, baseHex).split('\n')[1];
  const c = Number(code) >>> 0;
  if (c === 0x23) return '~ k.w0 wide=1';
  if (c >= 0x30 && c <= 0x32) return '> /clu/p -> /clu/u0';
  if (c >= 0x60 && c <= 0x63) return ': u0 -> u1 drain g+1';
  return '= p.safe 1';
}
function resolveDeltaTag(body, wit) {
  const rawBase = wit?.baseHex ?? body.baseHex;
  if (typeof rawBase === 'string') {
    const clean = rawBase.replace(/^0x/i, '').replace(/[^0-9a-f]/gi, '').toLowerCase();
    if (clean.length >= 4) return clean.slice(0, 16);
  }
  if (wit?.digestLo !== undefined) return (Number(wit.digestLo) >>> 0).toString(16).padStart(8, '0');
  if (typeof body.input === 'string') {
    const m = /(?:^|[\s,])(?:BASE:|base=)(?:0x)?([0-9a-f]{4,16})/i.exec(body.input);
    if (m) return m[1].toLowerCase();
  }
  return String(body.ctx?.ctxHash ?? '').replace(/[^0-9a-f]/gi, '').slice(0, 8).padStart(8, '0');
}
function offlineEmit(body) {
  const mode = normalizeMode(body.mode);
  if (mode === 0) return '{"v":1,"d":"d1l","c":["u0=A1 g64 m4096"],"n":"ring(3,10000B,1024B->50000B@1000us)","k":["w0=^net:tx+rx,^clu:u0"],"s":["/clu/p<+u0"],"p":["D<=200ms","B<=16KB"],"w":"boot"}\n';
  if (mode === 1) return '@1 d1l\nC u0 A1 g64 m4096\nN ring(3,10000B,1024B->50000B@1000us)\nK w0 ^net:tx+rx,^clu:u0\nP D<=200ms B<=16KB\n';
  const wit = isObj(body.witness) ? body.witness : null;
  const tag = resolveDeltaTag(body, wit);
  const code = wit?.code ?? 0;
  const kind = probeKindForCode(code);
  if (mode === 4) return JSON.stringify({ v: 1, b: tag, d: [offlineDeltaLine(code, tag)] });
  if (kind) return `${getExpectedRepairDelta(kind, tag)}\n`;
  if (mode === 3) return `@D1 ${tag}\n+ c.e0 fuse(a0,a0,a0,a0) E0 g18\n`;
  return `@D1 ${tag}\n${offlineDeltaLine(code, tag)}\n`;
}

function parseInlineMetrics(str, id = 'inline', idx = 0) {
  const body = String(str ?? '');
  const hasOk = /\bok\s*=\s*([01]|true|false)\b/i.exec(body);
  const hasBsv = /\bbsv\s*=\s*(0x[0-9a-f]+|\d+)\b/i.exec(body);
  const hasGas = /\bgas\s*=\s*(\d+)\b/i.exec(body);
  const hasLat = /\b(?:lat|latency|latency_us|latencyUs)\s*=\s*(\d+(?:\.\d+)?)\b/i.exec(body);
  const hasDns = /\bd_ns\s*=\s*(\d+)\b/i.exec(body);
  const hasTok = /\b(?:tok|tokens|estTokens)\s*=\s*(\d+)\b/i.exec(body);
  const hasBrom = /\bbrom\s*=\s*(\d+)B?\b/i.exec(body);
  const hasBuf = /\bbuf\s*=\s*(\d+)B?\b/i.exec(body);
  if (!hasOk && !hasBsv && !hasGas && !hasLat && !hasDns && !hasTok && !hasBrom && !hasBuf) return null;
  const okVal = hasOk ? (hasOk[1] === '1' || hasOk[1].toLowerCase() === 'true')
    : hasBsv ? Number(hasBsv[1]) === 0 : null;
  const latUs = hasLat ? Number(hasLat[1]) : (hasDns ? Number(hasDns[1]) / 1000 : null);
  return {
    id: String(id).toLowerCase(),
    idx,
    text: `${id} ${body}`.toLowerCase(),
    ok: okVal,
    gas: hasGas ? Number(hasGas[1]) : null,
    lat: latUs,
    tokens: hasTok ? Number(hasTok[1]) : null,
    brom: hasBrom ? Number(hasBrom[1]) : null,
    buf: hasBuf ? Number(hasBuf[1]) : null,
  };
}
function parseCandidates(inputText) {
  const list = [];
  const s = String(inputText ?? '').trim();
  if (s.startsWith('{') || s.startsWith('[')) {
    try {
      const parsed = JSON.parse(s);
      const arr = Array.isArray(parsed) ? parsed
        : Array.isArray(parsed?.candidates) ? parsed.candidates
        : Array.isArray(parsed?.options) ? parsed.options : null;
      if (arr) {
        arr.forEach((item, idx) => {
          if (!isObj(item)) return;
          const id = String(item.id ?? item.name ?? item.key ?? `opt${idx}`).toLowerCase();
          const okVal = item.ok !== undefined ? (item.ok === true || item.ok === 1 || item.ok === '1')
            : item.pass !== undefined ? Boolean(item.pass)
            : (item.bsv !== undefined ? Number(item.bsv) === 0
              : item.bsvCode !== undefined ? Number(item.bsvCode) === 0 : null);
          const metrics = isObj(item.metrics) ? item.metrics : item;
          const latRaw = metrics.latencyUs ?? metrics.latency ?? metrics.lat ?? (Number.isFinite(Number(metrics.d_ns)) ? Number(metrics.d_ns) / 1000 : undefined);
          list.push({
            id,
            idx,
            text: stableStr(item).toLowerCase(),
            ok: okVal,
            gas: Number.isFinite(Number(metrics.gas)) ? Number(metrics.gas) : null,
            lat: Number.isFinite(Number(latRaw)) ? Number(latRaw) : null,
            tokens: Number.isFinite(Number(metrics.estTokens ?? metrics.tokens ?? metrics.tok))
              ? Number(metrics.estTokens ?? metrics.tokens ?? metrics.tok) : null,
            brom: Number.isFinite(Number(metrics.brom)) ? Number(metrics.brom) : null,
            buf: Number.isFinite(Number(metrics.buf)) ? Number(metrics.buf) : null,
          });
        });
      }
    } catch { /* fall through to line parser */ }
  }
  if (list.length === 0) {
    const lineRe = /(?:^|[\n;|])\s*([a-z0-9_.-]+)\s*[:=-]?\s*([^\n;|]+)/gi;
    let m;
    let idx = 0;
    while ((m = lineRe.exec(s)) !== null && idx < 32) {
      const parsed = parseInlineMetrics(m[2], m[1], idx);
      if (parsed) {
        list.push(parsed);
        idx++;
      }
    }
  }
  return list;
}
function candidateScore(cand) {
  let sc = 0;
  if (cand.ok === true) sc += 1000;
  else if (cand.ok === false) sc -= 1000;
  if (cand.gas !== null) sc += Math.max(-200, 120 - Math.min(320, cand.gas * 0.5));
  if (cand.lat !== null) sc += Math.max(-200, 120 - Math.min(320, cand.lat * 0.1));
  if (cand.tokens !== null) sc += Math.max(-100, 60 - Math.min(160, cand.tokens * 0.5));
  if (cand.brom !== null) sc += Math.max(-80, 40 - Math.min(120, cand.brom / 1024));
  if (cand.buf !== null) sc += Math.max(-60, 30 - Math.min(90, cand.buf / 4096));
  sc += countKw(cand.text, POS_KW) * 10 - countKw(cand.text, NEG_KW) * 15;
  return sc;
}
function findMatchingCandidate(candidates, key, idx, label) {
  const lk = String(key).toLowerCase();
  const ll = String(label).toLowerCase();
  return candidates.find((c) => c.id === lk)
    || candidates.find((c) => c.id.endsWith(`_${idx}`) || c.id === `c${idx}` || c.id === `opt${idx}` || c.id === `cand${idx}`)
    || candidates.find((c) => ll && (ll.includes(c.id) || c.text.includes(ll)))
    || (candidates[idx] && lk === `opt${idx}` ? candidates[idx] : null);
}
function normalizeProbs(weights) {
  const keys = Object.keys(weights);
  if (keys.length === 0) return {};
  const maxW = Math.max(...keys.map((k) => weights[k]));
  const exps = keys.map((k) => Math.exp(Math.max(-20, Math.min(0, weights[k] - maxW))));
  const sum = exps.reduce((a, b) => a + b, 0) || 1;
  const probs = {};
  let acc = 0;
  for (let i = 0; i < keys.length; i++) {
    if (i === keys.length - 1) probs[keys[i]] = round4(Math.max(0, 1 - acc));
    else {
      const p = round4(exps[i] / sum);
      probs[keys[i]] = p;
      acc += p;
    }
  }
  return probs;
}
function evalChoiceQuestion(qKey, qDef, body, candidates, inputText) {
  let entries;
  if (isObj(qDef.criteria) && Object.keys(qDef.criteria).length > 0) {
    entries = Object.entries(qDef.criteria).map(([k, v]) => [k, String(v)]);
  } else if (Array.isArray(qDef.criteria) && qDef.criteria.length > 0) {
    entries = qDef.criteria.map((v, i) => [`opt${i}`, String(v)]);
  } else if (Array.isArray(body.options) && body.options.length > 0) {
    entries = body.options.map((v, i) => [`opt${i}`, String(v)]);
  } else {
    entries = [['opt0', 'repair'], ['opt1', 'abort']];
  }
  const prKey = extractPriorityKey(qDef, inputText);
  const prAxis = priorityMatchAxis(prKey);
  const prRe = prAxis ? MORPH_PRIORITY_RES[prAxis] : null;
  const labelNoMetrics = (k, lbl) => `${k} ${lbl}`.replace(/\b[a-z_]+=\S+/gi, ' ');
  const parsedCands = entries.map(([k, lbl], i) => parseInlineMetrics(lbl, k, i) || findMatchingCandidate(candidates, k, i, lbl));
  const minOkLat = prAxis === 'latency'
    ? Math.min(...parsedCands.filter((c) => c && c.ok !== false && c.lat !== null).map((c) => c.lat), Infinity)
    : Infinity;
  const isShortLabel = (k, lbl) => /^opt\d+$/i.test(k) || lbl.trim().split(/\s+/).length <= 4;
  const hasAnySignal = entries.some(([k, lbl], i) => {
    const c = parsedCands[i];
    const lblKw = isShortLabel(k, lbl) && (POS_WORD_RE.test(lbl) || NEG_WORD_RE.test(lbl));
    const prHit = Boolean(prRe && prRe.test(labelNoMetrics(k, lbl)));
    const optHit = !prKey && optionKeyMatchesInput(k, inputText);
    return (c && c.ok !== null) || optHit || lblKw || prHit;
  });
  const weights = {};
  let bestKey = entries[0][0], bestIdx = 0, bestScore = -Infinity;
  entries.forEach(([k, lbl], i) => {
    const cand = parsedCands[i];
    let w = 0;
    if (cand) w += candidateScore(cand) / 250;
    if (!prKey && optionKeyMatchesInput(k, inputText)) w += 3.5;
    if (prRe && prRe.test(labelNoMetrics(k, lbl)) && (!cand || cand.ok !== false)) w += 4.0;
    if (prAxis === 'latency' && cand && cand.ok !== false && cand.lat !== null && cand.lat === minOkLat) w += 2.0;
    if (isShortLabel(k, lbl)) {
      const neg = NEG_WORD_RE.test(lbl), pos = POS_WORD_RE.test(lbl);
      if (pos && !neg) w += 2.3;
      else if (neg && !pos) w -= 2.5;
      else if (pos && neg) w -= 0.4;
    }
    if (!hasAnySignal && i === 0) w += 0.65;
    if (!hasAnySignal && NEG_WORD_RE.test(inputText) && i === 1) w += 0.5;
    weights[k] = w;
    if (w > bestScore) { bestScore = w; bestKey = k; bestIdx = i; }
  });
  const probabilities = normalizeProbs(weights);
  const topConf = clamp(probabilities[bestKey] ?? 0.65, 0.5, 0.99, 0.65);
  return {
    ans: { type: 'choice', choice: bestKey, confidence: round4(topConf), probabilities },
    legacyIdx: bestIdx,
    legacyProbPpm: Math.round(topConf * 1_000_000),
    legacyScoreMilli: Math.round((topConf * 2 - 1) * 1000),
    matchedQKey: qKey,
  };
}
function evalScoreQuestion(qDef, candidates, inputText) {
  const levels = Array.isArray(qDef.criteria) && qDef.criteria.length >= 2
    ? Math.min(10, qDef.criteria.length) : 5;
  const instr = String(qDef.instructions ?? '');
  const text = `${instr} ${inputText}`;
  let quality = 0.62;
  const neg = countKw(text, NEG_KW), pos = countKw(text, POS_KW);
  const inline = parseInlineMetrics(instr, 'score_target', 0);
  if (inline) {
    if (inline.ok === true) {
      quality = 0.72;
      if (inline.gas !== null && inline.gas <= 64) quality += 0.08;
      if (inline.lat !== null && inline.lat <= 250) quality += 0.08;
      if (inline.tokens !== null && inline.tokens <= 120) quality += 0.06;
    } else if (inline.ok === false) {
      quality = 0.14;
    }
  } else if (candidates.length > 0) {
    const passing = candidates.filter((c) => c.ok === true).length;
    const failing = candidates.filter((c) => c.ok === false).length;
    const frac = (passing + failing) > 0 ? passing / (passing + failing) : 0.6;
    quality = 0.25 + frac * 0.6;
    const bestCand = candidates.reduce((a, b) => (candidateScore(b) > candidateScore(a) ? b : a));
    if (bestCand.ok === true) {
      if (bestCand.gas !== null && bestCand.gas <= 64) quality += 0.08;
      if (bestCand.lat !== null && bestCand.lat <= 250) quality += 0.06;
    }
  } else {
    quality += Math.min(0.3, pos * 0.08) - Math.min(0.55, neg * 0.18);
  }
  quality = clamp(quality, 0.05, 0.96, 0.6);
  const center = quality * (levels - 1);
  const weights = {};
  for (let i = 0; i < levels; i++) weights[String(i)] = -1.6 * Math.abs(i - center) * Math.abs(i - center);
  const probabilities = normalizeProbs(weights);
  let mean = 0;
  for (let i = 0; i < levels; i++) mean += i * (probabilities[String(i)] ?? 0);
  let variance = 0;
  for (let i = 0; i < levels; i++) variance += (probabilities[String(i)] ?? 0) * (i - mean) * (i - mean);
  const std = Math.sqrt(variance);
  const confidence = round4(clamp(1 - std / Math.max(1, levels - 1), 0.5, 0.99, 0.72));
  const score = round3(mean);
  const norm = levels > 1 ? score / (levels - 1) : 0.5;
  return {
    ans: { type: 'score', score, confidence, probabilities },
    legacyIdx: norm >= 0.5 ? 1 : 0,
    legacyProbPpm: Math.round(confidence * 1_000_000),
    legacyScoreMilli: Math.round((norm * 2 - 1) * 1000),
  };
}
function evalNoulQuestion(qKey, qDef, candidates, inputText) {
  const instr = String(qDef.instructions ?? '');
  const lk = String(qKey ?? '').toLowerCase();
  let pYes;
  if (lk === 'needs_generative_ir' || lk.includes('generative')) {
    pYes = GEN_TRIGGER_RE.test(inputText) ? 0.88 : 0.08;
  } else {
    const inverted = hasKw(instr, INVERTED_NOUL_KW) || hasKw(qKey, ['risk', 'hazard', 'unsafe', 'violation', 'fail']);
    const cand = parseInlineMetrics(instr, qKey, 0) || candidates.find((c) => {
      const li = instr.toLowerCase();
      return lk.includes(c.id) || li.includes(c.id);
    });
    if (cand && cand.ok !== null) {
      pYes = inverted ? (cand.ok ? 0.04 : 0.94) : (cand.ok ? 0.94 : 0.04);
    } else {
      const neg = NEG_WORD_RE.test(inputText), pos = POS_WORD_RE.test(inputText);
      if (inverted) pYes = neg ? 0.92 : (pos ? 0.05 : 0.15);
      else pYes = neg ? 0.02 : 0.92;
    }
  }
  const noul = round4(clamp01(pYes, 0.5));
  const confidence = round4(clamp(Math.max(noul, 1 - noul), 0.5, 0.99, 0.85));
  return {
    ans: { type: 'noul', noul, confidence },
    legacyIdx: noul >= 0.5 ? 1 : 0,
    legacyProbPpm: Math.round(confidence * 1_000_000),
    legacyScoreMilli: Math.round((noul * 2 - 1) * 1000),
  };
}
function offlineDecide(body, questions, inputText) {
  const hasExplicit = isObj(body.questions) && Object.keys(body.questions).length > 0;
  const kind = Number.isInteger(body.kind) ? body.kind : 1;
  const raw = inputText || JSON.stringify(questions ?? {});
  if (!hasExplicit) {
    const neg = hasKw(raw, NEG_KW), pos = hasKw(raw, POS_KW);
    if (kind === 0) {
      return {
        choiceIdx: neg ? 0 : 1,
        probPpm: neg ? 980_000 : 920_000,
        scoreMilli: neg ? -900 : 850,
        questionCount: 1,
        answers: { gate: { type: 'noul', noul: neg ? 0.02 : 0.92, confidence: neg ? 0.98 : 0.92 } },
      };
    }
    if (kind === 2) {
      const sc = 750 + (pos ? 120 : 0) - (neg ? 620 : 0);
      const pp = Math.max(100_000, Math.min(980_000, 500_000 + sc * (sc >= 0 ? 480 : 400)));
      const qVal = clamp01(sc / 1000, 0.5);
      return {
        choiceIdx: sc >= 500 ? 1 : 0,
        probPpm: pp,
        scoreMilli: sc,
        questionCount: 1,
        answers: { score: { type: 'score', score: round3(qVal * 4), confidence: round4(pp / 1_000_000), probabilities: { '0': 0.02, '1': 0.05, '2': 0.13, '3': 0.35, '4': 0.45 } } },
      };
    }
  }
  const candidates = parseCandidates(raw);
  const answers = {};
  let first = null;
  for (const [qKey, qDef] of Object.entries(questions)) {
    const t = String(qDef?.type ?? 'noul').toLowerCase();
    const res = t === 'choice' ? evalChoiceQuestion(qKey, qDef, body, candidates, raw)
      : t === 'score' ? evalScoreQuestion(qDef, candidates, raw)
      : evalNoulQuestion(qKey, qDef, candidates, raw);
    answers[qKey] = res.ans;
    if (!first) first = res;
  }
  return {
    choiceIdx: first?.legacyIdx ?? 0,
    probPpm: first?.legacyProbPpm ?? 500_000,
    scoreMilli: first?.legacyScoreMilli ?? 0,
    questionCount: Object.keys(answers).length,
    answers,
  };
}
function buildQuestions(body) {
  if (isObj(body.questions) && Object.keys(body.questions).length > 0) {
    return Object.fromEntries(Object.keys(body.questions).slice(0, MAX_DECIDE_QUESTIONS).map((k) => [k, body.questions[k]]));
  }
  if (body.kind === 0) {
    return { gate: { type: 'noul', instructions: 'Evaluate whether this proof-carrying transition is safe and invariant-preserving.' } };
  }
  if (body.kind === 2) {
    return { score: { type: 'score', instructions: 'Rate candidate safety and efficiency from 0 (unsafe) to 4 (optimal).', criteria: ['unsafe', 'weak', 'acceptable', 'strong', 'optimal'] } };
  }
  const opts = Array.isArray(body.options) ? body.options.slice(0, 12) : ['repair', 'abort'];
  return {
    route: {
      type: 'choice',
      instructions: 'Select the minimal proof-repair or emergence action.',
      criteria: Object.fromEntries(opts.map((o, i) => [`opt${i}`, String(o).slice(0, 240)])),
    },
  };
}
function normDecision(res, questions) {
  const answers = isObj(res?.answers) ? res.answers : {};
  const keys = Object.keys(answers);
  const firstKey = keys[0];
  const ans = firstKey ? answers[firstKey] : null;
  if (ans?.type === 'choice') {
    const m = /^opt(\d+)$/.exec(String(ans.choice ?? ''));
    const c = clamp01(ans.confidence);
    return { choiceIdx: m ? Number(m[1]) : 0, probPpm: Math.round(c * 1_000_000), scoreMilli: Math.round((c * 2 - 1) * 1000), questionCount: keys.length, answers };
  }
  if (ans?.type === 'score') {
    const qDef = firstKey && isObj(questions?.[firstKey]) ? questions[firstKey] : null;
    const maxLevel = Array.isArray(qDef?.criteria) && qDef.criteria.length > 1 ? qDef.criteria.length - 1 : 4;
    const sc = Number.isFinite(Number(ans.score)) ? Number(ans.score) : 0;
    const norm = maxLevel > 0 ? clamp01(sc / maxLevel, 0.5) : clamp01(sc, 0.5);
    const c = clamp01(ans.confidence, 0.5);
    return { choiceIdx: Math.round(sc), probPpm: Math.round(c * 1_000_000), scoreMilli: Math.round((norm * 2 - 1) * 1000), questionCount: keys.length, answers };
  }
  if (ans?.type === 'noul') {
    const n = clamp01(ans.noul), c = clamp01(ans.confidence ?? n, n);
    return { choiceIdx: n >= 0.5 ? 1 : 0, probPpm: Math.round(c * 1_000_000), scoreMilli: Math.round((n * 2 - 1) * 1000), questionCount: keys.length, answers };
  }
  return { choiceIdx: 0, probPpm: 500_000, scoreMilli: 0, questionCount: keys.length, answers };
}
const extractText = (r) => typeof r?.output_text === 'string' ? r.output_text
  : Array.isArray(r?.outputs) ? r.outputs.map((x) => (typeof x === 'string' ? x : x?.text || '')).filter(Boolean).join('\n')
  : Array.isArray(r?.steps) ? r.steps.filter((st) => st?.type === 'model_output' && Array.isArray(st.content))
    .flatMap((st) => st.content).filter((p) => p?.type === 'text' && typeof p.text === 'string').map((p) => p.text).join('')
  : typeof r?.text === 'string' ? r.text : '';
const buildInput = (route, b) => {
  if (typeof b.input === 'string' && b.input.trim()) return b.input.slice(0, 8192);
  if (route === 'emit' && isObj(b.witness)) {
    const w = b.witness;
    return `!V:0x${(Number(w.code ?? 0) >>> 0).toString(16).toUpperCase()} dom=${w.domain ?? 0} obj=${w.objId ?? 0} act=${w.actual ?? 0} lim=${w.limit ?? 0} need=${w.need ?? 0} mode=${normalizeMode(b.mode)}`;
  }
  return stableStr({ ctx: isObj(b.ctx) ? b.ctx : {}, witness: isObj(b.witness) ? b.witness : undefined, kind: b.kind, mode: b.mode }).slice(0, 8192);
};
const hasBadQueryKey = (sp) => [...sp.keys()].some((k) => ['key', 'api_key', 'apikey', 'token', 'secret'].includes(k.toLowerCase()));
const readJson = (req) => new Promise((resolve, reject) => {
  let size = 0; const chunks = [];
  req.on('data', (c) => {
    size += c.length;
    if (size > MAX_BODY_BYTES) {
      reject(Object.assign(new Error('body_too_large'), { status: 413 }));
      req.destroy();
    } else chunks.push(c);
  });
  req.on('end', () => {
    const raw = Buffer.concat(chunks).toString('utf8');
    if (!raw) return resolve({});
    try {
      const p = JSON.parse(raw);
      return isObj(p) ? resolve(p) : reject(Object.assign(new Error('json_object_required'), { status: 400 }));
    } catch {
      return reject(Object.assign(new Error('invalid_json'), { status: 400 }));
    }
  });
  req.on('error', () => reject(Object.assign(new Error('read_error'), { status: 400 })));
});

/* ── Edge Server Factory ───────────────────────────────────────────────────── */
export function createEdgeServer(opts = {}) {
  const apiKey = typeof opts.apiKey === 'string' ? opts.apiKey : (process.env.GEMINI_API_KEY || '');
  const nowFn = typeof opts.now === 'function' ? opts.now : () => Date.now();
  const startedAtMs = nowFn();
  const trustProxy = opts.trustProxy ?? (process.env.TRUST_PROXY === '1');
  const powBits = Number.isInteger(opts.powBits) ? opts.powBits : Number.parseInt(process.env.POW_BITS ?? '', 10) || DEFAULT_POW_BITS;
  const powTtlMs = opts.powTtlMs ?? 120_000;
  const powRequireIssued = opts.powRequireIssued !== false;
  const defaultCsp = Object.hasOwn(CSP_PROFILES, opts.cspProfile) ? opts.cspProfile
    : Object.hasOwn(CSP_PROFILES, process.env.CSP_PROFILE) ? process.env.CSP_PROFILE : 'edge-proxy';
  const prefix = loadPrefix(opts.systemPrefix);
  const chSecret = crypto.randomBytes(32);
  const usedCh = new Set();
  const bucket = new TokenBucket(opts.globalBurst ?? 60, opts.globalRefillPerSec ?? 5, nowFn);
  const ipLim = new IpWindow(opts.ipLimit ?? 20, opts.ipWindowMs ?? 60_000, nowFn);
  const chLim = new IpWindow((opts.ipLimit ?? 20) * 4, opts.ipWindowMs ?? 60_000, nowFn);
  const cache = new LruCache(opts.cacheMax ?? 256, opts.cacheTtlMs ?? 300_000, nowFn);
  const circuits = new CircuitBreakerMap([...DECIDE_LADDER, ...EMIT_LADDER], opts.circuitCooldownMs ?? DEFAULT_CIRCUIT_COOLDOWN_MS, nowFn, () => apiKey);
  const stats = { decide: 0, emit: 0, count: 0, live: 0, cacheHit: 0, offline: 0, powRejected: 0, rateLimited: 0 };
  const tokenSavings = { totalEmitTokens: 0, totalBaselineTokens: 0, decisionQuestionsEvaluated: 0 };
  let client = opts.aiClient ?? null, clientP = null;
  const hasLive = Boolean(client) || apiKey.length > 0;

  const getClient = async () => {
    if (client) return client;
    if (!apiKey) return null;
    if (!clientP) {
      clientP = import('@google/genai')
        .then((m) => (client = new m.GoogleGenAI({ apiKey, httpOptions: { apiVersion: 'v1beta' } })))
        .catch((e) => { clientP = null; throw e; });
    }
    return clientP;
  };
  const signCh = (ts, rn) => crypto.createHmac('sha256', chSecret).update(`${ts}.${rn}`).digest('hex').slice(0, 24);
  const send = (res, status, data, csp, extra = {}) => {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Security-Policy': CSP_PROFILES[csp],
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
      'Content-Length': Buffer.byteLength(body),
      ...extra,
    });
    res.end(body);
  };
  const sendHtml = (res, htmlBuf, csp) => {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': CSP_PROFILES[csp],
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cache-Control': 'no-store',
      'Content-Length': htmlBuf.length,
    });
    res.end(htmlBuf);
  };
  const checkPow = (req) => {
    const ch = req.headers['x-bootstrap-pow-challenge'], nonce = req.headers['x-bootstrap-pow-nonce'];
    if (typeof ch !== 'string' || typeof nonce !== 'string') return { ok: false, error: 'pow_required' };
    if (powRequireIssued) {
      const p = ch.split('.');
      if (p.length !== 4 || p[0] !== 'v1') return { ok: false, error: 'pow_invalid_challenge' };
      const expMac = Buffer.from(signCh(p[1], p[2])), gotMac = Buffer.from(p[3]);
      if (expMac.length !== gotMac.length || !crypto.timingSafeEqual(expMac, gotMac)) return { ok: false, error: 'pow_invalid_challenge' };
      const expAt = Number.parseInt(p[1], 16);
      if (!Number.isFinite(expAt) || nowFn() > expAt) return { ok: false, error: 'pow_expired' };
      if (usedCh.has(ch)) return { ok: false, error: 'pow_replayed' };
    }
    if (!verifyPow(ch, nonce, powBits)) return { ok: false, error: 'pow_insufficient' };
    if (powRequireIssued) {
      if (usedCh.size >= MAX_USED_CHALLENGES) usedCh.delete(usedCh.values().next().value);
      usedCh.add(ch);
    }
    return { ok: true };
  };
  const clientIp = (req) => (
    trustProxy && typeof req.headers['x-forwarded-for'] === 'string' && req.headers['x-forwarded-for']
      ? req.headers['x-forwarded-for'].split(',')[0].trim().slice(0, 64)
      : req.socket?.remoteAddress || '127.0.0.1'
  );
  const tryLadder = async (ladder, fn) => {
    let err = null;
    let tried = 0;
    for (const model of ladder) {
      if (circuits.isOpen(model)) continue;
      tried++;
      try {
        const value = await fn(model);
        circuits.recordSuccess(model);
        return { model, value };
      } catch (e) {
        circuits.recordFailure(model, e);
        err = e;
      }
    }
    if (tried === 0) throw Object.assign(new Error('all_models_circuit_open'), { status: 503 });
    throw err ?? new Error('ladder_exhausted');
  };
  const recordEmitMetrics = (estTok, baseTok) => {
    tokenSavings.totalEmitTokens += estTok;
    tokenSavings.totalBaselineTokens += baseTok;
  };
  const buildTokenSavingsSnapshot = () => {
    const saved = Math.max(0, tokenSavings.totalBaselineTokens - tokenSavings.totalEmitTokens);
    const avg = tokenSavings.totalEmitTokens > 0
      ? Number((tokenSavings.totalBaselineTokens / tokenSavings.totalEmitTokens).toFixed(2)) : 0;
    return {
      totalEmitTokens: tokenSavings.totalEmitTokens,
      totalBaselineTokens: tokenSavings.totalBaselineTokens,
      tokensSaved: saved,
      avgCompressionRatio: avg,
      decisionQuestionsEvaluated: tokenSavings.decisionQuestionsEvaluated,
      zeroOutputTokens: 0,
    };
  };
  const formatEmitFields = (rawBkir, mode, thinkingLevel, seed, schemaLocked) => {
    const clean = sanitizeBkirOutput(rawBkir, mode);
    const bkir = typeof clean === 'string' ? clean : String(clean?.text ?? clean?.output ?? rawBkir ?? '');
    const tokens = estTokens(bkir);
    const jsonBaselineTokens = Math.max(tokens, estimateJsonBaselineTokens(bkir, mode));
    const compressionRatio = tokens > 0 ? Number((jsonBaselineTokens / tokens).toFixed(2)) : 0;
    return { bkir, estTokens: tokens, jsonBaselineTokens, compressionRatio, thinkingLevel, seed, schemaLocked };
  };

  async function handleOracle(route, req, res, csp) {
    const t0 = process.hrtime.bigint();
    const pow = checkPow(req);
    if (!pow.ok) { stats.powRejected++; return send(res, 403, { ok: false, error: pow.error, powBits }, csp); }
    const ipc = ipLim.allow(clientIp(req), 1);
    if (!ipc.ok) { stats.rateLimited++; return send(res, 429, { ok: false, error: 'ip_rate_limited' }, csp, { 'Retry-After': String(ipc.retry) }); }
    let body;
    try { body = await readJson(req); } catch (e) { return send(res, e.status || 400, { ok: false, error: e.message }, csp); }
    stats[route]++;

    const inputText = buildInput(route, body);
    const mode = normalizeMode(body.mode);
    const explicitSeed = Number.isInteger(body.seed) && body.seed >= 0 ? body.seed & 0x7fffffff : null;
    const seed = deriveSeed(inputText, explicitSeed);
    const thinkingLevel = thinkingLevelForMode(mode);
    const questions = route === 'decide' ? buildQuestions(body) : undefined;
    const cKey = toHex(blake3Hash(stableStr({
      route,
      inputText,
      kind: Number.isInteger(body.kind) ? body.kind : 1,
      mode,
      seed: explicitSeed,
      questions: questions ?? null,
      options: Array.isArray(body.options) ? body.options : null,
      witness: isObj(body.witness) ? body.witness : null,
      prefixVersion: prefix.version,
    })));
    const hit = cache.get(cKey);
    if (hit) {
      stats.cacheHit++;
      return send(res, 200, { ...hit, provenance: 'CACHE_HIT', provenanceCode: PROV_CODE.CACHE_HIT, cached: true }, csp, { 'X-Bootstrap-Provenance': 'CACHE_HIT' });
    }

    let c = null;
    if (hasLive) {
      const bc = bucket.take(1);
      if (!bc.ok) { stats.rateLimited++; return send(res, 429, { ok: false, error: 'global_quota_throttled' }, csp, { 'Retry-After': String(bc.retry) }); }
      try { c = await getClient(); } catch (e) {
        return send(res, 502, { ok: false, error: 'sdk_unavailable', detail: redactSecrets(e?.message, apiKey), provenance: 'OFFLINE_SEED' }, csp, { 'X-Bootstrap-Provenance': 'OFFLINE_SEED' });
      }
    }
    const lat = () => Number((process.hrtime.bigint() - t0) / 1000n);
    if (!c) {
      stats.offline++;
      if (route === 'decide') {
        const dec = offlineDecide(body, questions, inputText);
        tokenSavings.decisionQuestionsEvaluated += dec.questionCount;
        const out = { ok: true, provenance: 'OFFLINE_SEED', provenanceCode: PROV_CODE.OFFLINE_SEED, cached: false, model: 'local-seed', outputTokens: 0, latencyUs: lat(), ...dec };
        return send(res, 200, out, csp, { 'X-Bootstrap-Provenance': 'OFFLINE_SEED' });
      }
      const em = formatEmitFields(offlineEmit(body), mode, thinkingLevel, seed, false);
      recordEmitMetrics(em.estTokens, em.jsonBaselineTokens);
      const out = { ok: true, provenance: 'OFFLINE_SEED', provenanceCode: PROV_CODE.OFFLINE_SEED, cached: false, model: 'local-seed', store: false, mode, ...em, latencyUs: lat() };
      return send(res, 200, out, csp, { 'X-Bootstrap-Provenance': 'OFFLINE_SEED' });
    }
    try {
      let payload;
      if (route === 'decide') {
        const { model, value: up } = await tryLadder(DECIDE_LADDER, (m) => c.decisions.create({ model: m, input: inputText, questions }));
        const dec = normDecision(up, questions);
        const calibration = model.includes('gemini-decision-2') ? 'full_0_1' : 'clamped_01_99';
        tokenSavings.decisionQuestionsEvaluated += dec.questionCount;
        payload = { ok: true, provenance: 'LIVE_GEMINI', provenanceCode: PROV_CODE.LIVE_GEMINI, cached: false, model, calibration, outputTokens: 0, latencyUs: lat(), ...dec };
      } else {
        const maxOut = Number.isInteger(body.maxOutputTokens) ? Math.max(16, Math.min(512, body.maxOutputTokens))
          : (mode === 0 || mode === 1 ? 512 : mode === 4 ? 128 : 96);
        const schema = schemaForMode(mode);
        const { model, value } = await tryLadder(EMIT_LADDER, async (m) => {
          const baseReq = {
            model: m,
            input: inputText,
            system_instruction: prefix.text,
            store: false,
            generation_config: { max_output_tokens: maxOut, seed, thinking_level: thinkingLevel },
          };
          if (!schema) {
            return { res: await c.interactions.create(baseReq), schemaLocked: false };
          }
          try {
            const reqWithSchema = {
              ...baseReq,
              response_format: { type: 'text', mime_type: 'application/json', schema },
            };
            return { res: await c.interactions.create(reqWithSchema), schemaLocked: true };
          } catch (e) {
            if (!isSchemaRejection(e)) throw e;
            return { res: await c.interactions.create(baseReq), schemaLocked: false };
          }
        });
        const em = formatEmitFields(extractText(value.res), mode, thinkingLevel, seed, value.schemaLocked);
        recordEmitMetrics(em.estTokens, em.jsonBaselineTokens);
        payload = { ok: true, provenance: 'LIVE_GEMINI', provenanceCode: PROV_CODE.LIVE_GEMINI, cached: false, model, store: false, mode, ...em, latencyUs: lat() };
      }
      cache.set(cKey, payload);
      stats.live++;
      return send(res, 200, payload, csp, { 'X-Bootstrap-Provenance': 'LIVE_GEMINI' });
    } catch (e) {
      return send(res, 502, { ok: false, error: 'upstream_oracle_unavailable', detail: redactSecrets(e?.message, apiKey), provenance: 'OFFLINE_SEED' }, csp, { 'X-Bootstrap-Provenance': 'OFFLINE_SEED' });
    }
  }

  async function handleCount(req, res, csp) {
    const pow = checkPow(req);
    if (!pow.ok) { stats.powRejected++; return send(res, 403, { ok: false, error: pow.error, powBits }, csp); }
    const ipc = ipLim.allow(clientIp(req), 1);
    if (!ipc.ok) { stats.rateLimited++; return send(res, 429, { ok: false, error: 'ip_rate_limited' }, csp, { 'Retry-After': String(ipc.retry) }); }
    let body;
    try { body = await readJson(req); } catch (e) { return send(res, e.status || 400, { ok: false, error: e.message }, csp); }
    if (typeof body.text !== 'string') return send(res, 400, { ok: false, error: 'text_required' }, csp);
    stats.count++;
    const mode = normalizeMode(body.mode);
    const offlineTokens = estTokens(body.text);
    const jsonBaselineTokens = Math.max(offlineTokens, estimateJsonBaselineTokens(body.text, mode));
    if (hasLive) {
      const bc = bucket.take(1);
      if (!bc.ok) { stats.rateLimited++; return send(res, 429, { ok: false, error: 'global_quota_throttled' }, csp, { 'Retry-After': String(bc.retry) }); }
      try {
        const c = await getClient();
        if (c?.models && typeof c.models.countTokens === 'function') {
          const { model, value } = await tryLadder(EMIT_LADDER, (m) => c.models.countTokens({ model: m, contents: body.text }));
          const liveTok = value?.totalTokens ?? value?.total_tokens;
          if (typeof liveTok === 'number' && Number.isFinite(liveTok)) {
            return send(res, 200, {
              ok: true,
              tokens: liveTok,
              jsonBaselineTokens,
              mode: 'live',
              model,
              provenance: 'LIVE_GEMINI',
            }, csp, { 'X-Bootstrap-Provenance': 'LIVE_GEMINI' });
          }
        }
      } catch { /* fall back honestly to calibrated offline estimator */ }
    }
    return send(res, 200, {
      ok: true,
      tokens: offlineTokens,
      jsonBaselineTokens,
      mode: 'calibrated_offline_estimator',
      model: 'local-estimator',
      provenance: 'OFFLINE_SEED',
    }, csp, { 'X-Bootstrap-Provenance': 'OFFLINE_SEED' });
  }

  const server = http.createServer(async (req, res) => {
    let url;
    try { url = new URL(req.url || '/', 'http://127.0.0.1'); } catch { return send(res, 400, { ok: false, error: 'bad_url' }, defaultCsp); }
    const reqCsp = url.searchParams.get('csp');
    const csp = reqCsp && Object.hasOwn(CSP_PROFILES, reqCsp) ? reqCsp : defaultCsp;
    if (hasBadQueryKey(url.searchParams)) return send(res, 400, { ok: false, error: 'key_in_query_forbidden' }, csp);
    const p = url.pathname;
    if (p === '/' || p === '/index.html') {
      if (req.method !== 'GET') return send(res, 405, { ok: false, error: 'method_not_allowed' }, csp);
      const htmlPath = resolveLiveHtmlPath(opts.liveHtmlPath);
      if (!htmlPath) return send(res, 404, { ok: false, error: 'live_html_not_found' }, csp);
      try {
        return sendHtml(res, fs.readFileSync(htmlPath), csp);
      } catch {
        return send(res, 404, { ok: false, error: 'live_html_not_found' }, csp);
      }
    }
    if (p === '/api/health') {
      if (req.method !== 'GET') return send(res, 405, { ok: false, error: 'method_not_allowed' }, csp);
      return send(res, 200, {
        ok: true,
        service: 'bootstrap-edge-oracle',
        mode: hasLive ? 'live' : 'offline',
        provenanceDefault: hasLive ? 'LIVE_GEMINI' : 'OFFLINE_SEED',
        decideLadder: DECIDE_LADDER,
        emitLadder: EMIT_LADDER,
        powBits,
        storeFalse: true,
        cspProfile: csp,
        prefixId: prefix.id,
        prefixVersion: prefix.version,
        cacheEntries: cache.size,
        stats,
        circuits: circuits.snapshot(),
      }, csp);
    }
    if (p === '/api/metrics') {
      if (req.method !== 'GET') return send(res, 405, { ok: false, error: 'method_not_allowed' }, csp);
      const totalReqs = stats.decide + stats.emit;
      const cacheHitRate = totalReqs > 0 ? Number((stats.cacheHit / totalReqs).toFixed(4)) : 0;
      return send(res, 200, {
        ok: true,
        service: 'bootstrap-edge-oracle',
        uptimeMs: Math.max(0, nowFn() - startedAtMs),
        mode: hasLive ? 'live' : 'offline',
        prefixId: prefix.id,
        prefixVersion: prefix.version,
        powBits,
        cacheEntries: cache.size,
        cacheHitRate,
        stats,
        tokenSavings: buildTokenSavingsSnapshot(),
        circuits: circuits.snapshot(),
      }, csp);
    }
    if (p === '/api/challenge') {
      if (req.method !== 'GET') return send(res, 405, { ok: false, error: 'method_not_allowed' }, csp);
      const ipc = chLim.allow(clientIp(req), 1);
      if (!ipc.ok) { stats.rateLimited++; return send(res, 429, { ok: false, error: 'ip_rate_limited' }, csp, { 'Retry-After': String(ipc.retry) }); }
      const expiresAt = nowFn() + powTtlMs;
      const ts = expiresAt.toString(16);
      const rn = crypto.randomBytes(8).toString('hex');
      return send(res, 200, { ok: true, algorithm: 'blake3-256', challenge: `v1.${ts}.${rn}.${signCh(ts, rn)}`, bits: powBits, expiresAt }, csp);
    }
    if (p === '/api/oracle/decide' || p === '/api/oracle/emit') {
      if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' }, csp);
      return handleOracle(p.endsWith('/decide') ? 'decide' : 'emit', req, res, csp);
    }
    if (p === '/api/oracle/count') {
      if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' }, csp);
      return handleCount(req, res, csp);
    }
    return send(res, 404, { ok: false, error: 'not_found' }, csp);
  });
  server.edgeMeta = {
    stats,
    cache,
    powBits,
    defaultCspName: defaultCsp,
    prefixId: prefix.id,
    prefixVersion: prefix.version,
    mode: hasLive ? 'live' : 'offline',
    circuits,
  };
  return server;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const host = process.env.HOST || '0.0.0.0';
  const port = Number.parseInt(process.env.PORT || '8080', 10);
  const srv = createEdgeServer();
  srv.listen(port, host, () => {
    const addr = srv.address();
    const boundPort = addr && typeof addr === 'object' ? addr.port : port;
    console.log(JSON.stringify({
      event: 'listening',
      host,
      port: boundPort,
      mode: srv.edgeMeta.mode,
      powBits: srv.edgeMeta.powBits,
      storeFalse: true,
      cspProfile: srv.edgeMeta.defaultCspName,
    }));
  });
  const stop = () => srv.close(() => process.exit(0));
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}
