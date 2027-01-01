/*
 * bootstrap v0.1 — Stateless Two-Stroke GeminiOracle Edge Proxy
 * Stroke 1: Decisions API (0 output tokens) · Stroke 2: Interactions API (store: false)
 * 5-layer quota shield: 12-bit BLAKE3 PoW · token bucket · per-IP cap · LRU cache · honest provenance
 * Zero external deps required offline; @google/genai loads dynamically only when live key is active.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const DECIDE_LADDER = Object.freeze(['models/gemini-decision-2', 'models/gemini-decision-1']);
export const EMIT_LADDER = Object.freeze(['gemini-helium', 'gemini-4-hydrogen', 'gemini-3.8-flash', 'gemini-3.5-flash-lite']);
export const CSP_PROFILES = Object.freeze({
  'strict-offline': "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'none'; img-src data: blob:; worker-src blob:;",
  'edge-proxy': "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self'; img-src data: blob:; worker-src blob:;",
  'byok-worker': "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src https://generativelanguage.googleapis.com; img-src data: blob:; worker-src blob:;",
  'dev-local': "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self' http://127.0.0.1:*; img-src data: blob:; worker-src blob:;",
});
export const DEFAULT_POW_BITS = 12;

const MAX_BODY_BYTES = 32768, MAX_CHALLENGE_LEN = 128, MAX_NONCE_LEN = 64;
const MAX_USED_CHALLENGES = 8192, MAX_IP_ENTRIES = 4096;
const DEFAULT_PREFIX = 'bootstrap.prefix.v1: Emit only minimal valid BK-IR or BK-IR/D delta text.\nNever output markdown fences or prose outside BK-IR directives.\nPreserve capability monotonicity, Plan 9 hermeticity, CLU gas bounds, BNC D0=10^9, and CFL stability.';
const PROV_CODE = Object.freeze({ OFFLINE_SEED: 0, CACHE_HIT: 1, LIVE_GEMINI: 2 });
const NEG_KW = ['hostile', 'escape', 'escalate', 'unsafe', 'tamper', 'forbid'];
const POS_KW = ['repair', 'patch', 'fuse', 'a7', 'cfl', 'safe', 'local', 'commit', 'allow', 'proof', 'ok'];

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
  for (let i = 0, o = 0; i < 16; i++, o += 4) m[i] = (blk[o] | (blk[o + 1] << 8) | (blk[o + 2] << 16) | (blk[o + 3] << 24)) >>> 0;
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
  for (let i = 0; i < 8; i++) { const v = w[i]; b[i * 4] = v & 255; b[i * 4 + 1] = (v >>> 8) & 255; b[i * 4 + 2] = (v >>> 16) & 255; b[i * 4 + 3] = (v >>> 24) & 255; }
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
const clamp01 = (v, fb = 0.5) => (Number.isFinite(Number(v)) ? Math.max(0, Math.min(1, Number(v))) : fb);
const hasKw = (s, list) => { const lo = String(s ?? '').toLowerCase(); return list.some((k) => lo.includes(k)); };
const stableStr = (v) => Array.isArray(v)
  ? `[${v.map((x) => (x === undefined ? 'null' : stableStr(x))).join(',')}]`
  : isObj(v) ? `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${stableStr(v[k])}`).join(',')}}` : JSON.stringify(v);

function loadPrefix(override) {
  if (typeof override === 'string' && override.trim()) return { version: 'custom', text: override };
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'prefix_v1.json'), 'utf8'));
    const text = ['systemInstruction', 'system_instruction', 'system', 'prefix', 'text'].map((k) => raw[k]).find((v) => typeof v === 'string' && v) || DEFAULT_PREFIX;
    const version = typeof raw.id === 'string' && raw.id ? raw.id
      : typeof raw.version === 'string' && raw.version ? raw.version
      : Number.isFinite(raw.version) ? `bootstrap.prefix.v${raw.version}` : 'bootstrap.prefix.v1';
    return { version, text };
  } catch { return { version: 'bootstrap.prefix.v1', text: DEFAULT_PREFIX }; }
}

class TokenBucket {
  constructor(cap, rate, nowFn) { this.cap = Math.max(1, cap); this.rate = Math.max(0.01, rate); this.tok = this.cap; this.last = nowFn(); this.now = nowFn; }
  take(cost = 1) {
    const t = this.now();
    this.tok = Math.min(this.cap, this.tok + Math.max(0, (t - this.last) / 1000) * this.rate);
    this.last = t;
    if (this.tok >= cost) { this.tok -= cost; return { ok: true, retry: 0 }; }
    return { ok: false, retry: Math.max(1, Math.ceil((cost - this.tok) / this.rate)) };
  }
}
class IpWindow {
  constructor(lim, winMs, nowFn) { this.lim = Math.max(1, lim); this.winMs = Math.max(1000, winMs); this.now = nowFn; this.m = new Map(); }
  allow(ip, scale = 1) {
    const t = this.now(), cut = t - this.winMs, cap = Math.max(1, Math.floor(this.lim * scale));
    let arr = (this.m.get(ip) || []).filter((x) => x > cut);
    if (!this.m.has(ip) && this.m.size >= MAX_IP_ENTRIES) this.m.delete(this.m.keys().next().value);
    this.m.delete(ip);
    if (arr.length >= cap) { this.m.set(ip, arr); return { ok: false, retry: Math.ceil(Math.max(1000, arr[0] + this.winMs - t) / 1000) }; }
    arr.push(t); this.m.set(ip, arr); return { ok: true, retry: 0 };
  }
}
class LruCache {
  constructor(max, ttlMs, nowFn) { this.max = Math.max(1, max); this.ttl = Math.max(1000, ttlMs); this.now = nowFn; this.m = new Map(); }
  get(k) { const e = this.m.get(k); if (!e) return null; if (this.now() >= e.exp) { this.m.delete(k); return null; } this.m.delete(k); this.m.set(k, e); return e.v; }
  set(k, v) { this.m.delete(k); if (this.m.size >= this.max) this.m.delete(this.m.keys().next().value); this.m.set(k, { v, exp: this.now() + this.ttl }); }
  get size() { return this.m.size; }
}

/* ── Deterministic Offline Fallback & Request/Response Shaping ─────────────── */
function estTokens(s) {
  let toks = 0, run = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95) run++;
    else { toks += (run + 3) >> 2; run = 0; if (c !== 32 && c !== 10 && c !== 13 && c !== 9) toks++; }
  }
  return toks + ((run + 3) >> 2);
}
function offlineDelta(code) {
  const c = Number(code) >>> 0;
  if (c === 0x20) return '^ k.w0 -declassify\n';
  if (c === 0x23) return '~ k.w0 wide=1\n';
  if (c >= 0x30 && c <= 0x32) return '> /clu/p -> /clu/u0\n';
  if (c >= 0x40 && c <= 0x45) return '~ c.u0 g=64 m=256\n';
  if (c >= 0x50 && c <= 0x55) return '~ n.e0 R=200K B=4K shape=1\n';
  if (c >= 0x60 && c <= 0x63) return ': u0 -> u1 drain g+1\n';
  return c === 0x80 ? '~ p.cfl dt=1000ms\n' : '= p.safe 1\n';
}
function offlineDecide(body) {
  const kind = Number.isInteger(body.kind) ? body.kind : 1;
  const opts = Array.isArray(body.options) ? body.options.map(String) : [];
  const raw = typeof body.input === 'string' ? body.input : JSON.stringify(body.questions ?? {});
  const neg = hasKw(raw, NEG_KW), pos = hasKw(raw, POS_KW);
  if (kind === 0) return { choiceIdx: neg ? 0 : 1, probPpm: neg ? 980_000 : 920_000, scoreMilli: neg ? -900 : 850, answers: { gate: { type: 'noul', noul: neg ? 0.02 : 0.92, confidence: neg ? 0.98 : 0.92 } } };
  if (kind === 2) {
    const sc = 750 + (pos ? 120 : 0) - (neg ? 620 : 0), pp = Math.max(100_000, Math.min(980_000, 500_000 + sc * (sc >= 0 ? 480 : 400)));
    return { choiceIdx: sc >= 500 ? 1 : 0, probPpm: pp, scoreMilli: sc, answers: { score: { type: 'noul', noul: clamp01(sc / 1000), confidence: pp / 1_000_000 } } };
  }
  const idx = opts.findIndex((o) => !hasKw(o, NEG_KW) && hasKw(o, POS_KW));
  const best = idx >= 0 ? idx : 0, conf = idx >= 0 ? 0.91 : 0.65;
  return { choiceIdx: best, probPpm: idx >= 0 ? 910_000 : 650_000, scoreMilli: idx >= 0 ? 820 : 500, answers: { route: { type: 'choice', choice: `opt${best}`, confidence: conf } } };
}
function offlineEmit(body) {
  const mode = Number.isInteger(body.mode) ? body.mode : 2;
  if (mode === 0) return '{"v":1,"d":"d1l","c":["u0=A1 g64 m4096"],"n":"ring(3,10000B,1024B->50000B@1000us)","k":["w0=^net:tx+rx,^clu:u0"],"s":["/clu/p<+u0"],"p":["D<=200ms","B<=16KB"],"w":"boot"}\n';
  if (mode === 1) return '@1 d1l\nC u0 A1 g64 m4096\nN ring(3,10000B,1024B->50000B@1000us)\nK w0 ^net:tx+rx,^clu:u0\nP D<=200ms B<=16KB\n';
  const wit = isObj(body.witness) ? body.witness : null;
  const tag = wit?.digestLo !== undefined ? (Number(wit.digestLo) >>> 0).toString(16).padStart(8, '0')
    : String(body.ctx?.ctxHash ?? '').replace(/[^0-9a-f]/gi, '').slice(0, 8).padStart(8, '0');
  return mode === 3 ? `@D1 ${tag}\n+ c.e0 fuse(a0,a0,a0,a0) E0 g18\n` : `@D1 ${tag}\n${offlineDelta(wit?.code ?? 0)}`;
}
function buildQuestions(body) {
  if (isObj(body.questions) && Object.keys(body.questions).length > 0) {
    return Object.fromEntries(Object.keys(body.questions).slice(0, 8).map((k) => [k, body.questions[k]]));
  }
  if (body.kind === 0) return { gate: { type: 'noul', instructions: 'Evaluate whether this proof-carrying transition is safe and invariant-preserving.' } };
  const opts = Array.isArray(body.options) ? body.options.slice(0, 12) : ['repair', 'abort'];
  return { route: { type: 'choice', instructions: 'Select the minimal proof-repair or emergence action.', criteria: Object.fromEntries(opts.map((o, i) => [`opt${i}`, String(o).slice(0, 240)])) } };
}
function normDecision(res) {
  const answers = isObj(res?.answers) ? res.answers : {};
  const ans = answers[Object.keys(answers)[0]] ?? null;
  if (ans?.type === 'choice') {
    const m = /^opt(\d+)$/.exec(String(ans.choice ?? '')), c = clamp01(ans.confidence);
    return { choiceIdx: m ? Number(m[1]) : 0, probPpm: Math.round(c * 1_000_000), scoreMilli: Math.round((c * 2 - 1) * 1000), answers };
  }
  if (ans?.type === 'noul') {
    const n = clamp01(ans.noul), c = clamp01(ans.confidence ?? n, n);
    return { choiceIdx: n >= 0.5 ? 1 : 0, probPpm: Math.round(c * 1_000_000), scoreMilli: Math.round((n * 2 - 1) * 1000), answers };
  }
  return { choiceIdx: 0, probPpm: 500_000, scoreMilli: 0, answers };
}
const extractText = (r) => typeof r?.output_text === 'string' ? r.output_text
  : Array.isArray(r?.outputs) ? r.outputs.map((x) => (typeof x === 'string' ? x : x?.text || '')).filter(Boolean).join('\n')
  : typeof r?.text === 'string' ? r.text : '';
const buildInput = (route, b) => {
  if (typeof b.input === 'string' && b.input.trim()) return b.input.slice(0, 8192);
  if (route === 'emit' && isObj(b.witness)) {
    const w = b.witness;
    return `!V:0x${(Number(w.code ?? 0) >>> 0).toString(16).toUpperCase()} dom=${w.domain ?? 0} obj=${w.objId ?? 0} act=${w.actual ?? 0} lim=${w.limit ?? 0} need=${w.need ?? 0} mode=${Number.isInteger(b.mode) ? b.mode : 2}`;
  }
  return stableStr({ ctx: isObj(b.ctx) ? b.ctx : {}, witness: isObj(b.witness) ? b.witness : undefined, kind: b.kind, mode: b.mode }).slice(0, 8192);
};
const hasBadQueryKey = (sp) => [...sp.keys()].some((k) => ['key', 'api_key', 'apikey', 'token', 'secret'].includes(k.toLowerCase()));
const readJson = (req) => new Promise((resolve, reject) => {
  let size = 0; const chunks = [];
  req.on('data', (c) => { size += c.length; if (size > MAX_BODY_BYTES) { reject(Object.assign(new Error('body_too_large'), { status: 413 })); req.destroy(); } else chunks.push(c); });
  req.on('end', () => {
    const raw = Buffer.concat(chunks).toString('utf8');
    if (!raw) return resolve({});
    try { const p = JSON.parse(raw); return isObj(p) ? resolve(p) : reject(Object.assign(new Error('json_object_required'), { status: 400 })); }
    catch { return reject(Object.assign(new Error('invalid_json'), { status: 400 })); }
  });
  req.on('error', () => reject(Object.assign(new Error('read_error'), { status: 400 })));
});

/* ── Edge Server Factory ───────────────────────────────────────────────────── */
export function createEdgeServer(opts = {}) {
  const apiKey = typeof opts.apiKey === 'string' ? opts.apiKey : (process.env.GEMINI_API_KEY || '');
  const nowFn = typeof opts.now === 'function' ? opts.now : () => Date.now();
  const trustProxy = opts.trustProxy ?? (process.env.TRUST_PROXY === '1');
  const powBits = Number.isInteger(opts.powBits) ? opts.powBits : Number.parseInt(process.env.POW_BITS ?? '', 10) || DEFAULT_POW_BITS;
  const powTtlMs = opts.powTtlMs ?? 120_000, powRequireIssued = opts.powRequireIssued !== false;
  const defaultCsp = Object.hasOwn(CSP_PROFILES, opts.cspProfile) ? opts.cspProfile : Object.hasOwn(CSP_PROFILES, process.env.CSP_PROFILE) ? process.env.CSP_PROFILE : 'edge-proxy';
  const prefix = loadPrefix(opts.systemPrefix);
  const chSecret = crypto.randomBytes(32), usedCh = new Set();
  const bucket = new TokenBucket(opts.globalBurst ?? 60, opts.globalRefillPerSec ?? 5, nowFn);
  const ipLim = new IpWindow(opts.ipLimit ?? 20, opts.ipWindowMs ?? 60_000, nowFn);
  const chLim = new IpWindow((opts.ipLimit ?? 20) * 4, opts.ipWindowMs ?? 60_000, nowFn);
  const cache = new LruCache(opts.cacheMax ?? 256, opts.cacheTtlMs ?? 300_000, nowFn);
  const stats = { decide: 0, emit: 0, live: 0, cacheHit: 0, offline: 0, powRejected: 0, rateLimited: 0 };
  let client = opts.aiClient ?? null, clientP = null;
  const hasLive = Boolean(client) || apiKey.length > 0;

  const getClient = async () => {
    if (client) return client;
    if (!apiKey) return null;
    if (!clientP) clientP = import('@google/genai').then((m) => (client = new m.GoogleGenAI({ apiKey }))).catch((e) => { clientP = null; throw e; });
    return clientP;
  };
  const signCh = (ts, rn) => crypto.createHmac('sha256', chSecret).update(`${ts}.${rn}`).digest('hex').slice(0, 24);
  const send = (res, status, data, csp, extra = {}) => {
    const body = JSON.stringify(data);
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Security-Policy': CSP_PROFILES[csp], 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(body), ...extra });
    res.end(body);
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
    if (powRequireIssued) { if (usedCh.size >= MAX_USED_CHALLENGES) usedCh.delete(usedCh.values().next().value); usedCh.add(ch); }
    return { ok: true };
  };
  const clientIp = (req) => (trustProxy && typeof req.headers['x-forwarded-for'] === 'string' && req.headers['x-forwarded-for'] ? req.headers['x-forwarded-for'].split(',')[0].trim().slice(0, 64) : req.socket?.remoteAddress || '127.0.0.1');
  const tryLadder = async (ladder, fn) => {
    let err;
    for (const model of ladder) { try { return { model, res: await fn(model) }; } catch (e) { err = e; } }
    throw err ?? new Error('ladder_exhausted');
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

    const inputText = buildInput(route, body), mode = Number.isInteger(body.mode) ? body.mode : 2;
    const questions = route === 'decide' ? buildQuestions(body) : undefined;
    const cKey = toHex(blake3Hash(stableStr({ route, inputText, kind: Number.isInteger(body.kind) ? body.kind : 1, mode, questions: questions ?? null, options: Array.isArray(body.options) ? body.options : null, witness: isObj(body.witness) ? body.witness : null, prefixVersion: prefix.version })));
    const hit = cache.get(cKey);
    if (hit) { stats.cacheHit++; return send(res, 200, { ...hit, provenance: 'CACHE_HIT', provenanceCode: PROV_CODE.CACHE_HIT, cached: true }, csp, { 'X-Bootstrap-Provenance': 'CACHE_HIT' }); }

    let c = null;
    if (hasLive) {
      const bc = bucket.take(1);
      if (!bc.ok) { stats.rateLimited++; return send(res, 429, { ok: false, error: 'global_quota_throttled' }, csp, { 'Retry-After': String(bc.retry) }); }
      try { c = await getClient(); } catch (e) { return send(res, 502, { ok: false, error: 'sdk_unavailable', detail: redactSecrets(e?.message, apiKey), provenance: 'OFFLINE_SEED' }, csp, { 'X-Bootstrap-Provenance': 'OFFLINE_SEED' }); }
    }
    const lat = () => Number((process.hrtime.bigint() - t0) / 1000n);
    if (!c) {
      stats.offline++;
      const out = route === 'decide'
        ? { ok: true, provenance: 'OFFLINE_SEED', provenanceCode: PROV_CODE.OFFLINE_SEED, cached: false, model: 'local-seed', outputTokens: 0, latencyUs: lat(), ...offlineDecide(body) }
        : (() => { const bkir = offlineEmit(body); return { ok: true, provenance: 'OFFLINE_SEED', provenanceCode: PROV_CODE.OFFLINE_SEED, cached: false, model: 'local-seed', store: false, mode, bkir, estTokens: estTokens(bkir), latencyUs: lat() }; })();
      return send(res, 200, out, csp, { 'X-Bootstrap-Provenance': 'OFFLINE_SEED' });
    }
    try {
      let payload;
      if (route === 'decide') {
        const { model, res: up } = await tryLadder(DECIDE_LADDER, (m) => c.decisions.create({ model: m, input: inputText, questions }));
        payload = { ok: true, provenance: 'LIVE_GEMINI', provenanceCode: PROV_CODE.LIVE_GEMINI, cached: false, model, outputTokens: 0, latencyUs: lat(), ...normDecision(up) };
      } else {
        const maxOut = Number.isInteger(body.maxOutputTokens) ? Math.max(16, Math.min(512, body.maxOutputTokens)) : (mode === 0 || mode === 1 ? 512 : 96);
        const temp = Number.isFinite(body.temperature) ? clamp01(body.temperature, 0.1) : 0.1;
        const { model, res: up } = await tryLadder(EMIT_LADDER, (m) => c.interactions.create({ model: m, input: inputText, system_instruction: prefix.text, store: false, generation_config: { temperature: temp, max_output_tokens: maxOut } }));
        const bkir = extractText(up);
        payload = { ok: true, provenance: 'LIVE_GEMINI', provenanceCode: PROV_CODE.LIVE_GEMINI, cached: false, model, store: false, mode, bkir, estTokens: estTokens(bkir), latencyUs: lat() };
      }
      cache.set(cKey, payload); stats.live++;
      return send(res, 200, payload, csp, { 'X-Bootstrap-Provenance': 'LIVE_GEMINI' });
    } catch (e) {
      return send(res, 502, { ok: false, error: 'upstream_oracle_unavailable', detail: redactSecrets(e?.message, apiKey), provenance: 'OFFLINE_SEED' }, csp, { 'X-Bootstrap-Provenance': 'OFFLINE_SEED' });
    }
  }

  const server = http.createServer(async (req, res) => {
    let url;
    try { url = new URL(req.url || '/', 'http://127.0.0.1'); } catch { return send(res, 400, { ok: false, error: 'bad_url' }, defaultCsp); }
    const reqCsp = url.searchParams.get('csp');
    const csp = reqCsp && Object.hasOwn(CSP_PROFILES, reqCsp) ? reqCsp : defaultCsp;
    if (hasBadQueryKey(url.searchParams)) return send(res, 400, { ok: false, error: 'key_in_query_forbidden' }, csp);
    const p = url.pathname;
    if (p === '/api/health') {
      if (req.method !== 'GET') return send(res, 405, { ok: false, error: 'method_not_allowed' }, csp);
      return send(res, 200, { ok: true, service: 'bootstrap-edge-oracle', mode: hasLive ? 'live' : 'offline', provenanceDefault: hasLive ? 'LIVE_GEMINI' : 'OFFLINE_SEED', decideLadder: DECIDE_LADDER, emitLadder: EMIT_LADDER, powBits, storeFalse: true, cspProfile: csp, prefixVersion: prefix.version, cacheEntries: cache.size, stats }, csp);
    }
    if (p === '/api/challenge') {
      if (req.method !== 'GET') return send(res, 405, { ok: false, error: 'method_not_allowed' }, csp);
      const ipc = chLim.allow(clientIp(req), 1);
      if (!ipc.ok) { stats.rateLimited++; return send(res, 429, { ok: false, error: 'ip_rate_limited' }, csp, { 'Retry-After': String(ipc.retry) }); }
      const expiresAt = nowFn() + powTtlMs, ts = expiresAt.toString(16), rn = crypto.randomBytes(8).toString('hex');
      return send(res, 200, { ok: true, algorithm: 'blake3-256', challenge: `v1.${ts}.${rn}.${signCh(ts, rn)}`, bits: powBits, expiresAt }, csp);
    }
    if (p === '/api/oracle/decide' || p === '/api/oracle/emit') {
      if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'method_not_allowed' }, csp);
      return handleOracle(p.endsWith('/decide') ? 'decide' : 'emit', req, res, csp);
    }
    return send(res, 404, { ok: false, error: 'not_found' }, csp);
  });
  server.edgeMeta = { stats, cache, powBits, defaultCspName: defaultCsp, prefixVersion: prefix.version, mode: hasLive ? 'live' : 'offline' };
  return server;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const host = process.env.HOST || '0.0.0.0', port = Number.parseInt(process.env.PORT || '8080', 10);
  const srv = createEdgeServer();
  srv.listen(port, host, () => console.log(JSON.stringify({ event: 'listening', host, port, mode: srv.edgeMeta.mode, powBits: srv.edgeMeta.powBits, storeFalse: true, cspProfile: srv.edgeMeta.defaultCspName })));
  const stop = () => srv.close(() => process.exit(0));
  process.on('SIGINT', stop); process.on('SIGTERM', stop);
}
