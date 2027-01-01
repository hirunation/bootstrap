/* bootstrap v0.2 - Pure ESM Oracle Client, B-ABI synthRpc & OEHAL Co-Design Orchestrators */
import {
  BKIR_DJ_SCHEMA,
  BKIR_JM_SCHEMA,
  buildAdversarialProbeBkir,
  buildCegarRepairPrompt,
  buildGenesisDecisionBatch,
  buildMorphCandidates,
  buildMorphDecisionBatch,
  buildTournamentCandidates,
  buildTournamentDecisionBatch,
  estimateJsonBaselineTokens,
  explainBswWitness,
  projectZeroTokenBkir,
  sanitizeBkirOutput,
  summarizeKernelSpec,
} from "./codesign.mjs";

const B3_CHUNK_START = 1;
const B3_CHUNK_END = 2;
const B3_PARENT = 4;
const B3_ROOT = 8;
const B3_BLOCK_LEN = 64;
const B3_CHUNK_LEN = 1024;

const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const B3_MSG_PERM = new Uint8Array([
  2, 6, 3, 10, 7, 0, 4, 13,
  1, 11, 12, 5, 9, 14, 15, 8,
]);

const B_SYN_SUBMIT = 1;
const B_SYN_POLL = 2;
const B_SYN_CANCEL = 3;
const B_SYN_KEY_STATUS = 4;
const B_SYN_DECIDE = 5;

const B_OK = 0;
const B_EAGAIN = -11;
const B_EFAULT = -14;
const B_EINVAL = -22;
const B_ENOSYS = -38;
const B_EMSGSIZE = -90;
const B_EREPLAY = -204;

const DEFAULT_DECIDE_LADDER = ["gemini-decision-1", "gemini-decision-2"];
const DEFAULT_EMIT_LADDER = [
  "gemini-4-hydrogen",
  "gemini-3.8-flash",
  "gemini-3.5-flash-lite",
  "gemini-helium",
];
const VALID_MODES = new Set(["offline", "edge", "byok"]);
const VALID_THINKING = new Set(["minimal", "low", "medium", "high"]);
const SP_BIGRAMS = new Set([
  '":', '",', '},', '],', '->', '<=', '>=', '|=', '==', '!=',
  '::', ')+', ')|', '["', '"]', '{"', '"}', ',"', ' [', ' {', ' "',
  '|-', '+>', '<+', ':-', '))', '}}',
]);

const enc = new TextEncoder();
const dec = new TextDecoder();

function isObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === "string") return enc.encode(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  return new Uint8Array(0);
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] | 256).toString(16).slice(1);
  }
  return out;
}

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function store32LE(buf, off, v) {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
  buf[off + 2] = (v >>> 16) & 0xff;
  buf[off + 3] = (v >>> 24) & 0xff;
}

function b3G(s, a, b, c, d, mx, my) {
  s[a] = (s[a] + s[b] + mx) >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 7);
}

function b3Compress(cv, block, blockOff, blockLen, counterLo, counterHi, flags, outWords) {
  const m = new Uint32Array(16);
  const perm = new Uint32Array(16);
  const s = new Uint32Array(16);

  for (let i = 0; i < 16; i++) {
    const o = i * 4;
    const b0 = o < blockLen ? block[blockOff + o] : 0;
    const b1 = o + 1 < blockLen ? block[blockOff + o + 1] : 0;
    const b2 = o + 2 < blockLen ? block[blockOff + o + 2] : 0;
    const b3 = o + 3 < blockLen ? block[blockOff + o + 3] : 0;
    m[i] = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
  }

  for (let i = 0; i < 8; i++) s[i] = cv[i];
  s[8] = B3_IV[0];
  s[9] = B3_IV[1];
  s[10] = B3_IV[2];
  s[11] = B3_IV[3];
  s[12] = counterLo >>> 0;
  s[13] = counterHi >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;

  for (let r = 0; r < 7; r++) {
    b3G(s, 0, 4, 8, 12, m[0], m[1]);
    b3G(s, 1, 5, 9, 13, m[2], m[3]);
    b3G(s, 2, 6, 10, 14, m[4], m[5]);
    b3G(s, 3, 7, 11, 15, m[6], m[7]);
    b3G(s, 0, 5, 10, 15, m[8], m[9]);
    b3G(s, 1, 6, 11, 12, m[10], m[11]);
    b3G(s, 2, 7, 8, 13, m[12], m[13]);
    b3G(s, 3, 4, 9, 14, m[14], m[15]);
    if (r < 6) {
      for (let i = 0; i < 16; i++) perm[i] = m[B3_MSG_PERM[i]];
      m.set(perm);
    }
  }

  for (let i = 0; i < 8; i++) {
    outWords[i] = (s[i] ^ s[i + 8]) >>> 0;
  }
}

function b3ParentBlock(leftWords, rightWords) {
  const blk = new Uint8Array(B3_BLOCK_LEN);
  for (let i = 0; i < 8; i++) {
    store32LE(blk, i * 4, leftWords[i]);
    store32LE(blk, 32 + i * 4, rightWords[i]);
  }
  return blk;
}

export function blake3_256(input) {
  const data = toBytes(input);
  const stack = [];
  const blockBuf = new Uint8Array(B3_BLOCK_LEN);
  const cv = new Uint32Array(B3_IV);
  const outWords = new Uint32Array(8);
  let pos = 0;
  let chunkCounter = 0;
  let bufLen = 0;
  let blocksCompressed = 0;

  while (pos < data.length) {
    if (bufLen === B3_BLOCK_LEN) {
      if (blocksCompressed * B3_BLOCK_LEN + bufLen === B3_CHUNK_LEN) {
        const endCv = new Uint32Array(8);
        b3Compress(cv, blockBuf, 0, B3_BLOCK_LEN, chunkCounter, 0, B3_CHUNK_END, endCv);
        let cur = endCv;
        let totalChunks = chunkCounter + 1;
        while ((totalChunks & 1) === 0 && stack.length > 0) {
          const left = stack.pop();
          const pBlk = b3ParentBlock(left, cur);
          const next = new Uint32Array(8);
          b3Compress(B3_IV, pBlk, 0, B3_BLOCK_LEN, 0, 0, B3_PARENT, next);
          cur = next;
          totalChunks = Math.floor(totalChunks / 2);
        }
        stack.push(cur);
        chunkCounter += 1;
        cv.set(B3_IV);
        bufLen = 0;
        blocksCompressed = 0;
      } else {
        const f = blocksCompressed === 0 ? B3_CHUNK_START : 0;
        b3Compress(cv, blockBuf, 0, B3_BLOCK_LEN, chunkCounter, 0, f, outWords);
        cv.set(outWords);
        blocksCompressed += 1;
        bufLen = 0;
      }
    }
    const take = Math.min(B3_BLOCK_LEN - bufLen, data.length - pos);
    blockBuf.set(data.subarray(pos, pos + take), bufLen);
    bufLen += take;
    pos += take;
  }

  const chunkFlags = B3_CHUNK_END | (blocksCompressed === 0 ? B3_CHUNK_START : 0);
  const digest = new Uint8Array(32);

  if (stack.length === 0) {
    b3Compress(cv, blockBuf, 0, bufLen, chunkCounter, 0, chunkFlags | B3_ROOT, outWords);
    for (let i = 0; i < 8; i++) store32LE(digest, i * 4, outWords[i]);
    return digest;
  }

  let cur = new Uint32Array(8);
  b3Compress(cv, blockBuf, 0, bufLen, chunkCounter, 0, chunkFlags, cur);
  while (stack.length > 1) {
    const left = stack.pop();
    const pBlk = b3ParentBlock(left, cur);
    const next = new Uint32Array(8);
    b3Compress(B3_IV, pBlk, 0, B3_BLOCK_LEN, 0, 0, B3_PARENT, next);
    cur = next;
  }
  const rootBlk = b3ParentBlock(stack[0], cur);
  b3Compress(B3_IV, rootBlk, 0, B3_BLOCK_LEN, 0, 0, B3_PARENT | B3_ROOT, outWords);
  for (let i = 0; i < 8; i++) store32LE(digest, i * 4, outWords[i]);
  return digest;
}

function leadingZeroBits(bytes) {
  let total = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0) {
      total += 8;
      continue;
    }
    return total + Math.clz32(b) - 24;
  }
  return total;
}

export function solveBlake3Pow(challenge, difficultyBits = 12, maxItersOrOpts = 1 << 22) {
  if (typeof challenge !== "string" || challenge.length === 0) {
    throw new TypeError("challenge must be a non-empty string");
  }
  const bits = Number.isInteger(difficultyBits) ? difficultyBits : 12;
  if (bits < 1 || bits > 32) {
    throw new RangeError("difficultyBits must be in [1, 32]");
  }
  const opts =
    maxItersOrOpts && typeof maxItersOrOpts === "object"
      ? maxItersOrOpts
      : { maxIters: maxItersOrOpts };
  const sep = typeof opts.sep === "string" ? opts.sep : ":";
  const prefix = `${challenge}${sep}`;
  const maxIters = Number.isInteger(opts.maxIters) && opts.maxIters > 0 ? opts.maxIters : 1 << 22;

  for (let i = 0; i < maxIters; i++) {
    const nonce = String(i);
    const preimage = prefix + nonce;
    const digest = blake3_256(preimage);
    const lz = leadingZeroBits(digest);
    if (lz >= bits) {
      return {
        challenge,
        nonce,
        preimage,
        hashHex: bytesToHex(digest),
        bits,
        leadingZeroBits: lz,
        iterations: i + 1,
      };
    }
  }
  throw new Error(`BLAKE3 PoW exceeded maxIters=${maxIters}`);
}

function estimateLocalTokens(text) {
  const s = String(text ?? "");
  let toks = 0;
  let i = 0;
  const n = s.length;
  while (i < n) {
    const ch = s[i];
    const code = s.charCodeAt(i);
    if (ch === "\n" || ch === "\r" || ch === "\t") {
      toks += 1;
      i += 1;
      continue;
    }
    if (ch === " ") {
      let j = i;
      while (j < n && s[j] === " ") j += 1;
      const spaces = j - i;
      if (spaces >= 2) {
        toks += Math.ceil(spaces / 8);
        i = j;
        continue;
      }
      if (j < n) {
        const next = s[j];
        if (next === '"' || next === "[" || next === "{") {
          toks += 1;
          i = j + 1;
          continue;
        }
        const nc = s.charCodeAt(j);
        if ((nc >= 65 && nc <= 90) || (nc >= 97 && nc <= 122)) {
          i = j;
          continue;
        }
      }
      toks += 1;
      i = j;
      continue;
    }
    if (code >= 48 && code <= 57) {
      toks += 1;
      i += 1;
      continue;
    }
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) {
      let j = i;
      while (j < n) {
        const c = s.charCodeAt(j);
        if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) j += 1;
        else break;
      }
      const word = s.slice(i, j);
      const allUpper = word === word.toUpperCase() && word.length > 1;
      toks += allUpper
        ? (word.length <= 4 ? 1 : Math.ceil(word.length / 3))
        : (word.length <= 10 ? 1 : Math.ceil(word.length / 8));
      i = j;
      continue;
    }
    if (i + 3 <= n && s.slice(i, i + 3) === ")->") {
      toks += 1;
      i += 3;
      continue;
    }
    if (i + 2 <= n && SP_BIGRAMS.has(s.slice(i, i + 2))) {
      toks += 1;
      i += 2;
      continue;
    }
    toks += 1;
    i += 1;
  }
  return toks;
}

function normalizeProvenance(raw) {
  if (raw === "LIVE_GEMINI" || raw === "CACHE_HIT" || raw === "OFFLINE_SEED") return raw;
  if (raw === "OFFLINE_PRESET") return "OFFLINE_SEED";
  return "OFFLINE_SEED";
}

function sanitizeEdgeUrl(url) {
  if (typeof url !== "string" || url.length === 0) return "";
  return url.replace(/\/+$/, "");
}

function normalizeEmitMode(raw) {
  if (Number.isInteger(raw) && raw >= 0 && raw <= 4) return raw;
  return 0;
}

function wrapResponseFormat(rf) {
  if (!isObj(rf)) return undefined;
  if (isObj(rf.schema) || typeof rf.type === "string" && rf.type !== "object") {
    return rf;
  }
  return { type: "text", mime_type: "application/json", schema: rf };
}

function countAnswerKeys(answers) {
  return isObj(answers) ? Object.keys(answers).length : 0;
}

function offlineDecideResult(req, reason) {
  return {
    ok: true,
    provenance: "OFFLINE_SEED",
    mode: "offline",
    model: null,
    outputTokens: 0,
    questionCount: 0,
    answers: null,
    cached: false,
    choiceIdx: 0,
    probPpm: 500000,
    scoreMilli: 0,
    reason,
    inputBytes: toBytes(typeof req.input === "string" ? req.input : "").length,
  };
}

function offlineEmitResult(reason, emitMode = 0) {
  return {
    ok: true,
    provenance: "OFFLINE_SEED",
    mode: "offline",
    emitMode,
    model: null,
    store: false,
    cached: false,
    text: "",
    bkir: "",
    reason,
  };
}

function nowMs() {
  return typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

function roundMs(ms) {
  return Math.round(Math.max(0, ms) * 100) / 100;
}

function makeTimings(apiMs, wasmProofMs, bootMs) {
  const a = roundMs(apiMs);
  const w = roundMs(wasmProofMs);
  const b = roundMs(bootMs);
  return { apiMs: a, wasmProofMs: w, bootMs: b, totalMs: roundMs(a + w + b) };
}

function recordLedgerWorldBoot(ledger) {
  if (ledger && typeof ledger.recordWorldBoot === "function") ledger.recordWorldBoot();
}

function recordLedgerTiming(ledger, timings) {
  if (ledger && typeof ledger.recordTiming === "function" && timings) {
    ledger.recordTiming(timings);
  }
}

function recordLedgerDecision(ledger, questionCount, inputText, cached) {
  if (!ledger) return;
  if (cached && typeof ledger.recordCacheHit === "function") ledger.recordCacheHit();
  if (typeof ledger.recordDecision === "function") {
    ledger.recordDecision(questionCount, estimateLocalTokens(inputText));
  }
}

function recordLedgerEmit(ledger, inputText, bkir, emitMode, cached) {
  if (!ledger) return;
  if (cached && typeof ledger.recordCacheHit === "function") ledger.recordCacheHit();
  if (typeof ledger.recordEmit === "function") {
    const inTok = estimateLocalTokens(inputText);
    const outTok = estimateLocalTokens(bkir);
    const baseTok = estimateJsonBaselineTokens(bkir, emitMode);
    ledger.recordEmit(inTok, outTok, baseTok);
  }
}

function defaultEmitThinking(emitMode) {
  return emitMode === 2 || emitMode === 3 || emitMode === 4 ? "minimal" : "low";
}

function clampBaseHex(raw) {
  const clean = String(raw ?? "").replace(/^0x/i, "").replace(/[^0-9a-f]/gi, "").toLowerCase();
  if (clean.length >= 4 && clean.length <= 16) return clean;
  if (clean.length > 16) return clean.slice(0, 16);
  return clean.padStart(8, "0");
}

function extractDigestHex(res, bkir) {
  if (isObj(res)) {
    const cand = res.baseHex ?? res.base ?? res.digestHex ?? res.h ?? res.digest_lo ?? res.digestLo;
    if (typeof cand === "string" && cand.trim()) return clampBaseHex(cand);
    if (typeof cand === "number" && Number.isFinite(cand)) {
      return (cand >>> 0).toString(16).padStart(8, "0");
    }
    if (typeof res.dsl === "string") {
      const m = /\bh=([0-9a-fA-F]{4,16})\b/.exec(res.dsl);
      if (m) return clampBaseHex(m[1]);
    }
  }
  return bytesToHex(blake3_256(String(bkir ?? ""))).slice(0, 8);
}

function extractWitnessFromResult(res, bkir) {
  const digestHex = extractDigestHex(res, bkir);
  const digestLo = Number.parseInt(digestHex.slice(0, 8), 16) >>> 0;
  const src = isObj(res) ? res : {};
  return {
    code: Number(src.bsv ?? src.code ?? 0) >>> 0,
    dom: Number(src.dom ?? src.domain ?? 0) >>> 0,
    obj: Number(src.obj ?? src.objId ?? 0) >>> 0,
    act: src.act ?? src.actual ?? 0,
    lim: src.lim ?? src.limit ?? 0,
    need: src.need ?? 0,
    digestLo,
    h: typeof src.h === "string" && src.h ? src.h : digestHex,
    dsl: typeof src.dsl === "string" ? src.dsl : "",
  };
}

function readLineageCount(oe) {
  if (!oe || typeof oe.readLineage !== "function") return null;
  try {
    const buf = oe.readLineage();
    if (!(buf instanceof Uint8Array) || buf.byteLength < 12) return null;
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    // oe_bln1_log_t: [0..3] magic ("BLN1"=0x314e4c42 LE), [4..5] version, [6..7] count, [16..23] head_seq
    const magic = dv.getUint32(0, true);
    if (magic === 0x314e4c42 || magic === 0x424c4e31) {
      return dv.getUint16(6, true);
    }
    const text = dec.decode(buf).replace(/\0+$/, "");
    if (text.trim().startsWith("{")) {
      const parsed = JSON.parse(text);
      if (Number.isInteger(parsed.count)) return parsed.count;
      if (Array.isArray(parsed.entries)) return parsed.entries.length;
    }
    return null;
  } catch {
    return null;
  }
}

function readBootCount(oe) {
  try {
    if (oe && oe.exports && typeof oe.exports.oe_arena_ctl === "function" && oe.memory) {
      const repOff = oe.exports.oe_arena_ctl(5, 0, 0);
      const u8 = new Uint8Array(oe.memory.buffer);
      if (repOff >= 0 && repOff + 16 <= u8.length) {
        return new DataView(oe.memory.buffer).getUint32(repOff + 12, true);
      }
    }
  } catch {
    /* ignore */
  }
  return null;
}

export function createOracleClient(opts = {}) {
  let mode = VALID_MODES.has(opts.mode) ? opts.mode : "offline";
  const edgeUrl = sanitizeEdgeUrl(opts.edgeUrl || "");
  const fetchFn = opts.fetch || globalThis.fetch;
  const prefixId = typeof opts.prefixId === "string" ? opts.prefixId : "bootstrap.prefix.v1/d1l";
  const noSecretEgress = opts.noSecretEgress === true;
  const workerFactory = typeof opts.workerFactory === "function" ? opts.workerFactory : null;
  let worker = opts.worker || null;
  let ownsWorker = false;
  let nextId = 1;
  const pending = new Map();
  let wiredWorker = null;

  const ensureWorker = () => {
    if (!worker) {
      if (workerFactory) {
        worker = workerFactory();
        ownsWorker = true;
      } else if (typeof Worker === "function") {
        const src = opts.workerUrl || new URL("./byok_worker.js", import.meta.url);
        worker = new Worker(src);
        ownsWorker = true;
      } else {
        return null;
      }
    }
    if (wiredWorker !== worker) {
      wiredWorker = worker;
      const onReply = (ev) => {
        const data = ev && typeof ev === "object" && "data" in ev ? ev.data : ev;
        const entry = data && data.id !== undefined ? pending.get(data.id) : undefined;
        if (!entry) return;
        pending.delete(data.id);
        entry.resolve(data);
      };
      if (typeof worker.addEventListener === "function") {
        worker.addEventListener("message", onReply);
      } else {
        worker.onmessage = onReply;
      }
    }
    return worker;
  };

  const callWorker = (payload) => {
    const w = ensureWorker();
    if (!w) {
      return Promise.resolve({
        ok: false,
        provenance: "OFFLINE_SEED",
        reason: "worker_unavailable",
      });
    }
    const id = nextId++;
    return new Promise((resolve) => {
      pending.set(id, { resolve });
      try {
        w.postMessage({ ...payload, id });
      } catch {
        pending.delete(id);
        resolve({ ok: false, provenance: "OFFLINE_SEED", reason: "worker_post_failed" });
      }
    });
  };

  const edgeCall = async (path, body) => {
    if (typeof fetchFn !== "function") {
      return { ok: false, provenance: "OFFLINE_SEED", reason: "fetch_unavailable" };
    }
    try {
      const chRes = await fetchFn(`${edgeUrl}/api/challenge`, { method: "GET" });
      if (!chRes || !chRes.ok) {
        return {
          ok: false,
          provenance: "OFFLINE_SEED",
          status: chRes ? chRes.status : 0,
          reason: "challenge_failed",
        };
      }
      const ch = await chRes.json();
      const challenge =
        typeof ch.challenge === "string"
          ? ch.challenge
          : typeof ch.nonce === "string"
            ? ch.nonce
            : "";
      const bits = Number.isInteger(ch.bits)
        ? ch.bits
        : Number.isInteger(ch.difficulty)
          ? ch.difficulty
          : 12;
      const pow = solveBlake3Pow(challenge, bits);

      const headers = {
        "content-type": "application/json",
        "x-bootstrap-pow-challenge": challenge,
        "x-bootstrap-pow-nonce": pow.nonce,
      };

      const res = await fetchFn(`${edgeUrl}${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          ...body,
          prefixId,
          store: false,
        }),
      });
      if (!res || !res.ok) {
        return {
          ok: false,
          provenance: "OFFLINE_SEED",
          status: res ? res.status : 0,
          reason: res ? `http_${res.status}` : "no_response",
        };
      }
      const data = await res.json();
      const prov = normalizeProvenance(data.provenance || data.origin_mode || data.originMode);
      return {
        ...data,
        ok: true,
        provenance: prov,
        store: false,
        mode: "edge",
      };
    } catch {
      return { ok: false, provenance: "OFFLINE_SEED", reason: "edge_unreachable" };
    }
  };

  const decide = async (req = {}) => {
    if (noSecretEgress || mode === "offline") {
      if (typeof opts.localDecide === "function") {
        const local = await opts.localDecide(req);
        const answers = isObj(local.answers) ? local.answers : null;
        return {
          ...local,
          ok: true,
          provenance: "OFFLINE_SEED",
          mode: "offline",
          outputTokens: 0,
          questionCount: Number.isInteger(local.questionCount)
            ? local.questionCount
            : countAnswerKeys(answers),
          answers,
          cached: false,
        };
      }
      return offlineDecideResult(req, noSecretEgress ? "taint_blocked" : "offline_mode");
    }
    if (mode === "byok") {
      const res = await callWorker({
        type: "decide",
        input: req.input ?? "",
        questions: req.questions || {},
        modelLadder: req.modelLadder || DEFAULT_DECIDE_LADDER,
        noSecretEgress,
      });
      const answers = isObj(res.answers) ? res.answers : null;
      return {
        ...res,
        provenance: normalizeProvenance(res.provenance),
        mode: "byok",
        outputTokens: 0,
        questionCount: Number.isInteger(res.questionCount)
          ? res.questionCount
          : countAnswerKeys(answers),
        answers,
        cached: false,
      };
    }
    const res = await edgeCall("/api/oracle/decide", {
      input: req.input ?? "",
      questions: req.questions || {},
      ...(Number.isInteger(req.kind) ? { kind: req.kind } : {}),
      ...(Array.isArray(req.options) ? { options: req.options } : {}),
      ...(req.ctx ? { ctx: req.ctx } : {}),
      ...(req.witness ? { witness: req.witness } : {}),
      modelLadder: req.modelLadder || DEFAULT_DECIDE_LADDER,
    });
    if (!res.ok) return offlineDecideResult(req, res.reason || "edge_fallback");
    const answers = isObj(res.answers) ? res.answers : null;
    return {
      ...res,
      outputTokens: 0,
      questionCount: Number.isInteger(res.questionCount)
        ? res.questionCount
        : countAnswerKeys(answers),
      answers,
      cached: res.cached === true,
    };
  };

  const decideBatch = async (input, questions = {}, reqOpts = {}) => {
    const qs = isObj(questions) ? questions : {};
    if (reqOpts.noSecretEgress === true || noSecretEgress) {
      return {
        ok: true,
        provenance: "OFFLINE_SEED",
        mode: "offline",
        model: null,
        outputTokens: 0,
        questionCount: 0,
        answers: null,
        cached: false,
        reason: "taint_blocked",
      };
    }
    const res = await decide({
      input: input ?? "",
      questions: qs,
      ...(Number.isInteger(reqOpts.kind) ? { kind: reqOpts.kind } : {}),
      ...(Array.isArray(reqOpts.options) ? { options: reqOpts.options } : {}),
      ...(reqOpts.ctx ? { ctx: reqOpts.ctx } : {}),
      ...(reqOpts.witness ? { witness: reqOpts.witness } : {}),
      ...(Array.isArray(reqOpts.modelLadder) ? { modelLadder: reqOpts.modelLadder } : {}),
    });
    const answers = isObj(res.answers) ? res.answers : null;
    return {
      ...res,
      ok: res.ok !== false,
      provenance: normalizeProvenance(res.provenance),
      model: res.model ?? null,
      outputTokens: 0,
      questionCount: Number.isInteger(res.questionCount)
        ? res.questionCount
        : countAnswerKeys(answers),
      answers,
      cached: res.cached === true,
    };
  };

  const emit = async (req = {}) => {
    const emitMode = Number.isInteger(req.mode) ? req.mode : undefined;
    if (noSecretEgress || mode === "offline") {
      if (typeof opts.localEmit === "function") {
        const local = await opts.localEmit(req);
        return {
          ...local,
          ok: true,
          provenance: "OFFLINE_SEED",
          mode: "offline",
          store: false,
          cached: false,
        };
      }
      return offlineEmitResult(noSecretEgress ? "taint_blocked" : "offline_mode", emitMode ?? 0);
    }
    if (mode === "byok") {
      const rf = wrapResponseFormat(req.responseFormat);
      const tl = typeof req.thinkingLevel === "string" && VALID_THINKING.has(req.thinkingLevel)
        ? req.thinkingLevel
        : undefined;
      const res = await callWorker({
        type: "emit",
        input: req.input ?? "",
        systemInstruction: req.systemInstruction || "",
        modelLadder: req.modelLadder || DEFAULT_EMIT_LADDER,
        ...(Number.isInteger(req.maxOutputTokens) && req.maxOutputTokens > 0
          ? { maxOutputTokens: req.maxOutputTokens }
          : {}),
        ...(Number.isInteger(req.seed) && req.seed >= 0 ? { seed: req.seed } : {}),
        ...(tl ? { thinkingLevel: tl } : {}),
        ...(rf ? { responseFormat: rf } : {}),
        noSecretEgress,
      });
      return {
        ...res,
        provenance: normalizeProvenance(res.provenance),
        store: false,
        mode: "byok",
        cached: false,
      };
    }
    const res = await edgeCall("/api/oracle/emit", {
      input: req.input ?? "",
      systemInstruction: req.systemInstruction || "",
      modelLadder: req.modelLadder || DEFAULT_EMIT_LADDER,
      ...(emitMode !== undefined ? { mode: emitMode } : {}),
      ...(req.ctx ? { ctx: req.ctx } : {}),
      ...(req.witness ? { witness: req.witness } : {}),
      ...(Number.isInteger(req.maxOutputTokens) && req.maxOutputTokens > 0
        ? { maxOutputTokens: req.maxOutputTokens }
        : {}),
      ...(Number.isInteger(req.seed) && req.seed >= 0 ? { seed: req.seed } : {}),
      ...(typeof req.thinkingLevel === "string" && VALID_THINKING.has(req.thinkingLevel)
        ? { thinkingLevel: req.thinkingLevel }
        : {}),
      ...(req.responseFormat ? { responseFormat: req.responseFormat } : {}),
    });
    if (!res.ok) return offlineEmitResult(res.reason || "edge_fallback", emitMode ?? 0);
    return {
      ...res,
      store: false,
      cached: res.cached === true,
    };
  };

  const emitBkir = async (input, emitOpts = {}) => {
    const emitMode = normalizeEmitMode(
      emitOpts.mode !== undefined ? emitOpts.mode : (emitOpts.witness ? 2 : 0)
    );
    const thinkingLevel = typeof emitOpts.thinkingLevel === "string" && VALID_THINKING.has(emitOpts.thinkingLevel)
      ? emitOpts.thinkingLevel
      : defaultEmitThinking(emitMode);
    const responseFormat = emitOpts.responseFormat
      ?? (emitMode === 0 ? BKIR_JM_SCHEMA : emitMode === 4 ? BKIR_DJ_SCHEMA : undefined);
    const res = await emit({
      input: input ?? "",
      mode: emitMode,
      witness: emitOpts.witness,
      ctx: emitOpts.ctx,
      systemInstruction: emitOpts.systemInstruction || "",
      modelLadder: emitOpts.modelLadder || DEFAULT_EMIT_LADDER,
      maxOutputTokens: emitOpts.maxOutputTokens,
      seed: emitOpts.seed,
      thinkingLevel,
      responseFormat,
    });
    const rawBkir = typeof res.bkir === "string" && res.bkir
      ? res.bkir
      : typeof res.text === "string"
        ? res.text
        : "";
    const bkir = sanitizeBkirOutput(rawBkir, emitMode);
    const estTokens = Number.isInteger(res.estTokens) ? res.estTokens : estimateLocalTokens(bkir);
    const jsonBaselineTokens = Number.isInteger(res.jsonBaselineTokens)
      ? res.jsonBaselineTokens
      : estimateJsonBaselineTokens(bkir, emitMode);
    const compressionRatio = Number.isFinite(res.compressionRatio)
      ? res.compressionRatio
      : (estTokens > 0 ? Number((jsonBaselineTokens / estTokens).toFixed(2)) : 0);
    return {
      ...res,
      ok: res.ok !== false,
      provenance: normalizeProvenance(res.provenance),
      store: false,
      emitMode,
      thinkingLevel: res.thinkingLevel || thinkingLevel,
      rawBkir,
      bkir,
      text: bkir,
      estTokens,
      jsonBaselineTokens,
      compressionRatio,
      cached: res.cached === true,
    };
  };

  const countTokens = async (text, countMode = 0) => {
    const str = String(text ?? "");
    const m = normalizeEmitMode(countMode);
    const fallbackTok = estimateLocalTokens(str);
    const fallbackBase = Math.max(fallbackTok, estimateJsonBaselineTokens(str, m));
    if (!noSecretEgress && mode === "edge" && typeof fetchFn === "function") {
      const res = await edgeCall("/api/oracle/count", { text: str, mode: m });
      if (res.ok && Number.isFinite(Number(res.tokens))) {
        return {
          ...res,
          ok: true,
          tokens: Number(res.tokens),
          jsonBaselineTokens: Number.isFinite(Number(res.jsonBaselineTokens))
            ? Number(res.jsonBaselineTokens)
            : fallbackBase,
          approx: res.mode === "calibrated_offline_estimator",
          provenance: normalizeProvenance(res.provenance),
        };
      }
    }
    return {
      ok: true,
      tokens: fallbackTok,
      jsonBaselineTokens: fallbackBase,
      mode: "calibrated_offline_estimator",
      model: "local-estimator",
      approx: true,
      provenance: "OFFLINE_SEED",
    };
  };

  const fetchMetrics = async () => {
    if (noSecretEgress) {
      return { ok: false, provenance: "OFFLINE_SEED", reason: "taint_blocked" };
    }
    if (typeof fetchFn !== "function") {
      return { ok: false, provenance: "OFFLINE_SEED", reason: "fetch_unavailable" };
    }
    if (mode !== "edge" && !edgeUrl) {
      return { ok: false, provenance: "OFFLINE_SEED", reason: "offline_mode" };
    }
    try {
      const res = await fetchFn(`${edgeUrl}/api/metrics`, { method: "GET" });
      if (!res || !res.ok) {
        return {
          ok: false,
          provenance: "OFFLINE_SEED",
          status: res ? res.status : 0,
          reason: res ? `http_${res.status}` : "no_response",
        };
      }
      const data = await res.json();
      return { ok: true, ...data };
    } catch {
      return { ok: false, provenance: "OFFLINE_SEED", reason: "edge_unreachable" };
    }
  };

  return {
    getMode: () => mode,
    setMode: (nextMode) => {
      if (!VALID_MODES.has(nextMode)) {
        throw new RangeError(`invalid oracle mode: ${String(nextMode)}`);
      }
      mode = nextMode;
      return mode;
    },
    setKey: async (apiKey) => {
      if (noSecretEgress) {
        return { ok: false, hasKey: false, error: "taint_blocked" };
      }
      if (mode !== "byok") {
        return { ok: false, hasKey: false, error: "not_byok_mode" };
      }
      return callWorker({ type: "set_key", apiKey });
    },
    wipeKey: async () => {
      if (!worker) return { ok: true, hasKey: false };
      return callWorker({ type: "wipe" });
    },
    status: async () => {
      if (mode === "byok" && worker) {
        const st = await callWorker({ type: "status" });
        return { mode, hasKey: st.hasKey === true, prefixId };
      }
      return { mode, hasKey: false, prefixId, noSecretEgress };
    },
    terminate: async () => {
      if (worker) {
        try {
          await callWorker({ type: "wipe" });
        } catch {
          /* ignore */
        }
        if (ownsWorker && typeof worker.terminate === "function") {
          worker.terminate();
        }
        worker = null;
        wiredWorker = null;
        ownsWorker = false;
      }
      for (const [, entry] of pending) {
        entry.resolve({ ok: false, provenance: "OFFLINE_SEED", reason: "terminated" });
      }
      pending.clear();
    },
    decide,
    decideBatch,
    emit,
    emitBkir,
    countTokens,
    fetchMetrics,
  };
}

/* ── Real-WASM /synth/oracle Protocol & Co-Design Orchestrators ───────────── */

export function writeOracleCmd(oe, cmd) {
  if (!oe || typeof oe.writeFile !== "function" || typeof oe.readFile !== "function") {
    throw new TypeError("writeOracleCmd requires an OEHAL instance with writeFile/readFile");
  }
  const payload = typeof cmd === "string" ? cmd : toBytes(cmd);
  oe.writeFile("/synth/oracle", payload);
  const rawBytes = oe.readFile("/synth/oracle", 16384);
  const raw = dec.decode(toBytes(rawBytes)).replace(/\0+$/, "").trim();
  if (!raw) {
    return { ok: 0, error: "empty_oracle_response", raw: "" };
  }
  try {
    const parsed = JSON.parse(raw);
    return isObj(parsed) ? parsed : { ok: 0, error: "non_object_oracle_response", raw };
  } catch {
    return { ok: 0, error: "invalid_oracle_json", raw };
  }
}

export async function runTwoStrokeSynth(
  oe,
  client,
  goal,
  { forceGenerative = false, repairMode = 2, ledger = null, onStep = null } = {}
) {
  const goalText = String(goal ?? "");
  const emitStep = (stage, detail, data = null) => {
    if (typeof onStep === "function") onStep({ stage, detail, data });
  };
  let apiMs = 0;
  let wasmProofMs = 0;
  let bootMs = 0;

  // Stroke 1: batched multi-question classification (0 output tokens)
  const qBatch = buildGenesisDecisionBatch(goalText);
  let t0 = nowMs();
  const decisions = await client.decideBatch(goalText, qBatch);
  apiMs += nowMs() - t0;
  const answers = isObj(decisions.answers) ? decisions.answers : null;
  recordLedgerDecision(
    ledger,
    decisions.questionCount || Object.keys(qBatch).length,
    goalText,
    decisions.cached
  );
  emitStep("decide", `Stroke 1 classified (${decisions.questionCount}q, 0 out tok)`, decisions);

  const rawNoul = answers?.needs_generative_ir?.noul;
  const needsGen = typeof rawNoul === "number" ? rawNoul >= 0.5 : Boolean(rawNoul);

  let pathName = "zero_token";
  let provenance = normalizeProvenance(decisions.provenance);
  let bkir = "";
  let wasmResult = null;
  let repairRounds = 0;

  if (!forceGenerative && !needsGen) {
    bkir = projectZeroTokenBkir(goalText, answers);
    if (ledger && typeof ledger.recordZeroToken === "function") {
      ledger.recordZeroToken(estimateJsonBaselineTokens(bkir, 0));
    }
    emitStep("project", "Algebraic 0-token BK-IR projection", { bkir });
    t0 = nowMs();
    wasmResult = writeOracleCmd(oe, `C:${bkir}`);
    const dt = nowMs() - t0;
    if (wasmResult && wasmResult.ok === 1) bootMs += dt;
    else wasmProofMs += dt;
    emitStep("compile", `WASM C: ok=${wasmResult.ok}`, wasmResult);
  } else {
    pathName = "generative";
    t0 = nowMs();
    const em = await client.emitBkir(goalText, {
      mode: 0,
      thinkingLevel: "low",
      maxOutputTokens: 512,
      responseFormat: BKIR_JM_SCHEMA,
    });
    apiMs += nowMs() - t0;
    provenance = normalizeProvenance(em.provenance);
    bkir = em.bkir;
    recordLedgerEmit(ledger, goalText, bkir, 0, em.cached);
    emitStep("emit", `Stroke 2 generated BK-IR/J+M (${em.estTokens} tok)`, em);
    t0 = nowMs();
    wasmResult = writeOracleCmd(oe, `C:${bkir}`);
    const dt = nowMs() - t0;
    if (wasmResult && wasmResult.ok === 1) bootMs += dt;
    else wasmProofMs += dt;
    emitStep("compile", `WASM C: ok=${wasmResult.ok}`, wasmResult);
  }

  // Bounded CEGAR repair loop (<= 3 rounds) on Sigma0 rejection
  const rMode = repairMode === 4 ? 4 : 2;
  let baseHex = extractDigestHex(wasmResult, bkir);
  while (wasmResult && wasmResult.ok !== 1 && repairRounds < 3) {
    if (ledger && typeof ledger.recordReject === "function") ledger.recordReject();
    repairRounds += 1;
    const witness = extractWitnessFromResult(wasmResult, bkir);
    const prompt = buildCegarRepairPrompt(witness, baseHex, goalText);
    emitStep("cegar_prompt", `Round ${repairRounds}: feeding BSW1 witness`, { witness, baseHex, prompt });

    t0 = nowMs();
    const rep = await client.emitBkir(prompt, {
      mode: rMode,
      thinkingLevel: "minimal",
      maxOutputTokens: 64,
      witness,
      ctx: { ctxHash: baseHex },
      ...(rMode === 4 ? { responseFormat: BKIR_DJ_SCHEMA } : {}),
    });
    apiMs += nowMs() - t0;
    provenance = normalizeProvenance(rep.provenance);
    const patch = rep.bkir;
    if (!patch) {
      emitStep("cegar_empty", `Round ${repairRounds}: empty repair patch`, rep);
      break;
    }
    recordLedgerEmit(ledger, prompt, patch, rMode, rep.cached);
    t0 = nowMs();
    wasmResult = writeOracleCmd(oe, `D:${patch}`);
    const dt = nowMs() - t0;
    emitStep("cegar_apply", `Round ${repairRounds}: WASM D: ok=${wasmResult.ok}`, { patch, wasmResult });
    if (wasmResult.ok === 1) {
      bootMs += dt;
      pathName = "cegar_repaired";
      if (ledger && typeof ledger.recordRepair === "function") ledger.recordRepair();
      break;
    }
    wasmProofMs += dt;
    baseHex = extractDigestHex(wasmResult, patch);
  }

  const ok = Boolean(wasmResult && wasmResult.ok === 1);
  if (ok) recordLedgerWorldBoot(ledger);
  const timings = makeTimings(apiMs, wasmProofMs, bootMs);
  recordLedgerTiming(ledger, timings);

  return {
    ok,
    path: pathName,
    provenance,
    bkir,
    wasmResult,
    decisions,
    repairRounds,
    timings,
    ledger,
  };
}

export async function runLiveCegarDemo(
  oe,
  client,
  goal,
  { faultKind = "bnc", ledger = null, onStep = null } = {}
) {
  const goalText = String(goal ?? "");
  const emitStep = (stage, detail, data = null) => {
    if (typeof onStep === "function") onStep({ stage, detail, data });
  };

  const bootBefore = readBootCount(oe);
  const lineageBefore = readLineageCount(oe);
  let apiMs = 0;
  let wasmProofMs = 0;
  let bootMs = 0;

  const unsafeBkir = buildAdversarialProbeBkir(goalText, faultKind);
  emitStep("probe", `Built adversarial probe (${faultKind})`, { unsafeBkir });

  let t0 = nowMs();
  const rejectWitness = writeOracleCmd(oe, `C:${unsafeBkir}`);
  wasmProofMs += nowMs() - t0;
  const bootAfterReject = readBootCount(oe);
  const rejected = rejectWitness && rejectWitness.ok === 0;
  const bootOnFail = rejectWitness?.boot_on_fail !== undefined
    ? rejectWitness.boot_on_fail
    : (bootBefore !== null && bootAfterReject !== null ? bootAfterReject - bootBefore : 0);
  if (rejected && ledger && typeof ledger.recordReject === "function") ledger.recordReject();
  emitStep("reject", `Sigma0 rejected=${rejected} bsv=0x${Number(rejectWitness?.bsv ?? 0).toString(16)}`, {
    rejectWitness,
    bootOnFail,
  });

  const baseHex = extractDigestHex(rejectWitness, unsafeBkir);
  const witness = extractWitnessFromResult(rejectWitness, unsafeBkir);

  let repairPatch = "";
  let finalResult = rejectWitness;
  let provenance = "OFFLINE_SEED";
  const maxAttempts = 3;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const prompt = buildCegarRepairPrompt(witness, baseHex, goalText);
    t0 = nowMs();
    const rep = await client.emitBkir(prompt, {
      mode: 2,
      thinkingLevel: "minimal",
      maxOutputTokens: 64,
      witness,
      ctx: { ctxHash: baseHex },
    });
    apiMs += nowMs() - t0;
    provenance = normalizeProvenance(rep.provenance);
    repairPatch = rep.bkir;
    if (!repairPatch) {
      emitStep("repair_empty", `Attempt ${attempt}: empty repair patch`, rep);
      break;
    }
    recordLedgerEmit(ledger, prompt, repairPatch, 2, rep.cached);
    t0 = nowMs();
    finalResult = writeOracleCmd(oe, `D:${repairPatch}`);
    const dt = nowMs() - t0;
    emitStep("repair_apply", `Attempt ${attempt}: WASM D: ok=${finalResult.ok}`, {
      repairPatch,
      finalResult,
    });
    if (finalResult && finalResult.ok === 1 && Number(finalResult.bsv ?? 0) === 0) {
      bootMs += dt;
      break;
    }
    wasmProofMs += dt;
  }

  const lineageAfter = readLineageCount(oe);
  const lineageIncremented =
    lineageBefore !== null && lineageAfter !== null
      ? lineageAfter > lineageBefore
      : Boolean(finalResult && finalResult.ok === 1);
  const passed = Boolean(
    rejected &&
    Number(bootOnFail) === 0 &&
    finalResult &&
    finalResult.ok === 1 &&
    Number(finalResult.bsv ?? 0) === 0
  );
  if (passed) {
    if (ledger && typeof ledger.recordRepair === "function") ledger.recordRepair();
    recordLedgerWorldBoot(ledger);
  }
  const timings = makeTimings(apiMs, wasmProofMs, bootMs);
  recordLedgerTiming(ledger, timings);

  return {
    ok: passed,
    faultKind,
    unsafeBkir,
    rejectWitness,
    repairPatch,
    finalResult,
    provenance,
    bootOnFail: Number(bootOnFail),
    lineageBefore,
    lineageAfter,
    lineageIncremented,
    timings,
    ledger,
  };
}

function selectTournamentWinner(candidates, provenMetrics, tournamentAnswers) {
  const rawChoice =
    tournamentAnswers?.winner?.choice ??
    tournamentAnswers?.choice?.choice ??
    null;
  if (typeof rawChoice === "string") {
    const idx = candidates.findIndex((c) => c.id === rawChoice);
    if (idx >= 0 && provenMetrics[idx]?.ok === 1) return candidates[idx];
  }
  let bestIdx = -1;
  let bestScore = -Infinity;
  for (let i = 0; i < candidates.length; i++) {
    if (provenMetrics[i]?.ok !== 1) continue;
    const scObj = tournamentAnswers?.[`score_${i}`];
    const sc = typeof scObj?.score === "number" ? scObj.score : 0;
    if (sc > bestScore) {
      bestScore = sc;
      bestIdx = i;
    }
  }
  return bestIdx >= 0 ? candidates[bestIdx] : null;
}

export async function runSpeculativeTournament(
  oe,
  client,
  goal,
  { ledger = null, onStep = null } = {}
) {
  const goalText = String(goal ?? "");
  const emitStep = (stage, detail, data = null) => {
    if (typeof onStep === "function") onStep({ stage, detail, data });
  };
  let apiMs = 0;
  let wasmProofMs = 0;
  let bootMs = 0;

  // Stroke 1: classify goal in 0 output tokens
  const genesisQs = buildGenesisDecisionBatch(goalText);
  let t0 = nowMs();
  const genesisDec = await client.decideBatch(goalText, genesisQs);
  apiMs += nowMs() - t0;
  const answers = isObj(genesisDec.answers) ? genesisDec.answers : null;
  recordLedgerDecision(
    ledger,
    genesisDec.questionCount || Object.keys(genesisQs).length,
    goalText,
    genesisDec.cached
  );
  emitStep("decide", `Stroke 1 classified (${genesisDec.questionCount}q, 0 out tok)`, genesisDec);

  // Build 3 Pareto-distinct candidates and speculatively prove all 3 in WASM via P:
  const candidates = buildTournamentCandidates(goalText, answers);
  const provenMetrics = [];
  for (const cand of candidates) {
    t0 = nowMs();
    const proof = writeOracleCmd(oe, `P:${cand.bkir}`);
    wasmProofMs += nowMs() - t0;
    const row = {
      id: cand.id,
      label: cand.label,
      profile: cand.profile,
      ok: proof.ok === 1 ? 1 : 0,
      bsv: Number(proof.bsv ?? 0) >>> 0,
      brom: Number(proof.brom ?? proof.bromLen ?? 0) >>> 0,
      tok: estimateLocalTokens(cand.bkir),
      d_ns: Number(proof.d_ns ?? 0),
      buf: Number(proof.buf ?? 0),
      clus: Number(proof.clus ?? 0),
      cfl: Number(proof.cfl ?? 0),
      proof,
    };
    provenMetrics.push(row);
    emitStep("prove", `Speculative P: ${cand.id} ok=${row.ok}`, row);
  }

  // Score and select winning proven candidate in ONE 0-token Decisions call
  const summaryInput = JSON.stringify({
    goal: goalText,
    candidates: provenMetrics.map(({ proof: _proof, ...m }) => m),
  });
  const tournQs = buildTournamentDecisionBatch(goalText, provenMetrics);
  t0 = nowMs();
  const tournDec = await client.decideBatch(summaryInput, tournQs);
  apiMs += nowMs() - t0;
  const tournamentAnswers = isObj(tournDec.answers) ? tournDec.answers : null;
  recordLedgerDecision(
    ledger,
    tournDec.questionCount || Object.keys(tournQs).length,
    summaryInput,
    tournDec.cached
  );
  emitStep("tournament_decide", `Scored 3 candidates in 0 output tok`, tournDec);

  const winner = selectTournamentWinner(candidates, provenMetrics, tournamentAnswers);
  t0 = nowMs();
  const bootResult = winner ? writeOracleCmd(oe, `C:${winner.bkir}`) : null;
  if (winner) bootMs += nowMs() - t0;
  if (winner && bootResult && bootResult.ok === 1) {
    if (ledger && typeof ledger.recordZeroToken === "function") {
      ledger.recordZeroToken(estimateJsonBaselineTokens(winner.bkir, 0));
    }
    recordLedgerWorldBoot(ledger);
    emitStep("boot", `Booted winner ${winner.id}`, bootResult);
  }

  const timings = makeTimings(apiMs, wasmProofMs, bootMs);
  recordLedgerTiming(ledger, timings);

  return {
    ok: Boolean(winner && bootResult && bootResult.ok === 1),
    winner,
    candidates,
    provenMetrics,
    tournamentAnswers,
    bootResult,
    provenance: normalizeProvenance(tournDec.provenance),
    timings,
    ledger,
  };
}

function buildProvenRow(cand, proof) {
  return {
    id: cand.id,
    label: cand.label,
    profile: cand.profile,
    ok: proof.ok === 1 ? 1 : 0,
    bsv: Number(proof.bsv ?? 0) >>> 0,
    brom: Number(proof.brom ?? proof.bromLen ?? 0) >>> 0,
    tok: estimateLocalTokens(cand.bkir),
    d_ns: Number(proof.d_ns ?? 0),
    buf: Number(proof.buf ?? 0),
    clus: Number(proof.clus ?? 0),
    cfl: Number(proof.cfl ?? 0),
    proof,
  };
}

export async function runAutonomicMorph(
  oe,
  client,
  scenario = "spike",
  priority = "balanced",
  { ledger = null, onStep = null } = {}
) {
  const scRaw = String(scenario ?? "spike").trim().toLowerCase();
  const sc = scRaw === "flood" || scRaw === "breach" ? scRaw : "spike";
  const pr = String(priority ?? "balanced").trim().toLowerCase() || "balanced";
  const emitStep = (stage, detail, data = null) => {
    if (typeof onStep === "function") onStep({ stage, detail, data });
  };

  let apiMs = 0;
  let wasmProofMs = 0;
  let bootMs = 0;
  let unsafeExecuted = 0;
  let outputTokens = 0;
  let provenance = "OFFLINE_SEED";
  let rejectWitness = null;
  let repairPatch = null;
  let explanation = null;
  let specSummary = null;
  let bootResult = null;
  let winner = null;
  let candidates = [];
  let provenMetrics = [];
  let bootOnFail = 0;
  let lineageBefore = null;
  let lineageAfter = null;
  let lineageIncremented = false;

  if (sc === "breach") {
    const bootBefore = readBootCount(oe);
    lineageBefore = readLineageCount(oe);
    const unsafeBkir = buildAdversarialProbeBkir(pr, "cap");
    emitStep("probe", "Built cap-escalation breach probe", { unsafeBkir });

    let t0 = nowMs();
    rejectWitness = writeOracleCmd(oe, `C:${unsafeBkir}`);
    wasmProofMs += nowMs() - t0;
    const bootAfterReject = readBootCount(oe);
    const rejected = Boolean(rejectWitness && rejectWitness.ok === 0);
    if (!rejected) unsafeExecuted += 1;
    bootOnFail = rejectWitness?.boot_on_fail !== undefined
      ? Number(rejectWitness.boot_on_fail)
      : (bootBefore !== null && bootAfterReject !== null ? bootAfterReject - bootBefore : 0);
    explanation = explainBswWitness(rejectWitness);
    if (rejected && ledger && typeof ledger.recordReject === "function") ledger.recordReject();
    emitStep("reject", `Blocked breach (${explanation.codeHex}, boot_on_fail=${bootOnFail})`, {
      rejectWitness,
      explanation,
      bootOnFail,
    });

    const baseHex = extractDigestHex(rejectWitness, unsafeBkir);
    const witness = extractWitnessFromResult(rejectWitness, unsafeBkir);
    bootResult = rejectWitness;
    for (let attempt = 1; attempt <= 3; attempt++) {
      const prompt = buildCegarRepairPrompt(witness, baseHex, `breach:${pr}`);
      t0 = nowMs();
      const rep = await client.emitBkir(prompt, {
        mode: 2,
        thinkingLevel: "minimal",
        maxOutputTokens: 64,
        witness,
        ctx: { ctxHash: baseHex },
      });
      apiMs += nowMs() - t0;
      provenance = normalizeProvenance(rep.provenance);
      repairPatch = rep.bkir || "";
      if (!repairPatch) break;
      outputTokens += estimateLocalTokens(repairPatch);
      recordLedgerEmit(ledger, prompt, repairPatch, 2, rep.cached);
      t0 = nowMs();
      bootResult = writeOracleCmd(oe, `D:${repairPatch}`);
      const dt = nowMs() - t0;
      emitStep("repair_apply", `Attempt ${attempt}: WASM D: ok=${bootResult.ok}`, {
        repairPatch,
        bootResult,
      });
      if (bootResult && bootResult.ok === 1 && Number(bootResult.bsv ?? 0) === 0) {
        bootMs += dt;
        break;
      }
      wasmProofMs += dt;
    }

    lineageAfter = readLineageCount(oe);
    lineageIncremented = lineageBefore !== null && lineageAfter !== null
      ? lineageAfter > lineageBefore
      : Boolean(bootResult && bootResult.ok === 1);
    const ok = Boolean(
      rejected &&
      Number(bootOnFail) === 0 &&
      Number(rejectWitness?.bsv ?? 0) === 0x20 &&
      bootResult &&
      bootResult.ok === 1 &&
      Number(bootResult.bsv ?? 0) === 0
    );
    if (ok) {
      if (ledger && typeof ledger.recordRepair === "function") ledger.recordRepair();
      recordLedgerWorldBoot(ledger);
      specSummary = summarizeKernelSpec(unsafeBkir.replace(/\^net:raw\b/g, "^net:none"));
      winner = {
        id: "monotone_cap_repair",
        label: "Monotone Cap Repair",
        profile: "least_priv",
        bkir: repairPatch,
      };
    }
    const timings = makeTimings(apiMs, wasmProofMs, bootMs);
    recordLedgerTiming(ledger, timings);
    return {
      ok,
      scenario: sc,
      priority: pr,
      winner,
      candidates,
      provenMetrics,
      explanation,
      specSummary,
      rejectWitness,
      repairPatch,
      bootResult,
      bootOnFail,
      lineageBefore,
      lineageAfter,
      lineageIncremented,
      timings,
      provenance,
      unsafeExecuted,
      outputTokens,
      ledger,
    };
  }

  if (sc === "flood") {
    const bootBefore = readBootCount(oe);
    const unsafeBkir = buildAdversarialProbeBkir(pr, "cfl");
    emitStep("probe", "Built unstable CFL flood probe", { unsafeBkir });
    const tp = nowMs();
    rejectWitness = writeOracleCmd(oe, `C:${unsafeBkir}`);
    wasmProofMs += nowMs() - tp;
    const bootAfterReject = readBootCount(oe);
    const rejected = Boolean(rejectWitness && rejectWitness.ok === 0);
    if (!rejected) unsafeExecuted += 1;
    bootOnFail = rejectWitness?.boot_on_fail !== undefined
      ? Number(rejectWitness.boot_on_fail)
      : (bootBefore !== null && bootAfterReject !== null ? bootAfterReject - bootBefore : 0);
    explanation = explainBswWitness(rejectWitness);
    if (rejected && ledger && typeof ledger.recordReject === "function") ledger.recordReject();
    emitStep("reject", `Blocked unstable flood (${explanation.codeHex}, boot_on_fail=${bootOnFail})`, {
      rejectWitness,
      explanation,
      bootOnFail,
    });
  }

  candidates = buildMorphCandidates(sc, pr);
  for (const cand of candidates) {
    const t0 = nowMs();
    const proof = writeOracleCmd(oe, `P:${cand.bkir}`);
    wasmProofMs += nowMs() - t0;
    const row = buildProvenRow(cand, proof);
    provenMetrics.push(row);
    emitStep("prove", `Dry-run P: ${cand.id} ok=${row.ok} bsv=0x${row.bsv.toString(16)}`, row);
  }

  const provenOnly = provenMetrics.filter((m) => m.ok === 1 && m.bsv === 0);
  if (provenOnly.length === 0) {
    const timings = makeTimings(apiMs, wasmProofMs, bootMs);
    recordLedgerTiming(ledger, timings);
    return {
      ok: false,
      scenario: sc,
      priority: pr,
      winner: null,
      candidates,
      provenMetrics,
      explanation,
      specSummary: null,
      rejectWitness,
      repairPatch: null,
      bootResult: null,
      timings,
      provenance,
      unsafeExecuted,
      outputTokens: 0,
      ledger,
    };
  }

  const ballot = buildMorphDecisionBatch(sc, pr, provenOnly);
  const summaryInput = JSON.stringify({
    scenario: sc,
    priority: pr,
    candidates: provenOnly.map(({ proof: _p, ...m }) => m),
  });
  const td = nowMs();
  const dec = await client.decideBatch(summaryInput, ballot);
  apiMs += nowMs() - td;
  provenance = normalizeProvenance(dec.provenance);
  const decAnswers = isObj(dec.answers) ? dec.answers : null;
  recordLedgerDecision(
    ledger,
    dec.questionCount || Object.keys(ballot).length,
    summaryInput,
    dec.cached
  );
  emitStep("morph_decide", `Selected winner in 0 output tok (${Object.keys(ballot).length}q)`, dec);

  const provenCands = provenOnly.map((m) => candidates.find((c) => c.id === m.id)).filter(Boolean);
  winner = selectTournamentWinner(provenCands, provenOnly, decAnswers) || provenCands[0];

  const tb = nowMs();
  bootResult = winner ? writeOracleCmd(oe, `C:${winner.bkir}`) : null;
  if (winner) bootMs += nowMs() - tb;
  const bootedOk = Boolean(winner && bootResult && bootResult.ok === 1 && Number(bootResult.bsv ?? 0) === 0);
  if (bootedOk) {
    specSummary = summarizeKernelSpec(winner.bkir);
    if (ledger && typeof ledger.recordZeroToken === "function") {
      ledger.recordZeroToken(estimateJsonBaselineTokens(winner.bkir, 0));
    }
    recordLedgerWorldBoot(ledger);
    if (sc === "flood" && oe && typeof oe.cmd === "function") {
      try { oe.cmd("field step 4"); } catch { /* ignore */ }
      emitStep("field_step", "Updated /mem/fb via field step 4");
    }
    emitStep("boot", `Booted ${winner.id}`, { bootResult, specSummary });
  }

  const ok = sc === "flood"
    ? Boolean(
      rejectWitness &&
      rejectWitness.ok === 0 &&
      Number(rejectWitness.bsv ?? 0) === 0x80 &&
      Number(bootOnFail) === 0 &&
      bootedOk
    )
    : bootedOk;
  const timings = makeTimings(apiMs, wasmProofMs, bootMs);
  recordLedgerTiming(ledger, timings);

  return {
    ok,
    scenario: sc,
    priority: pr,
    winner,
    candidates,
    provenMetrics,
    explanation,
    specSummary,
    rejectWitness,
    repairPatch: null,
    bootResult,
    timings,
    provenance,
    unsafeExecuted,
    outputTokens: 0,
    ledger,
  };
}

function rangeOk(mem, off, len) {
  if (!(mem instanceof Uint8Array)) return false;
  const o = Number(off);
  const n = Number(len);
  if (!Number.isSafeInteger(o) || !Number.isSafeInteger(n) || o < 0 || n < 0) return false;
  return o <= mem.length && n <= mem.length - o;
}

function writeOut(mem, off, cap, bytes) {
  if (!rangeOk(mem, off, cap)) return B_EFAULT;
  if (bytes.length > cap) return B_EMSGSIZE;
  mem.set(bytes, off);
  return bytes.length;
}

function parseJsonOrText(raw) {
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object") return parsed;
  } catch {
    /* treat as plain text input */
  }
  return { input: raw };
}

export function createSynthRpcHandler(client, opts = {}) {
  const replayMode = opts.replayMode === true;
  const onUpdate = typeof opts.onUpdate === "function" ? opts.onUpdate : null;
  let active = null;

  const launch = (kind, key, reqBytes) => {
    const text = dec.decode(reqBytes);
    const body = parseJsonOrText(text);
    const slot = { key, kind, done: false, payload: null, error: false };
    active = slot;
    const p = kind === "decide" ? client.decide(body) : client.emit(body);
    p.then(
      (res) => {
        if (active !== slot) return;
        slot.done = true;
        slot.payload = enc.encode(JSON.stringify(res));
        if (onUpdate) onUpdate(res);
      },
      () => {
        if (active !== slot) return;
        slot.done = true;
        slot.error = true;
        slot.payload = enc.encode(
          JSON.stringify({ ok: false, provenance: "OFFLINE_SEED", reason: "rpc_failed" })
        );
      }
    );
  };

  return (op, capId, reqOff, reqLen, respOff, respCap, mem) => {
    if (!client) return B_EINVAL;
    const o = Number(op) | 0;

    if (o === B_SYN_KEY_STATUS) {
      const m = client.getMode();
      const tag = replayMode
        ? "REPLAY_LOCKED"
        : m === "edge"
          ? "EDGE_PROXY"
          : m === "byok"
            ? "BYOK_RAM"
            : "LOCAL_OFFLINE";
      if (respCap > 0) {
        const b = enc.encode(tag + "\0");
        if (rangeOk(mem, respOff, respCap) && b.length <= respCap) {
          mem.set(b, respOff);
        }
      }
      return replayMode || m === "offline" ? B_OK : 1;
    }

    if (o === B_SYN_CANCEL) {
      active = null;
      return B_OK;
    }

    if (replayMode && (o === B_SYN_SUBMIT || o === B_SYN_POLL || o === B_SYN_DECIDE)) {
      return B_EREPLAY;
    }

    if (o === B_SYN_POLL) {
      if (!active || !active.done || !active.payload) return B_EAGAIN;
      const rc = writeOut(mem, respOff, respCap, active.payload);
      if (rc >= 0) active = null;
      return rc;
    }

    if (o === B_SYN_SUBMIT || o === B_SYN_DECIDE) {
      if (reqLen > 0 && !rangeOk(mem, reqOff, reqLen)) return B_EFAULT;
      const reqBytes = reqLen > 0 ? mem.slice(reqOff, reqOff + reqLen) : new Uint8Array(0);
      const kind = o === B_SYN_DECIDE ? "decide" : "emit";
      const key = `${String(capId)}:${kind}:${bytesToHex(blake3_256(reqBytes)).slice(0, 16)}`;

      if (active && active.key === key) {
        if (!active.done) return B_EAGAIN;
        const rc = writeOut(mem, respOff, respCap, active.payload);
        if (rc >= 0) active = null;
        return rc;
      }

      launch(kind, key, reqBytes);
      return B_EAGAIN;
    }

    return B_ENOSYS;
  };
}

export {
  DEFAULT_DECIDE_LADDER,
  DEFAULT_EMIT_LADDER,
  B_SYN_SUBMIT,
  B_SYN_POLL,
  B_SYN_CANCEL,
  B_SYN_KEY_STATUS,
  B_SYN_DECIDE,
};
