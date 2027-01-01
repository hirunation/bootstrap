/* bootstrap v0.1 — Pure ESM Oracle Client & B-ABI synthRpc Adapter (zero deps) */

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

const DEFAULT_DECIDE_LADDER = ["gemini-decision-2", "gemini-decision-1"];
const DEFAULT_EMIT_LADDER = [
  "gemini-helium",
  "gemini-4-hydrogen",
  "gemini-3.8-flash",
  "gemini-3.5-flash-lite",
];
const VALID_MODES = new Set(["offline", "edge", "byok"]);

const enc = new TextEncoder();
const dec = new TextDecoder();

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

function normalizeProvenance(raw) {
  if (raw === "LIVE_GEMINI" || raw === "CACHE_HIT" || raw === "OFFLINE_SEED") return raw;
  if (raw === "OFFLINE_PRESET") return "OFFLINE_SEED";
  return "OFFLINE_SEED";
}

function sanitizeEdgeUrl(url) {
  if (typeof url !== "string" || url.length === 0) return "";
  return url.replace(/\/+$/, "");
}

function offlineDecideResult(req, reason) {
  return {
    ok: true,
    provenance: "OFFLINE_SEED",
    mode: "offline",
    model: null,
    answers: null,
    choiceIdx: 0,
    probPpm: 500000,
    scoreMilli: 0,
    reason,
    inputBytes: toBytes(typeof req.input === "string" ? req.input : "").length,
  };
}

function offlineEmitResult(reason) {
  return {
    ok: true,
    provenance: "OFFLINE_SEED",
    mode: "offline",
    model: null,
    store: false,
    text: "",
    bkir: "",
    reason,
  };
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
    decide: async (req = {}) => {
      if (noSecretEgress || mode === "offline") {
        if (typeof opts.localDecide === "function") {
          const local = await opts.localDecide(req);
          return { ...local, ok: true, provenance: "OFFLINE_SEED", mode: "offline" };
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
        return {
          ...res,
          provenance: normalizeProvenance(res.provenance),
          mode: "byok",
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
      return res;
    },
    emit: async (req = {}) => {
      if (noSecretEgress || mode === "offline") {
        if (typeof opts.localEmit === "function") {
          const local = await opts.localEmit(req);
          return { ...local, ok: true, provenance: "OFFLINE_SEED", mode: "offline", store: false };
        }
        return offlineEmitResult(noSecretEgress ? "taint_blocked" : "offline_mode");
      }
      if (mode === "byok") {
        const res = await callWorker({
          type: "emit",
          input: req.input ?? "",
          systemInstruction: req.systemInstruction || "",
          modelLadder: req.modelLadder || DEFAULT_EMIT_LADDER,
          maxOutputTokens: req.maxOutputTokens,
          responseFormat: req.responseFormat,
          noSecretEgress,
        });
        return {
          ...res,
          provenance: normalizeProvenance(res.provenance),
          store: false,
          mode: "byok",
        };
      }
      const res = await edgeCall("/api/oracle/emit", {
        input: req.input ?? "",
        systemInstruction: req.systemInstruction || "",
        modelLadder: req.modelLadder || DEFAULT_EMIT_LADDER,
        ...(Number.isInteger(req.mode) ? { mode: req.mode } : {}),
        ...(req.ctx ? { ctx: req.ctx } : {}),
        ...(req.witness ? { witness: req.witness } : {}),
        ...(req.maxOutputTokens ? { maxOutputTokens: req.maxOutputTokens } : {}),
        ...(req.responseFormat ? { responseFormat: req.responseFormat } : {}),
      });
      if (!res.ok) return offlineEmitResult(res.reason || "edge_fallback");
      return res;
    },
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
