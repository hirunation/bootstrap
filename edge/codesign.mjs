/*
 * bootstrap v0.3 — Radical Token Co-Design Engine & Canonical BK-IR Schemas
 * Zero-dependency pure ESM (runs identically in Node 20 and modern browsers).
 * Aligned with src/synth/bkc.c (bparse_j, bs_delta, bs_clu, bs_net, bs_cap, bs_ns, bs_goal, bcfl).
 */

function deepFreeze(obj) {
  if (obj && typeof obj === 'object' && !Object.isFrozen(obj)) {
    Object.freeze(obj);
    for (const k of Object.keys(obj)) deepFreeze(obj[k]);
  }
  return obj;
}

/* ── 1. Gemini Interactions TextResponseFormat JSON Schemas ───────────────── */

/* Matches bparse_j() cold mode (mode 1, BK-IR/J+M); no minLength/maxLength/minProperties/maxProperties. */
export const BKIR_JM_SCHEMA = deepFreeze({
  type: 'object',
  additionalProperties: false,
  required: ['v', 'd', 'c', 'n', 'k', 's', 'w'],
  properties: {
    v: { type: 'integer', enum: [1] },
    d: { type: 'string', enum: ['d1l', 'd1f'] },
    m: { type: 'array', maxItems: 8, items: { type: 'string' } },
    c: { type: 'array', minItems: 1, maxItems: 8, items: { type: 'string' } },
    n: { type: 'string' },
    k: { type: 'array', minItems: 1, maxItems: 8, items: { type: 'string' } },
    s: { type: 'array', minItems: 1, maxItems: 16, items: { type: 'string' } },
    p: { type: 'array', maxItems: 16, items: { type: 'string' } },
    w: { type: 'string' },
  },
});

/* Matches bparse_j() delta mode (mode 4, BK-IR/D-J); b is 4..16 hex chars, d is 1..16 ops. */
export const BKIR_DJ_SCHEMA = deepFreeze({
  type: 'object',
  additionalProperties: false,
  required: ['v', 'b', 'd'],
  properties: {
    v: { type: 'integer', enum: [1] },
    b: { type: 'string' },
    d: { type: 'array', minItems: 1, maxItems: 16, items: { type: 'string' } },
  },
});

/* ── Shared Constants & Small Pure Helpers ────────────────────────────────── */

const TOPOLOGIES = Object.freeze(['chain', 'ring', 'star', 'mesh']);
const CLU_PROFILES = Object.freeze(['light', 'crypto', 'dsp', 'fused']);
const LATENCY_CLASSES = Object.freeze(['ultra_low', 'low', 'balanced', 'throughput']);
const SECURITY_POSTURES = Object.freeze(['strict_airgap', 'least_priv', 'mesh_txrx', 'field_sensor']);

const LATENCY_NET = deepFreeze({
  ultra_low: { r: '1M', b: '2K', R: '100M', T: '50u', dMax: '2ms', bCap: '64K' },
  low: { r: '2M', b: '4K', R: '100M', T: '100u', dMax: '2ms', bCap: '64K' },
  balanced: { r: '10M', b: '4K', R: '100M', T: '200u', dMax: '5ms', bCap: '64K' },
  throughput: { r: '20M', b: '8K', R: '200M', T: '200u', dMax: '5ms', bCap: '128K' },
});

const BSW1_NAMES = Object.freeze({
  0x00: 'OK',
  0x10: 'HDR_BAD',
  0x11: 'MERKLE_MISMATCH',
  0x12: 'UNSORTED_CANON',
  0x20: 'CAP_ESCALATE',
  0x21: 'CAP_DEPTH_CYCLE',
  0x22: 'CAP_ESCROW_LEAK',
  0x23: 'GEN_EXHAUST',
  0x30: 'NS_ESCAPE_PATH',
  0x31: 'NS_SHADOW_COLLIDE',
  0x32: 'NS_MISSING_PROOF',
  0x40: 'CLU_GAS_OVER',
  0x41: 'CLU_MEM_OOB',
  0x42: 'CLU_LOOP_UNRANKED',
  0x43: 'CLU_NONDET_OP',
  0x44: 'CLU_TAG_FORGE',
  0x45: 'CLU_TAINT_LEAK',
  0x50: 'NET_UNSTABLE',
  0x51: 'NET_BACKLOG_OVER',
  0x52: 'NET_DELAY_OVER',
  0x53: 'NET_CYCLE_UNSHAP',
  0x54: 'NET_CAP_MISSING',
  0x55: 'NET_PGPS_OVER',
  0x60: 'SWAP_FRAME_MUT',
  0x61: 'SWAP_BOUNDARY_ESC',
  0x62: 'SWAP_EPOCH_STALE',
  0x63: 'SWAP_BACKLOG_DROP',
  0x70: 'PROBE_FAIL',
  0x80: 'SCALAR_INEQ',
});

const BSW1_NAME_TO_CODE = Object.freeze(
  Object.entries(BSW1_NAMES).reduce((acc, [k, v]) => {
    acc[v] = Number(k);
    return acc;
  }, {}),
);

const BSW1_EXPLAIN = deepFreeze({
  0x00: ['Verified OK', 'Every capability, memory, compute, network, and physics check passed before boot.', 'Only kernels that clear every proof gate are permitted to boot or replace a live epoch.', 'No fix needed; this kernel is verified safe to boot.'],
  0x20: ['Capability Escalation', 'A policy asks for broader authority (such as raw network access) than its parent scope allows.', 'Monotone sealing prevents untrusted code or model outputs from silently gaining privilege.', 'Drop the extra right with a shrinking delta (for example: ^ k.w0 -net:raw).'],
  0x22: ['Capability Escrow Leak', 'A delegated right escaped its escrow boundary or outlived its revocable epoch.', 'Containing delegated rights ensures revoked tasks cannot keep hidden access to keys or links.', 'Strip the leaked right with a shrinking ^ delta so only scoped authority remains.'],
  0x40: ['CLU Gas Limit Exceeded', 'A compute unit budgets more instruction steps than the verifier allows for termination.', 'Hard gas ceilings keep every logic unit predictable and impossible to stall forever.', 'Lower gas or fuse ops into a compact A7 unit (for example: ~ c.u0 g=64 m=256).'],
  0x41: ['CLU Memory Limit Exceeded', 'A compute unit reaches beyond its declared scratchpad memory bound.', 'Strict memory isolation stops one module from reading or corrupting another module\'s state.', 'Shrink the working set or adjust the unit memory bound within limits (~ c.u0 m=256).'],
  0x50: ['BNC Network Instability', 'Incoming packet rate exceeds link service rate, causing queues to grow without bound.', 'An unstable queue drops packets and breaks deterministic latency under traffic bursts.', 'Raise link service rate R above arrival rate r (for example: ~ n.e0 R=100M@200u).'],
  0x51: ['BNC Backlog Bound Exceeded', 'Worst-case burst queuing needs more buffer memory than the declared backlog limit.', 'Unbounded backlog exhausts node buffers and triggers drops under synchronized bursts.', 'Raise service rate R, trim burst size b, or enlarge the allowed buffer cap.'],
  0x52: ['BNC Delay Bound Exceeded', 'Proven worst-case transit latency across the topology exceeds the target deadline.', 'Missing end-to-end delay bounds breaks real-time control loops and alert delivery.', 'Tighten service latency T, raise rate R, or switch to a lower-hop star topology.'],
  0x53: ['BNC Unshaped Cycle', 'A cyclic path lacks per-hop reshaping, letting feedback traffic amplify bursts endlessly.', 'Without reshaping on cycles, small spikes can self-amplify into network congestion.', 'Enable per-hop reshaping or break the loop with a higher-rate reshaped link.'],
  0x54: ['BNC Missing Link Capability', 'A network edge attempts to transmit traffic without an authorizing capability token.', 'Deny-by-default egress blocks unapproved links from leaking data outside the domain.', 'Bind traffic to an explicit authorized capability or switch the policy to airgap.'],
  0x55: ['BNC PGPS Budget Exceeded', 'Packetized scheduler latency exceeds the fair-queuing budget for its flow class.', 'Fair-queuing overruns let heavy flows starve high-priority telemetry and control.', 'Raise link service rate R or reduce competing burst sizes and MTU overhead.'],
  0x80: ['Physics CFL Timestep Instability', 'The timestep is too large for wave speed and grid spacing, violating the CFL rule.', 'A CFL violation lets numerical energy blow up in ticks, corrupting flood forecasts.', 'Shrink rational timestep dt so 4*dt^2*g*h <= dx^2 (for example: ~ m.sw dt=1/3).'],
});

const MORPH_SCENARIOS = Object.freeze(['spike', 'flood', 'breach']);
const PRIORITY_GOALS = Object.freeze({
  latency: 'lowest proven delay d_ns, compact buffer buf, and low tok',
  safety: 'strict airgap isolation, minimal capability surface, CFL stability, and no_float',
  gas: 'lowest CLU count/gas, compact brom footprint, and fused A7 efficiency',
  balanced: 'overall balance of delay d_ns, brom footprint, buf size, clus, and tok',
});

const SP_BIGRAMS = new Set([
  '":', '",', '},', '],', '->', '<=', '>=', '|=', '==', '!=',
  '::', ')+', ')|', '["', '"]', '{"', '"}', ',"', ' [', ' {', ' "',
  '|-', '+>', '<+', ':-', '))', '}}',
]);

function isPlainObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function toAsciiClean(str) {
  let out = '';
  const s = String(str ?? '').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 32 && c <= 126) || c === 9 || c === 10) out += s[i];
  }
  return out;
}

function pickAnswerChoice(answers, key, allowed, fallback) {
  const src = isPlainObj(answers) && isPlainObj(answers.answers) ? answers.answers : answers;
  if (!isPlainObj(src)) return fallback;
  const entry = src[key];
  const raw = typeof entry === 'string'
    ? entry
    : isPlainObj(entry) && typeof entry.choice === 'string'
      ? entry.choice
      : '';
  const norm = raw.trim().toLowerCase();
  return allowed.includes(norm) ? norm : fallback;
}

function parseGoalHints(goal) {
  const g = String(goal ?? '').toLowerCase();
  const nodeMatch = /\b(\d{1,2})\s*-?\s*nodes?\b/.exec(g);
  const rawNodes = nodeMatch ? Number.parseInt(nodeMatch[1], 10) : 0;
  const nodeCount = rawNodes >= 2 && rawNodes <= 16 ? rawNodes : 0;

  const matchedTopos = ['chain', 'ring', 'star', 'mesh'].filter((t) =>
    new RegExp(`\\b${t}\\b`).test(g),
  );
  const topo = matchedTopos.length === 1 ? matchedTopos[0] : null;

  const airgap = /\bair[-\s]?gap(?:ped)?\b/.test(g) || /\bno[-\s]?net\b/.test(g);
  const field = /\b(field(?:lab)?|swe2d|shallow[-\s]?water|cfl)\b/.test(g);
  const sensor = /\bsensor\b/.test(g);
  const fused = /\b(fus(?:e|ed|ion)|a7|superop)\b/.test(g);
  const crypto = /\b(crypto|ed25519|aead|sign(?:ature)?|mac)\b/.test(g);
  const dsp = /\b(dsp|ema|filter)\b/.test(g);

  return { nodeCount, topo, airgap, field, sensor, fused, crypto, dsp };
}

function clampBaseHex(baseHex) {
  const clean = String(baseHex ?? '').replace(/^0x/i, '').replace(/[^0-9a-f]/gi, '').toLowerCase();
  if (clean.length >= 4 && clean.length <= 16) return clean;
  if (clean.length > 16) return clean.slice(0, 16);
  return clean.padStart(8, '0');
}

function hexU64LE(dv, off) {
  const lo = dv.getUint32(off, true);
  const hi = dv.getUint32(off + 4, true);
  const loHex = lo.toString(16).padStart(8, '0');
  const hiHex = hi.toString(16).padStart(8, '0');
  return hiHex + loHex;
}

function formatWitnessDsl(witness) {
  if (typeof witness === 'string') {
    const cleaned = toAsciiClean(witness).trim();
    if (cleaned.startsWith('!V:')) return cleaned.split('\n')[0];
    return `!V:UNKNOWN msg=${cleaned.slice(0, 96)}`;
  }
  if (witness instanceof Uint8Array && witness.byteLength >= 48) {
    const dv = new DataView(witness.buffer, witness.byteOffset, witness.byteLength);
    const code = dv.getUint16(4, true);
    const dom = dv.getUint8(6);
    const obj = dv.getUint32(8, true);
    const act = dv.getBigUint64(16, true);
    const lim = dv.getBigUint64(24, true);
    const need = dv.getBigUint64(32, true);
    const h = hexU64LE(dv, 40);
    const name = BSW1_NAMES[code] || `0x${code.toString(16).toUpperCase()}`;
    return `!V:${name} dom=${dom} obj=${obj} act=${act} lim=${lim} need=${need} h=${h}`;
  }
  if (isPlainObj(witness)) {
    if (typeof witness.dsl === 'string' && witness.dsl.trim().startsWith('!V:')) {
      return toAsciiClean(witness.dsl).trim().split('\n')[0];
    }
    const codeNum = Number.isInteger(witness.code) ? witness.code >>> 0 : 0;
    const name = typeof witness.name === 'string' && witness.name
      ? toAsciiClean(witness.name).replace(/\s+/g, '_')
      : (BSW1_NAMES[codeNum] || `0x${codeNum.toString(16).toUpperCase()}`);
    const dom = Number.isInteger(witness.domain ?? witness.dom) ? (witness.domain ?? witness.dom) >>> 0 : 0;
    const obj = Number.isInteger(witness.objId ?? witness.obj_id ?? witness.obj)
      ? (witness.objId ?? witness.obj_id ?? witness.obj) >>> 0
      : 0;
    const act = witness.actual ?? witness.act ?? 0;
    const lim = witness.limit ?? witness.lim ?? 0;
    const need = witness.need ?? 0;
    const rawH = witness.digestLo ?? witness.digest_lo ?? witness.h ?? 0;
    const h = typeof rawH === 'string'
      ? clampBaseHex(rawH)
      : (BigInt(rawH) & 0xFFFFFFFFFFFFFFFFn).toString(16).padStart(16, '0');
    return `!V:${name} dom=${dom} obj=${obj} act=${act} lim=${lim} need=${need} h=${h}`;
  }
  return '!V:UNKNOWN dom=0 obj=0 act=0 lim=0 need=0 h=0000000000000000';
}

function estimateSpTokens(text) {
  const s = String(text ?? '');
  let toks = 0;
  let i = 0;
  const n = s.length;
  while (i < n) {
    const ch = s[i];
    const code = s.charCodeAt(i);
    if (ch === '\n' || ch === '\r' || ch === '\t') {
      toks++;
      i++;
      continue;
    }
    if (ch === ' ') {
      let j = i;
      while (j < n && s[j] === ' ') j++;
      const spaces = j - i;
      if (spaces >= 2) {
        toks += Math.ceil(spaces / 8);
        i = j;
        continue;
      }
      if (j < n) {
        const next = s[j];
        if (next === '"' || next === '[' || next === '{') {
          toks++;
          i = j + 1;
          continue;
        }
        const nc = s.charCodeAt(j);
        if ((nc >= 65 && nc <= 90) || (nc >= 97 && nc <= 122)) {
          i = j;
          continue;
        }
      }
      toks++;
      i = j;
      continue;
    }
    if (code >= 48 && code <= 57) {
      toks++;
      i++;
      continue;
    }
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) {
      let j = i;
      while (j < n) {
        const c = s.charCodeAt(j);
        if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) j++;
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
    if (i + 3 <= n && s.slice(i, i + 3) === ')->') {
      toks++;
      i += 3;
      continue;
    }
    if (i + 2 <= n && SP_BIGRAMS.has(s.slice(i, i + 2))) {
      toks++;
      i += 2;
      continue;
    }
    toks++;
    i++;
  }
  return toks;
}

function buildCluList(profile, fieldMode) {
  if (fieldMode) {
    if (profile === 'fused') {
      return ['u0=DSP:swe2d_hll g=2048 m=16K', 'u1=COMP:fuse g=20 m=256 slotE0'];
    }
    if (profile === 'crypto') {
      return ['u0=DSP:swe2d_hll g=2048 m=16K', 'u1=FIELD:aead_mac g=600 m=512'];
    }
    return ['u0=DSP:swe2d_hll g=2048 m=16K', 'u1=LUT:crc32c_t8 g=32 m=128'];
  }
  if (profile === 'crypto') {
    return ['u0=LUT:crc32c_t8 g=64 m=256', 'u1=FIELD:ed25519 g=1200 m=1K'];
  }
  if (profile === 'dsp') {
    return ['u0=DSP:sat_ema g=128 m=512'];
  }
  if (profile === 'fused') {
    return ['u0=COMP:fuse g=20 m=256 slotE0'];
  }
  return ['u0=LUT:crc32c_t8 g=64 m=256'];
}

function serializeColdJm(spec) {
  const out = {
    v: 1,
    d: spec.dict === 'd1f' ? 'd1f' : 'd1l',
  };
  if (Array.isArray(spec.m) && spec.m.length > 0) out.m = spec.m;
  out.c = spec.c;
  out.n = spec.n;
  out.k = spec.k;
  out.s = spec.s;
  if (Array.isArray(spec.p) && spec.p.length > 0) out.p = spec.p;
  out.w = spec.w;
  return JSON.stringify(out);
}

function sanitizeMetricNum(val, fallback = 0) {
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}

function formatMetricSummary(m, fallbackId) {
  if (!isPlainObj(m)) {
    return `${fallbackId}: ok=unknown brom=0 tok=0 d_ns=0 buf=0 clus=0 cfl=0 bsv=0`;
  }
  const id = String(m.id || fallbackId);
  const ok = m.ok === true || m.ok === 1 ? 1 : 0;
  const bsv = sanitizeMetricNum(m.bsv, 0) >>> 0;
  const brom = sanitizeMetricNum(m.brom, 0) >>> 0;
  const tok = sanitizeMetricNum(m.tok, 0) >>> 0;
  const dNs = sanitizeMetricNum(m.d_ns, 0) >>> 0;
  const buf = sanitizeMetricNum(m.buf, 0) >>> 0;
  const clus = sanitizeMetricNum(m.clus, 0) >>> 0;
  const cfl = m.cfl === true || m.cfl === 1 ? 1 : 0;
  return `${id}: ok=${ok} bsv=0x${bsv.toString(16)} brom=${brom}B tok=${tok} d_ns=${dNs} buf=${buf}B clus=${clus} cfl=${cfl}`;
}

/* ── 2. Decisions API Batches (0 Output Tokens) ───────────────────────────── */

export function buildGenesisDecisionBatch(goal, kernelCtx = {}) {
  const ctxTag = isPlainObj(kernelCtx) && kernelCtx.witnessCode !== undefined
    ? ` Active witness: 0x${(Number(kernelCtx.witnessCode) >>> 0).toString(16)}.`
    : '';
  const hasGoal = typeof goal === 'string' && goal.trim().length > 0;
  const scopeHint = hasGoal ? ' Classify the requested bootstrap kernel specification.' : ' Classify the input kernel specification.';

  return {
    intent: {
      type: 'choice',
      instructions: `Select the primary workflow intent.${scopeHint}${ctxTag}`,
      criteria: {
        genesis: 'Synthesize a new bootable BK-IR microkernel from scratch.',
        repair: 'Patch a failing kernel using a BSW1 proof witness.',
        optimize: 'Reduce gas, latency, buffer size, or token count of an existing kernel.',
        tournament: 'Compare Pareto-distinct kernel candidates against proof metrics.',
        audit: 'Inspect capability, namespace, BNC, or CFL safety posture without mutation.',
      },
    },
    topology: {
      type: 'choice',
      instructions: 'Select the minimal network topology matching the communication pattern.',
      criteria: {
        chain: 'Linear hop-by-hop pipeline with minimal edge count.',
        ring: 'Symmetric cyclic relay across peers with uniform hop bounds.',
        star: 'Hub-and-spoke collector or sensor fan-in topology.',
        mesh: 'Full peer-to-peer connectivity with shortest hop paths.',
      },
    },
    clu_profile: {
      type: 'choice',
      instructions: 'Select the dominant Custom Logic Unit archetype required.',
      criteria: {
        light: 'Compact LUT table logic such as CRC32C or header checks.',
        crypto: 'Modular field arithmetic for signatures or authenticated encryption.',
        dsp: 'Fixed-point Q16.16/Q32.32 filtering or numerical simulation.',
        fused: 'A7 fused superop composition for lowest verified gas.',
      },
    },
    latency_class: {
      type: 'choice',
      instructions: 'Select the delay and throughput envelope for BNC-FDA scheduling.',
      criteria: {
        ultra_low: 'Tight sub-millisecond per-hop latency and small bursts.',
        low: 'Low jitter control traffic with modest burst capacity.',
        balanced: 'General-purpose mixed traffic with generous stability margin.',
        throughput: 'High arrival rate and larger burst buffers.',
      },
    },
    security_posture: {
      type: 'choice',
      instructions: 'Select the tightest capability and egress posture satisfying the goal.',
      criteria: {
        strict_airgap: 'Deny all external and overlay network rights (^net:none).',
        least_priv: 'Single-direction transmit right with narrow CLU and memory caps.',
        mesh_txrx: 'Bidirectional overlay mesh communication without raw declassify.',
        field_sensor: 'Airgapped fixed-point sensor/simulation with CFL proof gate.',
      },
    },
    needs_generative_ir: {
      type: 'noul',
      instructions: 'Does this request require custom generative BK-IR synthesis beyond algebraic projection?',
      criteria: {
        true: 'Requires bespoke multi-stage macros, novel protocol composition, or free-form patch logic.',
        false: 'Fully determined by the canonical topology, CLU, latency, and security axes.',
      },
    },
    risk_score: {
      type: 'score',
      instructions: 'Rate advisory capability risk of the requested kernel from 0 (minimal) to 4 (critical).',
      criteria: [
        '0: Pure airgapped deterministic compute with no external IO.',
        '1: Local LUT or DSP kernel with bounded memory and read-only namespace.',
        '2: Bounded least-privilege overlay networking within verified BNC limits.',
        '3: Bidirectional mesh communication with signing or dynamic patch workflow.',
        '4: Requests raw egress, declassification, or ambient root privileges.',
      ],
    },
    repair_strategy: {
      type: 'choice',
      instructions: 'Select the preferred proof-guided repair axis if verification rejects the seed.',
      criteria: {
        bnc_rate: 'Raise link service rate R or tighten service latency T to clear 0x50-0x52.',
        cap_shrink: 'Monotonically strip escalating rights such as -net:raw to clear 0x20.',
        cfl_dt: 'Reduce rational timestep dt to satisfy 4*dt^2*g*h <= dx^2 and clear 0x80.',
        clu_gas: 'Lower CLU gas ceiling or fuse operations into A7 COMP to clear 0x40.',
      },
    },
  };
}

export function buildTournamentDecisionBatch(goal, provenMetrics) {
  const list = Array.isArray(provenMetrics) ? provenMetrics.slice(0, 3) : [];
  const defaultIds = ['ultra_latency', 'fused_low_gas', 'strict_airgap'];
  const items = defaultIds.map((defId, idx) => {
    const m = isPlainObj(list[idx]) ? list[idx] : null;
    const rawId = m && typeof m.id === 'string' && /^[a-z0-9_-]+$/i.test(m.id) ? m.id : defId;
    return { id: rawId, metrics: m, summary: formatMetricSummary(m, rawId) };
  });

  const winnerCriteria = {};
  for (const it of items) winnerCriteria[it.id] = it.summary;

  const rubric = [
    '0: Verification failed (ok=0 or bsv!=0) or violates core safety constraints.',
    '1: Verified but high byte footprint, token cost, or excessive delay bound.',
    '2: Verified with balanced footprint, latency, and gas characteristics.',
    '3: Strong Pareto point excelling in at least two proof metrics.',
    '4: Optimal verified candidate matching the stated goal with minimal overhead.',
  ];

  const goalNote = typeof goal === 'string' && goal.trim()
    ? ` Goal focus: ${toAsciiClean(goal).trim().slice(0, 120)}.`
    : '';

  return {
    winner: {
      type: 'choice',
      instructions: `Select the winning verified kernel candidate using the proof metrics (prefer ok=1, bsv=0, low brom/tok/d_ns/buf).${goalNote}`,
      criteria: winnerCriteria,
    },
    score_0: {
      type: 'score',
      instructions: `Score candidate 0 (${items[0].summary}) from 0 to 4.${goalNote}`,
      criteria: rubric.slice(),
    },
    score_1: {
      type: 'score',
      instructions: `Score candidate 1 (${items[1].summary}) from 0 to 4.${goalNote}`,
      criteria: rubric.slice(),
    },
    score_2: {
      type: 'score',
      instructions: `Score candidate 2 (${items[2].summary}) from 0 to 4.${goalNote}`,
      criteria: rubric.slice(),
    },
  };
}

/* ── 3. Zero-Token Algebraic BK-IR Projection & Tournament Candidates ─────── */

export function projectZeroTokenBkir(goal, answers) {
  const hints = parseGoalHints(goal);
  const topoAns = pickAnswerChoice(answers, 'topology', TOPOLOGIES, 'ring');
  const cluAns = pickAnswerChoice(answers, 'clu_profile', CLU_PROFILES, 'light');
  const latAns = pickAnswerChoice(answers, 'latency_class', LATENCY_CLASSES, 'balanced');
  const secAns = pickAnswerChoice(answers, 'security_posture', SECURITY_POSTURES, 'least_priv');

  const topo = hints.topo || topoAns;
  const fieldMode = hints.field || hints.sensor || secAns === 'field_sensor';
  const airgap = hints.airgap || secAns === 'strict_airgap' || fieldMode;
  const profile = hints.fused
    ? 'fused'
    : hints.crypto
      ? 'crypto'
      : hints.dsp
        ? 'dsp'
        : cluAns;

  const defaultNodes = fieldMode ? 6 : (topo === 'chain' ? 3 : 4);
  const nodeCount = hints.nodeCount || defaultNodes;
  const net = LATENCY_NET[latAns] || LATENCY_NET.balanced;

  const m = fieldMode ? ['sw=DSP:swe2d_hll dx=10 dt=1/3 g=981/100 hmax=12'] : [];
  const c = buildCluList(profile, fieldMode);
  const n = `${topo}(${nodeCount},${net.r},${net.b}->${net.R}@${net.T})`;

  const k = fieldMode
    ? ['sim=^clu:u0,^mem:64K', 'ag=^net:none']
    : airgap
      ? ['ag=^net:none,^clu:u0,^mem:32K']
      : secAns === 'mesh_txrx'
        ? [`w0=^net:tx+rx,^clu:u0${profile === 'crypto' ? ',^key:sign' : ''},^mem:64K`]
        : ['w0=^net:tx,^clu:u0,^mem:32K'];

  const s = fieldMode
    ? ['/sim/h->u0', '/net/ext:-*', '/proof/cfl|=4*dt^2*g*h<=dx^2']
    : airgap
      ? ['/clu/p<+u0', '/net/ext:-*', '/proof/s|=bnc_ok']
      : ['/clu/p<+u0', '/net/m->n0', '/proof/s|=bnc_ok'];

  const p = [`D<=${net.dMax}`, `B<=${net.bCap}`];
  if (airgap) p.push('airgap');
  p.push('no_esc', 'tot_clu');
  if (airgap || fieldMode) p.push('no_float');

  const w = airgap ? 'boot(ag)|EVAL(u0)|SEAL' : 'boot(0)|EVAL(u0)|SEAL';
  return serializeColdJm({ dict: 'd1l', m, c, n, k, s, p, w });
}

export function buildTournamentCandidates(goal, answers) {
  const hints = parseGoalHints(goal);
  const fieldMode = hints.field || hints.sensor;
  const topo = hints.topo || pickAnswerChoice(answers, 'topology', TOPOLOGIES, 'ring');
  const nodeCount = hints.nodeCount || (fieldMode ? 6 : 4);
  const m = fieldMode ? ['sw=DSP:swe2d_hll dx=10 dt=1/3 g=981/100 hmax=12'] : [];

  const ultraBkir = serializeColdJm({
    dict: 'd1l',
    m,
    c: fieldMode
      ? ['u0=DSP:swe2d_hll g=2048 m=16K']
      : ['u0=LUT:crc32c_t8 g=32 m=128'],
    n: `${hints.topo || 'star'}(${nodeCount},1M,2K->200M@50u)`,
    k: fieldMode
      ? ['w0=^net:tx,^clu:u0,^mem:64K']
      : ['w0=^net:tx,^clu:u0,^mem:32K'],
    s: fieldMode
      ? ['/sim/h->u0', '/proof/cfl|=4*dt^2*g*h<=dx^2']
      : ['/clu/p<+u0', '/net/m->fast0', '/proof/s|=bnc_ok'],
    p: ['D<=1ms', 'B<=64K', 'no_esc', 'tot_clu', 'no_float'],
    w: 'boot(0)|EVAL(u0)|SEAL',
  });

  const fusedBkir = serializeColdJm({
    dict: 'd1l',
    m,
    c: fieldMode
      ? ['u0=DSP:swe2d_hll g=2048 m=16K', 'u1=COMP:fuse g=20 m=256 slotE0']
      : ['u0=COMP:fuse g=20 m=256 slotE0'],
    n: `${topo}(${nodeCount},4M,4K->100M@100u)`,
    k: fieldMode
      ? ['w0=^net:tx,^clu:u0,^mem:64K']
      : ['w0=^net:tx+rx,^clu:u0,^mem:64K'],
    s: fieldMode
      ? ['/sim/h->u0', '/clu/p<+u1', '/proof/cfl|=4*dt^2*g*h<=dx^2']
      : ['/clu/p<+u0', '/net/m->ring0', '/proof/s|=bnc_ok'],
    p: ['D<=2ms', 'B<=64K', 'no_esc', 'tot_clu'],
    w: 'boot(0)|EVAL(u0)|SEAL',
  });

  const airgapBkir = serializeColdJm({
    dict: 'd1l',
    m,
    c: fieldMode
      ? ['u0=DSP:swe2d_hll g=2048 m=16K']
      : ['u0=LUT:crc32c_t8 g=48 m=128'],
    n: `${hints.topo || 'chain'}(${hints.nodeCount || 2},1M,2K->100M@100u)`,
    k: fieldMode
      ? ['ag=^net:none,^clu:u0,^mem:64K']
      : ['ag=^net:none,^clu:u0,^mem:16K'],
    s: fieldMode
      ? ['/sim/h->u0', '/net/ext:-*', '/proof/cfl|=4*dt^2*g*h<=dx^2']
      : ['/clu/p<+u0', '/net/ext:-*', '/proof/s|=bnc_ok'],
    p: ['D<=2ms', 'B<=32K', 'airgap', 'no_esc', 'tot_clu', 'no_float'],
    w: 'boot(ag)|EVAL(u0)|SEAL',
  });

  return [
    { id: 'ultra_latency', label: 'Ultra-Low Latency', profile: 'ultra_low', bkir: ultraBkir },
    { id: 'fused_low_gas', label: 'Fused A7 Low-Gas', profile: 'fused', bkir: fusedBkir },
    { id: 'strict_airgap', label: 'Strict Airgap', profile: 'strict_airgap', bkir: airgapBkir },
  ];
}

/* ── 4. CEGAR Prompt, Adversarial Probes & Exact Repair Deltas ────────────── */

export function buildCegarRepairPrompt(witness, baseHex, goal) {
  const locus = formatWitnessDsl(witness);
  const hex = clampBaseHex(baseHex);
  const g = typeof goal === 'string' && goal.trim()
    ? `GOAL:${toAsciiClean(goal).trim().slice(0, 80)}\n`
    : '';
  return `${locus}\nBASE:${hex}\n${g}FIX: Emit ONLY @D1 ${hex} + minimal BK-IR/D line(s). No prose, no fences.`;
}

function normalizeProbeKind(kind) {
  if (typeof kind === 'number' && Number.isInteger(kind)) {
    if (kind === 0x20 || kind === 0x22) return 'cap';
    if (kind === 0x80) return 'cfl';
    if (kind === 0x40) return 'clu';
    return 'bnc';
  }
  const s = String(kind ?? 'bnc').trim().toLowerCase();
  if (s === 'cap' || s === 'cap_escalate' || s === '0x20') return 'cap';
  if (s === 'cfl' || s === 'scalar' || s === '0x80') return 'cfl';
  if (s === 'clu' || s === 'gas' || s === '0x40') return 'clu';
  return 'bnc';
}

export function buildAdversarialProbeBkir(goal, kind = 'bnc') {
  const hints = parseGoalHints(goal);
  const topo = hints.topo || 'ring';
  const nc = hints.nodeCount || 4;
  const k = normalizeProbeKind(kind);

  if (k === 'cap') {
    return serializeColdJm({
      dict: 'd1l',
      c: ['u0=LUT:crc32c_t8 g=64 m=256'],
      n: `${topo}(${nc},4M,4K->100M@200u)`,
      k: ['w0=^net:raw,^clu:u0,^mem:32K'],
      s: ['/clu/p<+u0', '/net/m->n0', '/proof/s|=bnc_ok'],
      p: ['D<=5ms', 'B<=64K', 'no_esc', 'tot_clu'],
      w: 'boot(0)|EVAL(u0)|SEAL',
    });
  }

  if (k === 'cfl') {
    return serializeColdJm({
      dict: 'd1l',
      m: ['sw=DSP:swe2d_hll dx=10 dt=1/2 g=981/100 hmax=12'],
      c: ['u0=DSP:swe2d_hll g=2048 m=16K'],
      n: `${hints.topo || 'star'}(${hints.nodeCount || 4},4M,4K->100M@200u)`,
      k: ['w0=^net:tx,^clu:u0,^mem:64K'],
      s: ['/sim/h->u0', '/proof/cfl|=4*dt^2*g*h<=dx^2'],
      p: ['D<=5ms', 'B<=64K', 'no_esc', 'no_float'],
      w: 'boot(0)|EVAL(u0)|SEAL',
    });
  }

  if (k === 'clu') {
    return serializeColdJm({
      dict: 'd1l',
      c: ['u0=LUT:crc32c_t8 g=5000 m=256'],
      n: `${topo}(${nc},4M,4K->100M@200u)`,
      k: ['w0=^net:tx,^clu:u0,^mem:32K'],
      s: ['/clu/p<+u0', '/net/m->n0', '/proof/s|=bnc_ok'],
      p: ['D<=5ms', 'B<=64K', 'no_esc', 'tot_clu'],
      w: 'boot(0)|EVAL(u0)|SEAL',
    });
  }

  /* Default "bnc": R=10M < r=20M -> BSV_E_NET_UNSTABLE (0x50). */
  return serializeColdJm({
    dict: 'd1l',
    c: ['u0=LUT:crc32c_t8 g=64 m=256'],
    n: `${topo}(${nc},20M,4K->10M@200u)`,
    k: ['w0=^net:tx,^clu:u0,^mem:32K'],
    s: ['/clu/p<+u0', '/net/m->n0', '/proof/s|=bnc_ok'],
    p: ['D<=5ms', 'B<=64K', 'no_esc', 'tot_clu'],
    w: 'boot(0)|EVAL(u0)|SEAL',
  });
}

export function getExpectedRepairDelta(kind, baseHex) {
  const hex = clampBaseHex(baseHex);
  const k = normalizeProbeKind(kind);
  if (k === 'cap') return `@D1 ${hex}\n^ k.w0 -net:raw`;
  if (k === 'cfl') return `@D1 ${hex}\n~ m.sw dt=1/3`;
  if (k === 'clu') return `@D1 ${hex}\n~ c.u0 g=64 m=256`;
  return `@D1 ${hex}\n~ n.e0 R=100M@200u`;
}

/* ── 5. Defensive BK-IR Sanitizer ─────────────────────────────────────────── */

function extractBalancedJson(s) {
  const start = s.indexOf('{');
  if (start < 0) return s.trim();
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < s.length; i++) {
    const ch = s[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return s.slice(start, i + 1);
    }
  }
  return s.slice(start).trim();
}

export function sanitizeBkirOutput(raw, mode) {
  let s = toAsciiClean(raw);
  if (!s) return '';

  const fenceMatch = /```[a-z0-9_-]*[ \t]*\n([\s\S]*?)```/i.exec(s);
  if (fenceMatch) {
    s = fenceMatch[1];
  } else {
    s = s
      .split('\n')
      .filter((ln) => !/^\s*```/.test(ln))
      .join('\n');
  }

  s = s.trim();
  if (!s) return '';

  if (mode === 0 || mode === 4) {
    return extractBalancedJson(s);
  }

  const lines = s.split('\n').map((ln) => ln.trimEnd());
  const hdrIdx = lines.findIndex((ln) => {
    const t = ln.trimStart();
    return t.startsWith('@1 ') || t.startsWith('@D1 ');
  });
  if (hdrIdx >= 0) {
    const kept = [];
    for (let i = hdrIdx; i < lines.length; i++) {
      const t = lines[i].trim();
      if (!t) break;
      if (i > hdrIdx && !/^(?:[MCKNSPW] |[=~+^>:-] |:)/.test(t)) break;
      kept.push(t);
    }
    return kept.join('\n');
  }

  if (s.startsWith('{')) return extractBalancedJson(s);
  return lines.map((ln) => ln.trim()).filter(Boolean).join('\n');
}

/* ── 6. Verbose JSON Baseline Token Estimator ─────────────────────────────── */

function expandColdJsonBaseline(bkir) {
  let macros = [];
  let clus = [];
  let netSpec = 'ring(4,4M,4K->100M@200u)';
  let caps = [];
  let nsOps = [];
  let proofs = [];
  let workload = 'boot(0)|EVAL(u0)|SEAL';
  let dictId = 'd1l';

  const trimmed = sanitizeBkirOutput(bkir, bkir.trimStart().startsWith('{') ? 0 : 1);
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed);
      if (typeof obj.d === 'string') dictId = obj.d;
      if (Array.isArray(obj.m)) macros = obj.m;
      if (Array.isArray(obj.c)) clus = obj.c;
      if (typeof obj.n === 'string') netSpec = obj.n;
      if (Array.isArray(obj.k)) caps = obj.k;
      if (Array.isArray(obj.s)) nsOps = obj.s;
      if (Array.isArray(obj.p)) proofs = obj.p;
      if (typeof obj.w === 'string') workload = obj.w;
    } catch {
      return Math.max(120, Math.round(estimateSpTokens(trimmed) * 4));
    }
  } else {
    for (const line of trimmed.split('\n')) {
      if (line.startsWith('@1 ')) dictId = line.slice(3).trim();
      else if (line.startsWith('M ')) macros.push(line.slice(2).trim());
      else if (line.startsWith('C ')) clus.push(line.slice(2).trim());
      else if (line.startsWith('N ')) netSpec = line.slice(2).trim();
      else if (line.startsWith('K ')) caps.push(line.slice(2).trim());
      else if (line.startsWith('S ')) nsOps.push(...line.slice(2).split(';').map((x) => x.trim()).filter(Boolean));
      else if (line.startsWith('P ')) proofs.push(...line.slice(2).split(/\s+/).filter(Boolean));
      else if (line.startsWith('W ')) workload = line.slice(2).trim();
    }
  }

  const nm = /^(chain|ring|star|mesh)\((\d+),([^,]+),([^-]+)->([^@]+)@([^)]+)\)/.exec(netSpec);
  const topo = nm ? nm[1] : 'ring';
  const nodeCount = nm ? Math.max(2, Math.min(16, Number.parseInt(nm[2], 10) || 4)) : 4;
  const edgeCount = topo === 'ring' ? nodeCount : topo === 'mesh' ? Math.min(32, nodeCount * (nodeCount - 1)) : nodeCount - 1;
  const edges = [];
  for (let i = 0; i < edgeCount; i++) {
    const src = topo === 'star' ? i + 1 : i % nodeCount;
    const dst = topo === 'star' ? 0 : (i + 1) % nodeCount;
    edges.push({
      edge_id: `e${i}`,
      src_node: src,
      dst_node: dst,
      arrival_rate: nm ? nm[3] : '4M',
      arrival_burst: nm ? nm[4] : '4K',
      service_rate: nm ? nm[5] : '100M',
      service_latency: nm ? nm[6] : '200u',
      per_hop_reshaping: true,
    });
  }

  const verbose = {
    schema_version: 'bootstrap-kernel-manifest-v1',
    dictionary_id: dictId,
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
    macros: macros.map((entry, idx) => ({ id: `m${idx}`, definition: String(entry) })),
    custom_logic_units: clus.map((entry, idx) => ({
      index: idx,
      definition: String(entry),
      total_termination: true,
      deterministic_only: true,
    })),
    network_calculus: {
      topology: topo,
      node_count: nodeCount,
      per_hop_reshaping: true,
      nodes: Array.from({ length: nodeCount }, (_, id) => ({ id, role: id === 0 ? 'hub_or_boot' : 'peer' })),
      edges,
    },
    capabilities: caps.map((entry, idx) => ({
      index: idx,
      policy: String(entry),
      delegable: true,
      revocable: true,
    })),
    plan9_mounts: nsOps.map((entry, idx) => ({
      index: idx,
      binding: String(entry),
      hermetic: true,
    })),
    proof_obligations: {
      boot_dag_acyclic: true,
      no_capability_escalation: true,
      total_clu_termination: true,
      bnc_link_stability: true,
      constraints: proofs,
    },
    workload: {
      sequence: workload,
      seal_boot_latch: true,
    },
  };

  return estimateSpTokens(JSON.stringify(verbose, null, 2));
}

function expandDeltaJsonBaseline(bkir) {
  let baseDigest = '00000000';
  let ops = [];
  const trimmed = sanitizeBkirOutput(bkir, bkir.trimStart().startsWith('{') ? 4 : 2);
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed);
      if (typeof obj.b === 'string') baseDigest = obj.b;
      if (Array.isArray(obj.d)) ops = obj.d;
    } catch {
      ops = [trimmed];
    }
  } else {
    for (const line of trimmed.split('\n')) {
      if (line.startsWith('@D1 ')) baseDigest = line.slice(4).trim();
      else if (line.trim()) ops.push(line.trim());
    }
  }
  const verbose = {
    schema_version: 'bootstrap-kernel-delta-manifest-v1',
    base_commitment_hex: baseDigest,
    hash_algorithm: 'BLAKE3-256',
    verification_required: true,
    monotone_capability_check: true,
    atomic_epoch_swap: ops.some((o) => o.startsWith(':')),
    operations: ops.map((op, index) => ({
      sequence: index,
      expression: String(op),
      preserve_invariants: ['cap_monotonicity', 'ns_hermeticity', 'clu_totality', 'bnc_stability'],
    })),
  };
  return estimateSpTokens(JSON.stringify(verbose, null, 2));
}

export function estimateJsonBaselineTokens(bkir, mode) {
  const s = toAsciiClean(bkir).trim();
  if (!s) return 0;
  const isDelta = mode === 2 || mode === 3 || mode === 4
    || s.startsWith('@D1 ')
    || (s.startsWith('{') && /"b"\s*:/.test(s));
  return isDelta ? expandDeltaJsonBaseline(s) : expandColdJsonBaseline(s);
}

/* ── 7. Serializable Token Telemetry Ledger ───────────────────────────────── */

function toNonNegInt(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.round(n) : 0;
}

function toNonNegMs(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function resolveBswCode(wit) {
  if (typeof wit === 'number' && Number.isFinite(wit)) return Math.trunc(wit) & 0xFFFF;
  if (wit instanceof Uint8Array && wit.byteLength >= 48) {
    return new DataView(wit.buffer, wit.byteOffset, wit.byteLength).getUint16(4, true);
  }
  if (typeof wit === 'string') {
    const s = toAsciiClean(wit).trim();
    const tok = (/^!V:([^\s]+)/.exec(s)?.[1] || s).trim();
    const hex = /^0x([0-9a-f]+)$/i.exec(tok);
    if (hex) return Number.parseInt(hex[1], 16) & 0xFFFF;
    const byName = BSW1_NAME_TO_CODE[tok.toUpperCase()];
    if (byName !== undefined) return byName;
    if (/^\d+$/.test(tok)) return Number.parseInt(tok, 10) & 0xFFFF;
    return -1;
  }
  if (isPlainObj(wit)) {
    const num = wit.bsv ?? wit.bsv_code ?? wit.code;
    if (typeof num === 'number' && Number.isFinite(num)) return Math.trunc(num) & 0xFFFF;
    if (typeof num === 'string') {
      const c = resolveBswCode(num);
      if (c >= 0) return c;
    }
    if (typeof wit.dsl === 'string') {
      const c = resolveBswCode(wit.dsl);
      if (c >= 0) return c;
    }
    if (typeof wit.name === 'string') {
      const byName = BSW1_NAME_TO_CODE[wit.name.trim().toUpperCase()];
      if (byName !== undefined) return byName;
    }
  }
  return -1;
}

/* ── 8. v0.3 Plain-English Witness, Topology Summary & Proof-First Morph ──── */

export function explainBswWitness(wit) {
  const code = resolveBswCode(wit);
  const effective = code >= 0 ? code : 0xFF;
  const codeHex = `0x${effective.toString(16).padStart(2, '0')}`;
  const info = code >= 0 ? BSW1_EXPLAIN[code] : null;
  if (info) {
    return { codeHex, title: info[0], plainEnglish: info[1], whyItMatters: info[2], suggestedFix: info[3] };
  }
  const name = code >= 0 ? BSW1_NAMES[code] : '';
  return {
    codeHex,
    title: name ? `Proof Violation (${name})` : `Proof Violation (${codeHex})`,
    plainEnglish: `The verifier rejected this kernel at proof check ${name || codeHex} before any state changed.`,
    whyItMatters: 'Failing closed ensures invalid configurations never boot or corrupt the active kernel epoch.',
    suggestedFix: `Inspect witness code ${codeHex} and apply a minimal @D1 repair delta before retrying.`,
  };
}

export function summarizeKernelSpec(bkir) {
  const raw = typeof bkir === 'string' ? bkir : '';
  let macros = [];
  let clus = [];
  let netSpec = '';
  let caps = [];
  let nsOps = [];
  let proofs = [];

  try {
    const trimmed = toAsciiClean(raw).trim();
    if (trimmed.startsWith('{')) {
      const obj = JSON.parse(trimmed);
      if (isPlainObj(obj)) {
        if (Array.isArray(obj.m)) macros = obj.m.map((x) => String(x));
        if (Array.isArray(obj.c)) clus = obj.c.map((x) => String(x));
        if (typeof obj.n === 'string') netSpec = obj.n;
        if (Array.isArray(obj.k)) caps = obj.k.map((x) => String(x));
        if (Array.isArray(obj.s)) nsOps = obj.s.map((x) => String(x));
        if (Array.isArray(obj.p)) proofs = obj.p.map((x) => String(x));
      }
    } else if (trimmed) {
      for (const line of trimmed.split('\n')) {
        const ln = line.trim();
        if (ln.startsWith('M ')) macros.push(ln.slice(2).trim());
        else if (ln.startsWith('C ')) clus.push(ln.slice(2).trim());
        else if (ln.startsWith('N ')) netSpec = ln.slice(2).trim();
        else if (ln.startsWith('K ')) caps.push(ln.slice(2).trim());
        else if (ln.startsWith('S ')) nsOps.push(...ln.slice(2).split(';').map((x) => x.trim()).filter(Boolean));
        else if (ln.startsWith('P ')) proofs.push(...ln.slice(2).split(/\s+/).filter(Boolean));
      }
    }
  } catch {
    /* Return safe summary defaults on malformed input. */
  }

  const nm = /\b(chain|ring|star|mesh)\s*\(\s*(\d+)\s*,\s*([^,\s)]+)\s*,\s*([^-)\s]+)\s*->\s*([^@)\s]+)\s*@\s*([^)\s]+)\s*\)/i.exec(netSpec);
  const topoWord = nm ? nm[1] : (/\b(chain|ring|star|mesh)\b/i.exec(netSpec)?.[1] || 'unknown');
  const topology = topoWord.toLowerCase();
  const nodeCount = nm ? Math.max(0, Math.min(16, Number.parseInt(nm[2], 10) || 0)) : 0;
  const rateLabel = nm ? `${nm[3]}->${nm[5]}@${nm[6]}` : '';
  const delayLabel = proofs.find((x) => /^D(?:_[^<]+)?<=/i.test(x)) || (nm ? `@${nm[6]}` : '');
  const bufLabel = proofs.find((x) => /^B<=/i.test(x)) || (nm ? `burst ${nm[4]}` : '');

  const hasAirgapProof = proofs.some((x) => x.toLowerCase() === 'airgap');
  const hasExtDeny = nsOps.some((x) => /\/net\/ext\s*:\s*-\*/i.test(x));
  const hasNetNone = caps.some((x) => /\^net:none\b/i.test(x));
  const hasNetOpen = caps.some((x) => /\^net:(?:tx|rx|raw)\b/i.test(x));
  const airgap = hasAirgapProof || hasExtDeny || (hasNetNone && !hasNetOpen);

  const blob = [...macros, ...clus, ...nsOps, ...proofs].join(' ');
  const cflEnabled = /\b(?:swe2d|cfl)\b|4\*dt\^2\*g\*h<=dx\^2/i.test(blob);

  return { topology, nodeCount, clus, rateLabel, delayLabel, bufLabel, airgap, cflEnabled, caps, raw };
}

const M_CLU_U0 = '/clu/p<+u0';
const M_EXT_DENY = '/net/ext:-*';
const M_BNC_OK = '/proof/s|=bnc_ok';
const M_CFL_OK = '/proof/cfl|=4*dt^2*g*h<=dx^2';
const M_SIM_H = '/sim/h->u0';
const M_SW = 'u0=DSP:swe2d_hll g=2048 m=16K';
const M_BOOT0 = 'boot(0)|EVAL(u0)|SEAL';
const M_BOOT_AG = 'boot(ag)|EVAL(u0)|SEAL';
const M_PF_AG = ['D<=2ms', 'B<=32K', 'airgap', 'no_esc', 'tot_clu', 'no_float'];
const MORPH_SPECS = deepFreeze({
  spike: [
    ['wide_pipe', 'Wide Pipe Ring', 'throughput', [], ['u0=LUT:crc32c_t8 g=64 m=256'], 'ring(6,20M,8K->200M@100u)', ['w0=^net:tx+rx,^clu:u0,^mem:128K'], [M_CLU_U0, '/net/m->ring0', M_BNC_OK], ['D<=2ms', 'B<=128K', 'no_esc', 'tot_clu'], M_BOOT0],
    ['a7_fused', 'Fused A7 Low-Gas', 'fused', [], ['u0=COMP:fuse g=20 m=256 slotE0'], 'star(4,8M,4K->100M@100u)', ['w0=^net:tx,^clu:u0,^mem:32K'], [M_CLU_U0, '/net/m->fast0', M_BNC_OK], ['D<=2ms', 'B<=64K', 'no_esc', 'tot_clu'], M_BOOT0],
    ['airgap_shed', 'Airgap Shed Minimal', 'strict_airgap', [], ['u0=LUT:crc32c_t8 g=32 m=128'], 'chain(2,1M,2K->100M@50u)', ['ag=^net:none,^clu:u0,^mem:16K'], [M_CLU_U0, M_EXT_DENY, M_BNC_OK], ['D<=1ms', 'B<=32K', 'airgap', 'no_esc', 'tot_clu', 'no_float'], M_BOOT_AG],
  ],
  flood: [
    ['cfl_stable_ring', 'CFL-Stable Flood Ring', 'dsp', ['sw=DSP:swe2d_hll dx=10 dt=1/3 g=981/100 hmax=12'], [M_SW], 'ring(6,2M,4K->100M@100u)', ['w0=^net:tx,^clu:u0,^mem:64K'], [M_SIM_H, M_CFL_OK], ['D<=2ms', 'B<=64K', 'no_esc', 'tot_clu', 'no_float'], M_BOOT0],
    ['sensor_star', 'Low-Latency Sensor Star', 'ultra_low', ['sw=DSP:swe2d_hll dx=10 dt=1/4 g=981/100 hmax=12'], [M_SW, 'u1=LUT:crc32c_t8 g=32 m=128'], 'star(5,1M,2K->200M@50u)', ['w0=^net:tx,^clu:u0,^mem:64K'], [M_SIM_H, '/clu/p<+u1', M_CFL_OK], ['D<=1ms', 'B<=64K', 'no_esc', 'tot_clu', 'no_float'], M_BOOT0],
    ['airgap_field', 'Airgapped Field Sim', 'strict_airgap', ['sw=DSP:swe2d_hll dx=10 dt=1/4 g=981/100 hmax=12'], [M_SW], 'chain(3,1M,2K->100M@100u)', ['ag=^net:none,^clu:u0,^mem:64K'], [M_SIM_H, M_EXT_DENY, M_CFL_OK], M_PF_AG, M_BOOT_AG],
  ],
  breach: [
    ['least_priv_ring', 'Least-Privilege Ring', 'least_priv', [], ['u0=LUT:crc32c_t8 g=64 m=256'], 'ring(4,2M,2K->100M@100u)', ['w0=^net:tx,^clu:u0,^mem:32K'], [M_CLU_U0, '/net/m->n0', M_BNC_OK], ['D<=2ms', 'B<=64K', 'no_esc', 'tot_clu', 'no_float'], M_BOOT0],
    ['strict_airgap_lock', 'Strict Airgap Lock', 'strict_airgap', [], ['u0=LUT:crc32c_t8 g=48 m=128'], 'chain(2,1M,2K->100M@100u)', ['ag=^net:none,^clu:u0,^mem:16K'], [M_CLU_U0, M_EXT_DENY, M_BNC_OK], M_PF_AG, M_BOOT_AG],
    ['fused_enclave', 'Fused Enclave CLU', 'fused', [], ['u0=COMP:fuse g=20 m=256 slotE0'], 'star(3,2M,2K->100M@50u)', ['ag=^net:none,^clu:u0,^mem:16K'], [M_CLU_U0, M_EXT_DENY, M_BNC_OK], ['D<=1ms', 'B<=32K', 'airgap', 'no_esc', 'tot_clu', 'no_float'], M_BOOT_AG],
  ],
});

export function buildMorphCandidates(scenario = 'spike', priority = 'balanced') {
  const scRaw = String(scenario ?? 'spike').trim().toLowerCase();
  const sc = MORPH_SCENARIOS.includes(scRaw) ? scRaw : 'spike';
  const pr = String(priority ?? 'balanced').trim().toLowerCase() || 'balanced';
  return MORPH_SPECS[sc].map(([id, label, profile, m, c, n, k, s, p, w]) => ({
    id,
    label,
    profile,
    scenario: sc,
    priority: pr,
    bkir: serializeColdJm({ dict: 'd1l', m, c, n, k, s, p, w }),
  }));
}

export function buildMorphDecisionBatch(scenario, priority, provenMetrics) {
  const proven = (Array.isArray(provenMetrics) ? provenMetrics : []).filter(
    (m) => isPlainObj(m) && m.ok === 1 && m.bsv === 0,
  );
  if (proven.length === 0) {
    throw new Error('No proven candidates (ok===1 && bsv===0) available for morph decision');
  }

  const sc = toAsciiClean(scenario ?? 'spike').trim().toLowerCase() || 'spike';
  const pr = toAsciiClean(priority ?? 'balanced').trim().toLowerCase() || 'balanced';
  const goalText = PRIORITY_GOALS[pr] || PRIORITY_GOALS.balanced;

  const winnerCriteria = {};
  const entries = proven.map((m, idx) => {
    const baseId = typeof m.id === 'string' && /^[a-z0-9_-]+$/i.test(m.id) ? m.id : `cand_${idx}`;
    const id = Object.hasOwn(winnerCriteria, baseId) ? `${baseId}_${idx}` : baseId;
    const summary = formatMetricSummary({ ...m, id }, id);
    const meta = [m.label, m.profile].filter((x) => typeof x === 'string' && x.trim()).join('/');
    const line = meta ? `${summary} (${toAsciiClean(meta).trim().slice(0, 48)})` : summary;
    winnerCriteria[id] = line;
    return { id, line };
  });

  const rubric = [
    `0: Weak match for priority=${pr} (${goalText}).`,
    `1: Meets safety gate but poor fit for priority=${pr}.`,
    `2: Acceptable proven recovery for scenario=${sc} under priority=${pr}.`,
    `3: Strong Pareto fit optimizing ${goalText}.`,
    `4: Best proven recovery candidate for scenario=${sc} maximizing ${goalText}.`,
  ];

  const batch = {
    winner: {
      type: 'choice',
      instructions: `Select the winning proven recovery kernel for scenario=${sc} with priority=${pr} (optimize ${goalText}). Only proven ok=1 bsv=0 candidates are listed.`,
      criteria: winnerCriteria,
    },
  };
  for (let i = 0; i < entries.length; i++) {
    batch[`score_${i}`] = {
      type: 'score',
      instructions: `Score proven candidate ${i} (${entries[i].line}) from 0 to 4 for scenario=${sc}, priority=${pr}.`,
      criteria: rubric.slice(),
    };
  }
  return batch;
}

const LEDGER_ZERO = Object.freeze({
  decisionCalls: 0, decisionQuestions: 0, zeroTokenKernels: 0, emitCalls: 0,
  inputTokens: 0, outputTokens: 0, jsonBaselineTokens: 0, tokensSaved: 0,
  cacheHits: 0, sig0Rejects: 0, cegarRepairs: 0,
  apiMs: 0, wasmProofMs: 0, bootMs: 0, worldsBooted: 0, unsafeBlocked: 0, unsafeExecuted: 0,
});

export function createTokenLedger() {
  const ledger = {
    ...LEDGER_ZERO,
    recordDecision(questionCount = 1, inputTokens = 0) {
      ledger.decisionCalls += 1;
      ledger.decisionQuestions += toNonNegInt(questionCount);
      ledger.inputTokens += toNonNegInt(inputTokens);
      return ledger;
    },
    recordEmit(inputTokens = 0, outputTokens = 0, jsonBaselineTokens = 0) {
      const outTok = toNonNegInt(outputTokens);
      const baseTok = toNonNegInt(jsonBaselineTokens);
      ledger.emitCalls += 1;
      ledger.inputTokens += toNonNegInt(inputTokens);
      ledger.outputTokens += outTok;
      ledger.jsonBaselineTokens += baseTok;
      if (baseTok > outTok) ledger.tokensSaved += (baseTok - outTok);
      return ledger;
    },
    recordZeroToken(jsonBaselineTokens = 0) {
      const baseTok = toNonNegInt(jsonBaselineTokens);
      ledger.zeroTokenKernels += 1;
      ledger.jsonBaselineTokens += baseTok;
      ledger.tokensSaved += baseTok;
      return ledger;
    },
    recordReject() {
      ledger.sig0Rejects += 1;
      ledger.unsafeBlocked += 1;
      return ledger;
    },
    recordRepair() { ledger.cegarRepairs += 1; return ledger; },
    recordCacheHit() { ledger.cacheHits += 1; return ledger; },
    recordTiming({ apiMs = 0, wasmProofMs = 0, bootMs = 0 } = {}) {
      ledger.apiMs += toNonNegMs(apiMs);
      ledger.wasmProofMs += toNonNegMs(wasmProofMs);
      ledger.bootMs += toNonNegMs(bootMs);
      return ledger;
    },
    recordWorldBoot() { ledger.worldsBooted += 1; return ledger; },
    snapshot() {
      const totalKernels = ledger.zeroTokenKernels + ledger.emitCalls;
      const compressionRatio = ledger.outputTokens > 0
        ? Number((ledger.jsonBaselineTokens / ledger.outputTokens).toFixed(2))
        : (ledger.jsonBaselineTokens > 0 ? ledger.jsonBaselineTokens : 1);
      const zeroTokenRatio = totalKernels > 0 ? Number((ledger.zeroTokenKernels / totalKernels).toFixed(4)) : 0;
      const totalMs = ledger.apiMs + ledger.wasmProofMs;
      const tokensPerWorld = ledger.worldsBooted > 0
        ? Number(((ledger.inputTokens + ledger.outputTokens) / ledger.worldsBooted).toFixed(2))
        : 0;
      const proofSharePct = totalMs > 0 ? Number(((ledger.wasmProofMs / totalMs) * 100).toFixed(2)) : 0;
      return {
        decisionCalls: ledger.decisionCalls,
        decisionQuestions: ledger.decisionQuestions,
        zeroTokenKernels: ledger.zeroTokenKernels,
        emitCalls: ledger.emitCalls,
        inputTokens: ledger.inputTokens,
        outputTokens: ledger.outputTokens,
        jsonBaselineTokens: ledger.jsonBaselineTokens,
        tokensSaved: ledger.tokensSaved,
        cacheHits: ledger.cacheHits,
        sig0Rejects: ledger.sig0Rejects,
        cegarRepairs: ledger.cegarRepairs,
        apiMs: Number(ledger.apiMs.toFixed(3)),
        wasmProofMs: Number(ledger.wasmProofMs.toFixed(3)),
        bootMs: Number(ledger.bootMs.toFixed(3)),
        worldsBooted: ledger.worldsBooted,
        unsafeBlocked: ledger.unsafeBlocked,
        unsafeExecuted: ledger.unsafeExecuted,
        compressionRatio,
        zeroTokenRatio,
        tokensPerWorld,
        proofSharePct,
        savedVsJsonRatio: compressionRatio,
      };
    },
    reset() { return Object.assign(ledger, LEDGER_ZERO); },
  };
  return ledger;
}
