/* bootstrap v0.2 - Pure-BYOK RAM-only Web Worker (store:false) */
(() => {
  "use strict";
  const BASE = "https://generativelanguage.googleapis.com/v1beta";
  const DECIDE_LADDER = ["models/gemini-decision-2", "models/gemini-decision-1"];
  const EMIT_LADDER = [
    "gemini-helium",
    "gemini-4-hydrogen",
    "gemini-3.8-flash",
    "gemini-3.5-flash-lite",
  ];
  const ALLOW_DECIDE = new Set(DECIDE_LADDER);
  const ALLOW_EMIT = new Set(EMIT_LADDER);
  const THINKING_LEVELS = new Set(["minimal", "low", "medium", "high"]);
  const MAX_INPUT_BYTES = 16384;
  const MAX_KEY_LEN = 512;
  const TIMEOUT_MS = 15000;
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

  let keyBytes = null;
  const wipeKey = () => {
    if (keyBytes) {
      keyBytes.fill(0);
      keyBytes = null;
    }
  };
  const redact = (msg, secret) => {
    let s = String(msg || "request_failed");
    if (secret) s = s.split(secret).join("[REDACTED]");
    return s
      .replace(/AQ\.[A-Za-z0-9_.-]+/g, "[REDACTED]")
      .replace(/AIza[A-Za-z0-9_-]+/g, "[REDACTED]")
      .slice(0, 160);
  };
  const pickLadder = (req, allowed, fallback, prefix = "") => {
    if (!Array.isArray(req) || !req.length) return fallback.slice();
    return req
      .map((m) => {
        if (typeof m !== "string" || /^models\/models\//i.test(m)) return "";
        const bare = m.replace(/^models\//, "");
        return prefix ? `${prefix}${bare}` : bare;
      })
      .filter((m) => allowed.has(m));
  };
  const extractText = (d) => {
    if (!isObj(d)) return "";
    if (typeof d.output_text === "string") return d.output_text;
    if (!Array.isArray(d.steps)) return "";
    let out = "";
    for (let i = d.steps.length - 1; i >= 0; i--) {
      const st = d.steps[i];
      if (st && st.type === "model_output" && Array.isArray(st.content)) {
        let seg = "";
        for (const p of st.content) {
          if (p && p.type === "text" && typeof p.text === "string") seg += p.text;
        }
        out = seg + out;
      } else if (out) {
        break;
      }
    }
    return out;
  };
  const inputBytes = (v) => {
    if (typeof v === "string") return enc.encode(v).length;
    try {
      return enc.encode(JSON.stringify(v)).length;
    } catch {
      return MAX_INPUT_BYTES + 1;
    }
  };
  const buildGenCfg = (m) => {
    const g = {};
    const maxTok = m.maxOutputTokens ?? m.max_output_tokens;
    const tl = m.thinkingLevel ?? m.thinking_level;
    const seed = m.seed;
    if (Number.isInteger(maxTok) && maxTok > 0) g.max_output_tokens = Math.min(maxTok, 4096);
    if (Number.isInteger(seed) && seed >= 0) g.seed = seed;
    if (typeof tl === "string" && THINKING_LEVELS.has(tl)) g.thinking_level = tl;
    return Object.keys(g).length ? { generation_config: g } : {};
  };
  const postJson = (url, secret, body) => {
    const opts = {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-goog-api-key": secret,
      },
      body: JSON.stringify(body),
    };
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
      opts.signal = AbortSignal.timeout(TIMEOUT_MS);
    }
    return fetch(url, opts);
  };
  const offlineTail = (isDecide) =>
    isDecide ? { answers: null, questionCount: 0, outputTokens: 0 } : { text: "", store: false };

  const runLadder = async (id, isDecide, m) => {
    if (m.noSecretEgress === true) {
      return { id, ok: false, provenance: "OFFLINE_SEED", model: null, reason: "taint_blocked" };
    }
    if (inputBytes(m.input) > MAX_INPUT_BYTES) {
      return { id, ok: false, provenance: "OFFLINE_SEED", model: null, reason: "input_too_large" };
    }
    if (!keyBytes) {
      return { id, ok: true, provenance: "OFFLINE_SEED", model: null, reason: "no_key", ...offlineTail(isDecide) };
    }

    const reqModels = Array.isArray(m.modelLadder)
      ? m.modelLadder
      : typeof m.model === "string"
        ? [m.model]
        : null;
    const ladder = pickLadder(
      reqModels,
      isDecide ? ALLOW_DECIDE : ALLOW_EMIT,
      isDecide ? DECIDE_LADDER : EMIT_LADDER,
      isDecide ? "models/" : ""
    );
    if (!ladder.length) {
      return { id, ok: false, provenance: "OFFLINE_SEED", model: null, reason: "model_blocked" };
    }

    const secret = dec.decode(keyBytes);
    const url = `${BASE}/${isDecide ? "decisions" : "interactions"}`;
    let rf = m.responseFormat || m.response_format || null;
    const qs = isObj(m.questions) ? m.questions : {};
    let lastStatus = 0;
    let lastReason = "offline";
    let retried = false;

    for (const model of ladder) {
      const body = isDecide
        ? { model, input: m.input, questions: qs }
        : {
            model,
            input: m.input,
            store: false,
            ...(m.systemInstruction ? { system_instruction: m.systemInstruction } : {}),
            ...(rf ? { response_format: rf } : {}),
            ...buildGenCfg(m),
          };
      try {
        let res = await postJson(url, secret, body);
        lastStatus = res.status | 0;
        if (!isDecide && lastStatus === 400 && rf && !retried) {
          let errTxt = "";
          try {
            if (typeof res.text === "function") errTxt = await res.text();
          } catch {}
          if (/schema|response_format/i.test(errTxt)) {
            retried = true;
            rf = null;
            delete body.response_format;
            res = await postJson(url, secret, body);
            lastStatus = res.status | 0;
          }
        }
        if (res.ok) {
          const data = await res.json();
          if (!isObj(data)) {
            lastReason = "bad_json";
            continue;
          }
          const usedModel = (
            typeof data.model === "string" && data.model ? data.model : model
          ).replace(/^models\//, "");
          const base = {
            id,
            ok: true,
            provenance: "LIVE_GEMINI",
            model: usedModel,
            interactionId: typeof data.id === "string" ? data.id : null,
            usage: data.usage ?? null,
          };
          if (isDecide) {
            const answers = isObj(data.answers) ? data.answers : null;
            return {
              ...base,
              calibration: usedModel === "gemini-decision-2" ? "full_0_1" : "clamped_01_99",
              answers,
              questionCount: answers ? Object.keys(answers).length : 0,
              outputTokens: 0,
            };
          }
          return {
            ...base,
            store: false,
            text: extractText(data),
            ...(retried ? { schemaFallback: true } : {}),
          };
        }
        if (lastStatus === 400 || lastStatus === 401) {
          return { id, ok: false, provenance: "OFFLINE_SEED", model, status: lastStatus, reason: `http_${lastStatus}` };
        }
        lastReason = `http_${lastStatus}`;
      } catch (err) {
        lastReason = redact(err && err.message ? err.message : "offline", secret);
      }
    }

    return {
      id,
      ok: true,
      provenance: "OFFLINE_SEED",
      model: null,
      status: lastStatus,
      reason: lastReason,
      ...offlineTail(isDecide),
    };
  };

  const handle = async (m) => {
    const id = m && m.id !== undefined ? m.id : null;
    if (!isObj(m)) return { id, ok: false, error: "bad_message" };
    switch (m.type) {
      case "set_key": {
        const raw = typeof m.apiKey === "string" ? m.apiKey.trim() : "";
        if (!raw || raw.length > MAX_KEY_LEN || /\s/.test(raw)) {
          return { id, ok: false, hasKey: keyBytes !== null, error: "invalid_key" };
        }
        wipeKey();
        keyBytes = enc.encode(raw);
        return { id, ok: true, hasKey: true };
      }
      case "wipe":
        wipeKey();
        return { id, ok: true, hasKey: false };
      case "status":
        return {
          id,
          ok: true,
          hasKey: keyBytes !== null,
          mode: keyBytes ? "byok_ram" : "offline",
          models: { decide: DECIDE_LADDER.slice(), emit: EMIT_LADDER.slice() },
        };
      case "decide":
        return runLadder(id, true, m);
      case "emit":
        return runLadder(id, false, m);
      default:
        return { id, ok: false, error: "unknown_type" };
    }
  };

  const send =
    typeof self !== "undefined" && typeof self.postMessage === "function"
      ? (msg) => self.postMessage(msg)
      : () => {};
  const onMessage = (ev) => {
    const data = isObj(ev) && "data" in ev ? ev.data : ev;
    handle(data).then(send, () =>
      send({ id: data ? data.id ?? null : null, ok: false, provenance: "OFFLINE_SEED", error: "worker_error" })
    );
  };
  if (typeof self !== "undefined" && typeof self.addEventListener === "function") {
    self.addEventListener("message", onMessage);
  } else if (typeof self !== "undefined") {
    self.onmessage = onMessage;
  }
})();
