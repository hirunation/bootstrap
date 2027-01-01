/* bootstrap v0.1 — Pure-BYOK RAM-only Web Worker (zero persistence, store:false) */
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
  const MAX_INPUT_BYTES = 16384;
  const MAX_KEY_LEN = 512;
  const TIMEOUT_MS = 15000;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  let keyBytes = null;

  const wipeKey = () => {
    if (keyBytes) {
      keyBytes.fill(0);
      keyBytes = null;
    }
  };

  const readKey = () => (keyBytes ? dec.decode(keyBytes) : "");

  const redact = (msg, secret) => {
    let s = String(msg || "request_failed");
    if (secret) s = s.split(secret).join("[REDACTED]");
    return s.replace(/AQ\.[A-Za-z0-9_.-]+/g, "[REDACTED]")
      .replace(/AIza[A-Za-z0-9_-]+/g, "[REDACTED]")
      .slice(0, 160);
  };

  const pickLadder = (req, allowed, fallback, prefix = "") => {
    if (!Array.isArray(req) || req.length === 0) return fallback.slice();
    return req
      .map((m) => {
        if (typeof m !== "string") return "";
        const bare = m.replace(/^models\//, "");
        return prefix ? `${prefix}${bare}` : bare;
      })
      .filter((m) => allowed.has(m));
  };

  const extractText = (d) => {
    if (!d || typeof d !== "object") return "";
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

  const postJson = async (url, secret, body) => {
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

  const runLadder = async (id, kind, m) => {
    if (m.noSecretEgress === true) {
      return { id, ok: false, provenance: "OFFLINE_SEED", model: null, reason: "taint_blocked" };
    }
    if (inputBytes(m.input) > MAX_INPUT_BYTES) {
      return { id, ok: false, provenance: "OFFLINE_SEED", model: null, reason: "input_too_large" };
    }
    if (!keyBytes) {
      return {
        id,
        ok: true,
        provenance: "OFFLINE_SEED",
        model: null,
        reason: "no_key",
        ...(kind === "decide" ? { answers: null } : { text: "", store: false }),
      };
    }

    const isDecide = kind === "decide";
    const ladder = pickLadder(
      m.modelLadder,
      isDecide ? ALLOW_DECIDE : ALLOW_EMIT,
      isDecide ? DECIDE_LADDER : EMIT_LADDER,
      isDecide ? "models/" : ""
    );
    if (ladder.length === 0) {
      return { id, ok: false, provenance: "OFFLINE_SEED", model: null, reason: "model_blocked" };
    }

    const secret = readKey();
    const url = isDecide ? `${BASE}/decisions` : `${BASE}/interactions`;
    let lastStatus = 0;
    let lastReason = "offline";

    for (const model of ladder) {
      const body = isDecide
        ? { model, input: m.input, questions: m.questions || {} }
        : {
            model,
            input: m.input,
            store: false,
            ...(m.systemInstruction ? { system_instruction: m.systemInstruction } : {}),
            ...(m.responseFormat ? { response_format: m.responseFormat } : {}),
            ...(Number.isInteger(m.maxOutputTokens) && m.maxOutputTokens > 0
              ? { generation_config: { max_output_tokens: Math.min(m.maxOutputTokens, 4096) } }
              : {}),
          };
      try {
        const res = await postJson(url, secret, body);
        lastStatus = res.status | 0;
        if (res.ok) {
          const data = await res.json();
          if (!data || typeof data !== "object") {
            lastReason = "bad_json";
            continue;
          }
          const usedModel = (
            typeof data.model === "string" && data.model ? data.model : model
          ).replace(/^models\//, "");
          if (isDecide) {
            return {
              id,
              ok: true,
              provenance: "LIVE_GEMINI",
              model: usedModel,
              calibration: usedModel === "gemini-decision-2" ? "full_0_1" : "clamped_01_99",
              interactionId: typeof data.id === "string" ? data.id : null,
              answers: data.answers ?? null,
              usage: data.usage ?? null,
            };
          }
          return {
            id,
            ok: true,
            provenance: "LIVE_GEMINI",
            model: usedModel,
            store: false,
            interactionId: typeof data.id === "string" ? data.id : null,
            text: extractText(data),
            usage: data.usage ?? null,
          };
        }
        if (res.status === 400 || res.status === 401) {
          return {
            id,
            ok: false,
            provenance: "OFFLINE_SEED",
            model,
            status: res.status,
            reason: `http_${res.status}`,
          };
        }
        lastReason = `http_${res.status}`;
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
      ...(isDecide ? { answers: null } : { text: "", store: false }),
    };
  };

  const handle = async (m) => {
    const id = m && m.id !== undefined ? m.id : null;
    if (!m || typeof m !== "object") {
      return { id, ok: false, error: "bad_message" };
    }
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
        return runLadder(id, "decide", m);
      case "emit":
        return runLadder(id, "emit", m);
      default:
        return { id, ok: false, error: "unknown_type" };
    }
  };

  const send =
    typeof self !== "undefined" && typeof self.postMessage === "function"
      ? (msg) => self.postMessage(msg)
      : () => {};

  const onMessage = (ev) => {
    const data = ev && typeof ev === "object" && "data" in ev ? ev.data : ev;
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
