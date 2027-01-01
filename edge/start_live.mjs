#!/usr/bin/env node
/*
 * bootstrap v0.3 — Local Live Edge Launcher (edge/start_live.mjs)
 * Reads optional edge/.env.local or .env.local without overwriting explicit
 * process.env entries and never logs secret values.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CSP_PROFILES, DECIDE_LADDER, EMIT_LADDER, createEdgeServer } from './server.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function parseEnvFile(text) {
  const out = {};
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let val = line.slice(eq + 1).trim();
    if (
      val.length >= 2 &&
      ((val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'")))
    ) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

function loadLocalEnv() {
  const merged = {};
  const files = [path.join(__dirname, '.env.local'), path.join(ROOT, '.env.local')];
  for (const fp of files) {
    try {
      if (!fs.statSync(fp).isFile()) continue;
      const parsed = parseEnvFile(fs.readFileSync(fp, 'utf8'));
      for (const [k, v] of Object.entries(parsed)) {
        if (!Object.hasOwn(process.env, k) && !Object.hasOwn(merged, k)) {
          merged[k] = v;
        }
      }
    } catch {
      /* ignore missing or unreadable optional env file */
    }
  }
  return merged;
}

function pickCfg(localEnv, key, fallback) {
  if (Object.hasOwn(process.env, key)) return process.env[key] ?? '';
  if (Object.hasOwn(localEnv, key)) return localEnv[key];
  return fallback;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const localEnv = loadLocalEnv();
  const apiKey = pickCfg(localEnv, 'GEMINI_API_KEY', '').trim();
  const host = pickCfg(localEnv, 'HOST', '127.0.0.1').trim() || '127.0.0.1';
  const rawPort = Number.parseInt(pickCfg(localEnv, 'PORT', '8080'), 10);
  const port = Number.isInteger(rawPort) && rawPort >= 0 && rawPort <= 65535 ? rawPort : 8080;
  const reqCsp = pickCfg(localEnv, 'CSP_PROFILE', 'edge-proxy').trim();
  const cspProfile = Object.hasOwn(CSP_PROFILES, reqCsp) ? reqCsp : 'edge-proxy';

  const srv = createEdgeServer({ apiKey, cspProfile });
  const activeMode = srv.edgeMeta.mode === 'live' ? 'LIVE_GEMINI' : 'OFFLINE_SEED';

  srv.listen(port, host, () => {
    const addr = srv.address();
    const boundPort = addr && typeof addr === 'object' ? addr.port : port;
    const displayHost = host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host;
    const lines = [
      `bootstrap v0.3 live edge: http://${displayHost}:${boundPort}/`,
      `mode: ${activeMode} (csp=${cspProfile}, store=false)`,
      `decide ladder (free-tier first): ${DECIDE_LADDER.join(' -> ')}`,
      `emit ladder (free-tier first): ${EMIT_LADDER.join(' -> ')}`,
      activeMode === 'LIVE_GEMINI'
        ? 'key status: loaded from environment (never logged).'
        : 'tip: copy .env.example to .env.local and set GEMINI_API_KEY from Google AI Studio (Free Tier needs no credit card).',
    ];
    console.log(lines.join('\n'));
  });

  const stop = () => {
    srv.close(() => process.exit(0));
    if (typeof srv.closeIdleConnections === 'function') srv.closeIdleConnections();
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}
