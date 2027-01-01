# bootstrap

`bootstrap` v0.3 is a portable, dual-mode single-HTML Operating Environment (OE) built around Reset-Vector-0 Micro-BIOS Genesis (`Θ_boot`), collapsing Plan 9 namespaces (`9PX`), capability-isolated execution (`CapSlot64` + `TBVM-1`/`CLU-128`), fixed-denominator Network Calculus (`BNC-FDA`, `D₀ = 10⁹`), and Mathlib-free Lean 4 proof-carrying verification into:

- **Offline Airgapped Quine (`dist/bootstrap.html`):** **`129,107 B` (`126.1 KiB`)**, strict `connect-src 'none'`, zero external requests, zero COOP/COEP — double-click over `file://`.
- **Live Co-Design OE (`dist/bootstrap-live.html`):** **`246,433 B` (`240.7 KiB`, `15,711 B` headroom)**, zero `'unsafe-eval'`, zero CDNs — embeds the `2,981 B` gzip RAM-only BYOK Worker, `edge/codesign.mjs`, `edge/oracle_client.mjs`, **0-output-token Decisions API synthesis**, **schema-locked `store: false` Interactions API CEGAR repair**, **3-way Speculative Fork Tournament**, **autonomic stress morphs (`[9]` Spike / `[0]` Flood / `breach`)**, **5-stage pipeline HUD**, **plain-English `#oe-story-banner` + `BSW1` witness explanations**, **live `<svg>` `/net/topo` visualizer**, **`Unsafe Exec: 0/N` shield + split `API / Proof` timing ledger**, and one-click **Export Offline Quine (.html)**.
- **Native CLI & Free-Tier Launcher (`build/bin/bootstrap` + `edge/cli_live.mjs` + `edge/start_live.mjs`):** **`281,160 B` (`274.6 KiB`)** stripped C17 binary + Node 20 live bridge (`synth`, `cegar`, `tournament`, `morph`, `calibrate`) + `.env.example` zero-key launcher using `@google/genai@3.12.0` (`v1beta`).

An immutable trust root (`Σ₀` + `bsv_cert_check`, `4,113 B` gzip-9 WASM, `1,200/1,200` bit-exact against Lean 4) blocks instruction `1` until every synthesized ROM, repair patch, or fused logic unit carries a verified `BSC1` certificate, treating Gemini as an untrusted high-leverage synthesizer behind a mathematically closed hardware-grade gate.

Built for the **Build the future with the Gemini API: New Year Virtual Hackathon** (December 31, 2026 – January 10, 2027).

- **Specification:** [docs/SPECIFICATION.md](docs/SPECIFICATION.md) · [docs/SPECIFICATION.html](docs/SPECIFICATION.html)
- **Canonical ABI:** [include/oe_abi.h](include/oe_abi.h) (dual-compiled `x86_64` + `wasm32 -nostdlib -Oz`)
- **Hackathon Submission & Demo Script:** [docs/HACKATHON_SUBMISSION.md](docs/HACKATHON_SUBMISSION.md)

## Architecture

```text
  BOE1 Container (64B Hdr + 64B SecTable + 64B BFTR | BLAKE3-256 + CRC32C)
   └─ BROM1 (8 acyclic sections: TBVM / CLU1 / VBUS / NSMF / NETP / ...)
                                  │
                                  ▼  PC = 0  (Immutable Trust Root Σ₀: 14,813 B gz)
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │  [B0 POST]       Validate OES1 slab; calibrate T_clk & clu_wcet_ns          │
  │  [B1 IDENTITY]   Seed S₀ → BLAKE3 KDF → Ed25519/X25519 → fd00:b007::/64 CGA │
  │  [B2 PROOF GATE] bsv_cert_check (4,113 B gz, Lean-aligned) checks BSC1      │
  │                  ├─ FAIL ─► Block PC=1 · emit 48B BSW1 ─► GDG-1 / BK-IR/D   │
  │                  └─ PASS (BSV_OK=0) ─►                                      │
  │  [B3 BUS & CLU]  Mount /ctl/bus · TBVM-1 (DOM_BOOT) + CLU-128 Tier-1 UDT    │
  │  [B4 NAMESPACE]  Mount 9PX 10+1 tree · 3-way capability meet (CapSlot64)    │
  │  [B5 NET CALC]   Bind BNC-FDA (D₀=10⁹) switch + NAT64 100.64.0.0/10         │
  │  [B6 SEAL]       Burn DOM_BOOT latch · unmount /bios · seal PCR[0..6]       │
  └───────────────────────────────┬─────────────────────────────────────────────┘
                                  ▼  Live Prompt: oe[fd00:b007::1]:/ $
        ┌─────────────────────────┴──────────────────────────┐
        │  Core Nucleus (libbootstrap-core.wasm, 115.5 KiB)  │
        │  1 env.memory · 10 "b".* imports · 7 exports       │
        │  /synth/oracle live C: / D: / P: protocol          │
        └──────────┬─────────────────────────┬───────────────┘
                   │ Airgap (connect:none)   │ Two-Stroke Co-Design (edge/)
                   ▼                         ▼
             LocalOracle             edge/ GeminiOracle
           (LOCAL_OFFLINE)    ┌──────────────────────────────────────┐
                              │ Stroke 1: Decisions API (0 out tok)  │
                              │   models/gemini-decision-1 / -2      │
                              │   8q genesis + P: tournament/morph   │
                              │ Stroke 2: Interactions API           │
                              │   @google/genai@3.12.0 (v1beta)      │
                              │   store: false · response_format     │
                              │   thinking_level + seed · BK-IR/D-J  │
                              │   5-layer shield · 429 breaker       │
                              └──────────────────────────────────────┘
```

Every `9PX` path stays inside the `10+1` root namespace: `/ctl`, `/ns`, `/clu`, `/net`, `/key`, `/proof`, `/proc`, `/mem`, `/snap`, `/synth`, plus boot-only `/bios` (unmounted at `B6`).

## Quickstart

### 1. Offline Airgapped Browser OE (`dist/bootstrap.html`)

Open [`dist/bootstrap.html`](dist/bootstrap.html) directly in a modern browser (`file://`). It boots offline in `~70–105 ms` with `0` network calls and `crossOriginIsolated: false`. Press `[1]`–`[5]` for `F1 CEGAR`, `F2 Mesh`, `F3 CLU`, `F4 Fork`, and `F5 FieldLab`.

### 2. Live Co-Design OE (`edge/start_live.mjs` / `edge/server.mjs` → `dist/bootstrap-live.html`)

```bash
# Free-Tier quickstart: copy .env.example -> edge/.env.local with GEMINI_API_KEY (or leave unset for honest OFFLINE_SEED)
cp .env.example edge/.env.local
node edge/start_live.mjs

# Or invoke the edge server directly
HOST=127.0.0.1 PORT=8080 CSP_PROFILE=edge-proxy node edge/server.mjs

# Optional Cloud Run container (build from repo root; key injected solely via Secret Manager)
docker build -f edge/Dockerfile -t bootstrap-oracle .
```

Open `http://127.0.0.1:8080/` and click:
- **`[6] Synth 0-Tok`**: 8-question **0-output-token Decisions API** → algebraic `BK-IR` projection → WASM `C:` compile, `Σ₀` prove, live boot, `BLN1` lineage commit.
- **`[7] Live CEGAR`**: Adversarial probe → `Σ₀` rejects (`0x50`, `boot_on_fail=0`) → 48B `BSW1` witness (plain-English story banner) → minimal repair patch → WASM `D:` heal & boot.
- **`[8] 3-Way Tournament`**: 3 speculative WASM `P:` proofs → 1 batched 0-output-token Decisions call → winner live-booted.
- **`[9] ⚡ 10× Spike` / `[0] 🌊 Flood Surge`**: Autonomic proof-first morphing (`runAutonomicMorph`) under `Σ₀` gate (`Flood` blocks CFL `0x80` before boot, selects a proven candidate, and runs live `field step 4` in `/mem/fb`).
- **`synth "<goal>"`** / **`synth --gen "<goal>"`** / **`cegar [bnc|cap|cfl|clu]`** / **`tournament "<goal>"`** / **`morph <spike|flood|breach> [priority]`** / **`Export Offline Quine (.html)`** (downloads a strict `connect-src 'none'` HTML carrying the synthesized `BOE1` via `#boe=v1.`).

### 3. Native CLI & Live Node Bridge

```bash
# Stripped freestanding C17 CLI (offline flagships F1..F5)
./build/bin/bootstrap --demo all
./build/bin/bootstrap --boot-report-json

# Node 20 live bridge (in-process loopback or --edge <url>)
node edge/cli_live.mjs synth "4-node low-latency ring" --json
node edge/cli_live.mjs cegar "sensor link" --fault bnc --json
node edge/cli_live.mjs tournament "fast airgap mesh" --json
node edge/cli_live.mjs morph spike "zero alert drops" --json
node edge/cli_live.mjs morph flood "stable physics wave" --json
node edge/cli_live.mjs morph breach "contain egress" --json
node edge/cli_live.mjs calibrate --json
```

## Verified Metrics (`make check-all`)

| Gate / Artifact | Measured Result | Budget / Target | Status |
| :--- | :--- | :--- | :---: |
| **`P1` Trust root & `K2`** | `sigma0.wasm` `27,582 B` raw / `14,813 B` gz; `bsv_check.wasm` `7,508 B` raw / `4,113 B` gz; Lean 4 ↔ C17 **`1,200/1,200` (100.00%)**; cold `B0..B6` **`4.060 ms`** | `≤ 28,672 B` / `≤ 8,192 B`; `K2 = 100%`; `< 5 ms` | PASS (`5/5`) |
| **`P2` `K3` & `K5`** | `clu_core.wasm` `9,239 B` raw / `4,971 B` gz; `ns_9px.wasm` `10,895 B` raw / `5,118 B` gz; `100,000`-step fuzz native & ASan+UBSan; `P-Radix` fork **`0.072 µs`** | `≤ 10,240 B` / `≤ 11,264 B`; `< 15 µs` | PASS (`3/3`) |
| **`P3` `BK-IR` & `F1..F5`** | `libbootstrap-core.wasm` **`118,253 B`** raw (exact `B-ABI v1.0`); `libbootstrap-p3.wasm` **`130,995 B`** raw; CLI `281,160 B`; `--demo all` `5/5` | `≤ 131,072 B`; CLI `< 512,000 B` | PASS (`4/4`) |
| **`P4` `K4`, `K7` & Parity** | `dist/bootstrap.html` **`129,107 B`** (`126.1 KiB`); `hal_browser.js` `4,593 B`; `rdc1_term.js` **`34,786 B`** (`30 B` headroom); HTML `6/6` + Parity `6/6` | `≤ 262,144 B`; `≤ 4,608 B`; `≤ 34,816 B` | PASS (`12/12`) |
| **`P5` `K6` & `G1–G7`** | `K6` ratios **`4.76×–5.77×`** offline (`5.16×–5.87×` real `gemma_sp`), deltas `12–57 tok`; `byok_worker.js` **`2,981 B`** GNU `gzip -9c` (`2,973 B` zlib); `G1–G7 + hygiene` `8/8` | `≥ 3.5×`; `≤ 60 tok`; `≤ 3,072 B`; `0` leaks | PASS (`8/8`) |
| **`v0.2` Co-Design `V1–V8`** | Live WASM `C:/D:/P:`, 8q **0-out-tok** genesis + `256/256` matrix, schema-locked CEGAR **`4/4`** (`7–13 tok` patches), 3-way tournament, `GET /` + `/api/metrics` + `429` breaker, `dist/bootstrap-live.html` **`246,433 B`** (`15,711 B` headroom), `cli_live.mjs` `4/4` | `≤ 262,144 B`; zero `'unsafe-eval'`; `0` deprecated fields | PASS (`8/8`) |
| **`v0.3` Autonomic `A1–A6`** | `@google/genai@3.12.0` (`v1beta`) Free-Tier-first ladders (`models/gemini-decision-1` → `-2`, `gemini-4-hydrogen` → `3.8-flash` → `3.5-flash-lite` → `helium`), `runAutonomicMorph` (`spike`/`flood`/`breach`, `unsafeExecuted=0`), `explainBswWitness` + `summarizeKernelSpec` (`9/9` `libbootstrap-p3` `P:`), split `API / Proof` timing ledger, live `<svg>` `/net/topo` + 5-stage pipeline HUD, `cli_live.mjs morph` `3/3`, `.env.example` + `edge/start_live.mjs` | `≤ 262,144 B`; `0` forbidden / secrets / deprecated | PASS (`6/6`) |
| **Determinism (`repro*`)** | `repro`, `repro-p2`, `repro-p3`, `repro-p4`, **`repro-v2`** all bit-identical across `SOURCE_DATE_EPOCH=0` rebuilds | 100% SHA-256 match | PASS (`5/5`) |
| **Live Chrome Verification** | `http://127.0.0.1:<port>/`: `0` console errors, `0` external requests, `0` form-field advisories, `bootstrap v0.3` header, initial `NAT64`=`100.64.0.1`, `cga_v6` `278/278 px` (zero truncation), `[6]`/`[7]`/`[9]`/`[0]` + `synth "5-node star telemetry mesh"` → diagonal `star(5)` (`9 px` node clearance), `FieldLab` wave update, `Unsafe Exec: 0/2`, `OFFLINE_SEED` honest | `0` errors; `0` external reqs; `0` advisories | PASS |
| **Cloud Run Live URL** | `edge/Dockerfile` + loopback `edge/server.mjs` verified; external Cloud Run deploy + live `AQ.*` key smoke test **pending operator deploy** | Secret Manager `GEMINI_API_KEY` | READY |

## Build & Verification Targets

| Target | Purpose |
| :--- | :--- |
| `make check-p1` .. `make check-p5` | Lean 4, `K1`–`K7`, ASan+UBSan, `F1..F5`, parity, `edge/` `G1–G7` |
| `make html` / `make html-live` | Build `dist/bootstrap.html` (`connect-src 'none'`) and `dist/bootstrap-live.html` |
| `make check-v2` / `make check-v3` | Run `V1–V8` co-design and `A1–A6` autonomic morph/clarity/SDK gate suites |
| `make repro` / `repro-p2` / `repro-p3` / `repro-p4` / `repro-v2` | Bit-identical deterministic rebuild checks across P1–P4 and live quine |
| `make check-all` | Sequential full-stack verification (`check-p1..p5`, `check-v2`, `check-v3`, `repro*`) |

## Disclosure & Security Posture

- Clean-room original implementation (`21` C17 source files, `12` Mathlib-free Lean 4 modules, pure Node 20 / zero-CDN browser runtime). Zero external credits.
- Restricted `AQ.*` API keys live strictly in server environment / Secret Manager or closure-scoped Web Worker RAM (`Uint8Array` zeroized on `wipe`) — never in browser storage, Git history, or HTML bundles.
- Provenance badges (`LIVE_GEMINI`, `CACHE_HIT`, `OFFLINE_SEED`, `LOCAL_OFFLINE`) never fabricate live model responses.
