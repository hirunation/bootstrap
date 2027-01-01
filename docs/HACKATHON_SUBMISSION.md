# `bootstrap` v0.3 — Hackathon Submission

- **Event:** Build the future with the Gemini API: New Year Virtual Hackathon (Dec 31, 2026 – Jan 10, 2027)
- **Repository:** `https://github.com/hirunation/bootstrap`
- **Artifacts:** `dist/bootstrap.html` (**`129,107 B`**, offline `connect-src 'none'`) · `dist/bootstrap-live.html` (**`246,433 B`**, live co-design OE with live `<svg>` topology & clarity HUD) · `build/bin/bootstrap` (**`281,160 B`** stripped native C17 CLI) · `edge/cli_live.mjs` + `edge/start_live.mjs` (Node 20 live bridge & Free-Tier launcher)
- **Live Edge Service:** `READY` — local loopback `edge/server.mjs` + `@google/genai@3.12.0` + `edge/Dockerfile` verified end-to-end (external Cloud Run deploy + live `AQ.*` smoke test pending operator deploy)

---

## Gemini API Usage Write-Up

`bootstrap` treats the Gemini API as an untrusted, high-leverage kernel synthesizer behind an immutable cryptographic proof gate (`Σ₀`), maximizing the value of every token with a Free-Tier-first two-stroke architecture using `@google/genai@3.12.0` (`v1beta`) inside `edge/`.

In **Stroke 1**, `oracle_decide` calls the **Gemini Decisions API** (`models/gemini-decision-1` with fallback to `models/gemini-decision-2`) to evaluate batched `choice`, `score`, and `noul` questions at **zero output tokens**. One 8-question batch classifies intent, topology, CLU profile, latency, security posture, risk, repair strategy, and whether generative IR is needed. When standard structure suffices, `edge/codesign.mjs` projects the decision vector directly into a verified `BK-IR` kernel at zero generative output tokens—and in speculative 3-way tournaments and autonomic stress morphs (`spike`, `flood`, `breach`), all candidate kernels are dry-run proven in WASM (`P:`) before one batched Decisions call selects the winner.

In **Stroke 2**, `oracle_emit_ir` calls the **Gemini Interactions API** with `store: false` unconditionally across the Free-Tier-first ladder (`gemini-4-hydrogen`, `gemini-3.8-flash`, `gemini-3.5-flash-lite`, `gemini-helium`), pairing `thinking_level` (`minimal` for repair deltas, `low` for cold genesis), deterministic `seed`, and JSON-Schema `response_format` locking (`BK-IR/J+M` mode `0`, `BK-IR/D-J` mode `4`) with automatic schema-400 retry fallback. Compact `BK-IR` cuts tokens **`4.76×–5.87×`** versus verbose JSON, and proof failures emit a `48`-byte `BSW1` witness translated into plain English and **`7–57`-token** repair deltas (`D:`) verified before instruction `1` executes.

Every call passes a 5-layer Quota Shield (12-bit BLAKE3 PoW, token bucket, per-IP window, canonical LRU cache, per-model `429`/`503` circuit breaker) with honest provenance (`LIVE_GEMINI`, `CACHE_HIT`, `OFFLINE_SEED`, `LOCAL_OFFLINE`). An optional `2,981 B` gzip RAM-only Web Worker supports BYOK without browser storage persistence.

---

## Verification Evidence (`K1–K7`, `G1–G7`, `V1–V8`, `A1–A6`)

### Core Kernel & Build Gates (`K1–K7`)

| Gate | Target | Verified Result | Status |
| :---: | :--- | :--- | :---: |
| **`K1`** | Dual-target strict C17 ABI (`x86_64` + `wasm32 -nostdlib -Oz`) | `sigma0.wasm` `27,582 B` raw / `14,813 B` gz; `bsv_check.wasm` `7,508 B` raw / `4,113 B` gz; `18` freestanding files clean | PASS |
| **`K2`** | Lean 4 ↔ C17 bit-exact proof gate (`12` modules, `0` `sorry`/`admit`/`axiom`) | **`1,200/1,200` (100.00%)** match across all `28` error codes & `48 B` `BSW1` witnesses | PASS |
| **`K3`** | `B-ABI v1.0` & WASM section budgets | `libbootstrap-core.wasm` `118,253 B` (`1` non-shared `env.memory`, `10` `"b".*`, `7` exports); `libbootstrap-p3.wasm` `130,995 B` (`≤ 131,072 B`) | PASS |
| **`K4`** | Zero-network single-HTML CSP & live Chrome `file://` | `dist/bootstrap.html` `129,107 B` (`connect-src 'none'`, `0` net calls, `0` console errors, `crossOriginIsolated: false`) | PASS |
| **`K5`** | `100,000`-step fuzzing + `P-Radix` CoW fork latency | Native & ASan+UBSan `0` errors; `P-Radix` fork **`0.072 µs`** (`< 15 µs`) | PASS |
| **`K6`** | Token density (`BK-IR ≥ 3.5×` vs JSON, deltas `≤ 60` tok) | Offline `4.76×–5.77×` (`gemma_sp` cross-check `5.16×–5.87×`); deltas `22–57 tok`; native `F1=18 tok`, `F5=12 tok`; prefix `sys=870 tok` (`785` `gemma_sp`) | PASS |
| **`K7`** | Hygiene & zero legacy banned patterns | `0` CBOR, `0` IEEE CRC32, `0` legacy subnets, `0` rogue roots, `0` secrets | PASS |

### Edge Security & Operational Gates (`G1–G7`)

| Gate | Verified Result (`tests/test_p5_edge_gates.mjs`) | Status |
| :---: | :--- | :---: |
| **`G1`** | Zero leaked API keys across repo, HTML bundle, and subprocess echoes | PASS |
| **`G2`** | Zero deprecated model identifiers across active files, ladders, and `prefix_v1.json` | PASS |
| **`G3`** | `store: false` mandatory across all emit modes and BYOK worker; `0` deprecated fields | PASS |
| **`G4`** | 5-layer Quota Shield (12-bit BLAKE3 PoW, single-flight `CACHE_HIT`, per-IP & bucket `429`) | PASS |
| **`G5`** | `4/4` strict CSP profiles; `edge/byok_worker.js` `2,981 B` GNU `gzip -9c` (`2,973 B` zlib `≤ 3,072 B`), `0` persistence APIs | PASS |
| **`G6`** | Honest provenance (`OFFLINE_SEED` offline/failure/keyless BYOK, `LIVE_GEMINI` miss, `CACHE_HIT` repeat) | PASS |
| **`G7`** | End-to-end `F1..F5` across oracle decide+emit, WASM `bkc+bsv`, native CLI, and `OEHAL` | PASS |
| **Deploy** | Local loopback `edge/server.mjs` + `edge/Dockerfile` verified; Cloud Run live URL & live `AQ.*` smoke test **pending operator deploy** | READY |

### v0.2 Radical Co-Design Gates (`V1–V8`)

| Gate | Verified Result (`tests/test_v2_codesign.mjs`) | Status |
| :---: | :--- | :---: |
| **`V1`** | Live WASM `/synth/oracle` `P:` / `C:` / `D:` (`@D1` & `BK-IR/D-J`), `48 B` witness + `base` hex, `2,308 B` chunked `P:` | PASS |
| **`V2`** | 8-question **0-output-token Decisions API** synthesis (`"4-node low-latency ring"` → `topology=ring`, `rc=0, bsv=0`) + `256/256` matrix (`cli_live.mjs calibrate`) | PASS |
| **`V3`** | Schema-locked `response_format` (`store: false`, `thinking_level`, `seed`, zero deprecated `temperature`) + HTTP `400` retry + CEGAR `4/4` (`bnc=0x50`, `cap=0x20`, `cfl=0x80`, `clu=0x40`) | PASS |
| **`V4`** | 3-way Speculative Fork Tournament (`3×` WASM `P:` proofs → `1×` batched 0-tok Decisions → winner `ultra_latency` live-booted) | PASS |
| **`V5`** | Unified `GET /` hosting + security headers, `GET /api/metrics`, PoW-shielded `POST /api/oracle/count`, `429` circuit-breaker skip & recovery | PASS |
| **`V6`** | Dual-bundle invariants: `dist/bootstrap-live.html` **`246,433 B`** (`6` scripts, zero `'unsafe-eval'`), `dist/bootstrap.html` **`129,107 B`** (`connect-src 'none'`) | PASS |
| **`V7`** | `edge/cli_live.mjs` (`synth`, `cegar`, `tournament`, `calibrate` `--json`) all exit `0` with `ok: true` | PASS |
| **`V8`** | Zero forbidden terms, secrets, deprecated models, or deprecated Interactions fields across `15` v0.2 files | PASS |

### v0.3 Autonomic Morphing, Clarity HUD & Free-Tier SDK Gates (`A1–A6`)

| Gate | Verified Result (`tests/test_v3_autonomic.mjs`) | Status |
| :---: | :--- | :---: |
| **`A1`** | `@google/genai@3.12.0` (`v1beta`) installed; Free-Tier-first ladders aligned across `server.mjs`, `prefix_v1.json`, and `byok_worker.js` (`models/gemini-decision-1` → `-2`, `gemini-4-hydrogen` → `3.8-flash` → `3.5-flash-lite` → `gemini-helium`) | PASS |
| **`A2`** | `runAutonomicMorph` `3/3`: `spike` (`0` out tok, `3q`), `flood` (`0` out tok, CFL `0x80` blocked, `field step 4` `/mem/fb` `1024 B`), `breach` (`0x20` → `D:`, `BLN1` `1→2`), `unsafeExecuted=0` | PASS |
| **`A3`** | Clarity & topology: `5` plain-English `BSW1` witness explanations, `4×` (`BK-IR/J+M` & `BK-IR/S`) topology summaries, `9/9` `libbootstrap-p3` `P:` morph candidates | PASS |
| **`A4`** | Split `API / Proof / Boot` timing & yield ledger (`tokensPerWorld`, `proofSharePct`, `savedVsJsonRatio`) verified across multi-world sessions | PASS |
| **`A5`** | Live UI bundle **`246,433 B`** (`6` scripts, `15,711 B` headroom), `byok_worker.js` `2,981 B` GNU `gzip -9c` (`2,973 B` zlib), `3/3` `cli_live.mjs morph` subcommands, `.env.example` + `edge/start_live.mjs` clean | PASS |
| **`A6`** | Zero forbidden terms, secrets, deprecated models, or deprecated Interactions fields across `14` v0.3 files | PASS |

---

## 90-Second Demo Script

| Time | Action | What Judges See |
| :---: | :--- | :--- |
| **0:00–0:15** | Open `dist/bootstrap.html` offline (`file://`), DevTools Network empty. | `B0..B6` seals in `~100 ms`; `0` network requests, `crossOriginIsolated: false`, `LOCAL_OFFLINE`, `PCR[0..6]` populated. |
| **0:15–0:30** | Open `dist/bootstrap-live.html` served by `edge/start_live.mjs` and click **`[6] Synth 0-Tok`**. | 5-stage pipeline pills illuminate; 8-question Decisions API runs at **`0` output tokens**, updates live `<svg>` `/net/topo` to `AIRGAP` + `0.0.0.0 (airgap)`, rotates `root_id`/`PCR[0..6]`, logs `#1 BOOT_OK` in `BLN1`. |
| **0:30–0:50** | Click **`[7] Live CEGAR`**. | Adversarial probe hits `Σ₀` (`bsv=0x50`, `boot_on_fail=0`), banner explains the BNC fault in plain English, patches via `~ n.e0 R=100M@200u` (`D:`), syncs `NAT64` (`100.64.1.1`), keeps **`Unsafe Exec: 0/1`**. |
| **0:50–1:10** | Click **`[9] ⚡ 10× Spike`**, **`[0] 🌊 Flood Surge`**, then **`synth "5-node star telemetry mesh"`**. | Spike selects a proven low-gas kernel at `0` output tokens; Flood blocks CFL `0x80`, draws diagonal `star(5)`, and updates `/mem/fb` wave field; custom `synth` routes to `star(5)` (`AIRGAP`, `OFFLINE_SEED`) via Decisions tie-break. |
| **1:10–1:22** | Click **`Export Offline Quine (.html)`**. | Exported `.html` strips all live scripts, lights `⑤ Quine`, and restores the synthesized kernel over `#boe=v1.` with strict `connect-src 'none'`. |
| **1:22–1:30** | Show `build/bin/bootstrap --demo all` + `edge/cli_live.mjs morph flood --json` + `calibrate --json`. | Same kernel runs natively (`274.6 KiB`, `5/5` flagships) and proves `256/256` decision-matrix kernels, `4/4` CEGAR probes, and `3/3` morph scenarios. |

---

## Originality & Honesty Statement

- Clean-room original implementation (`21` freestanding C17 files, `12` Mathlib-free Lean 4 modules, zero-dependency browser runtime, stateless `edge/` proxy). Zero external credits.
- All local/WASM/mock/Chrome gates pass honestly (`make check-all`). Live external Cloud Run deployment and live `AQ.*` Gemini API key smoke testing remain explicitly marked **READY (pending operator deploy)**.
