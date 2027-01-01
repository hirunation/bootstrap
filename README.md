# bootstrap

`bootstrap` v0.1 is a portable, single-file Operating Environment (OE) built around Reset-Vector-0 Micro-BIOS Genesis (`Θ_boot`), collapsing Plan 9 namespaces (`9PX`), capability-isolated execution (`CapSlot64` + `TBVM-1`/`CLU-128`), fixed-denominator Network Calculus (`BNC-FDA`, `D₀ = 10⁹`), and Mathlib-free Lean 4 proof-carrying verification into one `117.7 KiB` offline HTML file (`dist/bootstrap.html`, zero external requests, zero COOP/COEP) and one `310.6 KiB` stripped native C17 binary (`build/bin/bootstrap`). An immutable trust root (`Σ₀` + `bsv_cert_check`, `4,113 B` gzip-9 WASM) blocks instruction `1` until every genesis ROM, repair patch, or hot-swapped fused logic unit carries a verified `BSC1` certificate, turning untrusted runtime synthesis into proof-carrying metamorphic emergence through a two-method Gemini API plug-in (`SynthesisOracle`: Gemini Decisions API + Gemini Interactions API, `store: false`).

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
        │  Core Nucleus (libbootstrap-core.wasm, 112.3 KiB)  │
        │  1 env.memory · 10 "b".* imports · 7 exports       │
        │  OES1 256 KiB slab · P-Radix fork · 2 × 64B rings  │
        └──────────┬─────────────────────────┬───────────────┘
                   │ Offline (P1–P4)         │ Optional Live Plug-In (P5)
                   ▼                         ▼
             LocalOracle             edge/ GeminiOracle
           (LOCAL_OFFLINE)    ┌─────────────────────────────────┐
                              │ Stroke 1: Decisions API         │
                              │   gemini-decision-2 / -1        │
                              │   (0 output tokens, GDG-1)      │
                              │ Stroke 2: Interactions API      │
                              │   store: false · BK-IR/D deltas │
                              │   (5-layer Quota Shield / BYOK) │
                              └─────────────────────────────────┘
```

Every `9PX` path stays inside the `10+1` root namespace: `/ctl`, `/ns`, `/clu`, `/net`, `/key`, `/proof`, `/proc`, `/mem`, `/snap`, `/synth`, plus boot-only `/bios` (unmounted at `B6`).

## Quickstart

### 1. Browser OE — Zero Network, Zero Install

Open [`dist/bootstrap.html`](dist/bootstrap.html) directly in a modern browser (`file://`). It boots offline in `70–104 ms` with `crossOriginIsolated === false`, `0` network requests, and `0` console errors. Use the Rio-tiled `RDC-1` terminal prompt or single-key chords:

- `[1]` `F1 CEGAR` — reject malformed certificate (`boot_on_fail=0`), patch with `BK-IR/D`, verify
- `[2]` `F2 Mesh` — 3-OE `10×` burst under `BNC-FDA` (`0` control drops)
- `[3]` `F3 CLU` — zero-drop hot-swap to fused `CLU-128` superop (`5.33×` gas reduction)
- `[4]` `F4 Fork` — `P-Radix` fork, `BOE1` teleport, lease strip, tamper rejection
- `[5]` `F5 Field` — `32×32` `Q32.32` shallow-water wave raster rendered in `/mem/fb` (`0`-bit mass drift)
- `export .html` / `export .boe` — self-contained quine snapshot download (`#boe=v1.` streaming bomb guard at `16 MiB`)

### 2. Native CLI (`build/bin/bootstrap`)

```sh
make cli
./build/bin/bootstrap --demo all
./build/bin/bootstrap --boot-report-json
./build/bin/bootstrap --cmd "help"
```

Sample `--demo all` output (`LOCAL_OFFLINE`):

```text
[F1 CEGAR] PASS | prov=LOCAL_OFFLINE | reject_rc=0x50 boot_on_fail=0 | repair=40B (18 tok) verify_us=0 | root=504dcdea738c134f
[F2 MESH]  PASS | prov=LOCAL_OFFLINE | nodes=3 burst=10x admitted=30 ctrl_drop=0 Q=600/740 D=4000000/4200000ns | tx=e2800294119e3ac6
[F3 CLU]   PASS | prov=LOCAL_OFFLINE | gas 96->18 (5.33x) drop=0 bad_rej=1 rollback=1 | eq=22d2eb4ed1faf1f0
[F4 FORK]  PASS | prov=LOCAL_OFFLINE | boe=4736B fork_us=0 isolated=1 lease_strip=1 tamper_rej=1 match=1 | root=6de6db9a856f3f3f
[F5 FLAB]  PASS | prov=LOCAL_OFFLINE | steps=64 dt=1000ms cfl_rej=1 drift=0 alerts=4 drop=0 fork_safe=1 | state=9f3d52bba04fd777
Summary: 5/5 flagships verified (provenance=LOCAL_OFFLINE)
```

### 3. Optional Live Gemini Plug-In (`edge/` + Cloud Run)

`bootstrap` runs completely offline without keys. Phase P5 adds a stateless edge proxy (`edge/server.mjs` + `edge/Dockerfile`, default `PORT=8080`, `CSP_PROFILE=edge-proxy`, C17↔JS BLAKE3-256 `12/12` parity), client seam (`edge/oracle_client.mjs`, `20,205 B`), frozen prompt prefix (`edge/prefix_v1.json`, `3,873 B`), and an optional RAM-only BYOK Web Worker (`edge/byok_worker.js`, `8,031 B` raw / `2,624 B` GNU `gzip -9c` `≤ 3,072 B`). Status: **READY** (local loopback edge + `edge/Dockerfile` verified; live Cloud Run URL and live `AQ.*` key smoke test pending operator deploy):

```sh
# Local proxy (reads restricted key strictly from environment)
export GEMINI_API_KEY="<your-key>"
export CSP_PROFILE=edge-proxy
node edge/server.mjs

# Optional Cloud Run deployment (operator-run; Secret Manager holds GEMINI_API_KEY)
gcloud run deploy bootstrap-edge \
  --source edge \
  --region us-central1 \
  --allow-unauthenticated \
  --set-secrets GEMINI_API_KEY=GEMINI_API_KEY:latest
```

## Verified Metrics

All `P1–P5` local/mock/WASM measurements below are verified end-to-end (`make check-p1`..`check-p5`). Live Cloud Run external deployment and live `AQ.*` key smoke testing are **READY** (pending operator deploy).

| Artifact / Gate | Measured Result | Ceiling / Requirement | Status |
| :--- | :--- | :--- | :---: |
| `lean/Bootstrap/` (Lean 4.37.1) | `12` Mathlib-free modules, `0` `sorry`/`admit`/`axiom` | `0` axioms / `0` `sorry` | PASS |
| `K2` Lean 4 ↔ C17 differential parity | `1,200/1,200` (100.00%) bit-exact across `28` `BSW1` codes | `≥ 1,000` images | PASS |
| `build/sigma0.wasm` (`Σ₀` TCB) | `27,582 B` raw / `14,813 B` gz (`env.memory` only, `7` exp) | `≤ 28,672 B` raw / `≤ 18.5 KiB` gz | PASS |
| `build/bsv_check.wasm` | `7,508 B` raw / `4,113 B` gz | `≤ 8,192 B` raw / `≤ 4,608 B` gz | PASS |
| `build/libbootstrap-core.wasm` (`B-ABI v1.0`) | `114,945 B` (`112.3 KiB`) raw / `56,693 B` deflate-raw (`15.7 KiB` headroom); `1` mem + `10` `"b".*` + `7` exp; `IMPORT+EXPORT=316 B` | `≤ 128 KiB` raw, `IMPORT+EXPORT < 380 B` | PASS |
| `build/libbootstrap-p3.wasm` | `129,695 B` (`126.7 KiB`) raw / `63,771 B` deflate-raw | `≤ 128 KiB` raw | PASS |
| `build/clu_core.wasm` | `9,239 B` raw / `4,971 B` gz (`15`-exp; `7`-exp slice `8,175 B`) | `≤ 10,240 B` raw / `≤ 6,144 B` gz | PASS |
| `build/ns_9px.wasm` | `10,895 B` raw / `5,118 B` gz | `≤ 11,264 B` raw / `≤ 5,632 B` gz | PASS |
| `build/bin/bootstrap` (stripped native CLI) | `318,024 B` (`310.6 KiB`) | `< 512,000 B` (`500 KiB`) | PASS |
| `dist/bootstrap.html` (`repro-p4` locked) | `120,508 B` (`117.7 KiB`), `138.3 KiB` headroom; SHA-256 `6397baa09ac00d99...` | `≤ 256 KiB` (`262,144 B`) | PASS |
| `web/hal_browser.js` / `web/rdc1_term.js` | `4,588 B` / `29,032 B` | `≤ 4,608 B` / `≤ 34,816 B` | PASS |
| `P1` unit suite (`test_p1`, native + ASan/UBSan) | `234/234` pass · cold `B0..B6` `3.82 ms` · `P-Radix` fork `0.07 µs` | `< 5 ms` boot | PASS |
| `K5` deterministic fuzz (ASan + UBSan) | `255,619/255,619` across `100,000` steps (`0` UB, `0` ABA, `0.068 µs` fork) | `10⁵` steps, `0` faults | PASS |
| `P3` flagships (`test_p3_flagships` + `--demo all`) | `2,202/2,202` checks · `5/5` `F1..F5` in `34.8 ms` · `F3` `5.33×` · `bkc` `5.80×` | `F3 ≥ 3×`, `bkc ≥ 3.5×` | PASS |
| `K4` / `K7` HTML audit & P4 cross-runtime parity | `6/6` HTML (`20 MiB` `BOE_BOMB` aborted) · `6/6` parity (`PCR[0..6]` bit-identical) | `0` CDNs/CBOR/IEEE CRC32 | PASS |
| Live Chrome `file://` check (`dist/bootstrap.html`) | `crossOriginIsolated === false`, `0` net calls, `0` console errors, `70–104 ms` boot, `[1]..[5]` + `#boe=v1.AAAA` safe abort | `< 300 ms` boot, `0` net | PASS |
| `P5` `K6` token density (`tests/test_k6_tokens.mjs`) | Cold mesh `jm=339 tok` (`4.76×`) / `s=294` (`5.48×`); fieldlab `jm=346` (`5.00×`) / `s=300` (`5.77×`); real `gemma_sp` cross-check `5.16×–5.87×`; deltas `22/23/28/57 tok`, native `F1=18` / `F5=12 tok`; prefix `sys=870 tok` (`785` `gemma_sp`, `805` `bkc`), `grammar=370`, `sys+gram=1,240` | `≥ 3.5×` ratio, `≤ 60` tok delta | PASS |
| `P5` edge gates (`G1–G7` + hygiene, `edge/`) | `8/8` PASS · `byok_worker.js` `8,031 B` raw / `2,624 B` GNU `gzip -9c` (`2,614 B` Node zlib) · `oracle_client.mjs` `20,205 B` · `prefix_v1.json` `3,873 B` · C17↔JS BLAKE3 `12/12` · `4/4` strict CSP profiles | `byok ≤ 3,072 B` gz, `0` key/model leaks | PASS |
| Live Cloud Run edge & `AQ.*` smoke test | Local loopback edge + `edge/Dockerfile` verified; external URL & live key test pending operator deploy | Operator-run deploy | READY |

## Build & Verification Targets

Deterministic dual-target builds run with `SOURCE_DATE_EPOCH=0` and `LC_ALL=C`:

| Command | Scope |
| :--- | :--- |
| `make check-p1` | `native` + `asan` + `wasm` + `lean` + `K1`, `K2`, `Σ₀` budget, hygiene |
| `make check-p2` | `native-p2` + `asan-p2` + `wasm-p2` + `K3` ABI/size + `K5` `10⁵` fuzz |
| `make check-p3` | `cli` + `native-p3` + `asan-p3` + `wasm-p3` + `F1..F5` offline gates |
| `make check-p4` | `html` + `tests/test_p4_html.mjs` (`K4`/`K7`) + `tests/test_p4_parity.py` |
| `make check-p5` | `tests/test_k6_tokens.mjs` (`K6`) + `tests/test_p5_edge_gates.mjs` (`G1–G7`) |
| `make repro` / `repro-p2` / `repro-p3` / `repro-p4` | Bit-identical rebuild SHA-256 verification across phases |
| `make check-all` | Sequential full suite (`check-p1`..`check-p5` + `repro`..`repro-p4`) |

## Disclosure & Security Posture

- **Original clean-room implementation:** All C17 core modules (`21` files under `src/`), `12` Lean 4 proof modules (`lean/Bootstrap/`), browser runtime (`web/`), and verification harnesses (`tests/`) are written clean-room for this repository with zero external credits or vendored runtime libraries.
- **Honest provenance:** Every execution surface reports its exact synthesis source: `LOCAL_OFFLINE` (native/browser deterministic `LocalOracle`), `OFFLINE_SEED` (edge offline fallback seed), `CACHE_HIT` (deterministic LRU cache hit), or `LIVE_GEMINI` (verified live Gemini API response).
- **Key isolation:** Restricted `AQ.*` / `GEMINI_API_KEY` credentials are read strictly from server environment variables (or Secret Manager) or an optional RAM-only BYOK Web Worker. They are never committed, logged, echoed into `PCR[0..6]`, or bundled into `dist/bootstrap.html`.
