# `bootstrap` v0.1 — Hackathon Submission

- **Event:** Build the future with the Gemini API: New Year Virtual Hackathon (December 31, 2026 – January 10, 2027)
- **Repository:** `https://github.com/hirunation/bootstrap.git`
- **Live Cloud Run Edge URL:** **READY** — local loopback edge + `edge/Dockerfile` verified; live Cloud Run URL & live `AQ.*` API key smoke test pending operator deploy (see [`README.md`](../README.md) for deployment command)
- **Offline Single-File Artifact:** [`dist/bootstrap.html`](../dist/bootstrap.html) (`120,508 B` / `117.7 KiB`, `0` network calls, `repro-p4` SHA-256 `6397baa09ac00d99...`)

---

## Gemini API Usage Write-Up

`bootstrap` isolates runtime intelligence behind a single two-method seam (`SynthesisOracle`: `oracle_decide` and `oracle_emit_ir`) so the trusted core compiles, proves, and boots completely offline before adding live Gemini API calls.

**Stroke 1 — Routing via Gemini Decisions API (`oracle_decide`):** Whenever the bounded-potential Genesis Decision Graph (`GDG-1`) must pick a repair branch, rank speculative `P-Radix` fork worlds, or decide whether to promote a fused `CLU-128` superop, it calls `models/gemini-decision-2` (with `models/gemini-decision-1` fallback). Returning calibrated `YES_NO`, `CHOICE`, or `SCORE` outputs with zero generated output tokens, Stroke 1 keeps orchestration fast, low-cost, and strictly typed.

**Stroke 2 — Micro-Synthesis via Gemini Interactions API (`oracle_emit_ir`):** Only when a structural mutation is required does `bootstrap` call the Interactions API (`store: false`) across a startup-probed free ladder (`gemini-helium` -> `gemini-4-hydrogen` -> `gemini-3.8-flash` -> `gemini-3.5-flash-lite`) paired with a compact frozen instruction prefix (`bootstrap.prefix.v1`). Instead of emitting fragile shell scripts or verbose source code, Gemini returns compact `BK-IR/D` patch deltas or `BK-IR/J+M` genesis blocks.

**Zero-Trust Verification & Quota Shield:** Model output holds 0% trust. Every returned patch compiles into `BROM1` + `BSC1` and must pass the deterministic, Lean-aligned `bsv_cert_check` gate before execution; failures emit a `48 B` `BSW1` witness with zero unverified boots. Every response carries an honest provenance badge (`LIVE_GEMINI`, `CACHE_HIT`, or `OFFLINE_SEED`). Hosted deployments keep restricted `AQ.*` keys inside environment or Secret Manager storage (never client code) behind a 5-layer Quota Shield: silent 12-bit BLAKE3 proof-of-work, token bucket, per-IP cap, deterministic LRU cache, and an optional RAM-only BYOK Web Worker.

---

## `K1–K7` & `G1–G7` Verification Evidence

All `P1–P5` local, mock-upstream, and WASM gates below are verified ground truth (`make check-p1`..`check-p5`). Live external Cloud Run deployment and live `AQ.*` API key smoke testing are **READY** (not yet run externally; pending operator deploy).

### Core Kernel & Build Gates (`K1–K7`)

| Gate | Requirement | Verified Evidence | Status |
| :---: | :--- | :--- | :---: |
| **`K1`** | Dual freestanding C17 (`x86_64` + `wasm32 -nostdlib -Oz`, `-Wpadded -Werror`, zero raw pointers/floats/libc) | `21` C17 sources compiled zero-warning; `build/sigma0.wasm` `27,582 B` raw / `14,813 B` gz (`7` exp, `env.memory` only); `test_p1` `234/234` native + ASan/UBSan; cold `B0..B6` `3.82 ms` | PASS |
| **`K2`** | Mathlib-free Lean 4 ↔ C17 `BSC1` differential parity (`≥ 1,000` images) | `12` Lean 4.37.1 modules (`0` `sorry`/`admit`/`axiom`); **`1,200/1,200` (100.00%)** bit-exact parity across all `28` `BSW1` error codes; `bsv_check.wasm` `7,508 B` raw / `4,113 B` gz | PASS |
| **`K3`** | `libbootstrap-core.wasm` `B-ABI v1.0` (`≤ 128 KiB`, `1` non-shared mem, `10` imports, `7` exports, zero `__multi3`/`wasi_*`) | `114,945 B` (`112.3 KiB`) raw / `56,693 B` deflate-raw (`15.7 KiB` headroom); `IMPORT+EXPORT=316 B < 380 B`; `clu_core.wasm` `9,239 B` (`7`-exp `8,175 B`); `ns_9px.wasm` `10,895 B` raw / `5,118 B` gz | PASS |
| **`K4`** | Single-HTML `file://` boot (`≤ 256 KiB`, `crossOriginIsolated === false`, `0` net, `< 300 ms`, `BOE_BOMB` abort, bit-identical `PCR[0..6]`) | `dist/bootstrap.html` `120,508 B` (`117.7 KiB`, `138.3 KiB` headroom), `repro-p4` SHA-256 `6397baa09ac00d99...`; live Chrome `file://` boot `70–104 ms`, `0` net calls, `0` console errors, `[1]..[5]` + `32×32` `FieldLab` raster + `#boe=v1.AAAA` safe abort; `20 MiB` `BOE_BOMB` aborted mid-stream; `6/6` parity across default, alt-seed, airgap | PASS |
| **`K5`** | `10⁵` deterministic ASan + UBSan fuzz steps (`0` UB, `0` ABA, `0` escalation) | **`255,619/255,619`** checks across `100,000` steps; `0.068 µs` `P-Radix` fork (`0.07 µs` in P1) | PASS |
| **`K6`** | Token density (`BK-IR ≥ 3.5×` vs JSON, deltas `≤ 60` tok) | **`PASS`** (`tests/test_k6_tokens.mjs`, `calibrated_offline_estimator`): prefix `bootstrap.prefix.v1` `v=1` `store: false`, `sys=870 tok` (`785` real `gemma_sp`, `805` `bkc`), `grammar=370 tok`, `sys+gram=1,240 tok`; cold mesh `jm=339 tok` (`495 B`, `4.76×`) / `s=294 tok` (`431 B`, `5.48×`) vs `1,612 tok` JSON; cold fieldlab `jm=346 tok` (`537 B`, `5.00×`) / `s=300 tok` (`470 B`, `5.77×`) vs `1,731 tok` JSON (real `gemma_sp` cross-check `5.16×–5.87×`); deltas `repairCfl=22`, `repairCap=23`, `repairBnc=28`, `fuseA7=57 tok`; native `F1=18 tok` (`40 B`), `F5=12 tok` (all `≤ 60`) | PASS |
| **`K7`** | Zero CBOR, IEEE CRC32, legacy private-subnet literals, external CDNs, rogue roots, or forbidden terms | **`6/6`** HTML/hygiene checks passed (`web/hal_browser.js` `4,588 B`, `web/rdc1_term.js` `29,032 B`); clean-room check green across P1–P4 | PASS |

### Edge & Gemini Plug-In Gates (`G1–G7` + Hygiene — `make check-p5`: `8/8` PASS)

| Gate | Label & Verified Result (`tests/test_p5_edge_gates.mjs`, Node v20.16.0) | Status |
| :---: | :--- | :---: |
| **`G1`** | `zero_leaked_keys`: scanned `79` files, `0` key patterns, `0` sentinel echoes (in-proc + subprocess) | PASS |
| **`G2`** | `zero_deprecated_models`: scanned `12` files + ladders + `edge/prefix_v1.json`, `0` deprecated models | PASS |
| **`G3`** | `store_false_mandatory`: `4` proxy emit modes + `1` BYOK worker emit all `store: false`, `0` deprecated fields | PASS |
| **`G4`** | `quota_shield`: `12`-bit BLAKE3 PoW reject/accept/replay (C17↔JS `12/12` parity), `CACHE_HIT` single-flight, per-IP `429` & token-bucket `429` | PASS |
| **`G5`** | `csp_and_byok`: `4/4` strict CSP profiles verified; `edge/byok_worker.js` `8,031 B` raw / `2,614 B` Node zlib gz9 (`2,624 B` GNU `gzip -9c` `≤ 3,072 B`), RAM-only `Uint8Array` zeroized on `wipe`, `0` persistence APIs; `edge/oracle_client.mjs` `20,205 B` | PASS |
| **`G6`** | `honest_provenance`: `OFFLINE_SEED` offline, `LIVE_GEMINI` miss, `CACHE_HIT` repeat, `OFFLINE_SEED` on upstream failure & keyless BYOK | PASS |
| **`G7`** | `e2e_f1_f5`: `5/5` oracle decide+emit (real WASM `oe_bkc_compile` `rc=0, bsv=0` for offline emit modes `0`/`1`, camelCase `systemInstruction`), WASM `bkc+bsv` PASS, native CLI `5/5` PASS, `OEHAL` WASM `F1..F5` PASS | PASS |
| **Hygiene** | `0` forbidden terms across `12` scanned P5 files | PASS |
| **Deploy** | Local loopback edge + `edge/Dockerfile` verified; live Cloud Run URL & live `AQ.*` key smoke test **pending operator deploy** | READY |

### Offline Flagship Summary (`build/bin/bootstrap --demo all`, `34.8 ms`)

| Flagship | Verified Result (`LOCAL_OFFLINE`) |
| :---: | :--- |
| **`F1` CEGAR** | Reject `rc=0x50` (`boot_on_fail=0`), `40 B` (`18` tok) repair patch verified, `root=504dcdea738c134f` |
| **`F2` Mesh** | `3` OEs, `10×` burst, `admitted=30`, `ctrl_drop=0`, `Q=600/740`, `D=4,000,000/4,200,000 ns` |
| **`F3` CLU** | Fused superop emergence: gas `96 → 18` (**`5.33×`**), `drop=0`, `bad_rej=1`, `rollback=1` |
| **`F4` Fork** | `BOE1` `4,736 B` teleport, `isolated=1`, `lease_strip=1`, `tamper_rej=1`, `match=1` |
| **`F5` FieldLab** | `32×32` `Q32.32` shallow-water: `steps=64`, `dt=1000 ms`, `cfl_rej=1`, `drift=0`, `alerts=4`, `drop=0`, `fork_safe=1` |

---

## 90-Second Demo Script

Target: live screen recording of `dist/bootstrap.html` opened directly from `file://` (with DevTools Network tab visible to prove `0` external requests), followed by one short terminal cut showing the optional `edge/` Gemini plug-in toggle.

| Time | Action | What Judges See | Spoken Callout |
| :---: | :--- | :--- | :--- |
| **0:00–0:12** | Double-click `dist/bootstrap.html` (`file://`), keep DevTools Network empty. | `B0..B6` genesis banner prints in `~70–104 ms`; top bar shows `LOCAL_OFFLINE`, `crossOriginIsolated: false`, `boot: <ms>`, prompt `oe[fd00:b007::1]:/ $`; right inspector populates `root_id`, `cga_v6`, `nat64_v4`, and `PCR[0..6]`. | "`bootstrap` is a complete Operating Environment in one `118 KiB` offline HTML file — zero servers, zero CDNs, zero COOP/COEP. `Σ₀` sealed `B0` through `B6` in under a tenth of a second." |
| **0:12–0:24** | Press **`[1]`** (`F1 CEGAR`). | `/ctl/cons` logs `reject_rc=0x50 boot_on_fail=0`, `40 B` (`18` tok) `BK-IR/D` repair, `BSV_OK` pass, and a new `256 B` `BLN1` entry in `/proof/lineage`. | "An invalid certificate never executes instruction `1`. `bsv_cert_check` — aligned to 12 Mathlib-free Lean 4 modules — rejects it immediately, emits a `48 B` `BSW1` witness, and repairs it in `18` tokens." |
| **0:24–0:36** | Press **`[2]`** (`F2 Mesh`). | 3-OE `10×` burst completes with `admitted=30 ctrl_drop=0 Q=600/740 D=4000000/4200000ns`. | "Three capability-isolated OEs survive a `10×` traffic burst with zero control-plane drops, bounded strictly by fixed-denominator `D₀ = 10⁹` Network Calculus." |
| **0:36–0:48** | Press **`[3]`** (`F3 CLU`). | Gas drops `96 → 18` (`5.33×`), `drop=0 bad_rej=1 rollback=1`; `/proof/lineage` updates with `QSP_SWAP`. | "Proof-carrying metamorphic emergence hot-swaps a verified fused `CLU-128` superop for a `5.33×` gas cut with zero dropped ticks — while rejecting an unproved swap automatically." |
| **0:48–1:00** | Press **`[4]`** (`F4 Fork`). | `boe=4736B`, `isolated=1 lease_strip=1 tamper_rej=1 match=1`; point briefly to `export .html` / `export .boe`. | "Copy-on-write `P-Radix` fork and `4.7 KiB` `BOE1` teleport clone the live world, strip unique leases, and reject a 1-bit tamper. Click `export .html` to share the whole machine as a single file." |
| **1:00–1:14** | Press **`[5]`** (`F5 Field`), then click **`field step 2`** twice. | `/mem/fb · 32x32 FieldLab` renders the half-block shallow-water wave raster (`0.8m..2.0m`) with `cfl_rej=1 drift=0 alerts=4 drop=0`. | "A `32×32` `Q32.32` shallow-water simulation runs right inside the inspector with zero mass drift, rejecting CFL-violating parameters inside `bsv_cert_check` before they touch state." |
| **1:14–1:30** | Switch to terminal showing native `build/bin/bootstrap --demo all` (`34.8 ms`) and the `edge/` live Gemini plug-in toggle (prov badge `LOCAL_OFFLINE` -> `LIVE_GEMINI` when operator edge is configured). | Bit-identical `F1..F5` offline pass in `34.8 ms` from a `310.6 KiB` native binary; `edge/` route cleanly separates Stroke 1 (`gemini-decision-2`, 0 output tokens) and Stroke 2 (`Interactions API`, `store: false`, `BK-IR/D`). | "The exact same kernel runs natively at `311 KiB` with bit-identical `PCR[0..6]`. Flip on the optional stateless Gemini plug-in and Gemini routes with zero-token Decisions and emits tiny `BK-IR/D` patches — while `Σ₀` verifies every single bit." |

---

## Originality & Honesty Statement

- Clean-room original implementation (`21` freestanding C17 files, `12` Mathlib-free Lean 4 modules, zero-dependency browser runtime, and deterministic test harnesses). Zero external credits.
- No fake proofs, no mocked PASS badges, and no hardcoded credentials: `P1–P5` local/mock/WASM gates are verified end-to-end (`make check-p1`..`check-p5`), while live external Cloud Run deployment and live `AQ.*` API key smoke testing remain explicitly marked **READY (pending operator deploy)**.
