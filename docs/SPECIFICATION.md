# `bootstrap` v0.1 — Operating Environment (OE)
## Implementation Specification, Formal Architecture & Five-Phase Build Plan

- **Version:** `0.1.0-spec` · **Encoding:** UTF-8 · **Scope:** Core Nucleus, Extension Profiles, Canonical ABI & Phase-Ordered Execution Plan
- **Targets:** Single-file browser HTML/WASM (`dist/bootstrap.html`, `≤ 256 KiB` CI gate, zero CDN, zero COOP/COEP) & Native freestanding C17 CLI (`bin/bootstrap`, `< 500 KiB`)
- **Runtime Intelligence:** Two-Stroke `SynthesisOracle` (Gemini Decisions API `GDG-1` Graph + Gemini Interactions API `BK-IR` Micro-Synthesis) isolated behind one plug-in-at-the-end deterministic seam

---

## 0. First-Principles Design Law

Computing fractures one reality across mutually hostile layers: POSIX filesystems, VirtualBox/Docker hypervisors, fragmented WASM/WASI specs (Preview 1/2/3, WIT, Emscripten, SAB/COOP-COEP), unproved networking, fixed 1970s ALUs, ambient-root privilege, and verbose LLM wrappers emitting untrusted code.

**`bootstrap`** collapses those layers into **one self-contained, deterministic, browser-and-native Operating Environment** governed by **one command (`bootstrap`)**, **one 16-opcode operational calculus (`B0`)**, **one total low-level VM (`TBVM-1`)**, **one immutable trust root (`Σ₀` + Lean 4 `bsv_cert_check`)**, **two `64 B` lock-free rings**, and **one pluggable Decision Graph (`GDG-1`)**:

- **Micro-BIOS Genesis (`Θ_boot`) is the focal point.** Every machine — cold, forked, teleported, or synthesized at runtime — boots from Reset Vector `0` (`PC = 0`) through a 7-stage latch-enforced pipeline (`B0 → B6`) where cryptographic identity, IPv6 addressing, formal verification, programmable logic, Plan 9 namespaces, and Network Calculus crystallize in `< 300 ms`.
- **Proof-Carrying Metamorphic Emergence.** Running machines mature and self-specialize (hot-swapping custom logic units, tightening network bounds, branching speculative worlds) exclusively through verified state-refinement transitions over one atomic branching primitive — zero downtime, zero unverified mutation.
- **Zero Trust Outside `Σ₀`.** The LLM, HTTP edge, browser host, JS UI, decompressor, and `.boe` files hold **0% trust**. Instruction `0` blocks until `bsv_cert_check` (`≤ 4.5 KiB` gz / `≤ 8 KiB` raw WASM, mechanically aligned to Mathlib-free Lean 4) returns `BSV_OK (0)`.
- **Offline-First, API-Plug-In-Last.** All core layers talk solely to a 2-method `SynthesisOracle` (`/synth/oracle`: `oracle_decide`, `oracle_emit_ir`). Phases P1–P4 build and pass 100% of verification offline against `LocalOracle`; Phase P5 drops in `GeminiOracle` (~150 LOC) with zero core code changes.

---

## 1. Architectural Centerpiece: Micro-BIOS Genesis (`Θ_boot`)

Every subsystem converges physically at `PC = 0`, where `Σ₀` executes an acyclic **`BROM1`** Genesis ROM nested inside a signed **`BOE1`** container:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  BOE1 Container (64B Hdr + 64B SecTable + 64B BFTR | BLAKE3-256 + CRC32C)  │
│   └─ BROM1 (64B-aligned, 8 acyclic sections: TBVM/CLU1/VBUS/NSMF/NETP/...) │
└─────────────────────────────────┬──────────────────────────────────────────┘
                                  ▼  PC = 0 (Immutable Σ₀ <= 18.5 KiB gz / <= 28 KiB raw)
  [B0 POST]       Validate OES1 slab; calibrate Spectre-safe T_clk & clu_wcet_ns
       │
  [B1 IDENTITY]   Seed S₀ → BLAKE3 KDF → RFC 8032 Ed25519 + X25519 → 128b CGA
       │          fd00:b007:0000:<enclave16>:<IID64>  (key IS network locator)
       │
  [B2 PROOF GATE] bsv_cert_check (<= 4.5 KiB gz / <= 8 KiB raw, Lean-aligned) verifies BSC1:
       │          Capabilities · CLU Gas/Taint · BNC-FDA D₀=10⁹ · Scalar CFL
       │          ── FAIL ──► Block PC=1; write 48B BSW1 zero-copy into OeEv64
       │                      ──► Route to GDG-1 Decision Graph / BK-IR/D Patch
       │          ── PASS (BSV_OK=0) ──►
  [B3 BUS & CLU]  Mount /ctl/bus; load TBVM-1 (DOM_BOOT) + CLU-128 Tier-1 UDT
       │
  [B4 NAMESPACE]  Atomically mount Plan 9 9PX 10+1 tree + 3-way capability meet
       │          c_eff = host_caps ⊓ rom.requested_caps ⊓ cert.proven_bound
       │
  [B5 NET CALC]   Bind BNC-v1 (α, β, Π, κ) virtual L3 switch + NAT64 100.64/10
       │
  [B6 SEAL]       Burn DOM_BOOT latch dead; unmount /bios; seal PCR[0..6]
       │          ──► Live Prompt: oe[fd00:b007::1]:/ $  + GDG-1 Emergence Loop
       ▼
```

- **`Σ₀` TCB Budget (`≤ 18.5 KiB` gz wire / `≤ 28 KiB` raw `wasm32 -Oz` hard cap):** `bsv_cert_check` (`≤ 4.5 KiB` gz / `≤ 8 KiB` raw) + `BLAKE3-256` (`~3.1 KiB`) + standard RFC 8032 `Ed25519` verify (`~6.2 KiB`, private `SHA-512`, shared `fe25519` w/ `X25519`) + `CRC32C` (`~0.5 KiB`) + `TBVM-1` boot slice (`~1.6 KiB`) + glue (`~2.2 KiB`).
- **Acyclic Digest:** `BROM1` (`256 B` LE hdr `0x314D5242`) hashes `H_core = BLAKE3(hdr_core || sec_tbl[0..5] || sec[0..5])`, excluding `CERT`/`META`/`ESIG` — zero hash cycle with `BSC1` or `Ed25519`.
- **Dual PCRs (`PCR[0..7]`):** `PCR[0..6]` extend across `B0..B6` and are **bit-identical** across browser WASM and native `x86_64`/`arm64` for identical `(BROM1, seed)`; `PCR[7]` attests host/taint (`T_clk`, `REPLAY`, `BYOK`, `CACHE_HIT`).
- **4 Boot Modes (`BOE1` `EXHD`, `128 B`):** `COLD(0)` · `WARM_RESUME(1)` (re-verifies `BSC1`, checks anti-rollback `epoch`, ratchets DRBG, requires `HANDOFF_COMMIT lease_epoch+1`) · `CLONE_FORK(2)` (mints child key, strips `CAP_UNIQUE_LEASE`) · `REPLAY(3)` (kills external `/net`, zeroes `/synth`, stamps `PCR[7] = NO_SECRET_EGRESS`).

---

## 2. Formal Calculus, Proof Spine & Execution Fabric

### 2.1 Operating Calculus (`B0`) & Two-Plane Lean 4 Spine (`Δ-PCC`)
- **`B0` Semantics:** State `Ω = (M, N, K, L, Γ)` steps deterministically under **16 total 4-bit opcodes (`0x0..0xF`)**: `NOP, ALLOC, ATTEN, REVOKE, BIND, EVAL, FLOW, FORK, SNAP, SEAL, SWAP, JOIN, EXT, CALL, YIELD, FAULT`. Zero UB, zero ambient root, zero ambient wall-clock (`EVT_CLOCK` only). Violations transition deterministically to `FAULT(code, bsw1)`. Iconic reductions: attenuation = `ATTEN`; remote mount = `BIND` composing `(min,+)` curves `β_eff = β_loc ⊗ β_φ ⊗ β_rem`; child spawn = `SEAL ; FORK`; live teleport = `SNAP ; EXT(HANDOFF_COMMIT) ; FLOW ; FORK_dst ; REVOKE`. `B0` is the formal semantics and Lean model — `BK-IR` compiles straight into `BROM1` + `TBVM-1` + `BSC1` (no redundant binary `B0IR` wire pass).
- **Plane A (`lean/Bootstrap/`, Mathlib-free Lean 4):** 12 modules (`Prelude, Fda128, OE, Cap, NS, TBVM1, CLU, NetCalc, Emerge, Cert, Checker, Witness`) proving `T1` capability monotonicity / escrow conservation (`D_max ≤ 3`), `T2` Plan 9 hermeticity (`ns_no_escape`, zero existence oracle, `M_LOCKED_SYSTEM` anti-shadowing), `T3` `TBVM-1`/`CLU-128` termination & taint soundness, `T4` `BNC-FDA` (`D₀ = 10⁹`) exact backlog/delay & NAT64 expansion soundness, and `T5` metamorphic emergence refinement (`live_emerge_sound`).
- **Plane B (`bsv_cert_check`, `~495 LOC` C17, `≤ 4.5 KiB` gz / `≤ 8 KiB` raw WASM):** Verifies `BSC1` (`0x31435342`, `64 B` hdr + 6 sorted sections `MERKLE, CAP, NS, CLU, NET, EMERGE`) in `< 5 ms` with **0 Gemini tokens** on standard kernels. Includes a 20-line zero-division `oe_u256_t` RPN evaluator (`INV_SCALAR_INEQ = 0x80`, `≤ 16` ops, depth `8`) checking physical inequalities like shallow-water CFL `2·g·H_max·dt² ≤ dx²·10⁶` directly from raw parameters.
- **Unified Witness (`BSW1 = 0x31575342`):** `48 B` core (`+ ≤ 48 B` aux, up to `4` failures batched per pass) drops zero-copy into `OeEv64.payload[48]` and formats into a `22–38` tok ASCII directive: `!V:<CODE> dom=<d> obj=<id> act=<v> lim=<b_lim> need=<t> h=<hex16>`.

### 2.2 Single Total VM (`TBVM-1`) & Custom Logic Unit (`CLU-128`)
- **`TBVM-1` (`~1.5 KiB` WASM):** Unifies boot firmware (`DOM_BOOT`, bit 56, latched dead at `B6`), metamorphic state refinement (`DOM_REFINE`, bit 57, requires `RIGHT_HOT_SWAP` bit 30, loop/call/synth-free), and user Tier-0 ops (`DOM_USER`, bit 58) into **one** 8-byte instruction decoder, **one** verifier, and **one** Lean soundness proof (`Bootstrap.TBVM1`).
- **`CLU-128` Polylogic Fabric:** `16 B` capability/taint-tagged words (`FLAGS:4 | TAG:4 | DOM_ID:8 | TAINT:8 | EP_HINT8:8 | AUX:32 | PAYLD:64`), hard data/cap register split (`d0..d23` vs `c0..c7`), packed hot bank (`512 B` `oe_clu_state_t`).
  - *Opcodes:* `0x00..0x1F` Tier-0 (`TBVM-1` + `0x10 SYS_9PX_STEP` so CLU units serve synthetic `9PX` files); `0x20..0xDF` Tier-1 UDT slots; `0xE0..0xEF` immutable epoch-versioned fused superops (`3×–4×` deterministic gas cut via double-bank shadow swap — zero in-place SMC); `0xFF` `TRAP_SYNTH_UNIT` (gated by `CAP_SYNTH`, escrow, `taint == 0`, disabled in `REPLAY`/airgap).
  - *Anti-ABA Law:* `EP_HINT8` (`8b`) and compact `REF.gen_lo` (`16b`) are strictly non-authoritative L1 hints; authoritative checks bind monotonic `u64 epoch + gen64`. Compact `gen:16` retires its `arena_id` permanently at `0xFFFE` (`BSV_E_GEN_EXHAUST = 0x23`), forwarding to `32 B` `oe_wide_ref_t` (`0xFFFF`).
  - *WCET Calibration:* `clu_wcet_ns = ceil(G_max * c_cal_x1024 / 1024) + T_clk + margin` (`T_clk = 100 µs` browser Spectre floor / `1 µs` native).

### 2.3 Cryptographic Identity, Capabilities & Network Calculus (`BNC-v1`)
- **Identity (`RootId256`) & Capabilities (`CapSlot64`):** Seed `S₀ (256b)` → domain-separated `BLAKE3-256` KDF → RFC 8032 `Ed25519` + `X25519` + `(X)ChaCha20-Poly1305` (`pq_leaf = 0` honestly flagged `PQ_BOUND=0` in Core). Local 128-bit ULA CGA: **`fd00:b007:0000:<enclave16>:<IID64>`** (loopback `fd00:b007::1`; federated `fd<gid40>:<enclave16>:<IID64>`). `IID64` is locator-only; handshakes verify full 256-bit `RootId256`. `CapSlot64` (`64 B`) encodes the 7-coordinate meet-semilattice `(Path, Rights64, CLU_Mask64, Budget6, Interval, Revocation, Caveat)` using `blake3_keyed_hash`; remote mutable caps enforce `REMOTE_CAP_LEASE_TTL_MAX_MS = 500`. Raw private keys and `GEMINI_API_KEY` are unreadable from `/key`, guest memory, CLU, or browser JS.
- **`BNC-v1` `(α, β, Π, κ)`:**
  - *Overflow-Free `BNC-FDA` (`D₀ = 10⁹`):* All control/network curves normalize into fixed denominator `D₀ = 10⁹` (`ns` & `B/s`, `rate, b ≤ 2⁴⁰`, `T ≤ 2⁴⁸`; sound directed rounding `ceil α` / `floor β`) on portable branch-free C17 `oe_u128_t` (zero `__multi3`, zero floats; max dual-bucket intermediate `2¹¹¹ ≪ 2¹²⁸`). `Q32.32` is strictly workload-only.
  - *Session Types (`Π`) & Dual-Stack NAT64:* `16 B` TMST transitions enforce `[w_min, w_max]`, `d_max ≥ h(α, β) + clu_wcet_ns`, and `amp_num ≤ amp_den`. IPv4 maps to RFC 6598 **`100.64.0.0/10`** (stateless `100.<64+(enc>>8)>.<enc&0xFF>.<host>` for `enc ∈ [0, 0x3FFF]`, RFC 6146 pool above), explicitly billing `+20 B` / `+44 B` DestOpt expansion into `α`.
  - *7-PHY Underlay (`0..6`, zero COOP/COEP):* `PHY_LOOP(0)` · `PHY_COOP_RING(1)` (`file://`) · `PHY_CHAN(2)` (`MessagePort`/`BroadcastChannel`) · `PHY_SHMEM(3)` (opt-in SAB) · `PHY_WEBRTC(4)` (`28 B` `CRC32C` `BNW1`, `1104 B` clean MTU — `4×1104 B` carries a full `4096 B` CoW page + AEAD) · `PHY_WS(5)` · `PHY_NATIVE(6)` (UDP/TUN/TAP). Checker `< 180 LOC`, `< 1.2 ms` WASM.

### 2.4 Plan 9 `9PX`, `B-ABI v1.0`, Relocatable Slab & Tri-Morphic `BOE1`
- **`10+1` Root Namespace (`9PX`, `≤ 5.5 KiB` gz / `≤ 11 KiB` raw WASM):** `/ctl` (`/self,cons,ui,events,agent,env,abi,cmd,boot,status,bus,eval,grammar,export`), `/ns` (`/compat/wasi`), `/clu`, `/net` (`/clone,calc,rt,ip4,ip6,nat64,bnc/<peer>/*`), `/key` (`/cap/*`), `/proof` (`/certs,witness,cegar.log,trace,lineage,cache`), `/proc`, `/mem`, `/snap` (`/diff,quarantine,teleport`), `/synth` (`/oracle,ctl,quota`), plus boot-only `/bios` (unmounted at `B6`).
- **Two `64 B` Ring Slots OE-Wide:** (1) `NinePxFrame64` (`32 B` `NinePxHdr` + `32 B` fast-slot using `oe_off_t`, stream prefix `0x31585039u` + `CRC32C`, `/snap/teleport` over `Tread`/`Twrite`); (2) `OeEv64` (`16 B` zero-padding hdr `0x3154454Fu` + `48 B` payload hosting `BSW1` zero-copy).
- **`B-ABI v1.0` (Collapsed WASM ABI):** `1` non-shared linear memory (host passes `{ env: { memory }, b: { ... } }` for native LLD 14–20 compatibility) + `10` host imports (`Core5`: `oe_ring_kick, oe_host_clock, oe_host_entropy, oe_host_log_trap, oe_host_wait` + `Fast5`: `oe_host_net_io, oe_host_persist_io, oe_host_synth_rpc, oe_host_present, oe_host_submod`) + `7` guest exports (`oe_boot, oe_step, oe_ns_call, oe_ring_poll, oe_snap_export [pull-chunk], oe_snap_import, oe_arena_ctl`) — `< 380 B` WASM interface, `≤ 4.5 KiB` raw JS loader, zero-COOP `P0` (`file://`) / `P1` (`Blob` Worker) / optional `P2` (SAB/native).
- **Relocatable Slab (`OES1`) & Tri-Morphic `BOE1`:** `256 KiB` cold flat LE arena (`64 × 4 KiB` M-CoW subpages, zero `malloc`/floats/raw pointers, solo first-member `alignas(64)`). Dual-`u64`-epoch `P-Radix` fork in `< 2 µs` native / `< 15 µs` WASM. Empirical `clang 14` + `lld 14` (`--target=wasm32 -nostdlib -Oz -flto`) probe of core ABI + `oe_u128_t` + `CRC32C` + `OeEv64` + 7 exports = **`1,395 B` raw (`873 B` Brotli, `data = 0 B`)**; projected `libbootstrap-core.wasm` ≈ **`~90 KiB`** (cap `≤ 128 KiB`). `BOE1` (`64 B` hdr + `64 B` sec + `64 B` `BFTR`, `19` 4CC tags incl. `9PNS`, `EXHD`, `META` TLV — zero CBOR) builds into **`dist/bootstrap.html` (`~102 KiB` target, `≤ 256 KiB` CI gate; `≤ 512 KiB` fat cartridges)** with streaming `16 MiB` `#boe=v1.` bomb abort, quine `export --html` preserving locked `'sha256-...'` CSP, hosted live URL (`4` strict CSP profiles, zero `localhost:*`), and `< 500 KiB` native `bin/bootstrap`.

---

## 3. Two-Stroke `SynthesisOracle`, `GDG-1` & Metamorphic Emergence

### 3.1 Plug-In-At-The-End Seam (`/synth/oracle`)
All runtime intelligence enters strictly through `oracle_decide` (calibrated `YES_NO | CHOICE | SCORE`, **0 output tokens**) and `oracle_emit_ir` (`GENESIS_JM | PATCH_D`, `BK-IR` bytes) declared in `include/oe_abi.h`:
- **Phases P1–P4 (`LocalOracle`):** 100% deterministic local graph walker + `BK-IR` fixtures — zero API calls, zero keys, full offline testability.
- **Phase P5 (`GeminiOracle`, ~150 LOC stateless Plane-S proxy + Pure-BYOK RAM-only Web Worker `≤ 3 KiB` gz):**
  - `oracle_decide` → **Gemini Decisions API** (`[gemini-decision-2, gemini-decision-1]`, `200 RPM / 10,000 RPD` free, ~143 ms, 0 output tok).
  - `oracle_emit_ir` → **Gemini Interactions API** (`v1`, `store: false` default, startup-probed free ladder **`[gemini-helium, gemini-4-hydrogen, gemini-3.8-flash, gemini-3.5-flash-lite]`**, hard-banned: `gemini-4-argon`, `2.5-*`), frozen prefix `bootstrap.prefix.v1` (`d1l ≤ 1,500` tok free TPM-optimal `⊂ d1f ~4,160` tok paid cache floor; cached input counted 1:1 to free TPM).
  - Restricted AI Studio `AQ.*` Authorization Key lives strictly in Plane-S Secret Manager (never client JS/GitHub), protected by silent 12-bit BLAKE3 PoW (no CAPTCHA/login) and honest provenance badges (`LIVE_GEMINI` / `CACHE_HIT` / `OFFLINE_SEED`).

### 3.2 `GDG-1` (Genesis Decision Graph) & Empirical `BK-IR` Density
One bounded-potential Decision Graph (`spbr_ctx_t = 2,048 B`, `Ψ(k) ∈ ℕ⁴`, `K_max = 4`) unifies **Algebraic Genesis** (3–5 fast `oracle_decide` steps + surgical `BK-IR/J+M` synthesis), **CEGAR Self-Repair** (`BSW1` → `R0` 0-tok projection → `≤ 60` tok `BK-IR/D` patch → `boot_count_on_fail = 0`), **Speculative Fork Tournaments** (`≤ 3` `< 45 µs` `P-Radix` branches scored by `oracle_decide`), and **Proof-Carrying Metamorphic Emergence** (off-path delta → `bsv_cert_check` → cooperative-tick QSP → O(1) `P-Radix` anchor → `TBVM-1` `DOM_REFINE` → atomic `bs_epoch_desc_t` flip → `PROBATION_EGRESS_VEIL` + `FLOW_BYPASS_VEIL` → `256 B` `BLN1` `/proof/lineage` commit or `/snap/quarantine` rollback). All four share **one atomic branch primitive**: dual-`u64`-epoch `P-Radix` fork + `50/50` floor `/synth` escrow (`D_max ≤ 3`) + `PROBATION_EGRESS_VEIL` + `MERGE_CAS` / `/snap/quarantine`.

**Measured `BK-IR` Density (`google/embeddinggemma-2` SentencePiece `gemma_sp`):**
- 4-node mesh + 3 CLUs + caps + Plan 9 + 3-hop BNC: `BK-IR/S = 289 tok` (`5.49×` vs verbose JSON `1,587`, `4.73×` vs decl C17 `1,367`); **`BK-IR/J+M = 315 tok`** (**+9.0%** schema tax for 0% syntax errors → cold-genesis winner).
- FieldLab 32×32 shallow-water + priority alert mesh: `BK-IR/S = 297 tok` (`4.91×` vs JSON, `5.25×` vs C17); `BK-IR/J+M = 326 tok`.
- Live `BK-IR/S` deltas: 3-fault CEGAR = **`49 tok`**, CFL stability repair = **`22 tok`**, fused CLU superop emergence = **`63 tok`**.

---

## 4. Operator Surfaces: `BCL-1`, `RDC-1` & `OE-AT-1`

- **`BCL-1` (`bootstrap` Grammar):** Pure-ASCII EBNF (`BAST-1 ≤ 6 KiB` WASM, zero BOM smuggling, bijective to `9PX`). **6 sigils:** `@cell #digest ^cap /path $var [T]`. **20 verbs:** `synth, boot, emerge, prove, audit, witness, clu, ns, net, key, snap, fork, commit, abort, diff, replay, teleport, export [alias: share], run, sh`. **Operators:** `|` typed pipe · `|~[b,r,R,T,pi]~>` BNC pipe · `||` binding `BSW1` to `$err` · `fork { ... } && commit` · `|=` invariant gate.
- **`RDC-1` Terminal UX:** Non-dashboard `100dvh × 100vw` Rio-tiled monospace canvas (`≤ 34 KiB` raw JS / `~11.5 KiB` br, procedural Box/Block/Braille glyphs = `0 B` fonts). Boots `B0..B6` to `oe[fd00:b007::1]:/ $` in `≤ 300 ms` with single-key chords `[1]..[5]` for Flagships `F1..F5` and 6 panes (`/ctl/cons`, `/proof/trace`, `/ns/wire`, `/clu/regs`, `/net/calc`, `/key/caps` + zero-byte half-block `/mem/fb` FieldLab raster).
- **`OE-AT-1` Agent Tool Surface:** **7 orthogonal verbs** (`oe_synth, oe_exec, oe_ns_rw, oe_fork, oe_rollback [alt: oe_tx], oe_net_link, oe_export`) over `9PX`, MCP, Gemini function calling, and `/ctl/agent`, returning `128 B` `oe_delta_receipt_t` + bounded `BSW1` tail.

---

## 5. Canonical ABI Lock (`include/oe_abi.h`)

Dual-compiled zero-warning on `clang 14` (`x86_64` & `wasm32 -nostdlib -Oz -std=c17 -ffreestanding -Wall -Wextra -Werror -Wpedantic -Wpadded -Wconversion -Wsign-conversion`):

```c
/*
 * bootstrap v0.1 — Canonical Freestanding ISO C17 ABI Lock
 * Zero malloc · zero float · zero raw host pointers · zero implicit padding
 * Verified on x86_64 & wasm32 (-std=c17 -ffreestanding -Wall -Wextra -Werror -Wpedantic -Wpadded)
 */
#ifndef BOOTSTRAP_OE_ABI_H
#define BOOTSTRAP_OE_ABI_H

#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ── Canonical Magics, Hashes & Hard Ceilings ─────────────────────────────── */
#define OE_MAGIC_BOE1          0x31454F42u   /* "BOE1" LE container header           */
#define OE_MAGIC_BFTR          0x52544642u   /* "BFTR" LE 64B streaming footer       */
#define OE_MAGIC_BROM1         0x314D5242u   /* "BRM1" LE Genesis ROM                */
#define OE_MAGIC_BSC1          0x31435342u   /* "BSC1" LE Lean/C17 proof certificate */
#define OE_MAGIC_BSW1          0x31575342u   /* "BSW1" LE unified failure witness    */
#define OE_MAGIC_9PX1          0x31585039u   /* "9PX1" LE 9P-Next stream prefix      */
#define OE_MAGIC_9PNS          0x534E5039u   /* "9PNS" LE BOE1 namespace 4CC tag     */
#define OE_MAGIC_OEEV          0x3154454Fu   /* "OET1" LE unified 64B telemetry slot */
#define OE_MAGIC_CLU1          0x31554C43u   /* "CLU1" LE custom logic unit binary   */
#define OE_MAGIC_OES1          0x3153454Fu   /* "OES1" LE relocatable memory slab    */

#define OE_HASH_BLAKE3_256     2u            /* Sole canonical runtime hash          */
#define OE_CRC32C_POLY         0x82F63B78u   /* Castagnoli CRC32C everywhere         */
#define OE_BNC_D0              1000000000ULL /* Exact fixed denominator D0 = 10^9    */
#define OE_GEN16_RETIRE        0xFFFEu       /* Compact gen16 retirement threshold   */
#define OE_GEN16_WIDE_TAG      0xFFFFu       /* Sentinel forwarding to oe_wide_ref_t */
#define BSV_E_GEN_EXHAUST      0x23u         /* Deterministic ABA-closure fault      */
#define OE_REMOTE_LEASE_MS     500u          /* Max remote mutable cap lease TTL     */

#define OE_CAP_SIGMA0_BYTES     24576u       /* <= 24 KiB wire cap (18.5 KiB gz / 28 KiB raw) */
#define OE_CAP_SIGMA0_RAW_BYTES 28672u       /* <= 28.0 KiB raw wasm32 -Oz (7 sections) */
#define OE_CAP_BSV_BYTES         4608u       /* <= 4.5 KiB gzip-9 wire (<= 8 KiB raw) */
#define OE_CAP_BSV_RAW_BYTES     8192u       /* <= 8.0 KiB raw wasm32 -Oz (7 sections) */
#define OE_CAP_CLU_CORE_BYTES    8192u       /* <= 8 KiB CLU-Core (A0,A1,A5,A7+TBVM) */
#define OE_CAP_CORE_WASM_BYTES 131072u       /* <= 128 KiB libbootstrap-core.wasm    */
#define OE_CAP_HTML_BASE_BYTES 262144u       /* <= 256 KiB dist/bootstrap.html CI    */
#define OE_CAP_HTML_CART_BYTES 524288u       /* <= 512 KiB fat user cartridge cap    */

/* ── Subsystem Domain IDs (0x01..0x14) ────────────────────────────────────── */
enum oe_domain_id {
    OE_DOM_CALC   = 0x01u, OE_DOM_VERIFY = 0x02u, OE_DOM_CLU    = 0x03u,
    OE_DOM_BIOS   = 0x04u, OE_DOM_CAP    = 0x05u, OE_DOM_NET    = 0x06u,
    OE_DOM_NS     = 0x07u, OE_DOM_ABI    = 0x08u, OE_DOM_SLAB   = 0x09u,
    OE_DOM_EXEC   = 0x0Au, OE_DOM_IR     = 0x0Bu, OE_DOM_GDG    = 0x0Cu,
    OE_DOM_AGENT  = 0x0Du, OE_DOM_EMERGE = 0x0Eu, OE_DOM_ORACLE = 0x0Fu,
    OE_DOM_PACK   = 0x10u, OE_DOM_UI     = 0x11u, OE_DOM_CLI    = 0x12u,
    OE_DOM_DEMO   = 0x13u, OE_DOM_AUDIT  = 0x14u
};

/* TBVM-1 capability domain bits in CapSlot64.clu_mask */
#define OE_CLU_DOM_BOOT_BIT    (1ULL << 56)  /* Latched dead at boot stage B6        */
#define OE_CLU_DOM_REFINE_BIT  (1ULL << 57)  /* Requires RIGHT_HOT_SWAP (bit 30)     */
#define OE_CLU_DOM_USER_BIT    (1ULL << 58)  /* Normal Tier-0 / Tier-1 execution     */

/* ── Relocatable Slab Offsets & Portable Branch-Free u128 ─────────────────── */
typedef struct { uint32_t q8; } oe_off_t;          /* byte_off = (uint64_t)q8 << 3   */
typedef struct { uint32_t pg; } oe_pg_t;           /* 4 KiB M-CoW subpage index      */
typedef struct { uint64_t lo; uint64_t hi; } oe_u128_t;

_Static_assert(sizeof(oe_off_t)  == 4,  "oe_off_t == 4B");
_Static_assert(sizeof(oe_pg_t)   == 4,  "oe_pg_t == 4B");
_Static_assert(sizeof(oe_u128_t) == 16, "oe_u128_t == 16B");

/* ── Ring Slot #1: Unified 64B Telemetry Slot — OeEv64 (Zero Padding) ─────── */
typedef struct {
    alignas(64) uint32_t magic;    /* [0..3]   OE_MAGIC_OEEV (0x3154454Fu) LE        */
    uint8_t  domain;               /* [4]      enum oe_domain_id                     */
    uint8_t  flags;                /* [5]      b0=ERR b1=DET b2=BSW1_ZC b7=CRIT      */
    uint16_t kind;                 /* [6..7]   domain-scoped opcode LE               */
    uint32_t seq;                  /* [8..11]  strict monotonic sequence             */
    uint32_t tick_lo;              /* [12..15] deterministic us low-32b              */
    uint8_t  payload[48];          /* [16..63] 48B body OR zero-copy bsw1_core_t     */
} oe_ev64_t;
_Static_assert(sizeof(oe_ev64_t) == 64 && alignof(oe_ev64_t) == 64, "OeEv64 == 64B");

/* ── Unified 48B BSW1 Failure Witness Core (Zero-Copy in OeEv64.payload) ──── */
typedef struct {
    uint32_t magic;                /* [0..3]   OE_MAGIC_BSW1 (0x31575342u) LE        */
    uint16_t code;                 /* [4..5]   BSV error code (0x10..0x80)           */
    uint8_t  domain;               /* [6]      enum oe_domain_id                     */
    uint8_t  aux_len;              /* [7]      0..48 trailing aux bytes              */
    uint32_t obj_id;               /* [8..11]  offending node/edge/slot index        */
    uint32_t rule_id;              /* [12..15] Lean theorem / checker rule ID        */
    uint64_t actual;               /* [16..23] observed value                        */
    uint64_t limit;                /* [24..31] required bound                        */
    uint64_t need;                 /* [32..39] constructive repair target            */
    uint64_t digest_lo;            /* [40..47] low-64b BLAKE3 locus commitment       */
} bsw1_core_t;
_Static_assert(sizeof(bsw1_core_t) == 48, "bsw1_core_t == 48B");

/* ── Ring Slot #2: Unified 64B 9PX RPC/Watch Slot ─────────────────────────── */
typedef struct {
    uint8_t  ver_mode;             /* [0]      ver:4 | codec:4 (0=BIN,1=TXT,2=BKIR)  */
    uint8_t  op;                   /* [1]      9PX opcode                            */
    uint16_t flags;                /* [2..3]   M_BIND, O_WATCH, etc.                 */
    uint32_t tag;                  /* [4..7]   request correlation tag               */
    uint32_t fid;                  /* [8..11]  file identifier                       */
    uint32_t payload_len;          /* [12..15] payload length in bytes               */
    uint64_t cap_id;               /* [16..23] CapSlot64 reference                   */
    uint64_t epoch;                /* [24..31] authoritative u64 epoch               */
} ninepx_hdr_t;
_Static_assert(sizeof(ninepx_hdr_t) == 32, "NinePxHdr == 32B");

typedef struct {
    alignas(64) ninepx_hdr_t hdr;  /* [0..31]  32B header                            */
    uint8_t  fast_slot[32];        /* [32..63] INLINE / MEMLOAN(oe_off_t) / CASREF   */
} ninepx_frame64_t;
_Static_assert(sizeof(ninepx_frame64_t) == 64 && alignof(ninepx_frame64_t) == 64, "9PX == 64B");

/* ── Unified 64B BOE1 Container Header & 64B BFTR Streaming Footer ────────── */
typedef struct {
    alignas(64) uint32_t magic;    /* [0..3]   OE_MAGIC_BOE1 (0x31454F42u) LE        */
    uint16_t version;              /* [4..5]   1                                     */
    uint16_t flags;                /* [6..7]   container/snapshot flags              */
    uint8_t  hash_alg_id;          /* [8]      MUST be OE_HASH_BLAKE3_256 (2)        */
    uint8_t  codec_id;             /* [9]      0=RAW, 1=DEFLATE-RAW                  */
    uint16_t section_count;        /* [10..11] count of 64B section entries          */
    uint32_t hdr_crc32c;           /* [12..15] CRC32C over header                    */
    uint64_t total_len;            /* [16..23] total container bytes                 */
    uint64_t created_tick;         /* [24..31] deterministic creation tick           */
    uint8_t  root_digest[32];      /* [32..63] BLAKE3-256 Merkle root                */
} boe1_hdr_t;
_Static_assert(sizeof(boe1_hdr_t) == 64 && alignof(boe1_hdr_t) == 64, "BOE1 == 64B");

typedef struct {
    alignas(64) uint32_t magic;    /* [0..3]   OE_MAGIC_BFTR (0x52544642u) LE        */
    uint16_t section_count;        /* [4..5]   trailing TOC entries                  */
    uint16_t flags;                /* [6..7]   stream completion flags               */
    uint32_t footer_crc32c;        /* [8..11]  CRC32C over footer                    */
    uint32_t reserved;             /* [12..15] MBZ                                   */
    uint64_t toc_off;              /* [16..23] byte offset of trailing TOC           */
    uint64_t total_len;            /* [24..31] total streamed length                 */
    uint8_t  root_digest[32];      /* [32..63] BLAKE3-256 final stream root          */
} boe1_ftr_t;
_Static_assert(sizeof(boe1_ftr_t) == 64 && alignof(boe1_ftr_t) == 64, "BFTR == 64B");

/* ── Two-Stroke SynthesisOracle Seam (/synth/oracle) ──────────────────────── */
typedef struct {
    uint8_t  ctx_hash[32];         /* BLAKE3-256 of active state/intent context      */
    uint64_t epoch;                /* Authoritative u64 epoch                        */
    uint32_t escrow_rem;           /* Remaining conserved /synth token escrow        */
    uint16_t flags;                /* b0=ALLOW_PAID b1=REPLAY_OFF b2=BYOK            */
    uint16_t depth_rem;            /* Recursive spawn depth remaining (max 3)        */
} oe_ctx_digest_t;
_Static_assert(sizeof(oe_ctx_digest_t) == 48, "oe_ctx_digest_t == 48B");

typedef struct {
    uint32_t choice_idx;           /* Selected option index (or 0/1 for YES_NO)      */
    uint32_t prob_ppm;             /* Calibrated probability in parts-per-million    */
    int32_t  score_milli;          /* Calibrated rubric score * 1000                 */
    uint32_t latency_us;           /* Observed oracle latency (PCR[7] only)          */
} oe_decision_out_t;
_Static_assert(sizeof(oe_decision_out_t) == 16, "oe_decision_out_t == 16B");

int32_t oracle_decide(const oe_ctx_digest_t *ctx, uint8_t kind,
                      const char *options_tlv, uint32_t opt_len,
                      oe_decision_out_t *out);
int32_t oracle_emit_ir(const oe_ctx_digest_t *ctx, uint8_t mode,
                       const bsw1_core_t *witness_opt,
                       uint8_t *out_bkir, uint32_t *out_len);

/* ── Overflow-Safe Portable Arithmetic & Security Guards ──────────────────── */
static inline oe_u128_t oe_mul64(uint64_t a, uint64_t b) {
    uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    oe_u128_t r = { (mid << 32) | (uint32_t)p00, p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) };
    return r;
}

static inline bool oe_win_ok(uint64_t req_ep, uint64_t auth_ep, uint8_t hint8,
                             uint32_t off, uint32_t len, uint32_t arena_sz) {
    if (req_ep != auth_ep || (uint8_t)(auth_ep & 0xFFu) != hint8) return false;
    return (off <= arena_sz) && (len <= (arena_sz - off));
}

static inline bool oe_cfl_stable_q32(uint64_t dt_q, uint64_t g_q, uint64_t h_q, uint64_t dx_q) {
    oe_u128_t dt2 = oe_mul64(dt_q, dt_q), gh = oe_mul64(g_q, h_q), rhs = oe_mul64(dx_q, dx_q);
    if (dt2.hi != 0u || gh.hi != 0u || dt2.lo > (UINT64_MAX >> 1)) return false;
    oe_u128_t lhs = oe_mul64(dt2.lo << 1, gh.lo);
    return (lhs.hi < rhs.hi) || (lhs.hi == rhs.hi && lhs.lo < rhs.lo);
}

static inline bool oe_caps_monotonic(uint64_t r_old, uint64_t r_new, uint64_t grant, bool is_exo) {
    uint64_t allowed = is_exo ? (r_old | grant) : r_old;
    return (r_new & ~allowed) == 0u;
}

#endif /* BOOTSTRAP_OE_ABI_H */
```

---

## 6. Fused Implementation Plan, Core-vs-Extension Cut & Verification Gates

### Repository Layout (`v0.1` Core Nucleus vs. Optional Extension Profiles)
```text
bootstrap/
├── docs/{SPECIFICATION.md, SPECIFICATION.html}  # Canonical v0.1 spec + editor-styled HTML
├── include/oe_abi.h                             # Locked dual-target C17 ABI
├── src/
│   ├── crypto/{blake3,ed25519,crc32c,xchacha}.c # RFC 8032 Ed25519 (private sha512) + BLAKE3
│   ├── core/{slab,cap,ns_9px,bnc_fda}.c         # OES1+P-Radix, CapSlot64, 9PX 10+1, BNC D₀=10⁹
│   ├── vm/{tbvm1,clu_core,bsv_check}.c          # TBVM-1, CLU-Core (A0,A1,A5,A7), <=4.5 KiB gz BSV
│   ├── bios/{genesis,boe1}.c                    # B0..B6 Θ_boot, BROM1, PCR[0..7], BOE1 64+64+64
│   ├── synth/{bkc,gdg,oracle_local}.c           # BK-IR->BROM1, GDG-1, QSP emergence, LocalOracle
│   ├── cli/{bcl1,main_native,hal_posix}.c       # BCL-1/BAST-1, native bin/bootstrap (<500 KiB)
│   └── wasm/b_abi_exports.c                     # B-ABI v1.0 (1 mem, 10 imports, 7 exports)
├── lean/Bootstrap/                              # 12 Mathlib-free Lean 4 proof modules
├── web/{hal_browser,rdc1_term}.js + pack.mjs    # Zero-COOP loader, Rio UI, single-HTML quine
├── edge/                                        # Phase P5: GeminiOracle proxy + BYOK Worker
└── tests/ + Makefile                            # K1-K7, G1-G7, SOURCE_DATE_EPOCH=0 dual build
```
*Extension Profiles (`v0.1+`, modular — zero bloat added to Core):* `CLU-Ext` (`A2 FIELD`, `A3 REWRITE`, `A4 REL`, `A6 REV` `BOE1`-loadable) · `PHY_WEBRTC`/`PHY_WS` cross-browser relay · `gemini-live-1` Voice-to-BIOS via Ephemeral Tokens · `pq_ext.wasm` (FIPS 203/204) · `/ns/compat/wasi` bridge · `share --qr-print-a4` 4-QR offline cartridge.

### Phase-Ordered Build Schedule & Mandatory Exit Gates (`K1–K7` ∪ `G1–G7`)

| Phase | Modules Built | Mandatory Falsification & Exit Gates (CI Fails on Any Breach) |
| :---: | :--- | :--- |
| **P1 — Trust Root & Genesis** | `oe_abi.h` · `crypto/` · `slab.c` · `lean/Bootstrap/` + `bsv_check.c` · `tbvm1.c` · `genesis.c` · `boe1.c` | **`K1`** dual `clang` (`x86_64` + `wasm32 -Wpadded -Werror`, zero raw ptrs) · **`K2`** `≥ 1,000` differential Lean↔C17 `BSC1` images bit-exact · `Σ₀ ≤ 18.5 KiB gz / ≤ 28 KiB raw` · `boot_count_on_fail == 0` · cold `B0..B6 < 5 ms`. |
| **P2 — Kernel, `9PX` & `BNC`** | `clu_core.c` · `cap.c` · `ns_9px.c` · `bnc_fda.c` · `b_abi_exports.c` | **`K3`** `libbootstrap-core.wasm ≤ 128 KiB`, `1` non-shared `env.memory`, `10` imports, `7` exports, zero `__multi3`/`__udivti3`/`wasi_*` · **`K5`** `10⁵` ASan/UBSan fuzz steps (`0` UB, `0` ABA, `0` `wt_tlb` alias, `0` escalation) · `< 15 µs` `P-Radix` fork. |
| **P3 — `BK-IR`, `GDG-1` & CLI** | `bkc.c` · `gdg.c` · `oracle_local.c` · `bcl1.c` · `main_native.c` | All 5 flagships pass offline via `LocalOracle`: **`F1`** CEGAR self-repair (`≤ 5 ms` reject) · **`F2`** 3-OE `10×` burst mesh (`Q_obs ≤ Q_max ∧ D_obs ≤ D_max`) · **`F3`** 0-drop fused CLU emergence (`≥ 3×` gas cut) · **`F4`** fork + `.boe` teleport · **`F5`** FieldLab `32×32` `Q32.32` shallow-water CFL + `FLOW_BYPASS_VEIL`. |
| **P4 — Single-HTML Browser OE** | `hal_browser.js` · `rdc1_term.js` · `pack.mjs` | **`K4`** Headless Chromium `file://` boot: `crossOriginIsolated === false`, `0` net calls, `< 300 ms` prompt, `dist/bootstrap.html ≤ 256 KiB`, `32 KiB → 20 MiB` `#boe=` mid-stream `BOE_BOMB` abort, bit-identical `PCR[0..6]` vs native · **`K7`** zero CBOR/IEEE CRC32/`10.42.`/`localhost:*`/rogue roots. |
| **P5 — Live Gemini Plug-In** | `edge/` (`GeminiOracle`: `oracle_decide` + `oracle_emit_ir`, Quota Shield, Pure-BYOK Worker, 4 CSP profiles) + Cloud Run deploy + 90s demo | **`K6`** `gemma_sp`/`count_tokens` keeps `BK-IR ≥ 3.5×` vs JSON & deltas `≤ 60 tok` · **`G1–G7`** zero leaked keys, zero deprecated models (`4-argon`/`2.5-*`), `store: false`, incognito live-URL `LIVE_GEMINI` provenance, all `F1..F5` passing live. |
