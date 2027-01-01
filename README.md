# bootstrap

A portable, self-contained Operating Environment (OE) fusing Plan 9 namespaces, capability-isolated micro-virtualization, freestanding C17/WASM execution, Lean 4 proof-carrying verification, fixed-denominator IPv6/IPv4 Network Calculus, programmable Custom Logic Units (`CLU-128`), Reset-Vector-0 Micro-BIOS Genesis (`Θ_boot`), and runtime Gemini API kernel synthesis under one command (`bootstrap`).

Built for the **Build the future with the Gemini API: New Year Virtual Hackathon** (December 31, 2026 – January 10, 2027).

## Foundational v0.1 Specification

- **[docs/SPECIFICATION.md](docs/SPECIFICATION.md)** — Canonical v0.1 implementation specification, formal architecture, and five-phase build plan.
- **[docs/SPECIFICATION.html](docs/SPECIFICATION.html)** — Standalone, zero-CDN, editor-themed HTML edition of the v0.1 specification.
- **[include/oe_abi.h](include/oe_abi.h)** — Dual-compiled (`x86_64` + `wasm32 -nostdlib -Oz`) freestanding ISO C17 ABI lock.

## Status

`v0.1` foundational specification and canonical ABI locked. Phase P1 (Trust Root `Σ₀`, Lean 4 checker parity, `TBVM-1`, and Micro-BIOS Genesis `B0..B6`) next.
