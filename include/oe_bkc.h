/*
 * bootstrap v0.1 — BK-IR/J+M, BK-IR/S & BK-IR/D Compact Kernel Compiler ABI
 * Deterministic emission of canonical BROM1 + BSC1 (and BOE1 / A7 CLU1).
 * Freestanding ISO C17 · zero malloc · zero float · zero __int128 · zero ptrs
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_BKC_H
#define BOOTSTRAP_OE_BKC_H

#include "oe_abi.h"
#include "oe_bios.h"
#include "oe_clu.h"
#include "oe_vm.h"

/* ── Canonical Magics, Versions & Hard Static Limits ──────────────────────── */
#define OE_BKC_MAGIC            0x31524B42u   /* "BKR1" LE spec state magic   */
#define OE_BKC_VERSION          1u
#define OE_BKC_META_KEY_IR      0x10u         /* META TLV storing BK-IR/S src */
#define OE_BKC_MAX_INPUT        4096u         /* Max BK-IR input bytes        */
#define OE_BKC_MAX_MACROS       8u            /* Max M macro entries          */
#define OE_BKC_MAX_CLU          8u            /* Max C CLU entries            */
#define OE_BKC_MAX_CAPS         8u            /* Max K capability entries     */
#define OE_BKC_MAX_NS           16u           /* Max S namespace entries      */
#define OE_BKC_MAX_NODES        16u           /* Max topology nodes           */
#define OE_BKC_MAX_EDGES        32u           /* Max topology edges           */
#define OE_BKC_MAX_DELTAS       16u           /* Max delta statements         */
#define OE_BKC_MACRO_DEPTH      4u            /* Anti-bomb macro depth cap    */
#define OE_BKC_MAX_DELTA_TOK    60u           /* Target ceiling for BK-IR/D   */
#define OE_BKC_MAX_BROM_BYTES   16384u        /* Max emitted BROM1 size       */
#define OE_BKC_MIN_BROM_BYTES   2048u         /* Min practical out_cap        */
#define OE_BKC_ID_LEN           8u            /* Compact ASCII id width       */
#define OE_BKC_NS_PATH_LEN      24u           /* Matches oe_ns_mount_ent_t    */
#define OE_BKC_DEFAULT_ENCLAVE  1u

/* ── Surface Formats & Dictionary Tiers ───────────────────────────────────── */
enum oe_bkc_fmt {
    OE_BKC_FMT_AUTO    = 0u,
    OE_BKC_FMT_JM      = 1u,   /* BK-IR/J+M JSON-min cold genesis            */
    OE_BKC_FMT_S       = 2u,   /* BK-IR/S line-oriented sigil stream         */
    OE_BKC_FMT_DELTA_S = 3u,   /* BK-IR/D @D1 line-oriented micro-delta      */
    OE_BKC_FMT_DELTA_J = 4u    /* BK-IR/D-J JSON-min micro-delta             */
};

enum oe_bkc_dict {
    OE_BKC_DICT_D1L = 0u,      /* <= 1,500 tok free-tier prefix (64 motifs)  */
    OE_BKC_DICT_D1F = 1u       /* ~4,160 tok cache-aligned (256 motifs)      */
};

enum oe_bkc_topo {
    OE_BKC_TOPO_CHAIN = 0u,
    OE_BKC_TOPO_RING  = 1u,
    OE_BKC_TOPO_STAR  = 2u,
    OE_BKC_TOPO_MESH  = 3u
};

/* ── Deterministic Error Codes ────────────────────────────────────────────── */
enum oe_bkc_err_code {
    OE_BKC_OK              = 0u,
    OE_BKC_E_ARG           = 1u,
    OE_BKC_E_SYNTAX        = 2u,
    OE_BKC_E_OVERSIZE      = 3u,
    OE_BKC_E_AMBIGUOUS     = 4u,
    OE_BKC_E_DICT          = 5u,
    OE_BKC_E_BASE_MISMATCH = 6u,
    OE_BKC_E_LIMIT         = 7u,
    OE_BKC_E_OVERFLOW      = 8u,
    OE_BKC_E_DANGLING      = 9u,
    OE_BKC_E_CAP_ESCALATE  = 10u,
    OE_BKC_E_CERT_FAIL     = 11u,
    OE_BKC_E_OUT_SMALL     = 12u,
    OE_BKC_E_BAD_BROM      = 13u,
    OE_BKC_E_VERSION       = 14u,
    OE_BKC_E_CFL           = 15u,
    OE_BKC_E_NET           = 16u,
    OE_BKC_E_UNSUPPORTED   = 17u
};

/* ── Intentionally-Broken Seed Mutator Modes (Flagship F1 / Tests) ────────── */
enum oe_bkc_fault_kind {
    OE_BKC_FAULT_NONE         = 0u,
    OE_BKC_FAULT_CFL_DT       = 1u, /* dt=1/2 -> BSV_E_SCALAR_INEQ (0x80)    */
    OE_BKC_FAULT_CAP_ESC      = 2u, /* child +DECLASSIFY -> CAP_ESCALATE 0x20*/
    OE_BKC_FAULT_BNC_UNSTABLE = 3u, /* R < r -> BSV_E_NET_UNSTABLE (0x50)    */
    OE_BKC_FAULT_CLU_GAS      = 4u, /* u1 gas > root -> CLU_GAS_OVER (0x40)  */
    OE_BKC_FAULT_MULTI_F1     = 5u  /* BNC + CLU gas + cap escalation combo  */
};

/* ── Proof Goal & CLU Entry Flag Bits ─────────────────────────────────────── */
#define OE_BKC_GF_NO_ESC        (1u << 0)
#define OE_BKC_GF_TOT_CLU       (1u << 1)
#define OE_BKC_GF_AIRGAP        (1u << 2)
#define OE_BKC_GF_NO_FLOAT      (1u << 3)
#define OE_BKC_GF_CFL           (1u << 4)
#define OE_BKC_GF_BNC_DELAY     (1u << 5)
#define OE_BKC_GF_BNC_BACKLOG   (1u << 6)
#define OE_BKC_GF_BISIM         (1u << 7)

#define OE_BKC_CF_FUSED         (1u << 0)
#define OE_BKC_CF_REFINED       (1u << 1)
#define OE_BKC_CF_HAS_SUB       (1u << 2)

#define OE_BKC_KF_DELEGABLE     (1u << 0)
#define OE_BKC_KF_REVOCABLE     (1u << 1)
#define OE_BKC_KF_UNIQUE_LEASE  (1u << 2)

#define OE_BKC_NF_SHAPED        (1u << 0)
#define OE_BKC_NF_PRIO_P0       (1u << 1)
#define OE_BKC_NF_NAT64         (1u << 2)

/* ── Zero-Padding Structured Error & Spec Records (Zero Raw Pointers) ─────── */
typedef struct {
    uint32_t code;              /* enum oe_bkc_err_code                       */
    uint32_t offset;            /* 0-based byte offset of offending byte      */
    uint16_t line;              /* 1-based line number                        */
    uint16_t col;               /* 1-based column number                      */
    uint16_t bsv_code;          /* BSV error code (0x10..0x80) if cert failed */
    uint16_t reserved;          /* MBZ                                        */
} oe_bkc_err_t;
_Static_assert(sizeof(oe_bkc_err_t) == 16u, "oe_bkc_err_t == 16B");

typedef struct {
    uint8_t  id[OE_BKC_ID_LEN]; /* NUL-padded ASCII unit name (e.g. "u0")     */
    uint8_t  arch;              /* OE_CLU_ARCH_A0/A1/A5/A7                    */
    uint8_t  slot;              /* 0x20..0xDF UDT or 0xE0..0xEF fused         */
    uint8_t  flags;             /* OE_BKC_CF_*                                */
    uint8_t  k_iter;            /* A7 ITER repeat count (default 2)           */
    uint32_t gas;               /* Verified/declared gas ceiling              */
    uint32_t mem;               /* Scratch arena bytes                        */
    uint32_t unfused_gas;       /* Baseline chain gas before A7 fusion        */
} oe_bkc_clu_t;
_Static_assert(sizeof(oe_bkc_clu_t) == 24u, "oe_bkc_clu_t == 24B");

typedef struct {
    uint8_t  id[OE_BKC_ID_LEN]; /* NUL-padded ASCII cap name (e.g. "w0")      */
    uint8_t  parent_idx;        /* 0xFF = root, else index < self             */
    uint8_t  flags;             /* OE_BKC_KF_*                                */
    uint16_t escrow;            /* /synth escrow slice                        */
    uint32_t mem_limit;         /* Advisory memory cap in bytes               */
    uint64_t rights;            /* BSC1_R_* bitmask                           */
} oe_bkc_cap_t;
_Static_assert(sizeof(oe_bkc_cap_t) == 24u, "oe_bkc_cap_t == 24B");

typedef struct {
    uint8_t  path[OE_BKC_NS_PATH_LEN]; /* Canonical ASCII path (starts '/')   */
    uint8_t  flags;             /* OE_NSMF_F_*                                */
    uint8_t  cap_idx;           /* 0xFF = root cap 1, else caps[cap_idx]      */
    uint8_t  path_len;          /* 1..23                                      */
    uint8_t  rsv0;              /* MBZ                                        */
    uint32_t prio;              /* Mount priority                             */
} oe_bkc_ns_t;
_Static_assert(sizeof(oe_bkc_ns_t) == 32u, "oe_bkc_ns_t == 32B");

typedef struct {
    uint64_t r_bps;             /* Arrival rate r (bytes/s, D0 = 10^9)        */
    uint64_t b_bytes;           /* Arrival burst b (bytes)                    */
    uint64_t R_bps;             /* Service rate R (bytes/s, >= r)             */
    uint64_t T_ns;              /* Service latency T (ns)                     */
    uint64_t buf_cap;           /* Per-hop backlog ceiling (bytes)            */
    uint64_t d_max_ns;          /* Per-hop delay ceiling (ns)                 */
    uint32_t mtu;               /* Link MTU bytes (default 1500)              */
    uint32_t clu_wcet_ns;       /* Pipeline WCET bound (ns)                   */
    uint32_t l_min;             /* Min frame bytes (>= 20 for NAT64)          */
    uint8_t  topo;              /* enum oe_bkc_topo                           */
    uint8_t  node_count;        /* 2..OE_BKC_MAX_NODES                        */
    uint8_t  flags;             /* OE_BKC_NF_*                                */
    uint8_t  rsv0;              /* MBZ                                        */
} oe_bkc_net_t;
_Static_assert(sizeof(oe_bkc_net_t) == 64u, "oe_bkc_net_t == 64B");

typedef struct {
    uint32_t dx_num;
    uint32_t dx_den;
    uint32_t dt_num;
    uint32_t dt_den;
    uint32_t g_num;
    uint32_t g_den;
    uint32_t h_num;
    uint32_t h_den;
    uint32_t factor;            /* 4u for 4*dt^2*g*h <= dx^2, 2u strict CFL   */
    uint8_t  enabled;           /* 1 = emit SEC_SCALAR CFL record             */
    uint8_t  rsv[3];            /* MBZ                                        */
} oe_bkc_cfl_t;
_Static_assert(sizeof(oe_bkc_cfl_t) == 40u, "oe_bkc_cfl_t == 40B");

/* Compact caller-allocated compiler context (~1.2 KiB, NEVER > 8 KiB stack)  */
typedef struct {
    uint32_t       magic;       /* OE_BKC_MAGIC                               */
    uint8_t        ver;         /* OE_BKC_VERSION                             */
    uint8_t        dict_id;     /* enum oe_bkc_dict                           */
    uint8_t        mode;        /* enum oe_bkc_fmt                            */
    uint8_t        rsv0;        /* MBZ                                        */
    uint16_t       enclave16;   /* CGA-v6 enclave16                           */
    uint8_t        clu_count;   /* 0..OE_BKC_MAX_CLU                          */
    uint8_t        cap_count;   /* 0..OE_BKC_MAX_CAPS                         */
    uint8_t        ns_count;    /* 0..OE_BKC_MAX_NS                           */
    uint8_t        has_emerge;  /* 1 = emit SEC_EMERGE (6)                    */
    uint8_t        has_fused;   /* 1 = emit A7 COMP in BROM1 SEC_CLU1         */
    uint8_t        bisim_pair;  /* src:4 | dst:4                              */
    uint32_t       goal_flags;  /* OE_BKC_GF_*                                */
    uint32_t       max_gas_root;/* BSC1 max_gas_root                          */
    uint32_t       fault_kind;  /* enum oe_bkc_fault_kind                     */
    uint32_t       profile_flags; /* OE_BROM_PF_*                             */
    uint64_t       epoch;       /* BSC1 epoch (>= 1)                          */
    uint64_t       prev_epoch;  /* Prior epoch when has_emerge == 1           */
    uint64_t       host_caps;   /* Capability ceiling for root caps           */
    uint8_t        h_ast[32];   /* BLAKE3-256 canonical spec commitment       */
    uint8_t        prev_root[32]; /* Prior H_core when has_emerge == 1        */
    oe_bkc_err_t   err;         /* Structured error detail                    */
    oe_bkc_net_t   net;         /* Network topology + BNC parameters          */
    oe_bkc_cfl_t   cfl;         /* Shallow-water rational CFL parameters      */
    oe_bkc_clu_t   clus[OE_BKC_MAX_CLU];
    oe_bkc_cap_t   caps[OE_BKC_MAX_CAPS];
    oe_bkc_ns_t    ns[OE_BKC_MAX_NS];
} oe_bkc_ctx_t;
_Static_assert(sizeof(oe_bkc_ctx_t) <= 2048u, "oe_bkc_ctx_t compact <= 2 KiB");

/* ── Exported C17 API (src/synth/bkc.c) ───────────────────────────────────── */

/* Initialize context with deterministic deny-by-default safe defaults */
void     oe_bkc_init(oe_bkc_ctx_t *ctx);

/* Parse BK-IR (AUTO, J+M, S, DELTA_S, or DELTA_J) into ctx */
int32_t  oe_bkc_parse(oe_bkc_ctx_t *ctx, const uint8_t *bkir, uint32_t len,
                      uint8_t fmt_hint);

/* Emit canonical BROM1 + embedded BSC1 (plus optional A7 CLU1 & META IR) */
int32_t  oe_bkc_emit_brom(oe_bkc_ctx_t *ctx, uint8_t *out_brom, uint32_t out_cap,
                          uint32_t *out_len, bsw1_core_t *out_wit);

/* One-shot parse + compile BK-IR/J+M or BK-IR/S -> BROM1 + BSC1 (verified!) */
int32_t  oe_bkc_compile(const uint8_t *bkir, uint32_t bkir_len,
                        uint8_t *out_brom, uint32_t out_cap, uint32_t *out_len,
                        oe_bkc_err_t *out_err, bsw1_core_t *out_wit);

/* Intentionally-broken seed compiler/mutator for F1 CEGAR repair & testing */
int32_t  oe_bkc_compile_faulted(const uint8_t *bkir, uint32_t bkir_len,
                                uint32_t fault_kind,
                                uint8_t *out_brom, uint32_t out_cap,
                                uint32_t *out_len, oe_bkc_err_t *out_err,
                                bsw1_core_t *out_wit);

/* Apply BK-IR/D micro-delta onto an existing BROM1+BSC1 with fresh Merkle */
/* root and bsv_cert_check verification. out_witness receives first BSW1 if */
/* verification fails (or zeroed on OE_BKC_OK).                             */
int32_t  oe_bkc_apply_delta(const uint8_t *base_brom, uint32_t base_len,
                            const uint8_t *delta_bkir, uint32_t delta_len,
                            uint8_t *out_brom, uint32_t out_cap,
                            uint32_t *out_len, bsw1_core_t *out_witness);

/* Extended delta patch returning structured error offset & code */
int32_t  oe_bkc_apply_delta_ex(const uint8_t *base_brom, uint32_t base_len,
                               const uint8_t *delta_bkir, uint32_t delta_len,
                               uint8_t *out_brom, uint32_t out_cap,
                               uint32_t *out_len, oe_bkc_err_t *out_err,
                               bsw1_core_t *out_witness);

/* Build a verified A7 COMP fused superop binary (>= 3x gas cut vs unfused) */
int32_t  oe_bkc_build_a7_fused(uint8_t *out_bin, uint32_t out_cap,
                               uint32_t *out_len,
                               uint32_t *out_fused_gas,
                               uint32_t *out_unfused_gas);

/* Wrap a BROM1 (+ optional BK-IR source & EXHD) into bootable BOE1 */
int32_t  oe_bkc_wrap_boe1(const uint8_t *brom, uint32_t brom_len,
                          const uint8_t *bkir_opt, uint32_t bkir_len,
                          const boe1_exhd_t *exhd_opt,
                          const uint8_t sign_seed32[32],
                          uint8_t *out_boe, uint32_t out_cap,
                          uint32_t *out_len);

/* Canonical BK-IR/S or BK-IR/J+M encoder (for K6 ratio checks & round-trip) */
int32_t  oe_bkc_encode_summary(const oe_bkc_ctx_t *ctx, uint8_t fmt,
                               uint8_t *out_buf, uint32_t out_cap,
                               uint32_t *out_len);

/* Decompile a BROM1 image back into canonical BK-IR/S text */
int32_t  oe_bkc_decompile(const uint8_t *brom, uint32_t brom_len,
                          uint8_t *out_ir, uint32_t out_cap,
                          uint32_t *out_len);

/* Conservative integer token count estimator (pure integer, zero float) */
uint32_t oe_bkc_estimate_tokens(const uint8_t *buf, uint32_t len);

#endif /* BOOTSTRAP_OE_BKC_H */
