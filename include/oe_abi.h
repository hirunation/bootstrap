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
