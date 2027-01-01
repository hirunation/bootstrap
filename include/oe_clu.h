/*
 * bootstrap v0.1 — CLU-128 Custom Logic Unit Core (Polylogic Fabric)
 * Resident CLU-Core archetypes: A0 LUT · A1 DAG · A5 DSP/Q32.32 · A7 COMP
 * Control traps: 0x10 SYS_9PX_STEP · 0xFF TRAP_SYNTH_UNIT
 * Anti-ABA: monotonic u64 epoch + gen16 retiring at 0xFFFE (0x23u / 0xFFFF)
 * Zero libc · zero malloc · zero float · zero __int128 · zero raw pointers
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_CLU_H
#define BOOTSTRAP_OE_CLU_H

#include "oe_abi.h"

/* ── Canonical CLU-128 Constants & Limits ─────────────────────────────────── */
#define OE_CLU_VER                  1u
#define OE_CLU_DATA_REGS            24u   /* d0=UNIT, d1..d22=data, d23=STATUS */
#define OE_CLU_CAP_REGS             8u    /* c0..c6=caps/refs, c7=CAP_ROOT     */
#define OE_CLU_TOTAL_REGS           32u
#define OE_CLU_MAX_BODY_BYTES       4096u
#define OE_CLU_MAX_PROG_INSNS       256u
#define OE_CLU_MAX_LUT_IN_BITS      8u
#define OE_CLU_MAX_LUT_OUT_BITS     64u
#define OE_CLU_MAX_DAG_IN           16u
#define OE_CLU_MAX_DAG_OUT          8u
#define OE_CLU_MAX_DAG_NODES        64u
#define OE_CLU_MAX_DSP_DIM          64u
#define OE_CLU_MAX_DSP_CELLS        1024u /* 32x32 grid cap (no stack alloc)   */
#define OE_CLU_MAX_COMP_CHILDREN    8u
#define OE_CLU_MAX_COMP_K           64u
#define OE_CLU_UDT_SLOTS            192u  /* Opcodes 0x20..0xDF                */
#define OE_CLU_FUSED_SLOTS          16u   /* Opcodes 0xE0..0xEF (double-bank)  */

#define OE_CLU_OP_UDT_BASE          0x20u
#define OE_CLU_OP_FUSED_BASE        0xE0u
#define OE_CLU_OP_EXT_BASE          0xF0u

/* Deterministic gas model (separate from wall-clock WCET) */
#define OE_CLU_GAS_INSN_BASE        1u
#define OE_CLU_GAS_SYS_9PX          4u
#define OE_CLU_GAS_UDT_DISPATCH     16u   /* Dispatch + proof + epoch64 check  */
#define OE_CLU_GAS_UDT_MARSHAL      4u    /* Per-boundary spill/taint join     */
#define OE_CLU_GAS_FUSED_DISPATCH   2u    /* Single upfront check for 0xE0..EF */
#define OE_CLU_GAS_SYNTH_TRAP       32u

/* Spectre-safe clock floor defaults (ns) for WCET calculation */
#define OE_CLU_TCLK_NATIVE_NS       1000ULL
#define OE_CLU_TCLK_BROWSER_NS      100000ULL

/* Rights bit required for fused hot-swap install (matches BSC1_R_HOT_SWAP) */
#define OE_CLU_R_HOT_SWAP           (1ULL << 30)

/* ── 128-Bit Tagged Word: TAG_CLASS (4b) & WORD_FLAGS (4b) ────────────────── */
enum oe_clu_tag {
    OE_CLU_TAG_BOT     = 0x0u,
    OE_CLU_TAG_UNIT    = 0x1u,
    OE_CLU_TAG_BITS    = 0x2u,
    OE_CLU_TAG_UINT    = 0x3u,
    OE_CLU_TAG_SINT    = 0x4u,
    OE_CLU_TAG_FIX     = 0x5u,
    OE_CLU_TAG_FIELD   = 0x6u,
    OE_CLU_TAG_BOOL3   = 0x7u,
    OE_CLU_TAG_SYM     = 0x8u,
    OE_CLU_TAG_TERM    = 0x9u,
    OE_CLU_TAG_PAIR    = 0xAu,
    OE_CLU_TAG_CAP     = 0xBu,   /* c0..c7 only */
    OE_CLU_TAG_REF     = 0xCu,   /* c0..c7 only */
    OE_CLU_TAG_WIT     = 0xDu,   /* c0..c7 only */
    OE_CLU_TAG_VEC     = 0xEu,
    OE_CLU_TAG_CLU_REF = 0xFu    /* c0..c7 only */
};

#define OE_CLU_WF_CONST             (1u << 0)
#define OE_CLU_WF_REV               (1u << 1)
#define OE_CLU_WF_SEALED            (1u << 2)
#define OE_CLU_WF_LINEAR            (1u << 3)

/* Belnap 4-value BOOL3 encoding */
#define OE_CLU_B3_FALSE             0u
#define OE_CLU_B3_TRUE              1u
#define OE_CLU_B3_UNKNOWN           2u
#define OE_CLU_B3_CONFLICT          3u

/* Archetype identifiers (A0..A7; resident CLU-Core = A0, A1, A5, A7) */
enum oe_clu_archetype {
    OE_CLU_ARCH_A0_LUT     = 0u,
    OE_CLU_ARCH_A1_DAG     = 1u,
    OE_CLU_ARCH_A2_FIELD   = 2u, /* Extension profile (rejected by CLU-Core) */
    OE_CLU_ARCH_A3_REWRITE = 3u, /* Extension profile (rejected by CLU-Core) */
    OE_CLU_ARCH_A4_REL     = 4u, /* Extension profile (rejected by CLU-Core) */
    OE_CLU_ARCH_A5_DSP     = 5u,
    OE_CLU_ARCH_A6_REV     = 6u, /* Extension profile (rejected by CLU-Core) */
    OE_CLU_ARCH_A7_COMP    = 7u
};

/* CLU-BIN header flags */
#define OE_CLU_UF_CT_PURE           (1u << 0)
#define OE_CLU_UF_PURE_MEMO         (1u << 1)
#define OE_CLU_UF_HAS_STATE         (1u << 2)
#define OE_CLU_UF_NO_REPLAY         (1u << 5)
#define OE_CLU_UF_SEALED            (1u << 6)

/* UDT slot states */
enum oe_clu_unit_state {
    OE_CLU_US_EMPTY    = 0u,
    OE_CLU_US_CAND     = 1u,
    OE_CLU_US_SHADOW   = 2u,
    OE_CLU_US_ACTIVE   = 3u,
    OE_CLU_US_DRAIN    = 4u,
    OE_CLU_US_ROLLBACK = 5u,
    OE_CLU_US_TOMB     = 6u
};

/* Context flags (oe_clu_ctx_t.flags) */
#define OE_CLU_CF_BOOT_REPLAY       (1ULL << 0)
#define OE_CLU_CF_AIRGAP            (1ULL << 1)
#define OE_CLU_CF_CT_STRICT         (1ULL << 2)
#define OE_CLU_CF_PROBATION_VEIL    (1ULL << 3)
#define OE_CLU_CF_FLOW_BYPASS       (1ULL << 4)
#define OE_CLU_CF_HAS_CAP_SYNTH     (1ULL << 5)
#define OE_CLU_CF_HAS_DECLASSIFY    (1ULL << 6)
#define OE_CLU_CF_HAS_HOT_SWAP      (1ULL << 7)

/* Arena slot flags */
#define OE_CLU_AF_ACTIVE            (1u << 0)
#define OE_CLU_AF_RETIRED           (1u << 1)
#define OE_CLU_AF_WIDE_FWD          (1u << 2)

/* A0 LUT modes */
#define OE_CLU_LUT_MODE_TBL         0u
#define OE_CLU_LUT_MODE_ANF_BS      1u

/* A1 DAG node opcodes (strictly acyclic, zero division, zero branches) */
enum oe_clu_dag_op {
    OE_CLU_DAG_ADD  = 0u,
    OE_CLU_DAG_SUB  = 1u,
    OE_CLU_DAG_XOR  = 2u,
    OE_CLU_DAG_AND  = 3u,
    OE_CLU_DAG_OR   = 4u,
    OE_CLU_DAG_NOT  = 5u,
    OE_CLU_DAG_ROTL = 6u,
    OE_CLU_DAG_ROTR = 7u,
    OE_CLU_DAG_SHL  = 8u,
    OE_CLU_DAG_SHR  = 9u,
    OE_CLU_DAG_MUL  = 10u,
    OE_CLU_DAG_NAND = 11u,
    OE_CLU_DAG_SEL  = 12u
};

/* A5 DSP/Q32.32 flags */
#define OE_CLU_DSP_FMT_Q32_32       0u
#define OE_CLU_DSP_F_CONS_FLUX      (1u << 0)
#define OE_CLU_DSP_F_CFL_GUARD      (1u << 1)

/* A7 COMP combinators */
enum oe_clu_comp_comb {
    OE_CLU_COMP_SEQ  = 0u,
    OE_CLU_COMP_PAR  = 1u,
    OE_CLU_COMP_ITER = 2u,
    OE_CLU_COMP_MAP  = 3u
};

/* ── Tier-0 & Control Opcodes (32-bit fixed instruction encoding) ─────────── */
/* R-fmt: [31:24]op [23:19]rd [18:14]r1 [13:9]r2 [8:4]mode [3:0]flags         */
/* I-fmt: [31:24]op [23:19]rd [18:14]rs [13:0]imm14                           */
enum oe_clu_op {
    OE_CLU_OP_NOP          = 0x00u,
    OE_CLU_OP_MOV          = 0x01u,
    OE_CLU_OP_LDI          = 0x02u,
    OE_CLU_OP_TAG          = 0x03u,
    OE_CLU_OP_SEL          = 0x04u,
    OE_CLU_OP_SPLIT        = 0x05u,
    OE_CLU_OP_JOIN         = 0x06u,
    OE_CLU_OP_TRAP         = 0x07u,
    OE_CLU_OP_NAND         = 0x08u, /* mode: 0=NAND 1=AND 2=OR 3=XOR          */
    OE_CLU_OP_ADD_MOD      = 0x09u, /* mode: 0=UINT 1=SINT_SAT 2=Q32_ADD 4=Q32_MUL */
    OE_CLU_OP_SUB_MOD      = 0x0Au, /* mode: 0=UINT 1=SINT_SAT 2=Q32_SUB      */
    OE_CLU_OP_SH_ROT       = 0x0Bu, /* mode: 0=SHL 1=SHR 2=ROTL 3=ROTR        */
    OE_CLU_OP_CMP          = 0x0Cu, /* mode: 0=EQ 1=NE 2=LTU 3=LTS 4=LEU 5=LES */
    OE_CLU_OP_SYS_9PX_STEP = 0x10u, /* Synthetic 9PX step hook (ns_9px.c)     */
    OE_CLU_OP_CAP_ATTEN    = 0x11u, /* C->C monotonic rights meet             */
    OE_CLU_OP_CAP_SEAL     = 0x12u, /* Seal word under DOM_ID + epoch64       */
    OE_CLU_OP_CAP_UNSEAL   = 0x13u, /* Unseal iff DOM_ID & epoch64 match      */
    OE_CLU_OP_CAP_DROP     = 0x15u, /* Clear cap/linear slot to UNIT          */
    OE_CLU_OP_BR_FWD       = 0x1Au, /* Strictly forward conditional branch    */
    OE_CLU_OP_RET          = 0x1Cu, /* Clean return / halt execution          */
    OE_CLU_OP_GAS_CHECK    = 0x1Du, /* Read gas_rem or trap if < threshold    */
    OE_CLU_OP_CLU_META     = 0x1Fu, /* mode=0x10 also triggers SYS_9PX_STEP   */
    OE_CLU_OP_TRAP_SYNTH   = 0xFFu  /* Demand synthesis trap (GDG-1)          */
};

/* Deterministic status & fault codes (0=OK, >0=trap/exhaust, <0=error) */
enum oe_clu_rc {
    OE_CLU_OK               =   0,
    OE_CLU_HALT             =   1,  /* Clean RET halt from oe_clu_step        */
    OE_CLU_TRAP_9PX_STEP    =   2,  /* Unhandled 0x10 trap (resume at pc+1)   */
    OE_CLU_TRAP_SYNTH       =   3,  /* Structured 0xFF synthesis trap         */
    OE_CLU_E_ARG            =  -1,
    OE_CLU_E_HDR_BAD        =  -2,
    OE_CLU_E_CRC            =  -3,
    OE_CLU_E_BAD_ARCH       =  -4,
    OE_CLU_E_BAD_OP         =  -5,
    OE_CLU_E_GAS            =  -6,
    OE_CLU_E_OOB            =  -7,
    OE_CLU_E_LOOP_UNRANKED  =  -8,
    OE_CLU_E_TAG_VIOLATION  =  -9,
    OE_CLU_E_TAINT_LEAK     = -10,
    OE_CLU_E_CT_VIOLATION   = -11,
    OE_CLU_E_STALE_EPOCH    = -12,
    OE_CLU_E_STALE_GEN      = -13,
    OE_CLU_E_WIDE_REF       = -14,  /* Sentinel 0xFFFF -> check oe_wide_ref_t */
    OE_CLU_E_CAP_DENIED     = -15,
    OE_CLU_E_SYNTH_REPLAY   = -16,
    OE_CLU_E_UNVERIFIED     = -17,
    OE_CLU_E_CFL_UNSTABLE   = -18,
    OE_CLU_E_SLOT_EMPTY     = -19,
    OE_CLU_E_SEALED         = -20,
    OE_CLU_E_EXPLICIT_TRAP  = -21
    /* Note: BSV_E_GEN_EXHAUST (0x23u = +35) is returned on gen16 retire! */
};

/* ── Packed Instruction & 128-Bit Word Inline Helpers ─────────────────────── */
static inline uint32_t oe_clu_insn_r(uint8_t op, uint8_t rd, uint8_t r1,
                                     uint8_t r2, uint8_t mode, uint8_t flags) {
    return ((uint32_t)op << 24)
         | ((uint32_t)(rd & 0x1Fu) << 19)
         | ((uint32_t)(r1 & 0x1Fu) << 14)
         | ((uint32_t)(r2 & 0x1Fu) << 9)
         | ((uint32_t)(mode & 0x1Fu) << 4)
         | ((uint32_t)(flags & 0x0Fu));
}

static inline uint32_t oe_clu_insn_i(uint8_t op, uint8_t rd, uint8_t rs,
                                     uint16_t imm14) {
    return ((uint32_t)op << 24)
         | ((uint32_t)(rd & 0x1Fu) << 19)
         | ((uint32_t)(rs & 0x1Fu) << 14)
         | ((uint32_t)(imm14 & 0x3FFFu));
}

static inline uint8_t  oe_clu_op(uint32_t insn)    { return (uint8_t)(insn >> 24); }
static inline uint8_t  oe_clu_rd(uint32_t insn)    { return (uint8_t)((insn >> 19) & 0x1Fu); }
static inline uint8_t  oe_clu_r1(uint32_t insn)    { return (uint8_t)((insn >> 14) & 0x1Fu); }
static inline uint8_t  oe_clu_r2(uint32_t insn)    { return (uint8_t)((insn >> 9) & 0x1Fu); }
static inline uint8_t  oe_clu_mode(uint32_t insn)  { return (uint8_t)((insn >> 4) & 0x1Fu); }
static inline uint8_t  oe_clu_iflags(uint32_t insn){ return (uint8_t)(insn & 0x0Fu); }
static inline uint16_t oe_clu_imm14(uint32_t insn) { return (uint16_t)(insn & 0x3FFFu); }

static inline oe_u128_t oe_clu_word_pack(uint8_t flags4, uint8_t tag4,
                                         uint8_t dom_id, uint8_t taint,
                                         uint8_t ep_hint8, uint32_t aux32,
                                         uint64_t payload) {
    oe_u128_t w;
    w.lo = payload;
    w.hi = (uint64_t)aux32
         | ((uint64_t)ep_hint8 << 32)
         | ((uint64_t)taint << 40)
         | ((uint64_t)dom_id << 48)
         | ((uint64_t)(tag4 & 0x0Fu) << 56)
         | ((uint64_t)(flags4 & 0x0Fu) << 60);
    return w;
}

static inline uint8_t  oe_clu_word_flags(oe_u128_t w)   { return (uint8_t)((w.hi >> 60) & 0x0Fu); }
static inline uint8_t  oe_clu_word_tag(oe_u128_t w)     { return (uint8_t)((w.hi >> 56) & 0x0Fu); }
static inline uint8_t  oe_clu_word_dom(oe_u128_t w)     { return (uint8_t)((w.hi >> 48) & 0xFFu); }
static inline uint8_t  oe_clu_word_taint(oe_u128_t w)   { return (uint8_t)((w.hi >> 40) & 0xFFu); }
static inline uint8_t  oe_clu_word_ep_hint(oe_u128_t w) { return (uint8_t)((w.hi >> 32) & 0xFFu); }
static inline uint32_t oe_clu_word_aux(oe_u128_t w)     { return (uint32_t)(w.hi & 0xFFFFFFFFu); }
static inline uint64_t oe_clu_word_payload(oe_u128_t w) { return w.lo; }

static inline oe_u128_t oe_clu_word_ref_pack(uint16_t arena_id, uint16_t gen_lo,
                                             uint32_t off, uint32_t len,
                                             uint8_t dom_id, uint8_t taint,
                                             uint64_t epoch64) {
    uint32_t aux = ((uint32_t)gen_lo << 16) | (uint32_t)arena_id;
    uint64_t pay = ((uint64_t)len << 32) | (uint64_t)off;
    uint8_t  hint = (uint8_t)(epoch64 & 0x7Fu);
    return oe_clu_word_pack(0u, OE_CLU_TAG_REF, dom_id, taint, hint, aux, pay);
}

static inline uint16_t oe_clu_ref_arena(oe_u128_t w) { return (uint16_t)(w.hi & 0xFFFFu); }
static inline uint16_t oe_clu_ref_gen_lo(oe_u128_t w){ return (uint16_t)((w.hi >> 16) & 0xFFFFu); }
static inline uint32_t oe_clu_ref_off(oe_u128_t w)   { return (uint32_t)(w.lo & 0xFFFFFFFFu); }
static inline uint32_t oe_clu_ref_len(oe_u128_t w)   { return (uint32_t)(w.lo >> 32); }

static inline bool oe_clu_arch_is_core(uint8_t arch) {
    return (arch == OE_CLU_ARCH_A0_LUT)
        || (arch == OE_CLU_ARCH_A1_DAG)
        || (arch == OE_CLU_ARCH_A5_DSP)
        || (arch == OE_CLU_ARCH_A7_COMP);
}

/* ── Canonical Relocatable Wire Structs (Zero Padding, Zero Raw Pointers) ─── */
typedef struct {
    alignas(64) uint32_t magic;    /* [0..3]   OE_MAGIC_CLU1 (0x31554C43u) LE */
    uint8_t  ver;                  /* [4]      OE_CLU_VER (1)                 */
    uint8_t  archetype;            /* [5]      OE_CLU_ARCH_*                  */
    uint8_t  hash_alg_id;          /* [6]      OE_HASH_BLAKE3_256 (2)         */
    uint8_t  flags;                /* [7]      OE_CLU_UF_*                    */
    uint16_t in_arity;             /* [8..9]   0..22                          */
    uint16_t out_arity;            /* [10..11] 0..22                          */
    uint32_t gas_const;            /* [12..15] static base gas cost           */
    uint32_t gas_per_unit;         /* [16..19] linear slope per element       */
    uint16_t arena_cap_words;      /* [20..21] scratch word ceiling           */
    uint16_t body_len;             /* [22..23] <= 4096 B inline body          */
    uint32_t req_cap_mask;         /* [24..27] min rights bitmask             */
    uint32_t header_crc32c;        /* [28..31] Castagnoli CRC32C w/[28..31]=0 */
    uint8_t  unit_digest[32];      /* [32..63] BLAKE3-256 commitment          */
} oe_clu_bin_hdr_t;
_Static_assert(sizeof(oe_clu_bin_hdr_t) == 64u && alignof(oe_clu_bin_hdr_t) == 64u,
               "oe_clu_bin_hdr_t == 64B");
_Static_assert(offsetof(oe_clu_bin_hdr_t, body_len) == 22u, "body_len == 22");
_Static_assert(offsetof(oe_clu_bin_hdr_t, unit_digest) == 32u, "unit_digest == 32");

/* Runtime UDT slot inside slab (relocatable oe_off_t only, zero raw ptrs) */
typedef struct {
    alignas(64) uint64_t epoch64;  /* [0..7]   monotonic, never wraps         */
    uint64_t inflight_epoch;       /* [8..15]  quiescent pin epoch            */
    oe_off_t bin_off;              /* [16..19] slab-relative offset           */
    uint32_t bin_len;              /* [20..23] total CLU-BIN bytes            */
    uint32_t gas_const;            /* [24..27] verified gas_const             */
    uint32_t gas_per_unit;         /* [28..31] verified gas_per_unit          */
    uint32_t req_cap_mask;         /* [32..35] rights mask                    */
    uint32_t jit_slot;             /* [36..39] 0xFFFFFFFF = portable interp   */
    uint32_t proof_ref_id;         /* [40..43] BSC1 proof ID (0=unrunnable)   */
    uint16_t domain_id;            /* [44..45] 16..255                        */
    uint8_t  archetype;            /* [46]     OE_CLU_ARCH_*                  */
    uint8_t  state;                /* [47]     OE_CLU_US_*                    */
    uint64_t rights_bound;         /* [48..55] Rights(g+1) <= Rights(g)|Grant */
    uint64_t trl_or_meta_off;      /* [56..63] slab-relative refinement off   */
} oe_clu_unit_entry_t;
_Static_assert(sizeof(oe_clu_unit_entry_t) == 64u && alignof(oe_clu_unit_entry_t) == 64u,
               "oe_clu_unit_entry_t == 64B");

/* Compact 576 B execution state (9 cache lines, zero raw pointers) */
typedef struct {
    alignas(64) oe_u128_t d[OE_CLU_DATA_REGS]; /* [0..383]   d0=UNIT d23=STATUS */
    oe_u128_t c[OE_CLU_CAP_REGS];              /* [384..511] c0..c7 cap/ref     */
    uint64_t  gas_rem;                         /* [512..519] remaining gas      */
    uint64_t  pc;                              /* [520..527] program counter    */
    uint64_t  epoch_pin;                       /* [528..535] pinned u64 epoch   */
    uint64_t  frame_sp;                        /* [536..543] call-frame depth   */
    uint64_t  taint_ctx;                       /* [544..551] ambient PC taint   */
    uint64_t  trap_code;                       /* [552..559] 0=OK or fault code */
    uint64_t  arena_root;                      /* [560..567] slab-rel oe_off_t  */
    uint64_t  flags;                           /* [568..575] OE_CLU_CF_*        */
} oe_clu_ctx_t;
_Static_assert(sizeof(oe_clu_ctx_t) == 576u && alignof(oe_clu_ctx_t) == 64u,
               "oe_clu_ctx_t == 576B");

/* 48 B OeEv64 telemetry payload (fits OeEv64.payload[48], kind=0x0200..0x02FF) */
typedef struct {
    uint64_t epoch64;
    uint32_t unit_slot;
    uint32_t gas_delta;
    uint32_t trap_code;
    uint16_t dom_mode;
    uint8_t  archetype;
    uint8_t  jit_tier;
    uint64_t wcet_ns;
    uint8_t  digest_pfx[16];
} oe_clu_ev_body_t;
_Static_assert(sizeof(oe_clu_ev_body_t) == 48u, "oe_clu_ev_body_t == 48B");

/* 32 B Anti-ABA Arena Table Slot (relocatable oe_off_t, retires at 0xFFFE) */
typedef struct {
    alignas(32) uint64_t gen64;    /* [0..7]   monotonic never-wrapping gen64 */
    uint64_t owner_epoch64;        /* [8..15]  authoritative owner epoch      */
    oe_off_t base_off;             /* [16..19] slab-relative base offset      */
    uint32_t len;                  /* [20..23] byte length                    */
    uint16_t gen16;                /* [24..25] 1..0xFFFD active, 0xFFFE ret   */
    uint16_t flags;                /* [26..27] OE_CLU_AF_*                    */
    uint32_t owner_dom;            /* [28..31] owning domain ID               */
} oe_clu_arena_slot_t;
_Static_assert(sizeof(oe_clu_arena_slot_t) == 32u && alignof(oe_clu_arena_slot_t) == 32u,
               "oe_clu_arena_slot_t == 32B");

/* Structured synthesis request emitted on 0xFF TRAP_SYNTH_UNIT (for GDG-1) */
typedef struct {
    uint64_t epoch64;
    uint64_t gas_escrow;
    uint64_t ctx_flags;
    uint32_t spec_id;
    uint32_t origin_pc;
    uint16_t arg_count;
    uint8_t  taint;                /* MUST be 0 on legitimate synthesis trap  */
    uint8_t  rsv0;
    uint32_t rsv1;
} oe_clu_synth_req_t;
_Static_assert(sizeof(oe_clu_synth_req_t) == 40u, "oe_clu_synth_req_t == 40B");

/* ── Runtime View Handles (NOT serialized into OES1 slab) ─────────────────── */
typedef struct {
    uint64_t       epoch64;
    uint64_t       rights_bound;
    const uint8_t *bin;            /* Pointer to verified CLU-BIN (hdr+body)  */
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t       pad_ptr;
#endif
    uint32_t       bin_len;
    uint32_t       proof_ref_id;   /* 0 = unverified (rejected)               */
    uint32_t       unfused_gas;    /* For A7 fused slots: baseline chain gas  */
    uint32_t       fused_gas;      /* Single-dispatch fused gas cost          */
    uint8_t        state;          /* OE_CLU_US_*                             */
    uint8_t        arch;
    uint8_t        pad[6];
} oe_clu_slot_view_t;
_Static_assert(sizeof(oe_clu_slot_view_t) == 48u, "oe_clu_slot_view_t == 48B");

typedef struct {
    oe_clu_slot_view_t bank[2];    /* Double-buffered shadow banks (QSP)      */
    uint8_t            active;     /* 0 or 1                                  */
    uint8_t            pad[7];
} oe_clu_fused_slot_t;

typedef int32_t (*oe_clu_9px_hook_fn)(void *user, oe_clu_ctx_t *ctx,
                                      uint64_t *out_status,
                                      uint64_t *out_gas_used);
typedef int32_t (*oe_clu_synth_hook_fn)(void *user, oe_clu_ctx_t *ctx,
                                        const oe_clu_synth_req_t *req);

/* Runtime dispatch table passed alongside oe_clu_ctx_t */
typedef struct {
    oe_clu_synth_req_t         last_synth; /* Populated on 0xFF trap          */
    const oe_clu_slot_view_t  *udt;        /* Up to OE_CLU_UDT_SLOTS (0x20..DF) */
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t                   pad_p0;
#endif
    const oe_clu_fused_slot_t *fused;      /* Up to OE_CLU_FUSED_SLOTS (0xE0..EF) */
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t                   pad_p1;
#endif
    oe_clu_9px_hook_fn         on_9px_step;
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t                   pad_p2;
#endif
    oe_clu_synth_hook_fn       on_synth_trap;
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t                   pad_p3;
#endif
    void                      *user;
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t                   pad_p4;
#endif
    uint32_t                   udt_count;
    uint32_t                   fused_count;
} oe_clu_rt_t;

/* Bytecode program view */
typedef struct {
    const uint32_t *insns;
    uint32_t        count;
    uint32_t        gas_budget;
} oe_clu_prog_t;

/* ── Exported C17 API (src/vm/clu_core.c) ─────────────────────────────────── */
void     oe_clu_ctx_init(oe_clu_ctx_t *ctx, uint64_t gas_budget,
                         uint64_t epoch_pin, uint64_t flags);

uint32_t oe_clu_crc32c(uint32_t init, const uint8_t *buf, size_t len);
void     oe_clu_hdr_seal_crc(oe_clu_bin_hdr_t *hdr);

/* Exact Q32.32 fixed-point math & WCET helpers (zero floats, zero __multi3) */
int64_t  oe_clu_q32_mul(int64_t a, int64_t b);
bool     oe_clu_cfl_check_q32(uint64_t dt_q, uint64_t g_q,
                              uint64_t h_q, uint64_t dx_q);
uint64_t oe_clu_wcet_ns(uint64_t gas_max, uint64_t c_cal_x1024,
                        uint64_t t_clk_ns, uint64_t jit_margin_ns);

/* Conservative telescoping Q32.32 stencil on caller-supplied buffers */
int32_t  oe_clu_dsp_step_q32(const uint8_t *bin, uint32_t bin_len,
                             const int64_t *in_h, int64_t *out_h,
                             uint32_t cell_count, uint64_t *out_gas);

/* Static verifiers (CLU-BIN archetypes & Tier-0 bytecode programs) */
int32_t  oe_clu_verify(const uint8_t *bin, uint32_t bin_len,
                       uint32_t *out_gas, uint32_t *out_unfused_gas);
int32_t  oe_clu_verify_prog(const oe_clu_prog_t *prog, uint32_t *out_min_gas);

/* Direct execution of a verified resident CLU-Core unit (A0/A1/A5/A7) */
int32_t  oe_clu_exec_unit(oe_clu_ctx_t *ctx, const uint8_t *bin,
                          uint32_t bin_len, bool fused_mode,
                          uint64_t *out_gas_used);

/* Double-banked immutable fused superop installation & O(1) rollback (0xE0..0xEF) */
int32_t  oe_clu_install_fused(oe_clu_fused_slot_t *slots, uint32_t slot_count,
                              uint32_t slot_idx,
                              const uint8_t *fused_bin, uint32_t fused_len,
                              uint32_t proof_ref_id, uint64_t new_epoch64,
                              uint64_t new_rights_bound, uint64_t grant_rights,
                              uint64_t caller_rights);
int32_t  oe_clu_rollback_fused(oe_clu_fused_slot_t *slots, uint32_t slot_count,
                               uint32_t slot_idx);

/* Single-step & full gas-metered interpreter */
int32_t  oe_clu_step(oe_clu_ctx_t *ctx, const oe_clu_prog_t *prog,
                     oe_clu_rt_t *rt);
int32_t  oe_clu_run(oe_clu_ctx_t *ctx, const oe_clu_prog_t *prog,
                    oe_clu_rt_t *rt, uint32_t max_steps);

/* Anti-ABA arena generation table (retires permanently at 0xFFFE -> 0x23u) */
int32_t  oe_clu_arena_alloc_slot(oe_clu_arena_slot_t *slots, uint32_t count,
                                 uint32_t slot_id, oe_off_t base_off,
                                 uint32_t len, uint32_t owner_dom,
                                 uint64_t owner_epoch64, oe_u128_t *out_ref);
int32_t  oe_clu_arena_free_slot(oe_clu_arena_slot_t *slots, uint32_t count,
                                uint32_t slot_id, uint16_t gen_lo);
int32_t  oe_clu_retire_arena(oe_clu_arena_slot_t *slots, uint32_t count,
                             uint32_t slot_id, oe_u128_t *out_wide_sentinel);
int32_t  oe_clu_ref_check(const oe_clu_arena_slot_t *slots, uint32_t count,
                          oe_u128_t ref_word, uint64_t req_epoch64,
                          uint32_t off, uint32_t len, uint64_t *out_byte_off);

#endif /* BOOTSTRAP_OE_CLU_H */
