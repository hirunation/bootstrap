/*
 * bootstrap v0.1 — Proof Certificate Checker (BSC1/BSW1) & Unified TBVM-1 ABI
 * Freestanding ISO C17 · zero malloc · zero float · zero __int128 · zero padding
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_VM_H
#define BOOTSTRAP_OE_VM_H

#include "oe_abi.h"

/* ── BSC1 Certificate Header, Flags & Section Kinds ───────────────────────── */
#define BSC1_VERSION                1u
#define BSC1_HDR_BYTES              64u
#define BSC1_DIR_ENT_BYTES          16u
#define BSC1_MIN_SECS               1u
#define BSC1_MAX_SECS               7u
#define BSC1_MAX_CERT_BYTES         65536u
#define BSC1_MAX_DOMAINS            256u
#define BSC1_MAX_CAPS               64u
#define BSC1_MAX_NS                 64u
#define BSC1_MAX_MERKLE_LEAVES      64u
#define BSC1_MAX_CLU_PROGS          32u
#define BSC1_MAX_CLU_INSNS          64u
#define BSC1_MAX_CLU_LOOPS          8u
#define BSC1_MAX_NET_NODES          32u
#define BSC1_MAX_NET_EDGES          64u
#define BSC1_MAX_SCALAR             16u
#define BSC1_MAX_CAP_DEPTH          16u
#define BSC1_MAX_SYNTH_DEPTH        3u
#define BSC1_WIT_BATCH_MAX          4u

#define BSC1_F_DELTA                (1u << 0)
#define BSC1_F_DET_STRICT           (1u << 1)
#define BSC1_F_REPLAY               (1u << 2)
#define BSC1_F_GOV_CAP              (1u << 3)
#define BSC1_F_CLONE_FORK           (1u << 4)
#define BSC1_F_VALID_MASK           0x1Fu

enum bsc1_sec_kind {
    BSC1_SEC_MERKLE = 1u,
    BSC1_SEC_CAP    = 2u,
    BSC1_SEC_NS     = 3u,
    BSC1_SEC_CLU    = 4u,
    BSC1_SEC_NET    = 5u,
    BSC1_SEC_EMERGE = 6u,
    BSC1_SEC_SCALAR = 7u
};

/* ── Canonical BSV Error Codes (0x00, 0x10..0x80) ─────────────────────────── */
enum bsv_code_e {
    BSV_OK                  = 0x00,
    BSV_E_HDR_BAD           = 0x10,
    BSV_E_MERKLE_MISMATCH   = 0x11,
    BSV_E_UNSORTED_CANON    = 0x12,
    BSV_E_CAP_ESCALATE      = 0x20,
    BSV_E_CAP_DEPTH_CYCLE   = 0x21,
    BSV_E_CAP_ESCROW_LEAK   = 0x22,
    /* BSV_E_GEN_EXHAUST    = 0x23u (defined in oe_abi.h) */
    BSV_E_NS_ESCAPE_PATH    = 0x30,
    BSV_E_NS_SHADOW_COLLIDE = 0x31,
    BSV_E_NS_MISSING_PROOF  = 0x32,
    BSV_E_CLU_GAS_OVER      = 0x40,
    BSV_E_CLU_MEM_OOB       = 0x41,
    BSV_E_CLU_LOOP_UNRANKED = 0x42,
    BSV_E_CLU_NONDET_OP     = 0x43,
    BSV_E_CLU_TAG_FORGE     = 0x44,
    BSV_E_CLU_TAINT_LEAK    = 0x45,
    BSV_E_NET_UNSTABLE      = 0x50,
    BSV_E_NET_BACKLOG_OVER  = 0x51,
    BSV_E_NET_DELAY_OVER    = 0x52,
    BSV_E_NET_CYCLE_UNSHAP  = 0x53,
    BSV_E_NET_CAP_MISSING   = 0x54,
    BSV_E_NET_PGPS_OVER     = 0x55,
    BSV_E_SWAP_FRAME_MUT    = 0x60,
    BSV_E_SWAP_BOUNDARY_ESC = 0x61,
    BSV_E_SWAP_EPOCH_STALE  = 0x62,
    BSV_E_SWAP_BACKLOG_DROP = 0x63,
    BSV_E_PROBE_FAIL        = 0x70,
    BSV_E_SCALAR_INEQ       = 0x80
};

#define INV_SCALAR_INEQ             ((uint16_t)BSV_E_SCALAR_INEQ)

/* ── Capability Entry Flags & Rights Bits ─────────────────────────────────── */
#define BSC1_CAP_F_DELEGABLE        (1u << 0)
#define BSC1_CAP_F_REVOCABLE        (1u << 1)
#define BSC1_CAP_F_UNIQUE_LEASE     (1u << 2)
#define BSC1_CAP_F_REVOKED          (1u << 3)

#define BSC1_R_READ                 (1ULL << 0)
#define BSC1_R_WRITE                (1ULL << 1)
#define BSC1_R_EXEC_CLU             (1ULL << 2)
#define BSC1_R_NS_WALK              (1ULL << 3)
#define BSC1_R_NS_STAT              (1ULL << 4)
#define BSC1_R_NS_MOUNT             (1ULL << 5)
#define BSC1_R_NET_TX               (1ULL << 6)
#define BSC1_R_NET_RX               (1ULL << 7)
#define BSC1_R_GRANT                (1ULL << 8)
#define BSC1_R_REVOKE               (1ULL << 9)
#define BSC1_R_DECLASSIFY           (1ULL << 10)
#define BSC1_R_UNIQUE_LEASE         (1ULL << 11)
#define BSC1_R_HOT_SWAP             (1ULL << 30)

/* ── Namespace Entry Flags & Modes ────────────────────────────────────────── */
#define BSC1_NS_F_LOCKED_SYSTEM     (1u << 0)
#define BSC1_NS_F_HAS_PROOF_REF     (1u << 1)

/* ── Network Edge Flags & Limits (BNC-FDA D0 = 10^9) ──────────────────────── */
#define BSC1_NET_E_SHAPED           (1u << 0)
#define BSC1_NET_E_NAT64_V4         (1u << 1)
#define BSC1_NET_E_NAT64_DESTOPT    (1u << 2)
#define BSC1_NET_E_CTRL             (1u << 3)

#define BSC1_FDA_MAX_RATE           (1ULL << 40)
#define BSC1_FDA_MAX_BURST          (1ULL << 40)
#define BSC1_FDA_MAX_LAT            (1ULL << 48)

/* ── Emergence Flags ──────────────────────────────────────────────────────── */
#define BSC1_EMERGE_F_BOUNDARY_WIDENED (1u << 0)
#define BSC1_EMERGE_F_FRAME_CHANGED    (1u << 1)
#define BSC1_EMERGE_F_HAS_GOV_CAP      (1u << 2)

/* ── Scalar RPN Inequality Opcodes (Stack Depth 8, Max 16 Ops, Zero Div) ──── */
#define BSC1_RPN_MAX_OPS            16u
#define BSC1_RPN_STACK_DEPTH        8u

enum bsc1_rpn_op {
    BSC1_RPN_PUSH_IMM   = 0u,
    BSC1_RPN_PUSH_PARAM = 1u,
    BSC1_RPN_ADD        = 2u,
    BSC1_RPN_MUL        = 3u,
    BSC1_RPN_SQ         = 4u,
    BSC1_RPN_LE         = 5u,
    BSC1_RPN_LT         = 6u,
    BSC1_RPN_EQ         = 7u
};

/* ── TBVM-1 Unified Domains, Flags, Opcodes & Execution Status ────────────── */
#define TBVM1_MAX_INSNS             512u
#define TBVM1_MAX_GAS_BOOT          4096u
#define TBVM1_NUM_REGS              24u

enum tbvm1_domain_mode {
    TBVM1_DOM_BOOT   = 0u,
    TBVM1_DOM_REFINE = 1u,
    TBVM1_DOM_USER   = 2u
};

#define TBVM1_CLU_F_DET             (1u << 0)
#define TBVM1_CLU_F_HAS_DECLASSIFY  (1u << 1)
#define TBVM1_CLU_F_HAS_HOT_SWAP    (1u << 2)
#define TBVM1_CLU_F_BOOT_SEALED     (1u << 3)

enum tbvm1_op {
    TBVM1_OP_NOP          = 0x00u,
    TBVM1_OP_MOV          = 0x01u,
    TBVM1_OP_IMM          = 0x02u,
    TBVM1_OP_ADD          = 0x03u,
    TBVM1_OP_SUB          = 0x04u,
    TBVM1_OP_MUL          = 0x05u,
    TBVM1_OP_AND          = 0x06u,
    TBVM1_OP_OR           = 0x07u,
    TBVM1_OP_XOR          = 0x08u,
    TBVM1_OP_SHL          = 0x09u,
    TBVM1_OP_SHR          = 0x0Au,
    TBVM1_OP_CMP          = 0x0Bu,
    TBVM1_OP_LOAD8        = 0x0Cu,
    TBVM1_OP_STORE8       = 0x0Du,
    TBVM1_OP_JMP          = 0x0Eu,
    TBVM1_OP_JZ           = 0x0Fu,
    TBVM1_OP_SYS_9PX_STEP = 0x10u,
    TBVM1_OP_BOOT_LATCH   = 0x11u,
    TBVM1_OP_REFINE_COPY  = 0x12u,
    TBVM1_OP_DECLASSIFY   = 0x13u,
    TBVM1_OP_TAG_WRITE    = 0x14u,
    TBVM1_OP_HOST_CLOCK   = 0x15u,
    TBVM1_OP_HALT         = 0x16u,
    TBVM1_OP_TRAP_SYNTH   = 0xFFu
};

/* Logical sub-command selectors in imm for OP_BOOT_LATCH / OP_REFINE_COPY */
enum tbvm1_boot_subop {
    TBVM1_BOOT_POST_CHECK  = 0u,
    TBVM1_BOOT_ENTROPY_GEN = 1u,
    TBVM1_BOOT_CERT_VERIFY = 2u,
    TBVM1_BOOT_SIG_VERIFY  = 3u,
    TBVM1_BOOT_BUS_ENUM    = 4u,
    TBVM1_BOOT_CLU_LOAD    = 5u,
    TBVM1_BOOT_NS_MOUNT    = 6u,
    TBVM1_BOOT_NET_BIND    = 7u
};

enum tbvm1_refine_subop {
    TBVM1_REF_MAP_IDENT    = 0u,
    TBVM1_REF_CAP_ATTEN    = 1u,
    TBVM1_REF_CLU_PATCH    = 2u,
    TBVM1_REF_ASSERT_EQ    = 3u
};

enum tbvm1_exec_rc {
    TBVM1_OK               =  0,
    TBVM1_E_ARG            = -1,
    TBVM1_E_BOOT_LATCHED   = -2,
    TBVM1_E_GAS            = -3,
    TBVM1_E_DOM_DENIED     = -4,
    TBVM1_E_MEM_OOB        = -5,
    TBVM1_E_PC_OOB         = -6,
    TBVM1_E_HOOK_FAIL      = -7,
    TBVM1_E_BAD_OP         = -8
};

/* ── Canonical Wire Structs (Little-Endian, Zero Implicit Padding) ────────── */
typedef struct {
    uint32_t magic;         /* [0..3]   OE_MAGIC_BSC1 (0x31435342u)           */
    uint16_t version;       /* [4..5]   1                                     */
    uint8_t  hash_alg_id;   /* [6]      OE_HASH_BLAKE3_256 (2)                */
    uint8_t  sec_count;     /* [7]      1..7                                  */
    uint32_t flags;         /* [8..11]  BSC1_F_* (0..0x1F)                    */
    uint32_t total_len;     /* [12..15] exact cert byte length (<= 65536)     */
    uint64_t epoch;         /* [16..23] authoritative u64 epoch (> 0)         */
    uint32_t max_gas_root;  /* [24..27] root gas fuel ceiling                 */
    uint16_t dom_count;     /* [28..29] 1..256                                */
    uint16_t rsv0;          /* [30..31] MBZ (0)                               */
    uint8_t  img_root[32];  /* [32..63] BLAKE3-256 image digest               */
} bsc1_hdr_t;
_Static_assert(sizeof(bsc1_hdr_t) == 64u, "bsc1_hdr_t == 64B");

typedef struct {
    uint8_t  kind;          /* [0]      enum bsc1_sec_kind (strictly asc)     */
    uint8_t  rsv0;          /* [1]      MBZ (0)                               */
    uint16_t flags;         /* [2..3]   MBZ (0)                               */
    uint32_t offset;        /* [4..7]   8B-aligned byte offset from cert[0]   */
    uint32_t len;           /* [8..11]  8B-aligned payload byte length        */
    uint32_t rsv1;          /* [12..15] MBZ (0)                               */
} bsc1_sec_ent_t;
_Static_assert(sizeof(bsc1_sec_ent_t) == 16u, "bsc1_sec_ent_t == 16B");

typedef struct {
    uint32_t img_len;       /* [0..3]   expected raw image length             */
    uint32_t leaf_count;    /* [4..7]   0=hash raw img, 1..64=leaf digests    */
    uint8_t  prev_root[32]; /* [8..39]  prior root (delta) or zeroes (cold)   */
    uint8_t  flags;         /* [40]     MBZ (0)                               */
    uint8_t  rsv[7];        /* [41..47] MBZ (0)                               */
} bsc1_merkle_hdr_t;
_Static_assert(sizeof(bsc1_merkle_hdr_t) == 48u, "bsc1_merkle_hdr_t == 48B");

typedef struct {
    uint64_t cap_id;        /* [0..7]   strictly ascending capability ID      */
    uint64_t parent_id;     /* [8..15]  0 for root, else < cap_id             */
    uint64_t rights;        /* [16..23] Rights64 bitmask                      */
    uint64_t exp_cycle;     /* [24..31] expiration logical cycle              */
    uint16_t owner_dom;     /* [32..33] owning domain ID                      */
    uint16_t depth;         /* [34..35] 0..16                                 */
    uint16_t gen16;         /* [36..37] compact gen16 (< 0xFFFE)              */
    uint16_t flags;         /* [38..39] BSC1_CAP_F_*                          */
    uint16_t escrow;        /* [40..41] /synth escrow slice                   */
    uint16_t synth_depth;   /* [42..43] recursive spawn depth (<= 3)          */
    uint16_t scope_lo;      /* [44..45] scope interval start                  */
    uint16_t scope_hi;      /* [46..47] scope interval end (>= scope_lo)      */
    uint64_t clu_mask;      /* [48..55] CLU domain mask                       */
} bsc1_cap_ent_t;
_Static_assert(sizeof(bsc1_cap_ent_t) == 56u, "bsc1_cap_ent_t == 56B");

typedef struct {
    uint64_t cap_id;        /* [0..7]   authorizing cap_id                    */
    uint16_t dom;           /* [8..9]   domain ID                             */
    uint16_t prio;          /* [10..11] mount priority                        */
    uint8_t  mode;          /* [12]     0=MREPL 1=MBEFORE 2=MAFTER 3=MCREATE  */
    uint8_t  flags;         /* [13]     BSC1_NS_F_*                           */
    uint8_t  path_len;      /* [14]     1..32                                 */
    uint8_t  rsv0;          /* [15]     MBZ (0)                               */
    uint8_t  path[32];      /* [16..47] NUL-padded canonical ASCII path       */
    uint64_t proof_lo;      /* [48..55] low-64b proof reference               */
} bsc1_ns_ent_t;
_Static_assert(sizeof(bsc1_ns_ent_t) == 56u, "bsc1_ns_ent_t == 56B");

typedef struct {
    uint8_t  op;            /* [0]      enum tbvm1_op                         */
    uint8_t  dst;           /* [1]      0..23                                 */
    uint8_t  src1;          /* [2]      0..23                                 */
    uint8_t  src2;          /* [3]      0..23                                 */
    int32_t  imm;           /* [4..7]   signed/selector immediate LE          */
} tbvm1_insn_t;
_Static_assert(sizeof(tbvm1_insn_t) == 8u, "tbvm1_insn_t == 8B");

typedef struct {
    uint16_t header_pc;     /* [0..1]   loop header PC                        */
    uint16_t back_pc;       /* [2..3]   back-edge PC (> header_pc)            */
    uint8_t  rank_reg;      /* [4]      decreasing rank register (0..23)      */
    uint8_t  rsv[3];        /* [5..7]   MBZ (0)                               */
    uint32_t min_step;      /* [8..11]  minimum decrement per iteration (>=1) */
    uint32_t init_max;      /* [12..15] upper bound on entry rank value       */
} bsc1_loop_rank_t;
_Static_assert(sizeof(bsc1_loop_rank_t) == 16u, "bsc1_loop_rank_t == 16B");

typedef struct {
    uint16_t unit_id;       /* [0..1]   strictly ascending unit identifier    */
    uint16_t dom_id;        /* [2..3]   owning domain ID (< hdr.dom_count)    */
    uint8_t  exec_domain;   /* [4]      enum tbvm1_domain_mode (0..2)         */
    uint8_t  archetype;     /* [5]      0..8                                  */
    uint16_t flags;         /* [6..7]   TBVM1_CLU_F_* (0..0x0F)               */
    uint32_t gas_budget;    /* [8..11]  per-program WCG ceiling               */
    uint32_t arena_len;     /* [12..15] memory bound for LOAD8/STORE8         */
    uint16_t insn_count;    /* [16..17] 1..64 instructions in SEC_CLU         */
    uint16_t loop_w_count;  /* [18..19] 0..8 ranked loop witnesses            */
    uint32_t rsv0;          /* [20..23] MBZ (0)                               */
    uint64_t clu_mask;      /* [24..31] capability CLU mask                   */
    uint64_t rsv1;          /* [32..39] MBZ (0)                               */
} bsc1_clu_prog_t;
_Static_assert(sizeof(bsc1_clu_prog_t) == 40u, "bsc1_clu_prog_t == 40B");

typedef struct {
    uint16_t node_id;       /* [0..1]   node identifier                       */
    uint16_t rank;          /* [2..3]   DAG topological rank                  */
    uint32_t l_max;         /* [4..7]   max frame bytes                       */
    uint64_t r_cap_fda;     /* [8..15]  aggregate capacity (B/s, <= 2^40)     */
    uint64_t t_lat_ns;      /* [16..23] node latency (ns, <= 2^48)            */
    uint64_t pgps_used_fda; /* [24..31] allocated PGPS sum (<= r_cap_fda)     */
} bsc1_net_node_t;
_Static_assert(sizeof(bsc1_net_node_t) == 32u, "bsc1_net_node_t == 32B");

typedef struct {
    uint16_t edge_id;       /* [0..1]   edge identifier                       */
    uint16_t src_node;      /* [2..3]   source node ID                        */
    uint16_t dst_node;      /* [4..5]   destination node ID                   */
    uint16_t flags;         /* [6..7]   BSC1_NET_E_*                          */
    uint64_t cap_id;        /* [8..15]  authorizing R_NET_TX cap_id           */
    uint64_t r0_fda;        /* [16..23] arrival rate r (B/s, <= 2^40)         */
    uint64_t b0;            /* [24..31] arrival burst b (bytes, <= 2^40)      */
    uint64_t r_res_fda;     /* [32..39] residual service rate R (<= 2^40)     */
    uint64_t t_res_ns;      /* [40..47] residual latency T (ns, <= 2^48)      */
    uint64_t buf_cap;       /* [48..55] buffer ceiling (bytes)                */
    uint64_t d_max_ns;      /* [56..63] delay ceiling (ns)                    */
    uint32_t l_min;         /* [64..67] min pkt bytes (>= 20 for NAT64)       */
    uint32_t clu_wcet_ns;   /* [68..71] pipeline WCET bound (ns)              */
} bsc1_net_edge_t;
_Static_assert(sizeof(bsc1_net_edge_t) == 72u, "bsc1_net_edge_t == 72B");

typedef struct {
    uint8_t  prev_root[32];    /* [0..31]  expected prior image root          */
    uint8_t  touched_mask[32]; /* [32..63] 256-domain bitmap                  */
    uint64_t prev_epoch;       /* [64..71] expected prev_epoch (new=prev+1)   */
    uint16_t gen16_after;      /* [72..73] post-swap gen16 (< 0xFFFE)         */
    uint16_t flags;            /* [74..75] BSC1_EMERGE_F_*                    */
    uint32_t mig_count;        /* [76..79] migration op count                 */
    uint64_t backlog_old;      /* [80..87] in-flight backlog before swap      */
    uint64_t backlog_new_cap;  /* [88..95] backlog ceiling after swap         */
} bsc1_emerge_t;
_Static_assert(sizeof(bsc1_emerge_t) == 96u, "bsc1_emerge_t == 96B");

typedef struct {
    uint16_t obj_id;        /* [0..1]     object identifier                   */
    uint8_t  op_count;      /* [2]        1..16 RPN ops                       */
    uint8_t  rsv[5];        /* [3..7]     MBZ (0)                             */
    uint64_t params[8];     /* [8..71]    raw parameter slots 0..7            */
    uint8_t  ops[16];       /* [72..87]   enum bsc1_rpn_op                    */
    uint64_t imms[16];      /* [88..215]  immediate operands / param indices  */
} bsc1_scalar_ineq_t;
_Static_assert(sizeof(bsc1_scalar_ineq_t) == 216u, "bsc1_scalar_ineq_t == 216B");

/* ── TBVM-1 Runtime Context & Hook Interface ──────────────────────────────── */
typedef struct tbvm1_ctx tbvm1_ctx_t;

typedef int32_t (*tbvm1_hook_fn)(tbvm1_ctx_t *ctx,
                                 const tbvm1_insn_t *insn,
                                 uint32_t *out_latch_bit);

struct tbvm1_ctx {
    uint64_t      regs[TBVM1_NUM_REGS];
    uint64_t      clu_mask;
    uint8_t      *mem;
    tbvm1_hook_fn hook;
    void         *hook_user;
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t      pad_w32;
#endif
    uint32_t      mem_len;
    uint32_t      pc;
    uint32_t      gas_rem;
    uint32_t      gas_spent;
    uint32_t      steps;
    uint32_t      latch_mask;
    uint16_t      prog_flags;
    uint8_t       domain_mode;
    uint8_t       boot_latched_dead;
    uint8_t       halted;
    uint8_t       det_strict;
    uint8_t       replay_mode;
    uint8_t       fault_code;
};

/* ── Exported C API: src/vm/bsv_check.c & src/vm/tbvm1.c ──────────────────── */
int32_t  bsv_cert_check(const uint8_t *img, uint32_t img_len,
                        const uint8_t *cert, uint32_t cert_len,
                        const uint8_t *old_root32, uint64_t host_caps,
                        bsw1_core_t out_wit[4], uint32_t *out_wit_cnt);

uint32_t bsw1_format_dsl(const bsw1_core_t *w, char *buf, uint32_t cap);

uint64_t tbvm1_op_gas(uint8_t op);

int32_t  tbvm1_verify(const tbvm1_insn_t *prog, uint32_t count,
                      uint8_t domain_mode, uint32_t gas_limit,
                      bsw1_core_t *wit);

int32_t  tbvm1_verify_ex(const tbvm1_insn_t *prog, uint32_t count,
                         uint8_t domain_mode, uint32_t gas_limit,
                         uint64_t clu_mask, uint16_t prog_flags,
                         uint32_t cert_flags,
                         const bsc1_loop_rank_t *loops, uint32_t loop_cnt,
                         bsw1_core_t *wit);

int32_t  tbvm1_exec(tbvm1_ctx_t *ctx,
                    const tbvm1_insn_t *prog, uint32_t count);

#endif /* BOOTSTRAP_OE_VM_H */
