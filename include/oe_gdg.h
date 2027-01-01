/*
 * bootstrap v0.1 — GDG-1 Decision Graph, Two-Stroke /synth/oracle Seam,
 * Proof-Carrying Metamorphic Emergence & Append-Only 256B BLN1 Lineage Log
 * Zero malloc · zero libc · zero float · zero __int128 · zero implicit padding
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_GDG_H
#define BOOTSTRAP_OE_GDG_H

#include "oe_abi.h"
#include "oe_cap.h"
#include "oe_clu.h"
#include "oe_net.h"
#include "oe_oracle.h"
#include "oe_slab.h"
#include "oe_vm.h"

/* ── Canonical Magics, Versions & Hard Bounds ─────────────────────────────── */
/* OE_MAGIC_BLN1, OE_PROV_*, OE_DEC_*, OE_EMIT_*, OE_ORACLE_CTX_*, and        */
/* oe_oracle_vtable_t (32B) are canonically owned by include/oe_oracle.h.     */
#define OE_MAGIC_GDG1                  0x31474447u  /* "GDG1" LE graph ctx    */
#define OE_GDG_ABI_VER                 0x0100u
#define OE_BLN1_VERSION                1u

#define OE_GDG_MAX_ROUNDS              4u   /* Bounded CEGAR retry ceiling    */
#define OE_GDG_MAX_TRACE               16u  /* Fixed deterministic trace ring */
#define OE_GDG_WIT_BUF_CAP             192u /* Formatted !V:... ASCII buffer  */
#define OE_GDG_MAX_IR_BYTES            1024u /* Bounded BK-IR/D delta buffer  */
#define OE_GDG_BLN_RING_CAP            16u  /* 16 x 256 B = 4 KiB ring page   */
#define OE_GDG_DMAX_SYNTH              3u   /* Matches OE_CAP_MAX_SYNTH_DEPTH */
#define OE_GDG_DEFAULT_PROBATION_TICKS 4u

/* BLN1 lineage record flags */
#define OE_BLN_F_PROBATION             (1u << 0)
#define OE_BLN_F_FLOW_BYPASS           (1u << 1)
#define OE_BLN_F_QUARANTINED           (1u << 2)
#define OE_BLN_F_ROLLBACK              (1u << 3)
#define OE_BLN_F_ZERO_DROP             (1u << 4)
#define OE_BLN_F_TAINTED               (1u << 5)

/* GDG-1 OeEv64 telemetry opcodes (domain = OE_DOM_GDG / OE_DOM_EMERGE) */
#define OE_GDG_EV_WITNESS              0x0C01u
#define OE_GDG_EV_PROVE_OK             0x0C02u
#define OE_GDG_EV_QUARANTINE           0x0C03u
#define OE_GDG_EV_QSP_SWAP             0x0E01u
#define OE_GDG_EV_ROLLBACK             0x0E02u
#define OE_GDG_EV_PROMOTE              0x0E03u

/* ── GDG-1 Graph States & Lineage Actions ─────────────────────────────────── */
enum oe_gdg_state {
    OE_GDG_ST_BOOT_SEED     = 0u,
    OE_GDG_ST_DECIDE_REPAIR = 1u,
    OE_GDG_ST_EMIT_IR       = 2u,
    OE_GDG_ST_VERIFY_BSV    = 3u,
    OE_GDG_ST_PROVE_OK      = 4u,
    OE_GDG_ST_QUARANTINE    = 5u
};

enum oe_bln_action {
    OE_BLN_ACT_NONE         = 0u,
    OE_BLN_ACT_BOOT_OK      = 1u,
    OE_BLN_ACT_CEGAR_REPAIR = 2u,
    OE_BLN_ACT_QSP_SWAP     = 3u,
    OE_BLN_ACT_ROLLBACK     = 4u,
    OE_BLN_ACT_QUARANTINE   = 5u,
    OE_BLN_ACT_PROMOTE      = 6u,
    OE_BLN_ACT_BYPASS_ON    = 7u,
    OE_BLN_ACT_BYPASS_OFF   = 8u
};

/* Deterministic return codes (0 = OK, negative = error) */
enum oe_gdg_rc {
    OE_GDG_OK             =   0,
    OE_GDG_E_ARG          =  -1,
    OE_GDG_E_MAGIC        =  -2,
    OE_GDG_E_NO_ORACLE    =  -3,
    OE_GDG_E_NO_COMPILER  =  -4,
    OE_GDG_E_MAX_ROUNDS   =  -5,
    OE_GDG_E_BSV_REJECT   =  -6,
    OE_GDG_E_COMPILE      =  -7,
    OE_GDG_E_ORACLE       =  -8,
    OE_GDG_E_REPLAY       =  -9,
    OE_GDG_E_ESCROW       = -10,
    OE_GDG_E_CAP_DENIED   = -11,
    OE_GDG_E_FORK         = -12,
    OE_GDG_E_REFINE       = -13,
    OE_GDG_E_CLU_INSTALL  = -14,
    OE_GDG_E_VEIL_BLOCKED = -15,
    OE_GDG_E_PROBATION    = -16,
    OE_GDG_E_QUARANTINED  = -17,
    OE_GDG_E_ROLLBACK     = -18,
    OE_GDG_E_BLN_FULL     = -19,
    OE_GDG_E_BLN_TAMPER   = -20,
    OE_GDG_E_BLN_EMPTY    = -21,
    OE_GDG_E_TAINT        = -22,
    OE_GDG_E_OUT_SMALL    = -23,
    OE_GDG_E_STATE        = -24
};

/* ── Compiler Callback Hook (bkc plugs in without circular coupling) ──────── */
typedef int32_t (*oe_gdg_compile_fn)(void *user,
                                     const uint8_t *bkir, uint32_t bkir_len,
                                     uint8_t *img_buf, uint32_t img_cap,
                                     uint32_t *img_len,
                                     uint8_t *cert_buf, uint32_t cert_cap,
                                     uint32_t *cert_len);

/* ── Deterministic Trace Record (32 B, Zero Padding, Zero Raw Pointers) ───── */
typedef struct {
    uint32_t seq;            /* [0..3]   monotonic trace sequence            */
    uint16_t round;          /* [4..5]   CEGAR round (0..max_rounds)         */
    uint8_t  from_state;     /* [6]      enum oe_gdg_state                   */
    uint8_t  to_state;       /* [7]      enum oe_gdg_state                   */
    uint16_t bsv_code;       /* [8..9]   BSV_OK (0) or BSV_E_*               */
    uint8_t  provenance;     /* [10]     enum oe_provenance_kind             */
    uint8_t  action;         /* [11]     enum oe_bln_action                  */
    uint32_t choice_idx;     /* [12..15] stroke-1 oracle choice / sub-code   */
    uint32_t detail;         /* [16..19] ir_len / gas / slot / flags         */
    uint32_t tick_lo;        /* [20..23] deterministic tick low-32b          */
    uint64_t digest_lo;      /* [24..31] low-64b locus or cert digest        */
} oe_gdg_trace_rec_t;
_Static_assert(sizeof(oe_gdg_trace_rec_t) == 32u, "oe_gdg_trace_rec_t == 32B");

/* ── Append-Only 256 B BLN1 /proof/lineage Record (BLAKE3 Chained + CRC32C) ─ */
typedef struct {
    alignas(64) uint32_t magic;       /* [0..3]     OE_MAGIC_BLN1 LE          */
    uint16_t version;                 /* [4..5]     OE_BLN1_VERSION (1)       */
    uint16_t flags;                   /* [6..7]     OE_BLN_F_*                */
    uint64_t seq;                     /* [8..15]    strict monotonic 0,1,2... */
    uint64_t epoch;                   /* [16..23]   authoritative u64 epoch   */
    uint32_t gas_before;              /* [24..27]   pre-transition gas        */
    uint32_t gas_after;               /* [28..31]   post-transition gas       */
    uint8_t  provenance;              /* [32]       enum oe_provenance_kind   */
    uint8_t  action;                  /* [33]       enum oe_bln_action        */
    uint16_t bsv_code;                /* [34..35]   BSV_OK or BSV_E_*         */
    uint32_t tick_lo;                 /* [36..39]   deterministic tick lo-32b */
    uint8_t  reserved[20];            /* [40..59]   MBZ                       */
    uint32_t crc32c;                  /* [60..63]   CRC32C w/[60..63]=0       */
    uint8_t  parent_digest[32];       /* [64..95]   prior rec_digest (0^32=0) */
    uint8_t  old_root[32];            /* [96..127]  pre-transition root       */
    uint8_t  new_root[32];            /* [128..159] post-transition root      */
    uint8_t  cert_digest[32];         /* [160..191] BLAKE3 of BSC1 cert       */
    uint8_t  witness_digest[32];      /* [192..223] BLAKE3 of BSW1 witness    */
    uint8_t  rec_digest[32];          /* [224..255] BLAKE3 over [0..223]      */
} oe_bln1_rec_t;
_Static_assert(sizeof(oe_bln1_rec_t) == 256u && alignof(oe_bln1_rec_t) == 64u,
               "BLN1 == 256B");

/* Relocatable Fixed Ring for /proof/lineage (4,160 B, Zero Raw Pointers) */
typedef struct {
    alignas(64) uint32_t magic;       /* [0..3]     OE_MAGIC_BLN1             */
    uint16_t version;                 /* [4..5]     OE_BLN1_VERSION           */
    uint16_t count;                   /* [6..7]     retained 0..BLN_RING_CAP  */
    uint32_t head_idx;                /* [8..11]    next write slot index     */
    uint32_t rsv0;                    /* [12..15]   MBZ                       */
    uint64_t head_seq;                /* [16..23]   next seq to append        */
    uint64_t oldest_seq;              /* [24..31]   seq of oldest retained    */
    uint8_t  tip_digest[32];          /* [32..63]   latest rec_digest         */
    oe_bln1_rec_t recs[OE_GDG_BLN_RING_CAP];
} oe_bln1_log_t;
_Static_assert(sizeof(oe_bln1_log_t) == 4160u && alignof(oe_bln1_log_t) == 64u,
               "oe_bln1_log_t == 4160B");

/* ── Exact Rollback Snapshot (344 B, Zero Raw Pointers) ───────────────────── */
typedef struct {
    uint64_t old_epoch;
    uint64_t new_epoch;
    uint64_t child_cap_id;
    uint32_t parent_uid;
    uint32_t child_uid;
    uint32_t fused_slot_idx;
    uint32_t gas_before;
    uint32_t gas_after;
    uint32_t inflight_frames;
    uint8_t  active;
    uint8_t  old_active_bank;
    uint8_t  had_prev_live;
    uint8_t  old_fused_state;
    uint8_t  old_veil_mode;
    uint8_t  old_flow_bypass;
    uint8_t  rsv[2];
    uint8_t  old_root[32];
    uint8_t  new_root[32];
    uint8_t  old_pcr[7][32];
} oe_gdg_rollback_t;
_Static_assert(sizeof(oe_gdg_rollback_t) == 344u, "oe_gdg_rollback_t == 344B");

/* ── Compact GDG-1 Decision Graph Context (~1.2 KiB) ──────────────────────── */
typedef struct {
    uint32_t            magic;             /* OE_MAGIC_GDG1                   */
    uint16_t            abi_ver;           /* OE_GDG_ABI_VER                  */
    uint8_t             state;             /* enum oe_gdg_state               */
    uint8_t             veil_mode;         /* enum oe_veil_mode (oe_net.h)    */
    uint8_t             flow_bypass;       /* 1 = FLOW_BYPASS_VEIL active     */
    uint8_t             last_provenance;   /* enum oe_provenance_kind         */
    uint8_t             trace_head;        /* ring write index                */
    uint8_t             trace_count;       /* 0..OE_GDG_MAX_TRACE             */
    uint32_t            trace_seq;         /* monotonic trace seq             */
    uint64_t            cur_epoch;         /* active authoritative epoch      */
    uint32_t            probation_rem;     /* remaining probation ticks       */
    uint32_t            quarantine_count;  /* quarantined branch count        */
    uint32_t            dropped_frames;    /* verified 0 on QSP hot-swap      */
    uint32_t            decide_calls;      /* stroke-1 invocation counter     */
    uint32_t            emit_calls;        /* stroke-2 invocation counter     */
    uint32_t            boot_count_on_fail;/* invariant: always 0             */
    uint8_t             cur_root[32];      /* active root digest              */
    oe_oracle_vtable_t  oracle;            /* pluggable Two-Stroke seam       */
    oe_gdg_rollback_t   rollback;          /* active probation exact identity */
    bsw1_core_t         last_wit;          /* most recent BSW1 witness        */
    oe_decision_out_t   last_decision;     /* most recent stroke-1 output     */
    oe_gdg_trace_rec_t  trace[OE_GDG_MAX_TRACE];
    char                last_wit_dsl[OE_GDG_WIT_BUF_CAP];
} oe_gdg_ctx_t;

/* ── CEGAR Self-Repair Loop Request & Result ──────────────────────────────── */
typedef struct {
    uint8_t           *img_buf;
    uint8_t           *cert_buf;
    const uint8_t     *old_root32;
    uint8_t           *slab;         /* Optional: push BSW1 into OeEv64 ring  */
    oe_bln1_log_t     *log;          /* Optional: append BLN1 lineage records */
    oe_gdg_compile_fn  compile_fn;   /* bkc compiler callback                 */
    void              *compile_user;
    uint8_t           *ir_scratch;   /* Optional >= OE_GDG_MAX_IR_BYTES buf   */
    uint64_t           host_caps;
    uint64_t           epoch;
    uint32_t           img_cap;
    uint32_t           img_len;
    uint32_t           cert_cap;
    uint32_t           cert_len;
    uint32_t           escrow_rem;
    uint32_t           tick_lo;
    uint16_t           ctx_flags;    /* OE_ORACLE_CTX_*                       */
    uint16_t           depth_rem;    /* Remaining spawn depth (<= 3)          */
    uint8_t            max_rounds;   /* 1..OE_GDG_MAX_ROUNDS (0 -> default 4) */
    uint8_t            replay_mode;  /* 1 = block repairs/external oracle     */
    uint8_t            reserved[2];  /* MBZ                                   */
} oe_gdg_cegar_req_t;

typedef struct {
    bsw1_core_t       last_wit;
    oe_decision_out_t last_decision;
    uint32_t          final_img_len;
    uint32_t          final_cert_len;
    uint32_t          rounds_used;
    uint32_t          decide_calls;
    uint32_t          emit_calls;
    uint32_t          last_ir_len;
    uint32_t          boot_count_on_fail;
    uint16_t          last_bsv_code;
    uint8_t           final_state;
    uint8_t           provenance;
} oe_gdg_cegar_out_t;
_Static_assert(sizeof(oe_gdg_cegar_out_t) == 96u, "oe_gdg_cegar_out_t == 96B");

/* ── Metamorphic Emergence (QSP Zero-Drop Hot-Swap) Request & Result ──────── */
typedef struct {
    oe_universe_pool_t  *pool;
    oe_cap_table_t      *caps;
    oe_clu_fused_slot_t *fused_slots;
    oe_bln1_log_t       *log;
    const uint8_t       *fused_bin;
    const tbvm1_insn_t  *refine_prog;
    const uint8_t       *old_root;
    const uint8_t       *new_root;
    const uint8_t       *cert_bytes;
    const uint8_t       *old_pcr;    /* Optional 7 * 32 = 224 B PCR[0..6]     */
    uint64_t             parent_cap_id;
    uint64_t             escrow_req; /* 0 or OE_CAP_ESCROW_SPLIT_HALF = 50/50 */
    uint64_t             refine_clu_mask;
    uint64_t             caller_rights;
    uint64_t             new_rights_bound;
    uint64_t             grant_rights;
    uint64_t             prev_epoch;
    uint64_t             new_epoch;
    uint64_t             now_ns;
    uint32_t             parent_uid;
    uint32_t             fused_count;
    uint32_t             fused_slot_idx;
    uint32_t             fused_len;
    uint32_t             proof_ref_id;
    uint32_t             refine_cnt;
    uint32_t             refine_gas_limit;
    uint32_t             cert_len;
    uint32_t             gas_before;
    uint32_t             gas_after;
    uint32_t             probation_ticks;
    uint32_t             inflight_frames;
    uint32_t             tick_lo;
    uint16_t             refine_prog_flags;
    uint8_t              taint;
    uint8_t              enable_flow_bypass;
} oe_gdg_emerge_req_t;

typedef struct {
    uint64_t child_cap_id;
    uint32_t child_uid;
    uint32_t dropped_frames;
    uint32_t probation_ticks;
    uint8_t  veil_mode;
    uint8_t  flow_bypass;
    uint8_t  reserved[2];
} oe_gdg_emerge_out_t;
_Static_assert(sizeof(oe_gdg_emerge_out_t) == 24u, "oe_gdg_emerge_out_t == 24B");

/* ── Exported C17 API (src/synth/gdg.c) ───────────────────────────────────── */

/* Lifecycle & Two-Stroke SynthesisOracle Seam (/synth/oracle) */
int32_t oe_gdg_init(oe_gdg_ctx_t *gdg, const uint8_t init_root[32],
                    uint64_t init_epoch);
int32_t oe_gdg_bind_oracle(oe_gdg_ctx_t *gdg, const oe_oracle_vtable_t *vt);
int32_t oe_gdg_oracle_decide(oe_gdg_ctx_t *gdg, const oe_ctx_digest_t *digest,
                             uint8_t kind, const char *options_tlv,
                             uint32_t opt_len, oe_decision_out_t *out);
int32_t oe_gdg_oracle_emit_ir(oe_gdg_ctx_t *gdg, const oe_ctx_digest_t *digest,
                              uint8_t mode, const bsw1_core_t *witness_opt,
                              uint8_t *out_bkir, uint32_t *out_len);

/* GDG-1 Bounded CEGAR Self-Repair Loop */
int32_t oe_gdg_cegar_run(oe_gdg_ctx_t *gdg, const oe_gdg_cegar_req_t *req,
                         oe_gdg_cegar_out_t *out);

/* Proof-Carrying Metamorphic Emergence, Veils & Exact Rollback */
int32_t oe_gdg_emerge_swap(oe_gdg_ctx_t *gdg, const oe_gdg_emerge_req_t *req,
                           oe_gdg_emerge_out_t *out);
int32_t oe_gdg_set_flow_bypass(oe_gdg_ctx_t *gdg, oe_bln1_log_t *log,
                               bool enable, uint8_t taint, uint32_t tick_lo);
bool    oe_gdg_egress_allowed(const oe_gdg_ctx_t *gdg, uint8_t phy_id,
                              bool is_local_verified_flow, uint8_t taint);
int32_t oe_gdg_probation_tick(oe_gdg_ctx_t *gdg, oe_bln1_log_t *log,
                              bool invariant_ok, uint32_t tick_lo,
                              oe_universe_pool_t *pool, oe_cap_table_t *caps,
                              oe_clu_fused_slot_t *fused_slots,
                              uint32_t fused_count,
                              uint8_t out_root[32], uint64_t *out_epoch,
                              uint8_t out_pcr[224]);
int32_t oe_gdg_rollback_exact(oe_gdg_ctx_t *gdg, oe_bln1_log_t *log,
                              oe_universe_pool_t *pool, oe_cap_table_t *caps,
                              oe_clu_fused_slot_t *fused_slots,
                              uint32_t fused_count,
                              bool quarantine, uint32_t tick_lo,
                              uint8_t out_root[32], uint64_t *out_epoch,
                              uint8_t out_pcr[224]);

/* Append-Only 256 B BLN1 /proof/lineage Log */
int32_t oe_bln1_log_init(oe_bln1_log_t *log);
int32_t oe_bln1_append(oe_bln1_log_t *log, uint64_t epoch,
                       uint32_t gas_before, uint32_t gas_after,
                       uint8_t provenance, uint8_t action,
                       uint16_t bsv_code, uint16_t flags, uint32_t tick_lo,
                       const uint8_t old_root[32], const uint8_t new_root[32],
                       const uint8_t cert_digest[32],
                       const uint8_t witness_digest[32],
                       oe_bln1_rec_t *out_rec);
int32_t oe_bln1_verify_rec(const oe_bln1_rec_t *rec, uint64_t expected_seq,
                           const uint8_t prev_digest_opt[32]);
int32_t oe_bln1_log_verify(const oe_bln1_log_t *log);
int32_t oe_bln1_export(const oe_bln1_log_t *log, uint8_t *out_buf,
                       uint32_t out_cap, uint32_t *out_bytes);
int32_t oe_bln1_verify_chain(const uint8_t *buf, uint32_t len,
                             uint32_t *out_count);

#endif /* BOOTSTRAP_OE_GDG_H */
