/*
 * bootstrap v0.1 — Offline LocalOracle & Deterministic F1..F5 Flagship ABI
 * Canonical owner of OE_MAGIC_BLN1, OE_PROV_*, OE_DEC_*, OE_EMIT_*,
 * OE_ORACLE_CTX_*, and oe_oracle_vtable_t (32B, shared with oe_gdg.h).
 * Freestanding ISO C17 · zero malloc · zero libc · zero float · zero __int128
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_ORACLE_H
#define BOOTSTRAP_OE_ORACLE_H

#include "oe_abi.h"
#include "oe_bios.h"
#include "oe_clu.h"
#include "oe_net.h"
#include "oe_slab.h"
#include "oe_vm.h"

/* ── Canonical Magics, Provenance Tags & Limits ───────────────────────────── */
#define OE_MAGIC_BLN1                  0x314E4C42u   /* "BLN1" LE 256B lineage */
#define OE_ORACLE_BLN1_VER             1u
#define OE_ORACLE_MAX_BKIR_BYTES       1024u
#define OE_ORACLE_MAX_DELTA_BYTES      256u
#define OE_ORACLE_DEFAULT_ESCROW       4096u
#define OE_ORACLE_F1_REPAIR_TOK_CAP    60u

/* Honest provenance tags (stamped in reports & telemetry, never spoofed) */
enum oe_provenance_kind {
    OE_PROV_LOCAL_OFFLINE = 0u,
    OE_PROV_CACHE_HIT     = 1u,
    OE_PROV_LIVE_GEMINI   = 2u
};

/* Decision kinds for oracle_decide (0 output tokens) */
enum oe_oracle_decide_kind {
    OE_DEC_YES_NO = 0u,
    OE_DEC_CHOICE = 1u,
    OE_DEC_SCORE  = 2u
};

/* Emission modes for oracle_emit_ir */
enum oe_oracle_emit_mode {
    OE_EMIT_GENESIS_JM = 0u,   /* Cold genesis compact BK-IR/J+M             */
    OE_EMIT_GENESIS_S  = 1u,   /* Cold genesis line-oriented BK-IR/S         */
    OE_EMIT_PATCH_D    = 2u,   /* Micro-delta BK-IR/D repair (<= 60 tokens)  */
    OE_EMIT_FUSE_A7    = 3u    /* Fused A7 superop install delta (0xE0..0xEF)*/
};

/* Flagship scenario & adversarial fault identifiers (matches DBS1 in OeEv64) */
enum oe_flagship_id {
    OE_SCEN_F1_CEGAR    = 1u,
    OE_SCEN_F2_MESH     = 2u,
    OE_SCEN_F3_EMERGE   = 3u,
    OE_SCEN_F4_TELEPORT = 4u,
    OE_SCEN_F5_FIELDLAB = 5u
};

enum oe_flagship_fault {
    OE_FAULT_NONE         = 0u,
    OE_FAULT_BNC_OVERFLOW = 1u,
    OE_FAULT_CAP_ESCALATE = 2u,
    OE_FAULT_CLU_BOUNDS   = 3u,
    OE_FAULT_BURST_10X    = 4u,
    OE_FAULT_BAD_FUSION   = 5u,
    OE_FAULT_BIT_FLIP     = 6u,
    OE_FAULT_CFL_UNSTABLE = 7u
};

/* Return codes (0 = OK, negative = deterministic failure) */
enum oe_oracle_rc {
    OE_ORACLE_OK        =   0,
    OE_ORACLE_E_ARG     =  -1,
    OE_ORACLE_E_SMALL   =  -2,
    OE_ORACLE_E_MODE    =  -3,
    OE_ORACLE_E_KIND    =  -4,
    OE_ORACLE_E_ESCROW  =  -5,
    OE_ORACLE_E_REPLAY  =  -6,
    OE_ORACLE_E_VERIFY  =  -7,
    OE_ORACLE_E_BOOT    =  -8,
    OE_ORACLE_E_NET     =  -9,
    OE_ORACLE_E_CLU     = -10,
    OE_ORACLE_E_SLAB    = -11,
    OE_ORACLE_E_BOE1    = -12,
    OE_ORACLE_E_TAMPER  = -13,
    OE_ORACLE_E_CONSERV = -14,
    OE_ORACLE_E_CFL     = -15,
    OE_ORACLE_E_VEIL    = -16
};

/* Flagship ctx flags (matches oe_ctx_digest_t.flags) */
#define OE_ORACLE_CTX_ALLOW_PAID       (1u << 0)
#define OE_ORACLE_CTX_REPLAY_OFF       (1u << 1)
#define OE_ORACLE_CTX_BYOK             (1u << 2)

/* BLN1 lineage entry flags */
#define OE_BLN1_F_FUSED                (1u << 0)
#define OE_BLN1_F_ROLLBACK_OK          (1u << 1)

/* DBS1 telemetry flags */
#define OE_DBS1_F_ALL_PASS             (1u << 0)
#define OE_DBS1_F_AIRGAP_CSP           (1u << 1)
#define OE_DBS1_F_NAT_PARITY           (1u << 2)
#define OE_DBS1_F_BOOT_ON_FAIL         (1u << 3)

/* ── FieldLab 32x32 Q32.32 Shallow-Water Parameters ───────────────────────── */
#define OE_FLAB_DIM                    32u
#define OE_FLAB_CELLS                  1024u         /* 32 * 32              */
#define OE_FLAB_G_MM_S2                9810ULL       /* Earth gravity mm/s^2 */
#define OE_FLAB_DX_MM                  10000ULL      /* 10.0 m cell width    */
#define OE_FLAB_H_BASE_MM              1000ULL       /* 1.0 m ambient depth  */
#define OE_FLAB_H_MAX_MM               2000ULL       /* 2.0 m crest bound    */
#define OE_FLAB_DT_SAFE_MS             1000ULL       /* Repaired stable dt   */
#define OE_FLAB_DT_UNSAFE_MS           2500ULL       /* Faulty unstable dt   */
#define OE_FLAB_DEFAULT_STEPS          64u
#define OE_FLAB_CULVERT_NARROW         1u
#define OE_FLAB_CULVERT_WIDE           2u
#define OE_FLAB_ONE_Q32                (1LL << 32)

/* ── Runtime Oracle Vtable (Control Plane Only — Never Inside Slab) ───────── */
typedef int32_t (*oe_oracle_decide_fn)(void *user,
                                       const oe_ctx_digest_t *ctx,
                                       uint8_t kind,
                                       const char *options_tlv,
                                       uint32_t opt_len,
                                       oe_decision_out_t *out);

typedef int32_t (*oe_oracle_emit_ir_fn)(void *user,
                                        const oe_ctx_digest_t *ctx,
                                        uint8_t mode,
                                        const bsw1_core_t *witness_opt,
                                        uint8_t *out_bkir,
                                        uint32_t *out_len);

typedef struct {
    oe_oracle_decide_fn  decide;
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t             pad_p0;
#endif
    oe_oracle_emit_ir_fn emit_ir;
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t             pad_p1;
#endif
    void                *user;
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t             pad_p2;
#endif
    uint32_t             provenance;   /* enum oe_provenance_kind            */
    uint32_t             flags;        /* reserved MBZ                       */
} oe_oracle_vtable_t;
_Static_assert(sizeof(oe_oracle_vtable_t) == 32u, "oe_oracle_vtable_t == 32B");

/* ── 256B BLN1 Lineage Entry (/proof/lineage, Zero Padding, Zero Pointers) ── */
typedef struct {
    alignas(64) uint32_t magic;        /* [0..3]     OE_MAGIC_BLN1           */
    uint16_t version;                  /* [4..5]     OE_ORACLE_BLN1_VER (1)  */
    uint16_t flags;                    /* [6..7]     OE_BLN1_F_*             */
    uint64_t epoch_prev;               /* [8..15]    parent u64 epoch        */
    uint64_t epoch_next;               /* [16..23]   new u64 epoch           */
    uint32_t gas_before;               /* [24..27]   unfused baseline gas    */
    uint32_t gas_after;                /* [28..31]   fused superop gas       */
    uint32_t dropped_frames;           /* [32..35]   MUST be 0 for F3        */
    uint32_t frames_checked;           /* [36..39]   verified frame count    */
    uint32_t slot_opcode;              /* [40..43]   0xE0..0xEF fused slot   */
    uint32_t proof_ref_id;             /* [44..47]   BSC1 proof reference    */
    uint64_t rights_before;            /* [48..55]   pre-swap Rights64       */
    uint64_t rights_after;             /* [56..63]   post-swap Rights64      */
    uint8_t  parent_root[32];          /* [64..95]   parent BLAKE3-256 root  */
    uint8_t  child_root[32];           /* [96..127]  child BLAKE3-256 root   */
    uint8_t  output_digest_before[32]; /* [128..159] unfused output digest   */
    uint8_t  output_digest_after[32];  /* [160..191] fused output digest     */
    uint8_t  unit_digest[32];          /* [192..223] installed CLU1 digest   */
    uint8_t  entry_digest[32];         /* [224..255] BLAKE3-256 of [0..223]  */
} oe_bln1_entry_t;
_Static_assert(sizeof(oe_bln1_entry_t) == 256u &&
               alignof(oe_bln1_entry_t) == 64u,
               "oe_bln1_entry_t == 256B");

/* ── 48B DBS1 Acceptance Payload (Zero-Copy in OeEv64.payload[48]) ────────── */
typedef struct {
    uint32_t ac_pass_mask;             /* [0..3]   bit k = predicate k pass  */
    uint32_t ac_req_mask;              /* [4..7]   required predicate mask   */
    uint8_t  scenario_id;              /* [8]      enum oe_flagship_id       */
    uint8_t  fault_kind;               /* [9]      enum oe_flagship_fault    */
    uint8_t  provenance;               /* [10]     enum oe_provenance_kind   */
    uint8_t  flags;                    /* [11]     OE_DBS1_F_*               */
    uint32_t verify_us;                /* [12..15] measured check latency us */
    uint32_t fork_us;                  /* [16..19] measured fork latency us  */
    uint16_t repair_out_tok;           /* [20..21] est/measured repair toks  */
    uint16_t repair_in_tok;            /* [22..23] est/measured input toks   */
    uint16_t dropped_frames;           /* [24..25] MUST be 0 for F3          */
    uint16_t env_violations;           /* [26..27] MUST be 0 for F2/F5       */
    uint32_t gas_v0_per_frame;         /* [28..31] baseline CLU gas / frame  */
    uint32_t gas_v1_per_frame;         /* [32..35] fused CLU gas / frame     */
    uint32_t url_len_bytes;            /* [36..39] F4 BOE1 snapshot bytes    */
    uint8_t  state_root_pfx[8];        /* [40..47] BLAKE3-256 digest prefix  */
} oe_dbs1_payload_t;
_Static_assert(sizeof(oe_dbs1_payload_t) == 48u, "oe_dbs1_payload_t == 48B");

/* ── FieldLab 32x32 Q32.32 State (Caller-Allocated, Zero Static BSS) ────────── */
typedef struct {
    alignas(64) int64_t h[OE_FLAB_CELLS];   /* Water depth (Q32.32 mm)       */
    int64_t  qx[OE_FLAB_CELLS];             /* East-face flux (Q32.32 mm)    */
    int64_t  qy[OE_FLAB_CELLS];             /* South-face flux (Q32.32 mm)   */
    int64_t  bed[OE_FLAB_CELLS];            /* Bed elevation (Q32.32 mm)     */
    int64_t  mass_initial;                  /* Initial sum(h) (Q32.32 mm)    */
    int64_t  mass_current;                  /* Current sum(h) (Q32.32 mm)    */
    int64_t  mass_drift;                    /* current - initial (0 exact!)  */
    int64_t  max_depth_q32;                 /* Peak cell depth (Q32.32 mm)   */
    uint64_t g_mm_s2;                       /* Gravity mm/s^2                */
    uint64_t h_max_mm;                      /* Max bound for CFL proof       */
    uint64_t dx_mm;                         /* Cell spacing mm               */
    uint64_t dt_ms;                         /* Active timestep ms            */
    uint64_t coeff_g_q32;                   /* g*h_max*dt^2/dx^2 in Q32.32   */
    uint32_t step_count;                    /* Completed simulation steps    */
    uint32_t culvert_w;                     /* Levee opening half-width      */
    uint32_t cfl_ok;                        /* 1 iff exact CFL check passes  */
    uint32_t bypass_alerts_sent;            /* Slice-0 FLOW_BYPASS_VEIL cnt  */
    uint8_t  digest[32];                    /* BLAKE3-256 of h[0..1023]      */
    uint8_t  fb[OE_FLAB_CELLS];             /* 8-bit raster for /mem/fb      */
    uint8_t  rsv_tail[8];                   /* Exact 64B tail alignment      */
} oe_fieldlab_state_t;

/* ── Deterministic Flagship Fixture Report Structs (Zero Padding) ─────────── */
typedef struct {
    oe_dbs1_payload_t dbs1;
    bsw1_core_t       witness;
    uint32_t          boot_count_on_fail;
    uint32_t          reject_rc;
    uint32_t          repair_rc;
    uint32_t          repaired_check_rc;
    uint32_t          boot_status;
    uint32_t          patch_bytes;
    uint32_t          patch_est_tokens;
    uint32_t          provenance;
    oe_decision_out_t decision;
    uint8_t           patch_bkir[OE_ORACLE_MAX_DELTA_BYTES];
    uint8_t           post_root[32];
} oe_f1_report_t;

typedef struct {
    oe_dbs1_payload_t dbs1;
    oe_bnc_metrics_t  metrics;
    uint64_t          admitted_frames;
    uint64_t          ctrl_frames_delivered;
    uint64_t          ctrl_frames_dropped;
    uint64_t          excess_policed;
    uint32_t          node_count;
    uint32_t          distinct_keys_ok;
    uint32_t          burst_factor;
    uint32_t          admit_rc;
    uint8_t           cga_ip6[3][16];
    uint8_t           transcript_digest[32];
} oe_f2_report_t;

typedef struct {
    oe_bln1_entry_t   lineage;
    oe_dbs1_payload_t dbs1;
    uint32_t          gas_before;
    uint32_t          gas_after;
    uint32_t          speedup_x100;           /* e.g. 533 == 5.33x             */
    uint32_t          dropped_frames;
    uint32_t          frames_executed;
    uint32_t          bad_fusion_rejected;
    uint32_t          rollback_ok;
    uint32_t          rsv0;
    uint8_t           digest_before[32];
    uint8_t           digest_after[32];
    uint8_t           rsv_tail[48];           /* Exact 64B tail alignment      */
} oe_f3_report_t;

typedef struct {
    oe_dbs1_payload_t dbs1;
    uint64_t          parent_epoch;
    uint64_t          child_epoch;
    uint32_t          parent_uid;
    uint32_t          child_uid;
    uint32_t          boe_bytes;
    uint32_t          tamper_rejected;
    uint32_t          child_isolated;
    uint32_t          unique_lease_stripped;
    uint32_t          import_match;
    uint32_t          rsv0;
    uint8_t           parent_root_before[32];
    uint8_t           parent_root_after[32];
    uint8_t           child_root[32];
    uint8_t           imported_root[32];
} oe_f4_report_t;

typedef struct {
    oe_dbs1_payload_t dbs1;
    bsw1_core_t       cfl_witness;
    int64_t           mass_initial;
    int64_t           mass_final;
    int64_t           mass_drift;
    int64_t           peak_depth_main;
    int64_t           peak_depth_fork;
    uint64_t          repaired_dt_ms;
    uint32_t          steps_run;
    uint32_t          unstable_rejected;
    uint32_t          repair_est_tokens;
    uint32_t          cfl_repaired_ok;
    uint32_t          bypass_alerts_delivered;
    uint32_t          bypass_alerts_dropped;
    uint32_t          fork_main_unchanged;
    uint32_t          rsv0;
    uint8_t           state_digest[32];
    uint8_t           fork_digest[32];
    uint8_t           fb[OE_FLAB_CELLS];      /* Exportable 8-bit 32x32 frame  */
} oe_f5_report_t;

/* ── Caller-Supplied Scratch Workspace (Zero Static BSS, Zero Malloc) ─────── */
/* Allocate static or heap in caller (e.g. test/CLI), never on small stacks.  */
typedef struct {
    oe_slab_t           slab_a;               /* 256 KiB primary OE slab       */
    oe_slab_t           slab_b;               /* 256 KiB teleport target slab  */
    oe_fieldlab_state_t flab_main;            /* F5 primary 32x32 Q32.32 grid  */
    oe_fieldlab_state_t flab_fork;            /* F5 counterfactual culvert     */
    uint8_t             pool_buf[OE_PRADIX_POOL_MIN_BYTES(64u)];
    uint8_t             net_arena[32768u];    /* F2 3-OE PHY_COOP_RING arena   */
    uint8_t             boe_buf[16384u];      /* F1/F4 BOE1 snapshot buffer    */
    uint8_t             page_buf[OE_SLAB_PAGE_BYTES];
    uint8_t             cert_buf[2048u];      /* F1/F5 BSC1 cert builder buf   */
    uint8_t             img_buf[1024u];       /* F1/F5 synthetic image bytes   */
} oe_flagship_ws_t;

/* ── LocalOracle Public API (oracle_decide/oracle_emit_ir live in oe_abi.h) ─ */
void    oe_local_oracle_vtable(oe_oracle_vtable_t *out_vt);
const oe_oracle_vtable_t *oe_local_oracle_get(void);

/* Capacity-checked BK-IR emitter (safe alternative when caller tracks cap).
 * For oe_abi.h oracle_emit_ir(), caller initializes *out_len to buffer cap. */
int32_t oe_local_oracle_emit_ex(const oe_ctx_digest_t *ctx,
                                uint8_t mode,
                                const bsw1_core_t *witness_opt,
                                uint8_t *out_bkir,
                                uint32_t out_cap,
                                uint32_t *out_len);

/* Lightweight deterministic token estimator for ASCII BK-IR micro-deltas */
uint32_t oe_oracle_estimate_tokens(const uint8_t *buf, uint32_t len);

/* Build OeEv64 telemetry slot hosting 48B DBS1 zero-copy (dom = OE_DOM_DEMO) */
void    oe_flagship_emit_ev64(const oe_dbs1_payload_t *d,
                              uint32_t seq, uint32_t tick_lo,
                              oe_ev64_t *out_ev);

/* ── FieldLab 32x32 Q32.32 Shallow-Water API (Zero Float, Zero __int128) ──── */
bool    oe_fieldlab_cfl_ok(uint64_t dt_ms, uint64_t g_mm_s2,
                           uint64_t h_max_mm, uint64_t dx_mm);

int32_t oe_fieldlab_init(oe_fieldlab_state_t *st, uint64_t dt_ms,
                         uint32_t culvert_w);

int32_t oe_fieldlab_step(oe_fieldlab_state_t *st);

int32_t oe_fieldlab_run(oe_fieldlab_state_t *st, uint32_t steps);

void    oe_fieldlab_export_fb(oe_fieldlab_state_t *st,
                              uint8_t out_fb[OE_FLAB_CELLS]);

/* ── Deterministic Offline Flagship Fixtures F1..F5 ───────────────────────── */
int32_t oe_flagship_run_f1(oe_flagship_ws_t *ws, uint8_t fault_kind,
                           oe_f1_report_t *out);

int32_t oe_flagship_run_f2(oe_flagship_ws_t *ws, uint32_t burst_factor,
                           oe_f2_report_t *out);

int32_t oe_flagship_run_f3(oe_flagship_ws_t *ws, uint32_t frames,
                           bool inject_bad_fusion, oe_f3_report_t *out);

int32_t oe_flagship_run_f4(oe_flagship_ws_t *ws, bool inject_tamper,
                           oe_f4_report_t *out);

int32_t oe_flagship_run_f5(oe_flagship_ws_t *ws, uint32_t steps,
                           oe_f5_report_t *out);

int32_t oe_flagship_run_all(oe_flagship_ws_t *ws,
                            oe_f1_report_t *f1,
                            oe_f2_report_t *f2,
                            oe_f3_report_t *f3,
                            oe_f4_report_t *f4,
                            oe_f5_report_t *f5);

#endif /* BOOTSTRAP_OE_ORACLE_H */
