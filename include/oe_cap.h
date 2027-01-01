/*
 * bootstrap v0.1 — CapSlot64 Capability Lattice, /synth Escrow & /key Handle Core
 * Zero malloc · zero libc · zero float · zero __int128 · zero raw host pointers
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_CAP_H
#define BOOTSTRAP_OE_CAP_H

#include "oe_abi.h"

/* ── Canonical Magics, Versions & Hard Lattice Bounds ─────────────────────── */
#define OE_MAGIC_CAPT               0x31545043u   /* "CPT1" LE cap table      */
#define OE_MAGIC_KEYV               0x3156594Bu   /* "KYV1" LE key vault      */
#define OE_CAP_ABI_VER              0x0100u

#define OE_CAP_TABLE_SLOTS          64u           /* 64 x 64B = 4 KiB page    */
#define OE_CAP_SLOT_MASK            (OE_CAP_TABLE_SLOTS - 1u)
#define OE_CAP_KEY_SLOTS            16u           /* Opaque /key handle slots */
#define OE_CAP_MAX_DEPTH            16u           /* Max delegation depth     */
#define OE_CAP_MAX_SYNTH_DEPTH      3u            /* Max /synth spawn depth   */
#define OE_CAP_MAX_CAVEAT_LEN       256u
#define OE_CAP_IDX_NONE             0xFFFFu
#define OE_CAP_MAC_LEN              32u
#define OE_CAP_SCRUB_INTERVAL       128ULL        /* Half 8-bit epoch ring    */
#define OE_CAP_ESCROW_SPLIT_HALF    UINT64_MAX    /* Sentinel: 50/50 floor    */

#define OE_CAP_REMOTE_LEASE_TTL_MS  OE_REMOTE_LEASE_MS
#define OE_CAP_REMOTE_LEASE_TTL_NS  500000000ULL  /* Hard 500 ms remote TTL   */

/* ── Rights64 Lattice (Bits 0..11 & 30 Aligned With BSC1_R_* / Cap.lean) ──── */
#define OE_CAP_R_READ               (1ULL << 0)
#define OE_CAP_R_WRITE              (1ULL << 1)
#define OE_CAP_R_EXEC_CLU           (1ULL << 2)
#define OE_CAP_R_NS_WALK            (1ULL << 3)
#define OE_CAP_R_NS_STAT            (1ULL << 4)
#define OE_CAP_R_NS_MOUNT           (1ULL << 5)
#define OE_CAP_R_NET_TX             (1ULL << 6)
#define OE_CAP_R_NET_RX             (1ULL << 7)
#define OE_CAP_R_GRANT              (1ULL << 8)
#define OE_CAP_R_REVOKE             (1ULL << 9)
#define OE_CAP_R_DECLASSIFY         (1ULL << 10)
#define OE_CAP_R_UNIQUE_LEASE       (1ULL << 11)
#define OE_CAP_R_KEY_SIGN           (1ULL << 16)
#define OE_CAP_R_KEY_SEAL           (1ULL << 17)
#define OE_CAP_R_KEY_UNSEAL         (1ULL << 18)
#define OE_CAP_R_KEY_DERIVE         (1ULL << 19)
#define OE_CAP_R_CAP_ATTEN          (1ULL << 20)
#define OE_CAP_R_DELEG_REMOTE       (1ULL << 21)
#define OE_CAP_R_AUDIT_READ         (1ULL << 22)
#define OE_CAP_R_EXT_EGRESS         (1ULL << 23)
#define OE_CAP_R_SYNTH              (1ULL << 24)
#define OE_CAP_R_HOT_SWAP           (1ULL << 30)

#define OE_CAP_R_KEY_ANY \
    (OE_CAP_R_KEY_SIGN | OE_CAP_R_KEY_SEAL | \
     OE_CAP_R_KEY_UNSEAL | OE_CAP_R_KEY_DERIVE)

#define OE_CAP_R_ALL_CORE \
    (OE_CAP_R_READ | OE_CAP_R_WRITE | OE_CAP_R_EXEC_CLU | \
     OE_CAP_R_NS_WALK | OE_CAP_R_NS_STAT | OE_CAP_R_NS_MOUNT | \
     OE_CAP_R_NET_TX | OE_CAP_R_NET_RX | OE_CAP_R_GRANT | \
     OE_CAP_R_REVOKE | OE_CAP_R_DECLASSIFY | OE_CAP_R_UNIQUE_LEASE | \
     OE_CAP_R_KEY_ANY | OE_CAP_R_CAP_ATTEN | OE_CAP_R_DELEG_REMOTE | \
     OE_CAP_R_AUDIT_READ | OE_CAP_R_EXT_EGRESS | OE_CAP_R_SYNTH | \
     OE_CAP_R_HOT_SWAP)

/* ── CapSlot64 Flags (Bits 0..3 Aligned With BSC1_CAP_F_* / Cap.lean) ─────── */
#define OE_CAP_F_DELEGABLE          (1u << 0)
#define OE_CAP_F_REVOCABLE          (1u << 1)
#define OE_CAP_F_UNIQUE_LEASE       (1u << 2)
#define OE_CAP_F_REVOKED            (1u << 3)
#define OE_CAP_F_REMOTE             (1u << 4)     /* Subject to 500 ms TTL    */
#define OE_CAP_F_ACTIVE             (1u << 5)     /* Live non-revoked slot    */
#define OE_CAP_F_FORK_STRIPPED      (1u << 6)     /* Stripped on CLONE_FORK   */
#define OE_CAP_F_REPLAY_CONFINED    (1u << 7)     /* Confined in REPLAY mode  */
#define OE_CAP_F_DEFAULT_ROOT       (OE_CAP_F_DELEGABLE | OE_CAP_F_REVOCABLE)

/* Budget mode flags (oe_cap_ext_t.budget_mode) */
#define OE_CAP_BM_SPLIT_LINEAR      (1u << 0)     /* Deduct gas/net on derive */
#define OE_CAP_BM_PROOF_REQ         (1u << 1)     /* Require proof_ref_lo !=0 */
#define OE_CAP_BM_ESCROW_CHILD      (1u << 2)     /* Forked /synth escrow     */

/* Derive mode flags (oe_cap_derive_spec_t.derive_flags) */
#define OE_CAP_DERIVE_F_ESCROW_FORK (1u << 0)     /* Split escrow, depth + 1  */
#define OE_CAP_DERIVE_F_PATH_SUBSET (1u << 1)     /* Verified narrower path   */

/* Opaque /key handle kinds & states */
enum oe_key_kind {
    OE_KEY_K_SEED   = 1u,
    OE_KEY_K_SIGN   = 2u,
    OE_KEY_K_SEAL   = 3u,
    OE_KEY_K_DERIVE = 4u,
    OE_KEY_K_API    = 5u
};

enum oe_key_state {
    OE_KEY_ST_FREE    = 0u,
    OE_KEY_ST_ACTIVE  = 1u,
    OE_KEY_ST_REVOKED = 2u
};

/* Return codes (OE_CAP_E_GEN_EXHAUST matches BSV_E_GEN_EXHAUST = 0x23) */
#define OE_CAP_OK                    0
#define OE_CAP_E_ARG                (-1)
#define OE_CAP_E_MAGIC              (-2)
#define OE_CAP_E_FULL               (-3)
#define OE_CAP_E_NOT_FOUND          (-4)
#define OE_CAP_E_REVOKED            (-5)
#define OE_CAP_E_MAC                (-6)
#define OE_CAP_E_ESCALATE           (-7)
#define OE_CAP_E_SCOPE              (-8)
#define OE_CAP_E_DEPTH              (-9)
#define OE_CAP_E_CYCLE              (-10)
#define OE_CAP_E_LEASE_TTL          (-11)
#define OE_CAP_E_EXPIRED            (-12)
#define OE_CAP_E_EPOCH_STALE        (-13)
#define OE_CAP_E_EPOCH_EXHAUST      (-14)
#define OE_CAP_E_ESCROW_LOW         (-15)
#define OE_CAP_E_ESCROW_DEPTH       (-16)
#define OE_CAP_E_DENIED             (-17)
#define OE_CAP_E_NOT_REVOCABLE      (-18)
#define OE_CAP_E_NO_DELEGATE        (-19)
#define OE_CAP_E_GEN_EXHAUST        ((int32_t)BSV_E_GEN_EXHAUST)

/* ── Canonical 64B Hardware-Aligned CapSlot64 (Zero Padding, Zero Pointers) ─ */
typedef struct {
    alignas(64) uint64_t cap_id;      /* [0..7]   (seq << 6) | idx (> 0)      */
    uint64_t parent_id;               /* [8..15]  0 for root, else < cap_id   */
    uint64_t rights;                  /* [16..23] 64-bit monotonic Rights     */
    uint64_t clu_mask;                /* [24..31] 64-bit CLU/domain mask      */
    uint64_t epoch;                   /* [32..39] authoritative u64 epoch     */
    uint32_t owner_dom;               /* [40..43] owning domain ID            */
    uint32_t path_hash32;             /* [44..47] fast path filter (0 = root) */
    uint16_t gen16;                   /* [48..49] compact gen16 (< 0xFFFE)    */
    uint16_t flags;                   /* [50..51] OE_CAP_F_*                  */
    uint16_t scope_lo;                /* [52..53] scope interval lower bound  */
    uint16_t scope_hi;                /* [54..55] scope interval upper bound  */
    uint16_t ext_idx;                 /* [56..57] side-table index (0..63)    */
    uint16_t parent_idx;              /* [58..59] parent slot idx or 0xFFFF   */
    uint8_t  depth;                   /* [60]     delegation depth (0..16)    */
    uint8_t  synth_depth;             /* [61]     /synth spawn depth (0..3)   */
    uint8_t  epoch_hint8;             /* [62]     L1 hint: epoch & 0xFF       */
    uint8_t  hash_alg_id;             /* [63]     OE_HASH_BLAKE3_256 (2)      */
} oe_cap_slot64_t;
_Static_assert(sizeof(oe_cap_slot64_t) == 64u &&
               alignof(oe_cap_slot64_t) == 64u,
               "oe_cap_slot64_t == 64B");

/* ── 128B Extended Constraint & BLAKE3-256 Keyed Derivation Tag ───────────── */
typedef struct {
    uint64_t nbf_ns;                  /* [0..7]    logical not-before (ns)    */
    uint64_t exp_ns;                  /* [8..15]   logical expiry (ns; MAX=∞) */
    uint64_t lease_epoch;             /* [16..23]  monotonic lease epoch      */
    uint64_t nonce;                   /* [24..31]  per-cap derivation nonce   */
    uint64_t escrow_rem;              /* [32..39]  conserved /synth remaining */
    uint64_t escrow_spent;            /* [40..47]  conserved /synth spent     */
    uint64_t rev_epoch_min;           /* [48..55]  invalid if < tbl.rev_epoch */
    uint64_t gas_rem;                 /* [56..63]  remaining CLU/WASM fuel    */
    uint64_t net_bytes_rem;           /* [64..71]  remaining BNC byte quota   */
    oe_off_t path_off;                /* [72..75]  slab-relative path offset  */
    uint32_t path_len;                /* [76..79]  path byte len (0=wildcard) */
    oe_off_t caveat_off;              /* [80..83]  slab-relative caveat off   */
    uint16_t caveat_len;              /* [84..85]  caveat len (<= 256)        */
    uint16_t budget_mode;             /* [86..87]  OE_CAP_BM_*                */
    uint64_t proof_ref_lo;            /* [88..95]  low-64b ProofRef (0=none)  */
    uint8_t  mac[OE_CAP_MAC_LEN];     /* [96..127] BLAKE3-256 keyed MAC tag   */
} oe_cap_ext_t;
_Static_assert(sizeof(oe_cap_ext_t) == 128u, "oe_cap_ext_t == 128B");

/* ── Relocatable Capability Table (12,480 B, Zero Raw Pointers) ───────────── */
typedef struct {
    alignas(64) uint32_t magic;       /* [0..3]     OE_MAGIC_CAPT             */
    uint16_t abi_ver;                 /* [4..5]     OE_CAP_ABI_VER            */
    uint16_t active_count;            /* [6..7]     live active slots         */
    uint64_t auth_epoch;              /* [8..15]    authoritative u64 epoch   */
    uint64_t min_live_epoch;          /* [16..23]   scrubbed floor epoch      */
    uint64_t last_scrub_epoch;        /* [24..31]   last L1 scrub epoch       */
    uint64_t rev_epoch;               /* [32..39]   monotonic revocation ep   */
    uint64_t next_cap_id;             /* [40..47]   monotonic seq (>= 1)      */
    uint64_t next_nonce;              /* [48..55]   monotonic MAC nonce (>=1) */
    uint64_t next_lease_epoch;        /* [56..63]   monotonic lease ep (>= 1) */
    uint8_t  root_id[32];             /* [64..95]   RootId256 commitment      */
    uint8_t  mac_key[32];             /* [96..127]  BLAKE3 keyed MAC key      */
    uint16_t gen16_next;              /* [128..129] compact gen16 (< 0xFFFE)  */
    uint8_t  retired;                 /* [130]      1 if gen16 hit 0xFFFE     */
    uint8_t  boot_mode;               /* [131]      OE_BOOT_*                 */
    uint32_t flags;                   /* [132..135] reserved table flags      */
    uint64_t gen64_next;              /* [136..143] wrap-free wide gen64      */
    uint64_t escrow_root_total;       /* [144..151] total conserved pool      */
    uint64_t escrow_burned;           /* [152..159] unspent in revoked slots  */
    uint64_t escrow_spent_closed;     /* [160..167] spent in revoked slots    */
    uint32_t last_fault_code;         /* [168..171] 0 or BSV_E_*              */
    uint32_t rsv_pad;                 /* [172..175] MBZ                       */
    uint64_t escrow_unissued;         /* [176..183] unminted escrow pool      */
    uint64_t rsv_tail;                /* [184..191] MBZ                       */
    oe_cap_slot64_t slots[OE_CAP_TABLE_SLOTS];
    oe_cap_ext_t    ext[OE_CAP_TABLE_SLOTS];
} oe_cap_table_t;
_Static_assert(sizeof(oe_cap_table_t) == 12480u &&
               alignof(oe_cap_table_t) == 64u,
               "oe_cap_table_t == 12480B");

/* ── Attenuation Request Descriptor (96 B, Zero Padding, Zero Pointers) ───── */
typedef struct {
    uint64_t rights;                  /* Requested child rights subset        */
    uint64_t clu_mask;                /* Requested child CLU mask subset      */
    uint64_t nbf_ns;                  /* Not-before ns (0 = inherit parent)   */
    uint64_t exp_ns;                  /* Expiry ns (UINT64_MAX = inherit/∞)   */
    uint64_t escrow_req;              /* Tokens or OE_CAP_ESCROW_SPLIT_HALF   */
    uint64_t gas_req;                 /* Gas limit (0 = inherit parent)       */
    uint64_t net_bytes_req;           /* Net byte quota (0 = inherit parent)  */
    uint64_t proof_ref_lo;            /* Required ProofRef (0 = inherit)      */
    uint32_t owner_dom;               /* Child owner domain ID                */
    uint32_t path_hash32;             /* Fast path hash (0 = inherit parent)  */
    oe_off_t path_off;                /* Slab-relative path (0 = inherit)     */
    uint32_t path_len;                /* Path byte len (0 = inherit parent)   */
    oe_off_t caveat_off;              /* Slab-relative caveat (0 = inherit)   */
    uint16_t caveat_len;              /* Caveat len <= 256 (0 = inherit)      */
    uint16_t flags;                   /* Requested OE_CAP_F_*                 */
    uint16_t scope_lo;                /* Child scope start (>= parent lo)     */
    uint16_t scope_hi;                /* Child scope end (<= parent hi)       */
    uint16_t derive_flags;            /* OE_CAP_DERIVE_F_*                    */
    uint16_t rsv0;                    /* MBZ                                  */
} oe_cap_derive_spec_t;
_Static_assert(sizeof(oe_cap_derive_spec_t) == 96u,
               "oe_cap_derive_spec_t == 96B");

/* ── Opaque /key Handle Table (Zero Raw Secret Exposure) ──────────────────── */
typedef struct {
    uint64_t cap_id;                  /* Bound CapSlot64 cap_id               */
    uint32_t slot;                    /* Vault slot index (0..15)             */
    uint16_t gen16;                   /* Vault slot gen16 (< 0xFFFE)          */
    uint16_t key_kind;                /* enum oe_key_kind                     */
} oe_key_handle_t;
_Static_assert(sizeof(oe_key_handle_t) == 16u, "oe_key_handle_t == 16B");

typedef struct {
    uint8_t  pub_id[32];              /* Public commitment / RootId256        */
    uint8_t  key_fp8[8];              /* Non-invertible 8B fingerprint        */
    uint32_t slot;                    /* Vault slot index                     */
    uint16_t gen16;                   /* Vault slot gen16                     */
    uint8_t  key_kind;                /* enum oe_key_kind                     */
    uint8_t  state;                   /* enum oe_key_state                    */
} oe_key_info_t;
_Static_assert(sizeof(oe_key_info_t) == 48u, "oe_key_info_t == 48B");

typedef struct {
    uint8_t  secret[32];              /* Confined strictly inside cap.c       */
    uint8_t  pub_id[32];              /* Public commitment                    */
    uint8_t  key_fp8[8];              /* Non-invertible fingerprint           */
    uint64_t bound_cap_id;            /* Bound CapSlot64 cap_id               */
    uint64_t epoch;                   /* Epoch at import/derive               */
    uint16_t gen16;                   /* Compact gen16 (< 0xFFFE)             */
    uint16_t flags;                   /* Reserved                             */
    uint8_t  key_kind;                /* enum oe_key_kind                     */
    uint8_t  state;                   /* enum oe_key_state                    */
    uint8_t  rsv[2];                  /* MBZ                                  */
} oe_key_entry_t;
_Static_assert(sizeof(oe_key_entry_t) == 96u, "oe_key_entry_t == 96B");

typedef struct {
    alignas(64) uint32_t magic;       /* OE_MAGIC_KEYV                        */
    uint16_t active_count;            /* Live active key handles              */
    uint16_t gen16_next;              /* Retires at 0xFFFE                    */
    uint64_t gen64_next;              /* Wide generation counter              */
    uint8_t  root_id[32];             /* RootId256 commitment                 */
    uint8_t  fp_key[32];              /* Internal domain key for key_fp8      */
    uint8_t  rsv0[48];                /* Keep entries 64B-aligned, 0 padding  */
    oe_key_entry_t entries[OE_CAP_KEY_SLOTS];
} oe_key_vault_t;
_Static_assert(sizeof(oe_key_vault_t) == 1664u &&
               alignof(oe_key_vault_t) == 64u,
               "oe_key_vault_t == 1664B");

/* ── Inline Helpers: 50/50 Floor Escrow Split & Fast Path Containment ─────── */
static inline uint8_t oe_cap_epoch_hint8(uint64_t epoch) {
    return (uint8_t)(epoch & 0xFFu);
}

static inline void oe_cap_escrow_split_50_50(uint64_t total,
                                             uint64_t *out_child,
                                             uint64_t *out_parent_keep) {
    uint64_t child = total >> 1;
    *out_child = child;
    *out_parent_keep = total - child;
}

static inline bool oe_cap_scope_contained(uint16_t p_lo, uint16_t p_hi,
                                          uint16_t c_lo, uint16_t c_hi) {
    return (c_lo <= c_hi) && (p_lo <= c_lo) && (c_hi <= p_hi);
}

/* ── RootId256 & Capability Table Lifecycle ───────────────────────────────── */
void    oe_cap_derive_root_id(const uint8_t pk_ed[32],
                              const uint8_t pk_x[32],
                              const uint8_t pq_leaf[32],
                              const uint8_t genesis_tag[32],
                              uint8_t out_root_id[32]);

int32_t oe_cap_table_init(oe_cap_table_t *tbl, const uint8_t root_id[32],
                          const uint8_t seed32[32], uint64_t init_escrow,
                          uint8_t boot_mode);
void    oe_cap_table_wipe(oe_cap_table_t *tbl);

int32_t oe_cap_mint_root(oe_cap_table_t *tbl, uint64_t rights,
                         uint64_t clu_mask, uint32_t owner_dom,
                         uint16_t flags, uint64_t init_escrow,
                         uint64_t now_ns, uint64_t ttl_ns,
                         uint64_t *out_cap_id);

int32_t oe_cap_derive(oe_cap_table_t *tbl, uint64_t parent_cap_id,
                      const oe_cap_derive_spec_t *spec, uint64_t now_ns,
                      uint64_t *out_child_cap_id);

int32_t oe_cap_verify(const oe_cap_table_t *tbl, uint64_t cap_id,
                      uint64_t req_rights, uint64_t req_clu_mask,
                      uint16_t req_scope_lo, uint16_t req_scope_hi,
                      uint64_t now_ns, uint8_t hint8);

bool    oe_cap_fast_ok(const oe_cap_table_t *tbl, uint64_t cap_id,
                       uint64_t req_rights, uint64_t req_clu_mask,
                       uint64_t now_ns, uint8_t hint8);

const oe_cap_slot64_t *oe_cap_lookup(const oe_cap_table_t *tbl,
                                     uint64_t cap_id);

bool    oe_cap_path_is_subset(const char *parent_pat, uint32_t parent_len,
                              const char *child_pat, uint32_t child_len);

/* ── Revocation, Epoch / gen16 ABA Guards, Remote Renewal & CLONE_FORK ────── */
int32_t oe_cap_revoke(oe_cap_table_t *tbl, uint64_t cap_id);
int32_t oe_cap_epoch_bump(oe_cap_table_t *tbl, uint64_t delta);
int32_t oe_cap_epoch_scrub(oe_cap_table_t *tbl, uint64_t min_live_epoch);
int32_t oe_cap_gen16_next(oe_cap_table_t *tbl, uint16_t *out_gen16,
                          uint64_t *out_gen64);
int32_t oe_cap_remote_renew(oe_cap_table_t *tbl, uint64_t cap_id,
                            uint64_t now_ns, uint64_t ttl_ns);
int32_t oe_cap_clone_fork(oe_cap_table_t *dst_tbl,
                          const oe_cap_table_t *src_tbl,
                          const uint8_t child_root_id[32],
                          const uint8_t child_seed32[32]);

/* ── Conserved /synth Escrow (D_max <= 3, 50/50 Floor Split) ──────────────── */
int32_t oe_cap_escrow_fork(oe_cap_table_t *tbl, uint64_t parent_cap_id,
                           uint64_t req_amt, uint64_t now_ns,
                           uint64_t *out_child_cap_id);
int32_t oe_cap_escrow_spend(oe_cap_table_t *tbl, uint64_t cap_id,
                            uint64_t amt, uint64_t now_ns);
int32_t oe_cap_escrow_audit(const oe_cap_table_t *tbl,
                            uint64_t *out_live_rem,
                            uint64_t *out_live_spent,
                            uint64_t *out_accounted_total);

/* ── Opaque /key Handle Vault (Zero Raw Secret Exposure) ──────────────────── */
int32_t oe_key_vault_init(oe_key_vault_t *vault, const uint8_t root_id[32],
                          const uint8_t fp_seed32[32]);
int32_t oe_key_vault_import(oe_key_vault_t *vault, const oe_cap_table_t *caps,
                            uint64_t bound_cap_id, uint8_t key_kind,
                            const uint8_t secret32[32],
                            const uint8_t pub_id_opt[32], uint64_t now_ns,
                            oe_key_handle_t *out_handle);
int32_t oe_key_vault_stat(oe_key_vault_t *vault, const oe_cap_table_t *caps,
                          oe_key_handle_t handle, uint64_t now_ns,
                          oe_key_info_t *out_info);
int32_t oe_key_vault_mac(oe_key_vault_t *vault, const oe_cap_table_t *caps,
                         oe_key_handle_t handle, uint64_t req_right,
                         uint64_t now_ns, const uint8_t *msg, size_t msg_len,
                         uint8_t out_tag32[32]);
int32_t oe_key_vault_derive_child(oe_key_vault_t *vault,
                                  const oe_cap_table_t *caps,
                                  oe_key_handle_t parent_handle,
                                  uint64_t child_cap_id,
                                  const uint8_t *ctx, size_t ctx_len,
                                  uint64_t now_ns,
                                  oe_key_handle_t *out_child_handle);
int32_t oe_key_vault_revoke(oe_key_vault_t *vault, oe_key_handle_t handle);
uint32_t oe_key_vault_reap_revoked(oe_key_vault_t *vault,
                                   const oe_cap_table_t *caps);
void    oe_key_vault_wipe(oe_key_vault_t *vault);

#endif /* BOOTSTRAP_OE_CAP_H */
