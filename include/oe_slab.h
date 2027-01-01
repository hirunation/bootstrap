/*
 * bootstrap v0.1 — Relocatable OES1 Slab, Lock-Free Rings & P-Radix CoW Engine
 * Zero malloc · zero libc · zero float · zero __int128 · zero raw host pointers
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_SLAB_H
#define BOOTSTRAP_OE_SLAB_H

#include "oe_abi.h"

/* ── Slab & Ring Constants ────────────────────────────────────────────────── */
#define OE_SLAB_ABI_VER           0x0100u
#define OE_SLAB_PAGE_BYTES        4096u
#define OE_SLAB_COLD_PAGES        64u
#define OE_SLAB_COLD_BYTES        (OE_SLAB_COLD_PAGES * OE_SLAB_PAGE_BYTES)
#define OE_SLAB_ALIGN_BYTES       64u
#define OE_SLAB_RING_SLOTS        64u
#define OE_SLAB_RING_MASK         (OE_SLAB_RING_SLOTS - 1u)

#define OE_MAGIC_ARN1             0x314E5241u  /* "ARN1" LE arena tag          */
#define OE_MAGIC_RNG1             0x31474E52u  /* "RNG1" LE SPSC ring header   */
#define OE_MAGIC_PRDX             0x58445250u  /* "PRDX" LE P-Radix pool tag   */

/* Cold 256 KiB subpage map (zero raw pointers inside slab state) */
#define OE_SLAB_OFF_MACHINE       0x0000u      /* 512 B oe_machine_t           */
#define OE_SLAB_OFF_EV_RING_HDR   0x0200u      /*  64 B oe_ring_hdr_t (OeEv64) */
#define OE_SLAB_OFF_PX_RING_HDR   0x0240u      /*  64 B oe_ring_hdr_t (9PX)    */
#define OE_SLAB_OFF_TX_HDR        0x0280u      /* 128 B oe_tx_hdr_t            */
#define OE_SLAB_OFF_RESV_PAGE0    0x0300u      /* 3328 B reserved on Page 0    */
#define OE_SLAB_PG_EV_RING        1u           /* 0x1000: 64 x 64 B OeEv64     */
#define OE_SLAB_PG_PX_RING        2u           /* 0x2000: 64 x 64 B NinePx64   */
#define OE_SLAB_PG_MERKLE         3u           /* 0x3000: 127 x 32 B tree      */
#define OE_SLAB_PG_DATA_START     4u           /* 0x4000..0x3FFFF bump arena   */
#define OE_SLAB_OFF_EV_SLOTS      (OE_SLAB_PG_EV_RING * OE_SLAB_PAGE_BYTES)
#define OE_SLAB_OFF_PX_SLOTS      (OE_SLAB_PG_PX_RING * OE_SLAB_PAGE_BYTES)
#define OE_SLAB_OFF_MERKLE        (OE_SLAB_PG_MERKLE  * OE_SLAB_PAGE_BYTES)
#define OE_SLAB_OFF_DATA_START    (OE_SLAB_PG_DATA_START * OE_SLAB_PAGE_BYTES)

/* Ring kinds & OeEv64 flags (matches oe_abi.h: b0=ERR b1=DET b2=BSW1_ZC b7=CRIT) */
#define OE_RING_KIND_NINEPX64     0u
#define OE_RING_KIND_OEEV64       2u
#define OE_RING_F_SPSC            (1u << 0)

#define OE_EV_F_ERR               (1u << 0)
#define OE_EV_F_DET               (1u << 1)
#define OE_EV_F_BSW1_ZC           (1u << 2)
#define OE_EV_F_CRIT              (1u << 7)

/* Boot modes & slab state flags */
#define OE_BOOT_COLD              0u
#define OE_BOOT_WARM_RESUME       1u
#define OE_BOOT_CLONE_FORK        2u
#define OE_BOOT_REPLAY            3u

#define OE_SLAB_F_SEALED          (1u << 0)
#define OE_SLAB_F_REPLAY_TAINT    (1u << 1)
#define OE_SLAB_F_NO_EGRESS       (1u << 2)
#define OE_SLAB_F_TX_ACTIVE       (1u << 3)
#define OE_SLAB_F_MERKLE_DIRTY    (1u << 4)

/* Universe flags for P-Radix CoW branches */
#define OE_UNI_F_PROBATION_VEIL   (1u << 0)
#define OE_UNI_F_FLOW_BYPASS      (1u << 1)
#define OE_UNI_F_QUARANTINED      (1u << 2)
#define OE_UNI_F_REPLAY           (1u << 3)
#define OE_UNI_F_MASK             0x0Fu

/* P-Radix 2-level CoW pool bounds (16 x 64 = 1024 vpages = 4 MiB / universe) */
#define OE_PRADIX_NONE            0xFFFFFFFFu
#define OE_PRADIX_L1_ENTRIES      16u
#define OE_PRADIX_L2_ENTRIES      64u
#define OE_PRADIX_MAX_VPAGES      (OE_PRADIX_L1_ENTRIES * OE_PRADIX_L2_ENTRIES)
#define OE_PRADIX_MAX_L2          64u
#define OE_PRADIX_MAX_PFNS        1024u
#define OE_PRADIX_MAX_UNIVERSES   16u
#define OE_PRADIX_TLB_ENTRIES     64u
#define OE_PRADIX_TLB_MASK        (OE_PRADIX_TLB_ENTRIES - 1u)
#define OE_PRADIX_TREE_LEVELS     11u          /* levels 0..10 (1024 leaves)   */

#define OE_TLB_F_VALID            (1u << 0)
#define OE_TLB_F_READ             (1u << 1)
#define OE_TLB_F_WRITE            (1u << 2)

/* Status & fault codes (BSV_E_GEN_EXHAUST = 0x23u lives in oe_abi.h) */
#define OE_SLAB_OK                0
#define OE_SLAB_E_ARG             (-1)
#define OE_SLAB_E_ALIGN           (-2)
#define OE_SLAB_E_NOMEM           (-3)
#define OE_SLAB_E_OOB             (-4)
#define OE_SLAB_E_MAGIC           (-5)
#define OE_SLAB_E_RING_FULL       (-6)
#define OE_SLAB_E_RING_EMPTY      (-7)
#define OE_SLAB_E_TX_ACTIVE       (-8)
#define OE_SLAB_E_TX_NONE         (-9)
#define OE_SLAB_E_TX_FULL         (-10)
#define OE_SLAB_E_EPOCH_EXHAUST   (-11)
#define OE_SLAB_E_BAD_PAGE        (-12)
#define OE_SLAB_E_BAD_UNIVERSE    (-13)
#define OE_SLAB_E_MAX_UNIVERSE    (-14)
#define OE_SLAB_E_ESCROW          (-15)

/* ── Freestanding Memory & Little-Endian Primitives ───────────────────────── */
void *oe_memcpy(void *dst, const void *src, size_t n);
void *oe_memmove(void *dst, const void *src, size_t n);
void *oe_memset(void *dst, int c, size_t n);
int   oe_memcmp(const void *a, const void *b, size_t n);

static inline uint16_t oe_load_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t oe_load_le32(const uint8_t *p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t oe_load_le64(const uint8_t *p) {
    return (uint64_t)oe_load_le32(p)
         | ((uint64_t)oe_load_le32(p + 4) << 32);
}

static inline void oe_store_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void oe_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void oe_store_le64(uint8_t *p, uint64_t v) {
    oe_store_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    oe_store_le32(p + 4, (uint32_t)(v >> 32));
}

/* ── Portable Branch-Free oe_u128_t & oe_u256_t (Zero __int128 / libcalls) ── */
typedef struct { uint64_t w[4]; } oe_u256_t;   /* LE limbs: w[0]=low .. w[3]=hi */
_Static_assert(sizeof(oe_u256_t) == 32u, "oe_u256_t == 32B");

static inline oe_u128_t oe_u128_from_u64(uint64_t v) {
    oe_u128_t r = { v, 0u };
    return r;
}

static inline oe_u128_t oe_u128_add(oe_u128_t a, oe_u128_t b) {
    uint64_t lo = a.lo + b.lo;
    uint64_t carry = (uint64_t)(lo < a.lo);
    oe_u128_t r = { lo, a.hi + b.hi + carry };
    return r;
}

static inline oe_u128_t oe_u128_sub(oe_u128_t a, oe_u128_t b) {
    uint64_t lo = a.lo - b.lo;
    uint64_t borrow = (uint64_t)(a.lo < b.lo);
    oe_u128_t r = { lo, a.hi - b.hi - borrow };
    return r;
}

static inline int oe_u128_cmp(oe_u128_t a, oe_u128_t b) {
    int hi_gt = (int)(a.hi > b.hi);
    int hi_lt = (int)(a.hi < b.hi);
    int lo_gt = (int)(a.lo > b.lo);
    int lo_lt = (int)(a.lo < b.lo);
    int hi_eq = (int)(a.hi == b.hi);
    return (hi_gt - hi_lt) + hi_eq * (lo_gt - lo_lt);
}

static inline oe_u128_t oe_u128_mul64(uint64_t a, uint64_t b) {
    return oe_mul64(a, b);
}

static inline bool oe_u128_add_checked(oe_u128_t a, oe_u128_t b, oe_u128_t *out) {
    uint64_t lo = a.lo + b.lo;
    uint64_t c0 = (uint64_t)(lo < a.lo);
    uint64_t hi0 = a.hi + b.hi;
    uint64_t c1 = (uint64_t)(hi0 < a.hi);
    uint64_t hi = hi0 + c0;
    uint64_t c2 = (uint64_t)(hi < hi0);
    if ((c1 | c2) != 0u) {
        return false;
    }
    out->lo = lo;
    out->hi = hi;
    return true;
}

static inline bool oe_u128_sub_checked(oe_u128_t a, oe_u128_t b, oe_u128_t *out) {
    uint64_t lo = a.lo - b.lo;
    uint64_t br0 = (uint64_t)(a.lo < b.lo);
    uint64_t hi0 = a.hi - b.hi;
    uint64_t br1 = (uint64_t)(a.hi < b.hi);
    uint64_t hi = hi0 - br0;
    uint64_t br2 = (uint64_t)(hi0 < br0);
    if ((br1 | br2) != 0u) {
        return false;
    }
    out->lo = lo;
    out->hi = hi;
    return true;
}

static inline oe_u256_t oe_u256_from_u64(uint64_t v) {
    oe_u256_t r = { { v, 0u, 0u, 0u } };
    return r;
}

static inline oe_u256_t oe_u256_from_u128(oe_u128_t v) {
    oe_u256_t r = { { v.lo, v.hi, 0u, 0u } };
    return r;
}

static inline oe_u256_t oe_u256_add(oe_u256_t a, oe_u256_t b) {
    oe_u256_t r;
    uint64_t c = 0u;
    for (uint32_t i = 0u; i < 4u; i++) {
        uint64_t s0 = a.w[i] + b.w[i];
        uint64_t c0 = (uint64_t)(s0 < a.w[i]);
        uint64_t s1 = s0 + c;
        uint64_t c1 = (uint64_t)(s1 < s0);
        r.w[i] = s1;
        c = c0 | c1;
    }
    return r;
}

static inline int oe_u256_cmp(oe_u256_t a, oe_u256_t b) {
    int res = 0;
    for (uint32_t i = 0u; i < 4u; i++) {
        int gt = (int)(a.w[i] > b.w[i]);
        int lt = (int)(a.w[i] < b.w[i]);
        int eq = (int)(a.w[i] == b.w[i]);
        res = (gt - lt) + eq * res;
    }
    return res;
}

bool      oe_u128_mul_checked(oe_u128_t a, oe_u128_t b, oe_u128_t *out);
bool      oe_u128_div_u64_floor(oe_u128_t num, uint64_t den,
                                oe_u128_t *out_q, uint64_t *out_r);
bool      oe_u128_div_u64_ceil(oe_u128_t num, uint64_t den, oe_u128_t *out_q);
oe_u256_t oe_u256_mul128(oe_u128_t a, oe_u128_t b);

/* ── Wrap-Free Wide Reference (Fallback When Compact gen16 Retires) ───────── */
typedef struct {
    alignas(32) uint64_t epoch;
    uint64_t gen64;
    uint32_t arena_id;
    uint32_t q8;
    uint32_t len;
    uint32_t kind_flags;
} oe_wide_ref_t;
_Static_assert(sizeof(oe_wide_ref_t) == 32u && alignof(oe_wide_ref_t) == 32u,
               "oe_wide_ref_t == 32B");

/* ── Page-0 Machine Superblock (512 B, Zero Padding, Zero Raw Pointers) ───── */
typedef struct {
    alignas(64) uint32_t magic;            /* [0..3]     OE_MAGIC_OES1         */
    uint16_t abi_ver;                      /* [4..5]     OE_SLAB_ABI_VER       */
    uint8_t  hash_alg_id;                  /* [6]        OE_HASH_BLAKE3_256(2) */
    uint8_t  boot_mode;                    /* [7]        OE_BOOT_*             */
    uint32_t latch_bits;                   /* [8..11]    boot stage latches    */
    uint32_t header_crc32c;                /* [12..15]   CRC32C w/[12..15]=0   */
    uint64_t epoch;                        /* [16..23]   causal epoch          */
    uint64_t fork_epoch;                   /* [24..31]   P-Radix fork epoch    */
    uint64_t lease_epoch;                  /* [32..39]   roaming lease epoch   */
    uint64_t dirty_bitmap;                 /* [40..47]   64 cold subpages      */
    uint64_t t_clk_ns;                     /* [48..55]   clock floor (ns)      */
    uint64_t clu_wcet_ns;                  /* [56..63]   CLU WCET bound (ns)   */
    uint8_t  state_root[32];               /* [64..95]   masked 0 on hash      */
    uint8_t  lineage_parent_root[32];      /* [96..127]  lineage DAG parent    */
    uint8_t  pk[32];                       /* [128..159] RootId256 Ed25519 pk  */
    uint8_t  cga_ip6[16];                  /* [160..175] fd00:b007:0000:e:iid  */
    uint32_t arena_pages;                  /* [176..179] committed 4 KiB pages */
    uint32_t arena_cap_pages;              /* [180..183] backing cap in pages  */
    oe_off_t ev_ring_off;                  /* [184..187] OeEv64 ring hdr off   */
    oe_off_t px_ring_off;                  /* [188..191] NinePx ring hdr off   */
    oe_off_t tx_log_off;                   /* [192..195] oe_tx_hdr_t offset    */
    oe_off_t pradix_off;                   /* [196..199] P-Radix pool offset   */
    oe_off_t bump_off;                     /* [200..203] arena bump cursor     */
    oe_off_t bump_limit_off;               /* [204..207] arena bump limit      */
    uint16_t gen16_next;                   /* [208..209] retires at 0xFFFE     */
    uint16_t flags;                        /* [210..211] OE_SLAB_F_*           */
    uint32_t last_fault_code;              /* [212..215] 0=OK or BSV_E_*       */
    uint64_t gen64_next;                   /* [216..223] wrap-free gen64       */
    uint64_t tick;                         /* [224..231] virtual super-tick    */
    uint64_t synth_escrow_rem;             /* [232..239] conserved escrow      */
    uint64_t mem_epoch;                    /* [240..247] bumped on grow/move   */
    uint64_t reserved0;                    /* [248..255] MBZ                   */
    uint8_t  pcr[8][32];                   /* [256..511] dual PCR bank [0..7]  */
} oe_machine_t;
_Static_assert(sizeof(oe_machine_t) == 512u && alignof(oe_machine_t) == 64u,
               "oe_machine_t == 512B");
_Static_assert(offsetof(oe_machine_t, state_root) == 64u, "state_root == 64");
_Static_assert(offsetof(oe_machine_t, pk) == 128u, "pk == 128");
_Static_assert(offsetof(oe_machine_t, cga_ip6) == 160u, "cga_ip6 == 160");
_Static_assert(offsetof(oe_machine_t, pcr) == 256u, "pcr == 256");

/* ── Lock-Free 64 B SPSC Ring Container Header ────────────────────────────── */
typedef struct {
    alignas(64) uint32_t magic;            /* [0..3]     OE_MAGIC_RNG1         */
    uint16_t ring_kind;                    /* [4..5]     OE_RING_KIND_*        */
    uint16_t flags;                        /* [6..7]     OE_RING_F_*           */
    uint32_t mask;                         /* [8..11]    slot_count - 1        */
    uint32_t slot_bytes;                   /* [12..15]   always 64u            */
    uint32_t head;                         /* [16..19]   producer wrapping u32 */
    uint32_t tail;                         /* [20..23]   consumer wrapping u32 */
    oe_off_t slots_off;                    /* [24..27]   slab-relative slots   */
    uint32_t dropped;                      /* [28..31]   dropped push count    */
    uint8_t  chain_hash[32];               /* [32..63]   optional hash chain   */
} oe_ring_hdr_t;
_Static_assert(sizeof(oe_ring_hdr_t) == 64u && alignof(oe_ring_hdr_t) == 64u,
               "oe_ring_hdr_t == 64B");
_Static_assert(offsetof(oe_ring_hdr_t, chain_hash) == 32u, "chain_hash == 32");

/* ── Transaction Metadata Header (128 B on Page 0) ────────────────────────── */
typedef struct {
    alignas(64) uint32_t magic;            /* [0..3]     OE_MAGIC_ARN1         */
    uint32_t active;                       /* [4..7]     1 if tx active        */
    uint64_t pre_epoch;                    /* [8..15]    saved epoch           */
    uint64_t pre_fork_epoch;               /* [16..23]   saved fork_epoch      */
    uint64_t pre_dirty_bitmap;             /* [24..31]   saved dirty bitmap    */
    oe_off_t pre_bump_off;                 /* [32..35]   saved bump cursor     */
    uint32_t undo_count;                   /* [36..39]   active undo entries   */
    uint32_t undo_cap;                     /* [40..43]   max undo entries      */
    oe_off_t undo_meta_off;                /* [44..47]   undo index offset     */
    oe_off_t undo_data_off;                /* [48..51]   undo page data offset */
    uint32_t reserved0[11];                /* [52..95]   MBZ                   */
    uint8_t  pre_root[32];                 /* [96..127]  saved state_root      */
} oe_tx_hdr_t;
_Static_assert(sizeof(oe_tx_hdr_t) == 128u && alignof(oe_tx_hdr_t) == 64u,
               "oe_tx_hdr_t == 128B");

/* ── Relocatable 256 KiB Cold Slab Container (Never Allocate on Stack!) ───── */
typedef struct {
    alignas(64) uint8_t bytes[OE_SLAB_COLD_BYTES];
} oe_slab_t;
_Static_assert(sizeof(oe_slab_t) == OE_SLAB_COLD_BYTES && alignof(oe_slab_t) == 64u,
               "oe_slab_t == 256 KiB");

/* ── Slab Lifecycle, Bounds-Checked Allocation & Merkle API ───────────────── */
static inline oe_machine_t *oe_slab_machine(uint8_t *slab) {
    return (oe_machine_t *)(void *)slab;
}

static inline const oe_machine_t *oe_slab_cmachine(const uint8_t *slab) {
    return (const oe_machine_t *)(const void *)slab;
}

int32_t     oe_slab_init(uint8_t *backing, uint32_t cap_bytes);
int32_t     oe_slab_verify(const uint8_t *slab, uint32_t cap_bytes);
int32_t     oe_slab_alloc(uint8_t *slab, uint32_t bytes, oe_off_t *out_off);
void       *oe_slab_ptr(uint8_t *slab, oe_off_t off, uint32_t len);
const void *oe_slab_cptr(const uint8_t *slab, oe_off_t off, uint32_t len);
void        oe_slab_mark_dirty(uint8_t *slab, uint32_t pg_idx);
uint32_t    oe_slab_update_crc(uint8_t *slab);
int32_t     oe_slab_merkle_root(uint8_t *slab, uint8_t out_root[32]);

/* ── Lock-Free 64 B SPSC Rings (OeEv64 & NinePxFrame64) ───────────────────── */
int32_t  oe_ev64_ring_init(uint8_t *slab, oe_off_t hdr_off,
                           oe_off_t slots_off, uint32_t slot_count);
int32_t  oe_ev64_push(uint8_t *slab, const oe_ev64_t *slot);
int32_t  oe_ev64_push_bsw1(uint8_t *slab, uint8_t domain, uint16_t kind,
                           uint8_t flags, uint32_t tick_lo,
                           const bsw1_core_t *witness);
int32_t  oe_ev64_pop(uint8_t *slab, oe_ev64_t *out);
uint32_t oe_ev64_count(const uint8_t *slab);

int32_t  oe_ninepx_ring_init(uint8_t *slab, oe_off_t hdr_off,
                             oe_off_t slots_off, uint32_t slot_count);
int32_t  oe_ninepx_push(uint8_t *slab, const ninepx_frame64_t *frame);
int32_t  oe_ninepx_pop(uint8_t *slab, ninepx_frame64_t *out);
uint32_t oe_ninepx_count(const uint8_t *slab);

/* ── Anti-ABA Compact gen16 Allocator (Retires at 0xFFFE -> 0x23u) ────────── */
int32_t oe_gen16_alloc(uint16_t *gen16, uint64_t *gen64);

/* ── Dual-u64-Epoch P-Radix CoW Universe Pool (Zero Raw Host Pointers) ────── */
typedef struct {
    alignas(32) uint64_t fork_epoch;       /* authoritative u64 fork epoch     */
    uint64_t pfn_gen;                      /* authoritative u64 frame gen      */
    uint32_t uid;                          /* universe slot ID                 */
    uint32_t vpn;                          /* virtual 4 KiB page index         */
    uint32_t pfn;                          /* physical frame index             */
    uint16_t access;                       /* OE_TLB_F_*                       */
    uint16_t pad;                          /* MBZ                              */
} oe_wt_tlb_ent_t;
_Static_assert(sizeof(oe_wt_tlb_ent_t) == 32u && alignof(oe_wt_tlb_ent_t) == 32u,
               "oe_wt_tlb_ent_t == 32B");

typedef struct {
    uint32_t pfn[OE_PRADIX_L2_ENTRIES];    /* OE_PRADIX_NONE = unmapped zero   */
} oe_pradix_l2_t;
_Static_assert(sizeof(oe_pradix_l2_t) == 256u, "oe_pradix_l2_t == 256B");

typedef struct {
    alignas(64) uint32_t uid;              /* [0..3]     slot ID 0..15         */
    uint32_t parent_uid;                   /* [4..7]     UINT32_MAX for root   */
    uint32_t num_pages;                    /* [8..11]    logical 4 KiB pages   */
    uint8_t  active;                       /* [12]       1 = allocated         */
    uint8_t  tx_active;                    /* [13]       1 = inside tx         */
    uint8_t  root_dirty;                   /* [14]       1 = Merkle stale      */
    uint8_t  flags;                        /* [15]       OE_UNI_F_*            */
    uint64_t fork_epoch;                   /* [16..23]   authoritative u64     */
    uint64_t lease_epoch;                  /* [24..31]   monotonic u64 lease   */
    uint64_t escrow_rem;                   /* [32..39]   conserved escrow      */
    uint64_t tx_saved_escrow;              /* [40..47]   saved tx escrow       */
    uint32_t tx_saved_num_pages;           /* [48..51]   saved tx num_pages    */
    uint8_t  tx_saved_root_dirty;          /* [52]       saved root_dirty      */
    uint8_t  reserved0[3];                 /* [53..55]   MBZ                   */
    uint64_t tx_saved_fork_epoch;          /* [56..63]   saved pre-tx epoch    */
    uint32_t l1[OE_PRADIX_L1_ENTRIES];     /* [64..127]  active L2 indices     */
    uint32_t tx_l1[OE_PRADIX_L1_ENTRIES];  /* [128..191] pre-tx L2 snapshot    */
    uint8_t  cached_root[32];              /* [192..223] cached BLAKE3 root    */
    uint8_t  tx_saved_root[32];            /* [224..255] saved pre-tx root     */
} oe_universe_desc_t;
_Static_assert(sizeof(oe_universe_desc_t) == 256u &&
               alignof(oe_universe_desc_t) == 64u,
               "oe_universe_desc_t == 256B");

typedef struct {
    alignas(64) uint32_t magic;            /* OE_MAGIC_PRDX                    */
    uint32_t max_pfns;                     /* physical 4 KiB frames in backing */
    uint32_t free_pfn_head;                /* OE_PRADIX_NONE if empty          */
    uint32_t free_pfn_count;
    uint32_t free_l2_head;                 /* OE_PRADIX_NONE if empty          */
    uint32_t free_l2_count;
    oe_off_t pages_off;                    /* pool-relative offset to frames   */
    uint32_t backing_bytes;                /* total backing buffer size        */
    uint64_t global_fork_epoch;            /* starts at 1, +2 per fork         */
    uint64_t next_pfn_gen;                 /* starts at 1, monotonic u64       */
    uint64_t tlb_hits;
    uint64_t tlb_misses;
    uint64_t cow_splits;
    uint64_t forks_total;
    uint8_t  reserved_hdr[16];             /* MBZ                              */
    uint8_t  zero_node_hash[OE_PRADIX_TREE_LEVELS][32];
    oe_wt_tlb_ent_t    tlb[OE_PRADIX_TLB_ENTRIES];
    oe_universe_desc_t uni[OE_PRADIX_MAX_UNIVERSES];
    oe_pradix_l2_t     l2[OE_PRADIX_MAX_L2];
    uint32_t           l2_refcnt[OE_PRADIX_MAX_L2];
    uint32_t           l2_next[OE_PRADIX_MAX_L2];
    uint8_t            l2_hash_valid[OE_PRADIX_MAX_L2];
    uint8_t            l2_hash[OE_PRADIX_MAX_L2][32];
    uint32_t           pfn_refcnt[OE_PRADIX_MAX_PFNS];
    uint32_t           pfn_next[OE_PRADIX_MAX_PFNS];
    uint64_t           pfn_gen[OE_PRADIX_MAX_PFNS];
    uint64_t           pfn_owner_epoch[OE_PRADIX_MAX_PFNS];
    uint8_t            pfn_hash_dirty[OE_PRADIX_MAX_PFNS];
    uint8_t            pfn_hash[OE_PRADIX_MAX_PFNS][32];
} oe_universe_pool_t;
_Static_assert(sizeof(oe_universe_pool_t) == 83968u &&
               alignof(oe_universe_pool_t) == 64u,
               "oe_universe_pool_t == 83968B");

#define OE_PRADIX_POOL_HDR_BYTES \
    (((uint32_t)sizeof(oe_universe_pool_t) + (OE_SLAB_PAGE_BYTES - 1u)) & \
     ~(OE_SLAB_PAGE_BYTES - 1u))

#define OE_PRADIX_POOL_MIN_BYTES(pfns) \
    (OE_PRADIX_POOL_HDR_BYTES + ((uint32_t)(pfns) * OE_SLAB_PAGE_BYTES))

int32_t oe_universe_pool_init(uint8_t *backing, uint32_t backing_bytes,
                              uint32_t *out_max_pfns);
int32_t oe_universe_create(oe_universe_pool_t *pool, uint32_t num_pages,
                           uint64_t escrow_init, uint32_t *out_uid);
int32_t oe_universe_free(oe_universe_pool_t *pool, uint32_t uid);
int32_t oe_universe_fork(oe_universe_pool_t *pool, uint32_t parent_uid,
                         uint32_t fork_flags, uint64_t child_escrow,
                         uint32_t *out_child_uid);
int32_t oe_universe_read_page(oe_universe_pool_t *pool, uint32_t uid,
                              uint32_t vpg, uint8_t out_page[OE_SLAB_PAGE_BYTES]);
int32_t oe_universe_write_page(oe_universe_pool_t *pool, uint32_t uid,
                               uint32_t vpg,
                               const uint8_t src_page[OE_SLAB_PAGE_BYTES]);
int32_t oe_universe_merkle_root(oe_universe_pool_t *pool, uint32_t uid,
                                uint8_t out_root[32]);
bool    oe_universe_tlb_write_ok(const oe_universe_pool_t *pool, uint32_t uid,
                                 uint32_t vpg, uint32_t *out_pfn);

/* O(1) persistent P-Radix transactions */
int32_t oe_tx_begin(oe_universe_pool_t *pool, uint32_t uid);
int32_t oe_tx_commit(oe_universe_pool_t *pool, uint32_t uid);
int32_t oe_tx_abort(oe_universe_pool_t *pool, uint32_t uid);

#endif /* BOOTSTRAP_OE_SLAB_H */
