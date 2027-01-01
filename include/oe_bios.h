/*
 * bootstrap v0.1 — Micro-BIOS Genesis, BROM1, BOE1 Container & EXHD ABI
 * Freestanding ISO C17 · zero malloc · zero float · zero implicit padding
 */
#ifndef BOOTSTRAP_OE_BIOS_H
#define BOOTSTRAP_OE_BIOS_H

#include "oe_abi.h"

/* ── Canonical BOE1 / EXHD / BROM1 / BIOS Magics & Limits ─────────────────── */
#define OE_MAGIC_EXHD           0x44485845u   /* "EXHD" LE 128B exec header     */
#define OE_MAGIC_BOOT_REP       0x50525442u   /* "BTRP" LE boot report magic    */
#define OE_MAGIC_VBUS           0x53554256u   /* "VBUS" LE bus descriptor sec   */
#define OE_MAGIC_NSMF           0x464D534Eu   /* "NSMF" LE namespace manifest   */
#define OE_MAGIC_NETP           0x5054454Eu   /* "NETP" LE net policy section   */
#define OE_MAGIC_KEYS           0x5359454Bu   /* "KEYS" LE public key section   */

#define OE_BOE1_VERSION         1u
#define OE_BOE1_CODEC_RAW       0u
#define OE_BOE1_CODEC_DEFL      1u
#define OE_BOE1_MAX_SECS        64u
#define OE_BOE1_MAX_TOTAL_BYTES 16777216u     /* 16 MiB outer container cap     */
#define OE_BOE1_MAX_META_BYTES  16384u        /* 16 KiB META TLV cap            */
#define OE_BOE1_ESIG_BYTES      96u           /* pk[32] || sig[64]              */

/* BOE1 header flags */
#define OE_BOE1_F_HAS_BFTR      (1u << 0)
#define OE_BOE1_F_STREAMING     (1u << 1)
#define OE_BOE1_F_HAS_SIG       (1u << 2)
#define OE_BOE1_F_HAS_LIVE_EXEC (1u << 3)
#define OE_BOE1_F_AIRGAP_ONLY   (1u << 4)
#define OE_BOE1_F_REPLAY_TAINT  (1u << 5)

/* BOE1 section flags */
#define OE_BOE1_SF_COMPRESSED       (1u << 0)
#define OE_BOE1_SF_REQUIRED_TO_BOOT (1u << 2)
#define OE_BOE1_SF_EXCL_EXEC_HASH   (1u << 3)
#define OE_BOE1_SF_EXCL_INNER_CERT  (1u << 4) /* BRM1: bind digest to H_core    */

/* Canonical 4CC Section Tag Builder (19 unified tags, ASCII ascending order) */
#define OE_BOE_TAG(a, b, c, d) \
    ((uint32_t)(uint8_t)(a) | ((uint32_t)(uint8_t)(b) << 8) | \
     ((uint32_t)(uint8_t)(c) << 16) | ((uint32_t)(uint8_t)(d) << 24))

#define OE_TAG_9PNS             OE_BOE_TAG('9','P','N','S')
#define OE_TAG_APAG             OE_BOE_TAG('A','P','A','G')
#define OE_TAG_ARDX             OE_BOE_TAG('A','R','D','X')
#define OE_TAG_BKIR             OE_BOE_TAG('B','K','I','R')
#define OE_TAG_BMNF             OE_BOE_TAG('B','M','N','F')
#define OE_TAG_BRM1             OE_BOE_TAG('B','R','M','1')
#define OE_TAG_CAPS             OE_BOE_TAG('C','A','P','S')
#define OE_TAG_CERT             OE_BOE_TAG('C','E','R','T')
#define OE_TAG_CLU1             OE_BOE_TAG('C','L','U','1')
#define OE_TAG_ESIG             OE_BOE_TAG('E','S','I','G')
#define OE_TAG_EXHD             OE_BOE_TAG('E','X','H','D')
#define OE_TAG_META             OE_BOE_TAG('M','E','T','A')
#define OE_TAG_NETS             OE_BOE_TAG('N','E','T','S')
#define OE_TAG_PQSG             OE_BOE_TAG('P','Q','S','G')
#define OE_TAG_PROV             OE_BOE_TAG('P','R','O','V')
#define OE_TAG_REGS             OE_BOE_TAG('R','E','G','S')
#define OE_TAG_THME             OE_BOE_TAG('T','H','M','E')
#define OE_TAG_TRAC             OE_BOE_TAG('T','R','A','C')
#define OE_TAG_WASM             OE_BOE_TAG('W','A','S','M')
#define OE_BOE1_TAG_COUNT       19u

/* Fixed-key UTF-8 META TLV identifiers (zero CBOR) */
enum oe_meta_key {
    OE_META_TITLE       = 0x01u,
    OE_META_AUTHOR      = 0x02u,
    OE_META_SUMMARY     = 0x03u,
    OE_META_MIN_ABI_VER = 0x04u,
    OE_META_PROFILE     = 0x05u,
    OE_META_ORIGIN_HINT = 0x06u,
    OE_META_LICENSE     = 0x07u
};

/* EXHD boot modes & flags (shared numeric values with oe_slab.h) */
#ifndef OE_BOOT_COLD
#define OE_BOOT_COLD            0u
#define OE_BOOT_WARM_RESUME     1u
#define OE_BOOT_CLONE_FORK      2u
#define OE_BOOT_REPLAY          3u
#endif

#define OE_EXHD_F_STRICT_BISIM  (1u << 0)
#define OE_EXHD_F_SHADOW_NET    (1u << 1)
#define OE_EXHD_F_ESCROW        (1u << 2)
#define OE_EXHD_F_NO_SEC_EGR    (1u << 3)
#define OE_EXHD_F_TOMBSTONE     (1u << 4)
#define OE_EXHD_F_VEIL          (1u << 5)
#define OE_EXHD_F_BYPASS_VEIL   (1u << 6)

/* BROM1 v1 constants & section slots (H_core covers slots 0..5 only) */
#define OE_BROM1_VERSION        1u
#define OE_BROM1_SEC_COUNT      8u
#define OE_BROM1_MAX_STEPS      4096u
#define OE_BROM1_MAX_INSNS      512u
#define OE_BROM1_MIN_ARENA      262144u       /* 256 KiB minimum arena          */
#define OE_BROM1_SIGMA0_VER     0x00010000u   /* v1.0                           */
#define OE_BROM1_CHECKER_ID     1u
#define OE_BROM1_CLU_ISA_VER    1u
#define OE_BROM1_9PX_VER        1u

enum oe_brom_sec_idx {
    OE_BROM_SEC_TBVM = 0u,
    OE_BROM_SEC_CLU1 = 1u,
    OE_BROM_SEC_VBUS = 2u,
    OE_BROM_SEC_NSMF = 3u,
    OE_BROM_SEC_NETP = 4u,
    OE_BROM_SEC_KEYS = 5u,
    OE_BROM_SEC_CERT = 6u,
    OE_BROM_SEC_META = 7u
};

/* BROM1 entropy policies */
enum oe_entropy_policy {
    OE_ENT_STRICT_HW     = 1u,
    OE_ENT_HW_OR_DET     = 2u,
    OE_ENT_DET_SEED_ONLY = 3u
};

/* BROM1 profile flags */
#define OE_BROM_PF_AIRGAP         (1u << 0)
#define OE_BROM_PF_MESH           (1u << 1)
#define OE_BROM_PF_SCICOMP        (1u << 2)
#define OE_BROM_PF_ZEROIZE_HALT   (1u << 3)
#define OE_BROM_PF_ALLOW_WARM     (1u << 4)
#define OE_BROM_PF_ALLOW_FORK     (1u << 5)
#define OE_BROM_PF_REQ_ISSUER_SIG (1u << 6)
#define OE_BROM_PF_ALLOW_HOTLOAD  (1u << 7)
#define OE_BROM_PF_RO_NS_LOCK     (1u << 8)

/* Boot capability mask bits (64-bit lattice) */
#define OE_CAP_TTY              (1ULL << 0)
#define OE_CAP_CLU              (1ULL << 1)
#define OE_CAP_ENTROPY          (1ULL << 2)
#define OE_CAP_CLOCK            (1ULL << 3)
#define OE_CAP_BLK              (1ULL << 4)
#define OE_CAP_NET_OVERLAY      (1ULL << 5)
#define OE_CAP_SYNTH            (1ULL << 6)
#define OE_CAP_PROOF_RO         (1ULL << 7)
#define OE_CAP_KEY_SIGN         (1ULL << 8)
#define OE_CAP_UNIQUE_LEASE     (1ULL << 9)
#define OE_CAP_HOT_SWAP         (1ULL << 30)
#define OE_CAP_DEFAULT_ALL      \
    (OE_CAP_TTY | OE_CAP_CLU | OE_CAP_ENTROPY | OE_CAP_CLOCK | \
     OE_CAP_BLK | OE_CAP_NET_OVERLAY | OE_CAP_SYNTH | OE_CAP_PROOF_RO | \
     OE_CAP_KEY_SIGN | OE_CAP_UNIQUE_LEASE | OE_CAP_HOT_SWAP)

/* Boot latch bits (B0..B6 + issuer signature bit 7) */
#define OE_LATCH_B0_POST        (1u << 0)
#define OE_LATCH_B1_IDENTITY    (1u << 1)
#define OE_LATCH_B2_PROOF       (1u << 2)
#define OE_LATCH_B3_BUS_CLU     (1u << 3)
#define OE_LATCH_B4_NS_CAP      (1u << 4)
#define OE_LATCH_B5_NET_BNC     (1u << 5)
#define OE_LATCH_B6_SEAL        (1u << 6)
#define OE_LATCH_B7_SIG         (1u << 7)
#define OE_LATCH_CORE_MASK      0x7Fu

/* BIOS telemetry event opcodes (oe_ev64_t.kind, domain = OE_DOM_BIOS) */
enum oe_bios_ev_kind {
    OE_BEV_B0_POST          = 0x0400u,
    OE_BEV_B1_IDENTITY      = 0x0401u,
    OE_BEV_B2_PROOF_OK      = 0x0402u,
    OE_BEV_B2_PROOF_FAIL    = 0x0403u,
    OE_BEV_B3_BUS_CLU       = 0x0404u,
    OE_BEV_B4_NS_CAP        = 0x0405u,
    OE_BEV_B5_NET_BNC       = 0x0406u,
    OE_BEV_B6_SEAL_OK       = 0x0407u,
    OE_BEV_FAULT            = 0x04FFu
};

/* BIOS / BOE1 return codes (0 = OK, negative = deterministic error) */
enum oe_bios_err {
    OE_BIOS_OK              =   0,
    OE_BIOS_E_ARG           =  -1,
    OE_BIOS_E_ALIGN         =  -2,
    OE_BIOS_E_MAGIC         =  -3,
    OE_BIOS_E_VERSION       =  -4,
    OE_BIOS_E_HASH_ALG      =  -5,
    OE_BIOS_E_CRC           =  -6,
    OE_BIOS_E_BOUNDS        =  -7,
    OE_BIOS_E_TAG_ORDER     =  -8,
    OE_BIOS_E_DIGEST        =  -9,
    OE_BIOS_E_BOMB          = -10,
    OE_BIOS_E_ESIG          = -11,
    OE_BIOS_E_META          = -12,
    OE_BIOS_E_SLAB          = -13,
    OE_BIOS_E_ENTROPY       = -14,
    OE_BIOS_E_CERT          = -15,
    OE_BIOS_E_TBVM          = -16,
    OE_BIOS_E_LATCH         = -17,
    OE_BIOS_E_ROLLBACK      = -18,
    OE_BIOS_E_EXHD          = -19,
    OE_BIOS_E_VBUS          = -20,
    OE_BIOS_E_CLU           = -21,
    OE_BIOS_E_NS            = -22,
    OE_BIOS_E_NET           = -23,
    OE_BIOS_E_CAP           = -24,
    OE_BIOS_E_MODE          = -25,
    OE_BIOS_E_OUT_SMALL     = -26
};

/* Host class tag stamped solely into PCR[7] (PCR[0..6] stay invariant) */
enum oe_host_class {
    OE_HOST_NATIVE_X86_64   = 1u,
    OE_HOST_NATIVE_ARM64    = 2u,
    OE_HOST_WASM32_BROWSER  = 3u,
    OE_HOST_WASM32_EMBED    = 4u
};

/* PCR[7] taint flags */
#define OE_TAINT_REPLAY         (1u << 0)
#define OE_TAINT_NO_SEC_EGRESS  (1u << 1)
#define OE_TAINT_CLONE_FORK     (1u << 2)
#define OE_TAINT_SHADOW_NET     (1u << 3)
#define OE_TAINT_DET_SEED       (1u << 4)
#define OE_TAINT_UNTRUSTED_BOE  (1u << 5)

/* Slab-local Stage-0 layout inside OES1 slab (64 KiB Stage-0 region) */
#define OE_S0_HDR_BYTES         64u
#define OE_S0_EV_RING_OFF       4096u         /* Page 1: 64 x 64B OeEv64 slots  */
#define OE_S0_EV_RING_SLOTS     64u
#define OE_S0_EV_RING_BYTES     (OE_S0_EV_RING_SLOTS * 64u)
#define OE_S0_NS_TABLE_OFF      8192u         /* Page 2: 10+1 root mounts       */
#define OE_S0_NS_MAX_MOUNTS     16u
#define OE_S0_VBUS_OFF          12288u        /* Page 3: /ctl/bus descriptors   */
#define OE_S0_VBUS_MAX_DEVS     16u
#define OE_S0_CLU_OFF           16384u        /* Page 4: CLU1 descriptors       */
#define OE_S0_NET_OFF           20480u        /* Page 5: NETP + BNC state       */
#define OE_S0_MIN_SLAB_BYTES    65536u        /* Minimum usable slab size       */
#define OE_S0_GENESIS_ESCROW    10000u        /* Default genesis /synth escrow  */

/* ── Packed Wire Structures (Zero Implicit Padding, Zero Raw Pointers) ───── */
typedef struct {
    alignas(64) uint32_t tag;      /* [0..3]   OE_TAG_* 4CC LE                  */
    uint16_t sec_flags;            /* [4..5]   OE_BOE1_SF_*                     */
    uint8_t  sec_codec;            /* [6]      0=RAW, 1=DEFLATE-RAW             */
    uint8_t  align_log2;           /* [7]      6 (64B) or 12 (4 KiB)            */
    uint64_t data_off;             /* [8..15]  aligned byte offset in container */
    uint64_t stored_len;           /* [16..23] stored byte count                */
    uint64_t raw_len;              /* [24..31] raw uncompressed byte count      */
    uint8_t  digest[32];           /* [32..63] BLAKE3-256 of raw (or H_core)    */
} boe1_sec_ent_t;
_Static_assert(sizeof(boe1_sec_ent_t) == 64 && alignof(boe1_sec_ent_t) == 64,
               "boe1_sec_ent_t == 64B");

typedef struct {
    alignas(64) uint32_t exhd_magic; /* [0x00..0x03] OE_MAGIC_EXHD              */
    uint8_t  boot_mode;              /* [0x04]       enum oe_boot_mode (0..3)   */
    uint8_t  page_shift;             /* [0x05]       12 (4096B subpage)         */
    uint8_t  phy_min_tier;           /* [0x06]       0..6                       */
    uint8_t  exhd_flags;             /* [0x07]       OE_EXHD_F_*                */
    uint32_t min_host_caps;          /* [0x08..0x0B] minimum host cap mask      */
    uint32_t arena_pages;            /* [0x0C..0x0F] committed 4 KiB pages      */
    uint64_t logical_cycle;          /* [0x10..0x17] exact CLU logical cycle    */
    uint64_t fork_epoch;             /* [0x18..0x1F] monotonic u64 anti-rollbk  */
    uint64_t lease_epoch;            /* [0x20..0x27] monotonic u64 lease epoch  */
    uint64_t escrow_quota;           /* [0x28..0x2F] conserved /synth escrow    */
    uint16_t enclave16;              /* [0x30..0x31] ULA fd00:b007:0000:<enc>   */
    uint16_t exhd_rsv0;              /* [0x32..0x33] MBZ                        */
    uint32_t wall_hint_ms;           /* [0x34..0x37] advisory only (not hashed) */
    uint64_t clu_table_ver;          /* [0x38..0x3F] CLU epoch version          */
    uint8_t  genesis_id[32];         /* [0x40..0x5F] BLAKE3(H_core || CLU1_0)   */
    uint8_t  parent_root[32];        /* [0x60..0x7F] parent H_root (0^32 cold)  */
} boe1_exhd_t;
_Static_assert(sizeof(boe1_exhd_t) == 128 && alignof(boe1_exhd_t) == 64,
               "boe1_exhd_t == 128B");

typedef struct {
    uint32_t off;
    uint32_t len;
} brom_sec_ent_t;
_Static_assert(sizeof(brom_sec_ent_t) == 8, "brom_sec_ent_t == 8B");

typedef struct {
    alignas(64) uint32_t magic;      /* [0x00..0x03] OE_MAGIC_BROM1             */
    uint16_t ver;                    /* [0x04..0x05] 1                          */
    uint8_t  hash_alg_id;            /* [0x06]       OE_HASH_BLAKE3_256 (2)     */
    uint8_t  entropy_policy;         /* [0x07]       1..3                       */
    uint32_t profile_flags;          /* [0x08..0x0B] OE_BROM_PF_*               */
    uint32_t tbvm_max_steps;         /* [0x0C..0x0F] 1..4096                    */
    uint64_t requested_cap_mask;     /* [0x10..0x17] requested 64-bit cap mask  */
    uint32_t section_count;          /* [0x18..0x1B] MUST be 8                  */
    uint32_t total_len;              /* [0x1C..0x1F] % 64 == 0                  */
    uint64_t min_arena_bytes;        /* [0x20..0x27] % 65536 == 0, >= 262144    */
    uint64_t max_arena_bytes;        /* [0x28..0x2F] % 65536 == 0, >= min       */
    uint32_t issuer_key_off;         /* [0x30..0x33] offset inside KEYS (0=self)*/
    uint32_t header_crc32c;          /* [0x34..0x37] CRC32C w/ [0x34..0x37]=0   */
    uint64_t boot_epoch_floor;       /* [0x38..0x3F] anti-rollback floor        */
    uint8_t  h_core[32];             /* [0x40..0x5F] BLAKE3 core (excl 6,7,sig) */
    uint8_t  h_rom[32];              /* [0x60..0x7F] 8-leaf Merkle root         */
    brom_sec_ent_t sec_tbl[8];       /* [0x80..0xBF] TBVM,CLU1,VBUS,NSMF,...    */
    uint32_t min_sigma0_ver;         /* [0xC0..0xC3] 0x00010000                 */
    uint32_t checker_id;             /* [0xC4..0xC7] expected BSC1 schema ID    */
    uint32_t clu_isa_ver;            /* [0xC8..0xCB] expected CLU ISA version   */
    uint32_t ninepx_ver;             /* [0xCC..0xCF] expected 9PX wire version  */
    uint32_t init_cap_slot;          /* [0xD0..0xD3] handoff cap slot           */
    uint32_t virt_clock_hz;          /* [0xD4..0xD7] rational tick Hz (0=host)  */
    uint64_t default_fuel_slice;     /* [0xD8..0xDF] cooperative step quantum   */
    uint8_t  reserved_zero[32];      /* [0xE0..0xFF] MUST be zero               */
} brom1_hdr_t;
_Static_assert(sizeof(brom1_hdr_t) == 256 && alignof(brom1_hdr_t) == 64,
               "brom1_hdr_t == 256B");

/* Virtual bus descriptor (BROM1 VBUS section -> mounted under /ctl/bus/) */
enum oe_vbus_class {
    OE_VBUS_TTY     = 1u,
    OE_VBUS_CLU     = 2u,
    OE_VBUS_ENTROPY = 3u,
    OE_VBUS_CLOCK   = 4u,
    OE_VBUS_BLK     = 5u,
    OE_VBUS_NET     = 6u,
    OE_VBUS_SYNTH   = 7u,
    OE_VBUS_PROOF   = 8u
};

#define OE_VBUS_F_MANDATORY     (1u << 0)

typedef struct {
    uint16_t dev_id;                 /* [0..1]   device index                   */
    uint8_t  class_id;               /* [2]      enum oe_vbus_class             */
    uint8_t  flags;                  /* [3]      OE_VBUS_F_*                    */
    uint8_t  req_cap_bit;            /* [4]      0..63 bit in eff_caps          */
    uint8_t  irq_chan;               /* [5]      logical event channel          */
    uint16_t rsv0;                   /* [6..7]   MBZ                            */
    oe_off_t mmio_off;               /* [8..11]  slab-relative offset           */
    uint32_t mmio_len;               /* [12..15] byte span inside slab          */
    uint8_t  name[16];               /* [16..31] NUL-padded ASCII label         */
} oe_vbus_desc_t;
_Static_assert(sizeof(oe_vbus_desc_t) == 32, "oe_vbus_desc_t == 32B");

/* Namespace mount entry (BROM1 NSMF section -> 10+1 root trees) */
#define OE_NSMF_F_BOOT_ONLY     (1u << 0) /* /bios unmounted at B6              */
#define OE_NSMF_F_READONLY      (1u << 1)
#define OE_NSMF_F_LOCKED_SYS    (1u << 2) /* anti-shadowing system mount        */

typedef struct {
    uint16_t mount_id;               /* [0..1]   canonical mount index          */
    uint8_t  flags;                  /* [2]      OE_NSMF_F_*                    */
    uint8_t  req_cap_bit;            /* [3]      0..63 (0xFF = always present)  */
    uint32_t schema_id;              /* [4..7]   directory schema ID            */
    uint8_t  path[24];               /* [8..31]  NUL-padded ASCII root path     */
} oe_ns_mount_ent_t;
_Static_assert(sizeof(oe_ns_mount_ent_t) == 32, "oe_ns_mount_ent_t == 32B");

/* Network policy descriptor (BROM1 NETP section -> BNC-FDA D0=10^9 + CGA) */
typedef struct {
    uint16_t enclave16;              /* [0..1]   fd00:b007:0000:<enc16>:<IID64> */
    uint8_t  flags;                  /* [2]      b0=NULL_NET b1=ALLOW_NAT64     */
    uint8_t  phy_tier;               /* [3]      0..6 underlay tier             */
    uint32_t gid40_lo;               /* [4..7]   federated group ID low 32b     */
    uint8_t  gid40_hi;               /* [8]      federated group ID high 8b     */
    uint8_t  nat64_enabled;          /* [9]      1 = RFC 6598 100.64.0.0/10     */
    uint16_t peer_count;             /* [10..11] static peer hint count         */
    uint32_t nat64_ipv4;             /* [12..15] mapped IPv4 in network order   */
    uint8_t  ipv6_ula[16];           /* [16..31] template or bound 128b CGA     */
    uint64_t bnc_rate_bps;           /* [32..39] arrival rate r (D0 = 10^9)     */
    uint64_t bnc_burst_b;            /* [40..47] arrival burst b (bytes)        */
    uint64_t bnc_service_bps;        /* [48..55] service rate R (>= r)          */
    uint64_t bnc_latency_ns;         /* [56..63] service latency T (ns)         */
} oe_netp_desc_t;
_Static_assert(sizeof(oe_netp_desc_t) == 64, "oe_netp_desc_t == 64B");

/* Public keys header (BROM1 KEYS section; zero private keys!) */
typedef struct {
    uint8_t  kdf_salt[32];           /* [0..31]  public KDF domain salt         */
    uint16_t issuer_count;           /* [32..33] trailing 32B Ed25519 pubkeys   */
    uint16_t quorum_k;               /* [34..35] required issuer threshold      */
    uint32_t flags;                  /* [36..39] reserved (0)                   */
    uint8_t  reserved[24];           /* [40..63] MBZ                            */
} oe_keys_hdr_t;
_Static_assert(sizeof(oe_keys_hdr_t) == 64, "oe_keys_hdr_t == 64B");

/* ── BOE1 Caller Input & Parsed Container State ───────────────────────────── */
typedef struct {
    const uint8_t *data;
    uint32_t tag;
    uint32_t len;
    uint32_t raw_len;
    uint16_t sec_flags;
    uint8_t  sec_codec;
    uint8_t  align_log2;
} boe1_sec_in_t;

typedef struct {
    boe1_hdr_t     hdr;
    boe1_ftr_t     ftr;
    boe1_sec_ent_t secs[OE_BOE1_MAX_SECS];
    boe1_exhd_t    exhd;
    uint32_t       base_off;
    uint16_t       sec_count;
    uint8_t        has_ftr;
    uint8_t        has_exhd;
    uint8_t        has_esig;
    uint8_t        rsv0[3];
    uint8_t        esig_pk[32];
    uint8_t        esig_sig[64];
    uint8_t        h_exec[32];
    uint8_t        h_root[32];
    uint8_t        rsv_tail[20];
} boe1_parsed_t;
_Static_assert((sizeof(boe1_parsed_t) % 64u) == 0u, "boe1_parsed_t 64B-aligned");

/* ── Complete Boot Attestation Report (oe_genesis_boot output) ────────────── */
typedef struct {
    uint32_t magic;                  /* OE_MAGIC_BOOT_REP                       */
    int32_t  status;                 /* OE_BIOS_OK (0) or negative oe_bios_err  */
    uint8_t  boot_mode;              /* enum oe_boot_mode (0..3)                */
    uint8_t  failed_stage;           /* 0..6, or 0xFF on success                */
    uint8_t  latch_bits;             /* latched B0..B6 (+ B7 sig)               */
    uint8_t  req_latch;              /* required latch mask                     */
    uint32_t boot_count;             /* GUARANTEED 0 on failure, 1 on B6 seal   */
    uint32_t events_emitted;         /* OeEv64 slots written to slab ring       */
    uint32_t witness_count;          /* 0..4 zero-copy BSW1 witnesses emitted   */
    uint32_t t_clk_ns;               /* calibrated clock floor (ns)             */
    uint32_t clu_wcet_ns;            /* calibrated CLU WCET bound (ns)          */
    uint32_t vbus_count;             /* mounted /ctl/bus devices                */
    uint32_t ns_mount_count;         /* active steady-state mounts post-B6      */
    uint32_t clu_loaded_count;       /* loaded CLU1 units                       */
    uint32_t tbvm_steps;             /* executed TBVM-1 DOM_BOOT steps          */
    uint32_t bios_unmounted;         /* 1 iff /bios unmounted at B6             */
    uint32_t dom_boot_cleared;       /* 1 iff OE_CLU_DOM_BOOT_BIT cleared       */
    uint32_t nat64_ipv4;             /* RFC 6598 100.64.x.y (0 if null_net)     */
    uint16_t enclave16;              /* active enclave16                        */
    uint16_t taint_flags;            /* OE_TAINT_* stamped into PCR[7]          */
    uint32_t host_class;             /* enum oe_host_class stamped into PCR[7]  */
    uint32_t shadow_net_degraded;    /* 1 iff WARM_RESUME lacked handoff commit */
    uint64_t eff_caps;               /* host_caps & rom_caps & cert_caps        */
    uint64_t rom_caps;               /* BROM1 requested_cap_mask                */
    uint64_t cert_caps;              /* BSC1 proven_cap_bound                   */
    uint64_t fork_epoch;             /* active monotonic u64 fork_epoch         */
    uint64_t lease_epoch;            /* active monotonic u64 lease_epoch        */
    uint64_t escrow_quota;           /* active /synth escrow quota              */
    uint64_t bnc_d0;                 /* OE_BNC_D0 (10^9)                        */
    uint64_t bnc_delay_ns;           /* computed BNC-FDA delay bound (ns)       */
    uint64_t bnc_backlog_b;          /* computed BNC-FDA backlog bound (bytes)  */
    uint8_t  root_id[32];            /* RootId256 (Ed25519 pk_OE)               */
    uint8_t  x25519_pk[32];          /* derived X25519 public key               */
    uint8_t  ipv6_ula[16];           /* fd00:b007:0000:<enc16>:<IID64>          */
    uint8_t  h_core[32];             /* BROM1 H_core                            */
    uint8_t  h_rom[32];              /* BROM1 H_rom                             */
    uint8_t  pcr[8][32];             /* PCR[0..6] invariant, PCR[7] host/taint  */
    uint8_t  pcr_chain[32];          /* BLAKE3 chain commitment of PCR[0..7]    */
    uint8_t  ns_root[32];            /* BLAKE3 commitment of mounted namespace  */
    uint8_t  drbg_state[32];         /* ratcheted post-boot DRBG commitment     */
    uint8_t  bsw1_first[48];         /* first BSW1 witness if witness_count > 0 */
    uint32_t rsv_tail[2];            /* keep 8B tail alignment explicit         */
} oe_boot_report_t;

/* Extended boot policy options for anti-rollback / replay / host attestation */
typedef struct {
    uint64_t min_fork_epoch;         /* reject WARM_RESUME if fork_epoch < min  */
    uint32_t host_class;             /* 0 = auto (x86_64/arm64/wasm32)          */
    uint8_t  entropy_avail;          /* 0 triggers ERR_ENTROPY on STRICT_HW     */
    uint8_t  handoff_commit_ok;      /* 0 degrades WARM_RESUME net to shadow    */
    uint8_t  untrusted_boe;          /* 1 stamps OE_TAINT_UNTRUSTED_BOE         */
    uint8_t  has_parent_drbg;        /* 1 enables WARM_RESUME ratchet mix       */
    uint8_t  parent_drbg[32];        /* previous DRBG state for resume ratchet  */
    uint8_t  rsv0[4];                /* explicit padding                        */
    uint32_t rsv1;                   /* explicit padding                        */
} oe_boot_opts_t;

/* ── Exported BOE1 Container API (src/bios/boe1.c) ────────────────────────── */
int32_t  boe1_tag_cmp(uint32_t a, uint32_t b);
bool     boe1_tag_is_known(uint32_t tag);
uint32_t boe1_tag_inflate_cap(uint32_t tag);

int32_t  boe1_write(uint8_t *out, uint32_t out_cap,
                    const boe1_sec_in_t *secs, uint16_t sec_count,
                    uint16_t flags, uint64_t created_tick,
                    const uint8_t sign_seed32[32], uint32_t *out_len);

int32_t  boe1_parse(const uint8_t *buf, uint32_t len, boe1_parsed_t *out);
int32_t  boe1_verify(const uint8_t *buf, uint32_t len, boe1_parsed_t *out_opt);

int32_t  boe1_find_section(const boe1_parsed_t *p, uint32_t tag,
                           const uint8_t *buf,
                           const uint8_t **out_ptr, uint32_t *out_len);

int32_t  boe1_meta_get(const uint8_t *meta, uint32_t meta_len, uint8_t key_id,
                       const uint8_t **out_val, uint16_t *out_len);
int32_t  boe1_meta_append(uint8_t *buf, uint32_t cap, uint32_t *io_len,
                          uint8_t key_id, const uint8_t *val, uint16_t val_len);

/* ── Exported BROM1 & Genesis Boot API (src/bios/genesis.c) ───────────────── */
int32_t  oe_brom1_compute_digests(const uint8_t *rom, uint32_t rom_len,
                                  uint8_t out_h_core[32],
                                  uint8_t out_h_rom[32]);

int32_t  oe_brom1_verify(const uint8_t *rom, uint32_t rom_len,
                         brom1_hdr_t *out_hdr);

int32_t  oe_brom1_build_default(uint8_t *out_boe, uint32_t out_cap,
                                uint32_t *out_len,
                                const uint8_t issuer_seed32[32],
                                uint16_t enclave16,
                                uint32_t profile_flags,
                                const boe1_exhd_t *exhd_opt);

int32_t  oe_genesis_boot_ex(uint8_t *slab, uint32_t slab_cap,
                            const uint8_t *boe_img, uint32_t boe_len,
                            const uint8_t seed32[32], uint64_t host_caps,
                            uint32_t t_clk_ns, const oe_boot_opts_t *opts_opt,
                            oe_boot_report_t *out_rep);

int32_t  oe_genesis_boot(uint8_t *slab, uint32_t slab_cap,
                         const uint8_t *boe_img, uint32_t boe_len,
                         const uint8_t seed32[32], uint64_t host_caps,
                         uint32_t t_clk_ns, oe_boot_report_t *out_rep);

uint32_t oe_bios_ev_ring_read(const uint8_t *slab, uint32_t slab_cap,
                              oe_ev64_t *out_evs, uint32_t max_evs);

#endif /* BOOTSTRAP_OE_BIOS_H */
