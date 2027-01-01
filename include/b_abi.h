/*
 * bootstrap v0.1 — B-ABI v1.0 Collapsed WASM Host/Guest Interface
 * 1 non-shared env.memory + 10 "b".* host imports (Core5 + Fast5) + 7 exports
 * Freestanding ISO C17 · zero malloc · zero float · zero __int128 · zero padding
 * Zero raw host pointers inside slab, rings, or wire structs (strictly oe_off_t)
 */
#ifndef BOOTSTRAP_B_ABI_H
#define BOOTSTRAP_B_ABI_H

#include "oe_abi.h"

/* ── ABI Version, Canonical Magics & Hard Caps ────────────────────────────── */
#define B_ABI_MAJOR              1u
#define B_ABI_MINOR              0u
#define B_ABI_VERSION_WORD       ((B_ABI_MAJOR << 16) | B_ABI_MINOR)

#define B_MAGIC_BOOT_CFG         0x31434242u  /* "BBC1" LE                    */
#define B_MAGIC_RING             0x474E5242u  /* "BRNG" LE                    */
#define B_MAGIC_SNAP             0x504E5342u  /* "BSNP" LE                    */
#define B_MAGIC_WASI             0x53415742u  /* "BWAS" LE                    */
#define B_MAGIC_BCTL             0x4C544342u  /* "BCTL" LE arena status block */

#define B_ABI_MAX_IFACE_BYTES    380u         /* IMPORT + EXPORT section cap  */
#define B_ABI_RING_SLOTS         64u          /* Default SQ/CQ depth (pow2)   */
#define B_ABI_RING_MASK          (B_ABI_RING_SLOTS - 1u)
#define B_ABI_ENTROPY_MAX_LEN    4096u        /* Max bytes per entropy call   */

/* ── Deterministic Linear-Memory / Static Arena Layout (192 KiB) ──────────── */
#define B_ARENA_REPORT_OFF       0x00000u     /* 4 KiB: oe_boot_report_t      */
#define B_ARENA_REPORT_CAP       0x00C00u     /* 3072 B reserved for report   */
#define B_ARENA_STATUS_OFF       0x00C00u     /* 1 KiB: b_abi_status_t        */
#define B_ARENA_STATUS_CAP       0x00400u
#define B_ARENA_INPUT_OFF        0x01000u     /* 64 KiB: host->guest staging  */
#define B_ARENA_INPUT_CAP        0x10000u
#define B_ARENA_OUTPUT_OFF       0x11000u     /* 64 KiB: guest->host staging  */
#define B_ARENA_OUTPUT_CAP       0x10000u
#define B_ARENA_RING_OFF         0x21000u     /* 16 KiB: b_ring_hdr + SQ + CQ */
#define B_ARENA_RING_HDR_OFF     0x21000u     /* 512 B: b_ring_hdr_t          */
#define B_ARENA_RING_SQ_OFF      0x21200u     /* 4096 B: 64 x 64B b_sqe_t     */
#define B_ARENA_RING_CQ_OFF      0x22200u     /* 4096 B: 64 x 64B b_cqe_t     */
#define B_ARENA_RING_CAP         0x04000u
#define B_ARENA_SCRATCH_OFF      0x25000u     /* 16 KiB: aux / log / IO buf   */
#define B_ARENA_SCRATCH_CAP      0x04000u
#define B_ARENA_SEED_OFF         0x29000u     /* 4 KiB: seed32 / opts / caps  */
#define B_ARENA_SEED_CAP         0x01000u
#define B_ARENA_TOTAL_BYTES      0x2A000u     /* 168 KiB contiguous arena     */

/* Sub-layout inside B_ARENA_SEED_OFF (4 KiB boot parameter window) */
#define B_SEED_OFF_SEED32        (B_ARENA_SEED_OFF + 0x000u) /* 32 B seed     */
#define B_SEED_OFF_OPTS          (B_ARENA_SEED_OFF + 0x040u) /* oe_boot_opts  */
#define B_SEED_OFF_HOST_CAPS     (B_ARENA_SEED_OFF + 0x080u) /* uint64_t LE   */
#define B_SEED_OFF_T_CLK_NS      (B_ARENA_SEED_OFF + 0x088u) /* uint32_t LE   */
#define B_SEED_OFF_ENCLAVE16     (B_ARENA_SEED_OFF + 0x08Cu) /* uint16_t LE   */
#define B_SEED_OFF_RSV           (B_ARENA_SEED_OFF + 0x08Eu) /* uint16_t LE   */

/* ── Error Codes (negative int32_t; >= 0 is success / byte count) ─────────── */
enum b_abi_err {
    B_OK        =    0,
    B_EPERM     =   -1,
    B_ENOENT    =   -2,
    B_EIO       =   -5,
    B_EBADF     =   -9,
    B_EAGAIN    =  -11,
    B_ENOMEM    =  -12,
    B_EACCES    =  -13,
    B_EFAULT    =  -14,
    B_EINVAL    =  -22,
    B_ENOSPC    =  -28,
    B_ENOSYS    =  -38,
    B_EPROTO    =  -71,
    B_EMSGSIZE  =  -90,
    B_ECANCELED = -125,
    B_EMEMSTALE = -200,
    B_EPROOF    = -201,
    B_EQUOTA    = -202,
    B_EVERSION  = -203,
    B_EREPLAY   = -204
};

/* ── Boot Mode Flags (oe_boot mode_flags argument) ────────────────────────── */
#define B_MODE_MASK              0x00000003u  /* 0=COLD 1=WARM 2=FORK 3=REPLAY*/
#define B_MODE_F_HOST_ENTROPY    (1u << 8)    /* Mix oe_host_entropy if avail */
#define B_MODE_F_USE_SEED_WIN    (1u << 9)    /* Read seed/caps from SEED win */
#define B_MODE_F_NO_NET          (1u << 10)   /* Force null-net / airgap      */
#define B_MODE_F_ALLOW_WARM      (1u << 11)   /* Permit warm resume policy    */
#define B_MODE_F_STRICT_REPLAY   (1u << 12)   /* Block entropy & net egress   */
#define B_MODE_F_UNTRUSTED_BOE   (1u << 13)   /* Stamp PCR[7] untrusted flag  */

/* ── oe_step Return Word Packing: bits [3:0] state, bits [31:4] hints ─────── */
enum b_step_state {
    B_STEP_IDLE      = 0u,
    B_STEP_YIELD_RUN = 1u,
    B_STEP_WAIT_RING = 2u,
    B_STEP_WAIT_TIME = 3u,
    B_STEP_SNAP_REQ  = 4u,
    B_STEP_HALTED    = 5u,
    B_STEP_PANIC     = 6u
};

#define B_STEP_HINT_FLUSH_SQ     (1u << 4)
#define B_STEP_HINT_NEED_RENDER  (1u << 5)
#define B_STEP_HINT_DIRTY_STORE  (1u << 6)
#define B_STEP_HINT_NET_WAKE     (1u << 7)
#define B_STEP_HINT_QSP_READY    (1u << 8)
#define B_STEP_HINT_EV_PENDING   (1u << 9)

/* ── oe_ring_poll ring_id Selectors ───────────────────────────────────────── */
enum b_ring_id {
    B_RING_EV64   = 0u,   /* Slab OeEv64 telemetry / BSW1 zero-copy ring      */
    B_RING_NINEPX = 1u,   /* Slab NinePxFrame64 RPC / watch ring              */
    B_RING_HOST_C = 2u,   /* B-Ring CQ host completions (b_cqe_t)             */
    B_RING_HOST_S = 3u    /* B-Ring SQ pending host submissions (peek/drain)  */
};

/* ── oe_snap_import Flags ─────────────────────────────────────────────────── */
#define B_SNAP_IMP_BEGIN         (1u << 0)    /* Reset staging buffer         */
#define B_SNAP_IMP_APPEND        (1u << 1)    /* Append chunk                 */
#define B_SNAP_IMP_FINAL         (1u << 2)    /* Verify BOE1+BSC1 & commit    */
#define B_SNAP_IMP_ABORT         (1u << 3)    /* Discard staged import        */
#define B_SNAP_IMP_DRYRUN        (1u << 4)    /* Verify only, no state swap   */
#define B_SNAP_IMP_ONESHOT       (B_SNAP_IMP_BEGIN | B_SNAP_IMP_APPEND | B_SNAP_IMP_FINAL)

/* ── Snapshot Export/Stream Mode Flags (for B_ARENA_SNAP_PREP / B-Ring) ───── */
enum b_snap_flag {
    B_SNAP_F_FULL         = 0x00u,
    B_SNAP_F_DELTA_PRADIX = 0x01u,
    B_SNAP_F_QUERY_SIZE   = 0x02u,
    B_SNAP_F_REPLAY_LOG   = 0x04u,
    B_SNAP_F_STREAM_BEGIN = 0x10u,
    B_SNAP_F_STREAM_NEXT  = 0x20u,
    B_SNAP_F_STREAM_ABORT = 0x40u
};

/* ── oe_arena_ctl Operations (deterministic buffer discovery, zero malloc) ── */
enum b_arena_op {
    B_CTL_ABI_VERSION      = 0u,  /* returns B_ABI_VERSION_WORD               */
    B_CTL_INPUT_OFF        = 1u,  /* offset of 64 KiB input staging buffer    */
    B_CTL_INPUT_CAP        = 2u,  /* byte cap of input staging buffer         */
    B_CTL_OUTPUT_OFF       = 3u,  /* offset of 64 KiB output staging buffer   */
    B_CTL_OUTPUT_CAP       = 4u,  /* byte cap of output staging buffer        */
    B_CTL_REPORT_OFF       = 5u,  /* offset of oe_boot_report_t               */
    B_CTL_REPORT_SIZE      = 6u,  /* sizeof(oe_boot_report_t)                 */
    B_CTL_RING_OFF         = 7u,  /* offset of b_ring_hdr_t                   */
    B_CTL_TELEM_OFF        = 8u,  /* offset of slab OeEv64 ring (Page 1)      */
    B_CTL_SLAB_OFF         = 9u,  /* offset of 256 KiB oe_slab_t (0=native)   */
    B_CTL_SLAB_SIZE        = 10u, /* sizeof(oe_slab_t) (262144)               */
    B_CTL_SCRATCH_OFF      = 11u, /* offset of 16 KiB scratch buffer          */
    B_CTL_SCRATCH_CAP      = 12u, /* byte cap of scratch buffer               */
    B_CTL_SEED_OFF         = 13u, /* offset of 4 KiB seed/opts window         */
    B_CTL_STATUS_OFF       = 14u, /* offset of b_abi_status_t                 */
    B_CTL_SNAP_SIZE        = 15u, /* staged snapshot total bytes              */
    B_CTL_SNAP_ABORT       = 16u, /* clear export & import staging cursors    */
    B_CTL_MEM_GROW_ACK     = 17u, /* bump mem_epoch after memory.grow         */
    B_CTL_SET_HOST_CAPS_LO = 18u, /* set host_caps[31:0]                      */
    B_CTL_SET_HOST_CAPS_HI = 19u, /* set host_caps[63:32]                     */
    B_CTL_SET_T_CLK_NS     = 20u, /* set Spectre-safe clock floor (ns)        */
    B_CTL_SET_ENCLAVE16    = 21u, /* set default enclave16                    */
    B_CTL_SET_MEM_MAX_KIB  = 22u, /* record host memory ceiling (KiB)         */
    B_CTL_HOST_DISPATCH    = 23u, /* pump one SQE/Fast5 host op (arg0=op)     */
    B_CTL_GET_BASE_OFFSET  = 24u, /* linear/arena origin offset (0)           */
    B_CTL_PCR_OFF          = 25u, /* offset of pcr[0][0] in report            */
    B_CTL_PCR_SIZE         = 26u  /* 256 B (8 x 32 B PCR bank)                */
};

/* ── Unified B-Ring Opcodes (Fast5 is strictly isomorphic to 0x02..0x06) ──── */
enum b_ring_op {
    B_OP_NOP        = 0x00u,
    B_OP_9PX        = 0x01u,
    B_OP_NET_IO     = 0x02u,
    B_OP_PERSIST_IO = 0x03u,
    B_OP_SYNTH_RPC  = 0x04u,
    B_OP_PRESENT    = 0x05u,
    B_OP_SUBMOD     = 0x06u,
    B_OP_CTL_EVENT  = 0x07u,
    B_OP_CANCEL     = 0x08u,
    B_OP_DMA_MAP    = 0x09u,
    B_OP_TIMER      = 0x0Au,
    B_OP_SNAP_PULL  = 0x0Bu
};

/* Host Fast5 sub-op enums */
enum b_net_op     { B_NET_BIND = 1, B_NET_SEND = 2, B_NET_RECV = 3,
                    B_NET_CLOSE = 4, B_NET_CTL = 5, B_NET_OVERLAY_INFO = 6 };
enum b_persist_op { B_PER_READ = 1, B_PER_WRITE = 2, B_PER_STAT = 3,
                    B_PER_SYNC = 4, B_PER_LIST = 5, B_PER_DELETE = 6 };
enum b_synth_op   { B_SYN_SUBMIT = 1, B_SYN_POLL = 2, B_SYN_CANCEL = 3,
                    B_SYN_KEY_STATUS = 4, B_SYN_DECIDE = 5 };
enum b_present_k  { B_PRE_TTY_RIO = 0, B_PRE_FB_RGBA = 1, B_PRE_GPU_CMD = 2,
                    B_PRE_AUDIO_PCM = 3, B_PRE_CURSOR_CLIP = 4 };
enum b_submod_op  { B_SUB_VALIDATE_LOAD = 1, B_SUB_CALL_FLAT = 2,
                    B_SUB_UNLOAD = 3, B_SUB_MEM_READ = 4,
                    B_SUB_MEM_WRITE = 5, B_SUB_TRAP_INFO = 6 };
enum b_clk_id     { B_CLK_MONO_NS = 0, B_CLK_WALL_UTC_NS = 1,
                    B_CLK_MONO_RES_NS = 2, B_CLK_WALL_RES_NS = 3 };
enum b_log_level  { B_LOG_TRACE = 0, B_LOG_INFO = 1, B_LOG_WARN = 2,
                    B_LOG_ERR = 3, B_LOG_FATAL = 4, B_LOG_EXIT = 5 };

#define B_KICK_SYNC_FAST         (1 << 0)
#define B_WAIT_EV_RING           (1 << 0)
#define B_WAIT_NET               (1 << 1)
#define B_WAIT_TIMER             (1 << 2)
#define B_WAIT_INPUT             (1 << 3)
#define B_WAIT_SYNTH             (1 << 4)
#define B_WAIT_PERSIST           (1 << 5)

#define B_SQE_F_INLINE           (1u << 0)
#define B_SQE_F_ZERO_COPY        (1u << 1)
#define B_SQE_F_MORE             (1u << 2)
#define B_SQE_F_EOF              (1u << 3)
#define B_SQE_F_NONBLOCK         (1u << 4)
#define B_SQE_F_PROOF_ATT        (1u << 5)
#define B_SQE_F_CLU_HINT         (1u << 6)
#define B_SQE_F_SYNC_FAST        (1u << 7)

#define B_CQE_F_OEEV             (1u << 0)
#define B_CQE_F_MORE             (1u << 1)
#define B_CQE_F_EOF              (1u << 2)
#define B_CQE_F_INLINE           (1u << 3)
#define B_CQE_F_OOB_DROP         (1u << 4)
#define B_CQE_F_MEM_STALE        (1u << 5)

/* ── Wire Structs (Zero Padding, Zero Raw Pointers, Solo First alignas) ───── */
typedef struct {
    alignas(64) uint64_t tag;      /* [0..7]   corr ID (lo32 != OE_MAGIC_OEEV)*/
    uint64_t cap_id;               /* [8..15]  CapSlot64 reference            */
    uint16_t opcode;               /* [16..17] B_OP_*                         */
    uint16_t flags;                /* [18..19] B_SQE_F_*                      */
    uint32_t subop;                /* [20..23] domain sub-op                  */
    uint64_t stream_id;            /* [24..31] persistent stream/fid/cursor   */
    union {
        struct {
            oe_off_t off;          /* [32..35] payload slab-rel oe_off_t      */
            uint32_t len;          /* [36..39] payload byte length            */
            oe_off_t hdr_off;      /* [40..43] optional header oe_off_t       */
            uint32_t hdr_len;      /* [44..47] optional header length         */
            uint64_t offset;       /* [48..55] file offset / deadline_ns      */
            uint64_t auth_mac;     /* [56..63] authoritative epoch / tag      */
        } ext;
        struct {
            uint8_t inline_len;    /* [32]     0..31                          */
            uint8_t inline_data[31]; /* [33..63] inline payload               */
        } imm;
    } u;
} b_sqe_t;
_Static_assert(sizeof(b_sqe_t) == 64u && alignof(b_sqe_t) == 64u, "b_sqe_t == 64B");
_Static_assert(offsetof(b_sqe_t, u.ext.off) == 32u, "b_sqe_t.u.ext.off == 32");
_Static_assert(offsetof(b_sqe_t, u.ext.hdr_off) == 40u, "b_sqe_t.u.ext.hdr_off == 40");
_Static_assert(offsetof(b_sqe_t, u.imm.inline_data) == 33u, "b_sqe_t.u.imm.inline_data == 33");

typedef struct {
    alignas(64) uint64_t tag;      /* [0..7]   matches sqe.tag                */
    uint64_t stream_id;            /* [8..15]  logical stream/fid/cursor      */
    int32_t  result;               /* [16..19] >=0 count/val, <0 b_abi_err    */
    uint16_t flags;                /* [20..21] B_CQE_F_*                      */
    uint16_t opcode_echo;          /* [22..23] echoed B_OP_*                  */
    uint64_t host_seq;             /* [24..31] monotonic host seq             */
    union {
        struct {
            oe_off_t off;          /* [32..35] guest slab offset written      */
            uint32_t len;          /* [36..39] bytes written                  */
            uint64_t aux0;         /* [40..47] peer_cap / file_size / frame   */
            uint64_t aux1;         /* [48..55] tok_cost / csum_lo / sub_flags */
            uint64_t mem_gen;      /* [56..63] mem_epoch observed by host     */
        } ext;
        struct {
            uint8_t inline_len;    /* [32]     0..31                          */
            uint8_t inline_data[31]; /* [33..63] inline reply                 */
        } imm;
    } u;
} b_cqe_t;
_Static_assert(sizeof(b_cqe_t) == 64u && alignof(b_cqe_t) == 64u, "b_cqe_t == 64B");
_Static_assert(offsetof(b_cqe_t, host_seq) == 24u, "b_cqe_t.host_seq == 24");

typedef struct {
    /* Cacheline 0 (0..63): Config + memory epoch */
    alignas(64) uint32_t magic;    /* [0..3]   B_MAGIC_RING                   */
    uint16_t ver;                  /* [4..5]   1                              */
    uint16_t entry_size;           /* [6..7]   64                             */
    uint32_t sq_entries;           /* [8..11]  power of 2 (default 64)        */
    uint32_t cq_entries;           /* [12..15] power of 2 (default 64)        */
    uint32_t sq_mask;              /* [16..19] sq_entries - 1                 */
    uint32_t cq_mask;              /* [20..23] cq_entries - 1                 */
    oe_off_t sq_off;               /* [24..27] arena-relative SQ oe_off_t     */
    oe_off_t cq_off;               /* [28..31] arena-relative CQ oe_off_t     */
    oe_off_t slab_off;             /* [32..35] DMA window oe_off_t            */
    uint32_t slab_len;             /* [36..39] DMA window bytes               */
    uint64_t mem_epoch;            /* [40..47] bumped on memory.grow          */
    uint64_t host_caps_active;     /* [48..55] negotiated host cap mask       */
    uint64_t guest_features;       /* [56..63] feature bitmask                */
    /* Cacheline 1 (64..127): Guest SQ producer */
    uint32_t sq_tail;
    uint32_t sq_flags;
    uint8_t  pad1[56];
    /* Cacheline 2 (128..191): Host SQ consumer */
    uint32_t sq_head;
    uint32_t sq_host_flags;
    uint8_t  pad2[56];
    /* Cacheline 3 (192..255): Host CQ producer */
    uint32_t cq_tail;
    uint32_t cq_dropped;
    uint64_t cq_host_seq;
    uint8_t  pad3[48];
    /* Cacheline 4 (256..319): Guest CQ consumer */
    uint32_t cq_head;
    uint32_t cq_guest_flags;
    uint8_t  pad4[56];
    /* Cachelines 5..7 (320..511): Reserved */
    uint8_t  rsv[192];
} b_ring_hdr_t;
_Static_assert(sizeof(b_ring_hdr_t) == 512u && alignof(b_ring_hdr_t) == 64u,
               "b_ring_hdr_t == 512B");
_Static_assert(offsetof(b_ring_hdr_t, sq_tail) == 64u, "sq_tail == 64");
_Static_assert(offsetof(b_ring_hdr_t, sq_head) == 128u, "sq_head == 128");
_Static_assert(offsetof(b_ring_hdr_t, cq_tail) == 192u, "cq_tail == 192");
_Static_assert(offsetof(b_ring_hdr_t, cq_head) == 256u, "cq_head == 256");

typedef struct {
    alignas(64) uint32_t magic;    /* [0..3]   B_MAGIC_BOOT_CFG               */
    uint16_t abi_major;            /* [4..5]   1                              */
    uint16_t abi_minor;            /* [6..7]   0                              */
    uint8_t  boot_mode;            /* [8]      0=COLD 1=WARM 2=FORK 3=REPLAY  */
    uint8_t  profile_id;           /* [9]      0=P0 1=P1 2=P2                 */
    uint8_t  hash_alg_id;          /* [10]     OE_HASH_BLAKE3_256 (2)         */
    uint8_t  flags;                /* [11]     config flags                   */
    uint32_t mem_max_kib;          /* [12..15] host RAM cap (KiB)             */
    uint64_t host_cap_mask;        /* [16..23] offered host capabilities      */
    oe_off_t boe_off;              /* [24..27] BOE1 / BROM1 image oe_off_t    */
    uint32_t boe_len;              /* [28..31]                                */
    oe_off_t snap_off;             /* [32..35] resume/fork/replay oe_off_t    */
    uint32_t snap_len;             /* [36..39]                                */
    oe_off_t ring_off_in;          /* [40..43] 0=guest selects                */
    oe_off_t ring_off_out;         /* [44..47] output ring oe_off_t           */
    oe_off_t telem_off_out;        /* [48..51] output OeEv64 ring oe_off_t    */
    oe_off_t host_arena_off;       /* [52..55] staging window oe_off_t        */
    uint32_t host_arena_len;       /* [56..59]                                */
    uint32_t sq_entries_hint;      /* [60..63] pow2 (0=default)               */
    uint8_t  root_seed[32];        /* [64..95] boot seed / parent binding     */
    uint8_t  expected_hash[32];    /* [96..127] pinned BLAKE3-256 digest      */
} b_boot_cfg_t;
_Static_assert(sizeof(b_boot_cfg_t) == 128u && alignof(b_boot_cfg_t) == 64u,
               "b_boot_cfg_t == 128B");
_Static_assert(offsetof(b_boot_cfg_t, root_seed) == 64u, "root_seed == 64");

typedef struct {
    alignas(8) uint8_t af;         /* [0]      6=IPv6 4=NAT64 0=BNC_PEER      */
    uint8_t  proto;                /* [1]      17=UDP 6=TCP 58=ICMPv6 253=BNC */
    uint8_t  traffic_class;        /* [2]      0=CTRL 1=RT 2=BULK 3=BE        */
    uint8_t  flags;                /* [3]      header flags                   */
    uint16_t src_enclave;          /* [4..5]   source enclave16               */
    uint16_t dst_enclave;          /* [6..7]   destination enclave16          */
    uint32_t flow_slot;            /* [8..11]  [19:0] flow label [31:20] MTU  */
    uint16_t src_port;             /* [12..13] big-endian port                */
    uint16_t dst_port;             /* [14..15] big-endian port                */
    uint8_t  peer_addr[16];        /* [16..31] fd00:b007:0000:<enc>:<IID64>   */
    uint64_t lease_epoch;          /* [32..39] authoritative u64 lease epoch  */
    uint64_t pkt_len_and_seq;      /* [40..47] [15:0]=len [63:16]=arrival tag */
} b_net_hdr_t;
_Static_assert(sizeof(b_net_hdr_t) == 48u, "b_net_hdr_t == 48B");
_Static_assert(offsetof(b_net_hdr_t, peer_addr) == 16u, "peer_addr == 16");
_Static_assert(offsetof(b_net_hdr_t, lease_epoch) == 32u, "lease_epoch == 32");

typedef struct {
    alignas(64) uint32_t magic;    /* [0..3]   B_MAGIC_SNAP                   */
    uint16_t ver;                  /* [4..5]   1                              */
    uint8_t  hash_alg_id;          /* [6]      OE_HASH_BLAKE3_256 (2)         */
    uint8_t  snap_kind;            /* [7]      0=FULL 1=DELTA 2=REPLAY        */
    uint32_t page_size;            /* [8..11]  4096                           */
    uint32_t page_count;           /* [12..15]                                */
    uint32_t payload_len;          /* [16..19] excludes 64B BFTR footer       */
    uint32_t header_crc32c;        /* [20..23] CRC32C w/[20..23]=0            */
    uint64_t causal_epoch;         /* [24..31] authoritative u64 epoch        */
    uint8_t  state_root[32];       /* [32..63] BLAKE3-256 state commitment    */
} b_snap_hdr_t;
_Static_assert(sizeof(b_snap_hdr_t) == 64u && alignof(b_snap_hdr_t) == 64u,
               "b_snap_hdr_t == 64B");

typedef struct {
    alignas(64) uint32_t magic;    /* [0..3]   B_MAGIC_WASI                   */
    uint16_t wasi_abi_kind;        /* [4..5]   1=P1 2=P2_CORE 3=P3 4=PURE     */
    uint8_t  exec_backend;         /* [6]      0=AUTO 1=HOST 2=INTERP         */
    uint8_t  flags;                /* [7]      policy flags                   */
    uint64_t root_fs_cap;          /* [8..15]  CapSlot64 preopen fd=3         */
    uint64_t net_cap;              /* [16..23] CapSlot64 net cap (0=airgap)   */
    uint32_t mem_limit_pages;      /* [24..27] 64 KiB page cap                */
    uint32_t fuel_per_slice;       /* [28..31] preemption budget              */
    uint8_t  wasm_digest[32];      /* [32..63] BLAKE3-256 module digest       */
} b_wasi_manifest_t;
_Static_assert(sizeof(b_wasi_manifest_t) == 64u && alignof(b_wasi_manifest_t) == 64u,
               "b_wasi_manifest_t == 64B");

/* Deterministic runtime status mirror at B_ARENA_STATUS_OFF (128 B) */
typedef struct {
    alignas(64) uint32_t magic;    /* [0..3]   B_MAGIC_BCTL                   */
    uint32_t abi_version;          /* [4..7]   B_ABI_VERSION_WORD             */
    uint32_t booted;               /* [8..11]  1 iff B6 seal succeeded        */
    uint32_t boot_mode;            /* [12..15] active boot mode (0..3)        */
    int32_t  last_rc;              /* [16..19] last return code               */
    uint32_t mem_max_kib;          /* [20..23] recorded host RAM cap (KiB)    */
    uint64_t step_count;           /* [24..31] cumulative oe_step cycles      */
    uint64_t ns_call_count;        /* [32..39] cumulative oe_ns_call RPCs     */
    uint64_t mem_epoch;            /* [40..47] linear memory grow epoch       */
    uint64_t host_caps;            /* [48..55] active offered host_caps       */
    uint32_t snap_export_len;      /* [56..59] staged export BOE1 length      */
    uint32_t snap_import_len;      /* [60..63] staged import length           */
    uint32_t t_clk_ns;             /* [64..67] configured clock floor (ns)    */
    uint16_t enclave16;            /* [68..69] configured enclave16           */
    uint16_t reserved0;            /* [70..71] MBZ                            */
    uint32_t bnc_packets_stepped;  /* [72..75] packets advanced in oe_step    */
    uint32_t clu_steps_total;      /* [76..79] CLU steps advanced in oe_step  */
    uint32_t last_host_rc;         /* [80..83] low bits of last host import   */
    uint32_t last_trap_code;       /* [84..87] last fault/trap code           */
    uint64_t logical_tick;         /* [88..95] deterministic logical tick     */
    uint64_t reserved1[4];         /* [96..127] MBZ                           */
} b_abi_status_t;
_Static_assert(sizeof(b_abi_status_t) == 128u && alignof(b_abi_status_t) == 64u,
               "b_abi_status_t == 128B");

/* ── Native C17 Host Hook Table (Zero WASM Import Overhead on Native) ─────── */
/* Never stored inside OES1 slab or rings; lives strictly in host control.    */
typedef struct {
    void *user;
    /* Core5 */
    int32_t (*ring_kick)(void *user, int32_t sq_count, int32_t flags);
    int64_t (*host_clock)(void *user, int32_t clk_id);
    int32_t (*host_entropy)(void *user, uint32_t dst_off, uint32_t len);
    int32_t (*host_log_trap)(void *user, int32_t level, int32_t code,
                             uint32_t msg_off, uint32_t msg_len);
    int32_t (*host_wait)(void *user, int64_t timeout_ns, int32_t wait_mask);
    /* Fast5 */
    int32_t (*host_net_io)(void *user, int32_t op, uint64_t cap_id,
                           uint32_t hdr_off, uint32_t hdr_len,
                           uint32_t buf_off, uint32_t buf_len);
    int32_t (*host_persist_io)(void *user, int32_t op,
                               uint32_t key_off, uint32_t key_len,
                               uint64_t off, uint32_t buf_off, uint32_t buf_len);
    int32_t (*host_synth_rpc)(void *user, int32_t op, uint64_t cap_id,
                              uint32_t req_off, uint32_t req_len,
                              uint32_t resp_off, uint32_t resp_cap);
    int32_t (*host_present)(void *user, int32_t surface_id, int32_t kind,
                            uint32_t cmd_off, uint32_t cmd_len);
    int32_t (*host_submod)(void *user, int32_t op, int32_t mod_id,
                           uint32_t off, uint32_t len, int32_t aux);
} oe_host_table_t;

/* ── Import/Export Attributes (wasm32 module "b" vs native C17 table) ─────── */
#if defined(__wasm__) && !defined(B_ABI_NATIVE_HOST_TABLE)
#  define B_ABI_IMPORT(nm) __attribute__((import_module("b"), import_name(nm)))
#  define B_ABI_EXPORT(nm) __attribute__((export_name(nm)))
#else
#  define B_ABI_IMPORT(nm)
#  define B_ABI_EXPORT(nm)
#endif

/* ── 10 Host Imports under module "b" (Core5 + Fast5) ─────────────────────── */
B_ABI_IMPORT("oe_ring_kick")
int32_t oe_ring_kick(int32_t sq_count, int32_t flags);

B_ABI_IMPORT("oe_host_clock")
int64_t oe_host_clock(int32_t clk_id);

B_ABI_IMPORT("oe_host_entropy")
int32_t oe_host_entropy(uint32_t dst_off, uint32_t len);

B_ABI_IMPORT("oe_host_log_trap")
int32_t oe_host_log_trap(int32_t level, int32_t code,
                         uint32_t msg_off, uint32_t msg_len);

B_ABI_IMPORT("oe_host_wait")
int32_t oe_host_wait(int64_t timeout_ns, int32_t wait_mask);

B_ABI_IMPORT("oe_host_net_io")
int32_t oe_host_net_io(int32_t op, uint64_t cap_id,
                       uint32_t hdr_off, uint32_t hdr_len,
                       uint32_t buf_off, uint32_t buf_len);

B_ABI_IMPORT("oe_host_persist_io")
int32_t oe_host_persist_io(int32_t op, uint32_t key_off, uint32_t key_len,
                           uint64_t off, uint32_t buf_off, uint32_t buf_len);

B_ABI_IMPORT("oe_host_synth_rpc")
int32_t oe_host_synth_rpc(int32_t op, uint64_t cap_id,
                          uint32_t req_off, uint32_t req_len,
                          uint32_t resp_off, uint32_t resp_cap);

B_ABI_IMPORT("oe_host_present")
int32_t oe_host_present(int32_t surface_id, int32_t kind,
                        uint32_t cmd_off, uint32_t cmd_len);

B_ABI_IMPORT("oe_host_submod")
int32_t oe_host_submod(int32_t op, int32_t mod_id,
                       uint32_t off, uint32_t len, int32_t aux);

/* ── 7 Canonical Guest Exports ────────────────────────────────────────────── */
B_ABI_EXPORT("oe_boot")
int32_t oe_boot(uint32_t rom_off, uint32_t rom_len,
                uint32_t boe_off, uint32_t boe_len,
                uint32_t mode_flags);

B_ABI_EXPORT("oe_step")
int32_t oe_step(uint32_t budget_steps);

B_ABI_EXPORT("oe_ns_call")
int32_t oe_ns_call(uint32_t req_off, uint32_t req_len,
                   uint32_t resp_off, uint32_t resp_cap);

B_ABI_EXPORT("oe_ring_poll")
int32_t oe_ring_poll(uint32_t ring_id, uint32_t out_off, uint32_t out_cap);

B_ABI_EXPORT("oe_snap_export")
int32_t oe_snap_export(uint32_t cursor, uint32_t out_off, uint32_t out_cap);

B_ABI_EXPORT("oe_snap_import")
int32_t oe_snap_import(uint32_t chunk_off, uint32_t chunk_len, uint32_t flags);

B_ABI_EXPORT("oe_arena_ctl")
int32_t oe_arena_ctl(uint32_t op, uint32_t arg0, uint32_t arg1);

/* ── Native Host Control & Bounds-Checked Arena Accessors (Non-WASM Export) ─ */
void     b_abi_set_host_table(const oe_host_table_t *tbl);
uint8_t *b_abi_arena_ptr(uint32_t off, uint32_t len);
uint8_t *b_abi_slab_ptr(void);

#endif /* BOOTSTRAP_B_ABI_H */
