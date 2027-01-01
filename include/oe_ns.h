/*
 * bootstrap v0.1 — Plan 9 9PX 10+1 Root Namespace & Wire Protocol
 * Zero malloc · zero libc · zero float · zero __int128 · zero raw pointers in wire
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_NS_H
#define BOOTSTRAP_OE_NS_H

#include "oe_abi.h"

/* ── Canonical Protocol Version, Sizes & Bounds ───────────────────────────── */
#define OE_NS_VER_1                    1u
#define OE_NS_FRAME_BYTES              64u
#define OE_NS_STREAM_BYTES             72u
#define OE_NS_MAX_PATH                 64u
#define OE_NS_MAX_DEPTH                8u
#define OE_NS_ROOT_COUNT               10u
#define OE_NS_BOOT_ROOT_COUNT          11u
#define OE_NS_MAX_MOUNTS               24u
#define OE_NS_MAX_PROVIDERS            24u
#define OE_NS_MAX_FIDS                 24u
#define OE_NS_MAX_VIEWS                4u
#define OE_NS_MAX_WATCHERS             8u
#define OE_NS_WATCH_Q_CAP              8u
#define OE_NS_TELEPORT_DEFAULT_BYTES   1024u
#define OE_NS_NOFID                    0xFFFFFFFFu

#define OE_NS_PATH_BIOS                "/bios"
#define OE_NS_PATH_TELEPORT            "/snap/teleport"

/* ── Canonical 10+1 Root Namespace IDs ────────────────────────────────────── */
enum oe_ns_root_id {
    OE_NS_ROOT_CTL   = 0u,   /* /ctl   (M_LOCKED_SYSTEM)                      */
    OE_NS_ROOT_NS    = 1u,   /* /ns    (M_LOCKED_SYSTEM)                      */
    OE_NS_ROOT_CLU   = 2u,   /* /clu                                          */
    OE_NS_ROOT_NET   = 3u,   /* /net                                          */
    OE_NS_ROOT_KEY   = 4u,   /* /key   (M_LOCKED_SYSTEM)                      */
    OE_NS_ROOT_PROOF = 5u,   /* /proof (M_LOCKED_SYSTEM)                      */
    OE_NS_ROOT_PROC  = 6u,   /* /proc                                         */
    OE_NS_ROOT_MEM   = 7u,   /* /mem                                          */
    OE_NS_ROOT_SNAP  = 8u,   /* /snap                                         */
    OE_NS_ROOT_SYNTH = 9u,   /* /synth                                        */
    OE_NS_ROOT_BIOS  = 10u   /* /bios  (M_LOCKED_SYSTEM | M_BOOT_ONLY, B6)    */
};

/* ── 9PX v1 Opcodes (even=T*, odd=R*, 0xFF=Rerror) ────────────────────────── */
enum oe_9px_op {
    OE_9PX_TVERSION = 0x00u, OE_9PX_RVERSION = 0x01u,
    OE_9PX_TATTACH  = 0x02u, OE_9PX_RATTACH  = 0x03u,
    OE_9PX_TWALK    = 0x04u, OE_9PX_RWALK    = 0x05u,
    OE_9PX_TOPEN    = 0x06u, OE_9PX_ROPEN    = 0x07u,
    OE_9PX_TREAD    = 0x0Au, OE_9PX_RREAD    = 0x0Bu,
    OE_9PX_TWRITE   = 0x0Cu, OE_9PX_RWRITE   = 0x0Du,
    OE_9PX_TCLUNK   = 0x0Eu, OE_9PX_RCLUNK   = 0x0Fu,
    OE_9PX_TSTAT    = 0x12u, OE_9PX_RSTAT    = 0x13u,
    OE_9PX_TMOUNT   = 0x14u, OE_9PX_RMOUNT   = 0x15u,
    OE_9PX_TUNMOUNT = 0x16u, OE_9PX_RUNMOUNT = 0x17u,
    OE_9PX_TCLONE   = 0x1Cu, OE_9PX_RCLONE   = 0x1Du,
    OE_9PX_TAUTH    = 0x2Au, OE_9PX_RAUTH    = 0x2Bu,
    OE_9PX_RERROR   = 0xFFu
};

/* ── Frame Header Codecs (ver_mode = (ver << 4) | codec) ──────────────────── */
#define OE_9PX_CODEC_BIN               0u
#define OE_9PX_CODEC_TXT               1u
#define OE_9PX_CODEC_BKIR              2u
#define OE_9PX_CODEC_RAW               3u

#define OE_9PX_VER_MODE(ver, codec) \
    ((uint8_t)((((uint32_t)(ver) & 0x0Fu) << 4) | ((uint32_t)(codec) & 0x0Fu)))

/* ── Open Flags (NinePxHdr.flags on Topen/Tread/Twrite) ───────────────────── */
#define OE_NS_O_READ                   0x0001u
#define OE_NS_O_WRITE                  0x0002u
#define OE_NS_O_WATCH                  0x0100u

/* ── Mount Flags (NinePxHdr.flags on Tmount and mount records) ────────────── */
#define OE_NS_M_BEFORE                 0x0001u
#define OE_NS_M_AFTER                  0x0002u
#define OE_NS_M_REPL                   0x0004u
#define OE_NS_M_CREATE                 0x0008u
#define OE_NS_M_LOCKED_SYSTEM          0x0040u
#define OE_NS_M_BIND                   0x0080u
#define OE_NS_M_BOOT_ONLY              0x0100u

/* ── Node & Watcher Flags ─────────────────────────────────────────────────── */
#define OE_NS_NODE_F_DIR               0x0001u
#define OE_NS_NODE_F_READONLY          0x0002u
#define OE_NS_NODE_F_RESTRICTED        0x0004u

#define OE_NS_WEV_F_COALESCED          0x01u

/* ── Capability Rights Bitmask (low bits match BSC1_R_* in oe_vm.h) ───────── */
#define OE_NS_R_READ                   (1ULL << 0)
#define OE_NS_R_WRITE                  (1ULL << 1)
#define OE_NS_R_EXEC                   (1ULL << 2)
#define OE_NS_R_WALK                   (1ULL << 3)
#define OE_NS_R_STAT                   (1ULL << 4)
#define OE_NS_R_MOUNT                  (1ULL << 5)
#define OE_NS_R_UNIQUE_LEASE           (1ULL << 11)
#define OE_NS_R_WATCH                  (1ULL << 12)
#define OE_NS_R_CLONE                  (1ULL << 13)
#define OE_NS_R_OVERRIDE               (1ULL << 16)

#define OE_NS_R_ALL_USER \
    (OE_NS_R_READ | OE_NS_R_WRITE | OE_NS_R_WALK | OE_NS_R_STAT | \
     OE_NS_R_MOUNT | OE_NS_R_WATCH | OE_NS_R_CLONE)

/* ── Canonical 9PX Status & Error Codes ───────────────────────────────────── */
enum oe_ns_err {
    OE_NS_OK             = 0,
    OE_NS_E_BADFRAME     = 1,
    OE_NS_E_BADOP        = 2,
    OE_NS_E_BADFID       = 3,
    OE_NS_E_DENIED       = 4,   /* Uniform unauthorized / restricted error    */
    OE_NS_E_NOTFOUND     = 5,
    OE_NS_E_EXISTS       = 6,
    OE_NS_E_SHADOW       = 7,   /* M_LOCKED_SYSTEM or unmounted /bios guard   */
    OE_NS_E_STALE_EPOCH  = 12,
    OE_NS_E_NOMEM        = 14,
    OE_NS_E_BOUNDS       = 17,
    OE_NS_E_BAD_CRC      = 19,
    OE_NS_E_PATH_INVALID = 20,
    OE_NS_E_BAD_ARG      = 25
};

/* ── Compact 32B Stat & Watch Event Payloads (Fit in NinePxFrame64.fast_slot) */
typedef struct {
    uint64_t qid_path;          /* [0..7]   monotone object ID                */
    uint64_t size;              /* [8..15]  byte length (or cursor size)      */
    uint64_t eff_rights;        /* [16..23] 3-way meet effective rights       */
    uint32_t mount_id;          /* [24..27] owning mount slot ID              */
    uint16_t mount_flags;       /* [28..29] OE_NS_M_*                         */
    uint16_t node_flags;        /* [30..31] OE_NS_NODE_F_*                    */
} oe_ns_stat_t;
_Static_assert(sizeof(oe_ns_stat_t) == 32u, "oe_ns_stat_t == 32B");

typedef struct {
    uint64_t epoch;             /* [0..7]   authoritative u64 epoch           */
    uint32_t seq;               /* [8..11]  monotonic watcher event seq       */
    uint32_t path_crc32c;       /* [12..15] Castagnoli CRC32C of event path   */
    uint32_t bytes;             /* [16..19] bytes written (0 for mount/unmnt) */
    uint32_t mount_id;          /* [20..23] affected mount_id (0xFFFFFFFF=n/a)*/
    uint8_t  op;                /* [24]     9PX opcode triggering event       */
    uint8_t  flags;             /* [25]     OE_NS_WEV_F_*                     */
    uint16_t view_id;           /* [26..27] namespace view ID                 */
    uint32_t reserved;          /* [28..31] MBZ                               */
} oe_ns_watch_ev_t;
_Static_assert(sizeof(oe_ns_watch_ev_t) == 32u, "oe_ns_watch_ev_t == 32B");

/* ── Capability & Virtual Provider Callback Hooks (Zero Circular Coupling) ── */
typedef bool (*oe_ns_cap_check_fn)(void *cap_ctx,
                                   uint64_t cap_id,
                                   uint64_t epoch,
                                   uint64_t req_rights,
                                   const char *path,
                                   uint32_t path_len,
                                   uint64_t *out_eff_rights);

typedef int32_t (*oe_ns_read_fn)(void *user,
                                 const char *path,
                                 uint32_t path_len,
                                 uint64_t offset,
                                 uint8_t *out_buf,
                                 uint32_t count,
                                 uint32_t *out_nread);

typedef int32_t (*oe_ns_write_fn)(void *user,
                                  const char *path,
                                  uint32_t path_len,
                                  uint64_t offset,
                                  const uint8_t *in_buf,
                                  uint32_t count,
                                  uint32_t *out_nwritten);

typedef int32_t (*oe_ns_stat_fn)(void *user,
                                 const char *path,
                                 uint32_t path_len,
                                 uint64_t *out_size,
                                 uint16_t *out_node_flags);

typedef struct {
    oe_ns_read_fn  read;
    oe_ns_write_fn write;
    oe_ns_stat_fn  stat;
    void          *user;
} oe_ns_provider_t;

/* ── Internal Fixed-Capacity Table Entries (Zero Heap, Zero Padding) ──────── */
typedef struct {
    uint64_t mount_cap;
    uint32_t mount_id;
    uint32_t qid_path;
    uint16_t flags;
    uint16_t prio;
    uint8_t  active;
    uint8_t  view_id;
    uint8_t  path_len;
    uint8_t  src_len;
    char     path[OE_NS_MAX_PATH];
    char     src_path[OE_NS_MAX_PATH];
} oe_ns_mount_t;

typedef struct {
    uint64_t       node_cap;
    oe_ns_read_fn  read;
    oe_ns_write_fn write;
    oe_ns_stat_fn  stat;
    void          *user;
    uint32_t       node_id;
    uint16_t       node_flags;
    uint8_t        active;
    uint8_t        path_len;
    char           path[OE_NS_MAX_PATH];
} oe_ns_prov_ent_t;

typedef struct {
    uint64_t cap_id;
    uint64_t eff_rights;
    uint64_t qid_path;
    uint32_t fid;
    uint32_t mount_id;
    uint32_t watcher_idx;       /* 0xFFFFFFFFu when unattached                */
    uint32_t reserved;          /* MBZ (keeps exact 8B alignment)             */
    uint16_t open_flags;
    uint8_t  active;
    uint8_t  is_auth;
    uint8_t  is_open;
    uint8_t  view_id;
    uint8_t  path_len;
    uint8_t  rsv0;
    char     path[OE_NS_MAX_PATH];
} oe_ns_fid_t;

typedef struct {
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    uint32_t next_seq;
    uint32_t fid;
    uint8_t  active;
    uint8_t  view_id;
    uint8_t  path_len;
    uint8_t  rsv0;
    char     path[OE_NS_MAX_PATH];
    oe_ns_watch_ev_t q[OE_NS_WATCH_Q_CAP];
} oe_ns_watcher_t;

typedef struct {
    uint64_t epoch;
    uint64_t next_qid;
    uint64_t root_cap_id;
    uint64_t root_rights;
    uint64_t teleport_cursor;
    oe_ns_cap_check_fn cap_check;
    void              *cap_ctx;
    uint8_t           *teleport_buf;
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t           pad_w32;
#endif
    uint32_t           teleport_cap;
    uint32_t           teleport_len;
    uint32_t           next_mount_id;
    uint32_t           next_node_id;
    uint32_t           mount_count;
    uint32_t           bios_unmounted;
    uint32_t           view_used_mask;
    uint32_t           view_bios_dead_mask;
    oe_ns_mount_t      mounts[OE_NS_MAX_MOUNTS];
    oe_ns_prov_ent_t   provs[OE_NS_MAX_PROVIDERS];
    oe_ns_fid_t        fids[OE_NS_MAX_FIDS];
    oe_ns_watcher_t    watchers[OE_NS_MAX_WATCHERS];
    uint8_t            teleport_inline[OE_NS_TELEPORT_DEFAULT_BYTES];
} oe_ns_t;

/* ── Exported C API (src/core/ns_9px.c) ───────────────────────────────────── */

/* Lifecycle, B6 /bios unmount, hooks & provider registration */
int32_t oe_ns_init(oe_ns_t *ns, uint64_t root_cap_id, uint64_t root_rights);
void    oe_ns_bind_cap_hook(oe_ns_t *ns, oe_ns_cap_check_fn fn, void *cap_ctx);
int32_t oe_ns_bind_teleport(oe_ns_t *ns, uint8_t *buf, uint32_t cap);
int32_t oe_ns_unmount_bios(oe_ns_t *ns);
int32_t oe_ns_register_provider(oe_ns_t *ns, const char *path,
                                uint64_t node_cap, uint16_t node_flags,
                                const oe_ns_provider_t *prov);
int32_t oe_ns_clone(const oe_ns_t *parent, oe_ns_t *child,
                    uint64_t atten_caps, const char *seal_prefix);
void    oe_ns_notify(oe_ns_t *ns, uint8_t view_id, const char *path,
                     uint32_t path_len, uint8_t op, uint32_t bytes,
                     uint32_t mount_id);

/* Canonical ASCII path validation (rejects ., .., //, trailing /, \, NUL, ctrl, non-ASCII) */
bool    oe_ns_path_valid(const char *path, uint32_t len);

/* Exact 64B NinePxFrame64 & 72B OE_MAGIC_9PX1+CRC32C stream codecs */
uint32_t oe_ns_crc32c(uint32_t init, const uint8_t *buf, uint32_t len);
void     oe_ns_frame_encode(const ninepx_frame64_t *f, uint8_t out64[64]);
int32_t  oe_ns_frame_decode(const uint8_t in64[64], ninepx_frame64_t *out);
void     oe_ns_stream_encode(const ninepx_frame64_t *f, uint8_t out72[72]);
int32_t  oe_ns_stream_decode(const uint8_t in72[72], ninepx_frame64_t *out);

/*
 * fast_slot[32] LE layout by opcode (body optional when noted):
 *   Rerror  : [0..1]=err_code [2]=OE_DOM_NS [3..15]=0 (payload_len=16)
 *   Tversion: [0..3]=max_body (0=default)
 *   Rversion: [0..3]=max_body [4]=BLAKE3_ALG [5]=VER_1 [6..7]=mount_count
 *   Tauth   : [0..7]=req_rights_mask (0=full cap)
 *   Rauth   : [0..7]=eff_rights [8..15]=epoch
 *   Tattach : [0..7]=req_rights_mask [8..11]=auth_fid(NOFID=direct)
 *   Rattach : [0..7]=eff_rights [8..15]=epoch [16..19]=view_id
 *   Twalk   : [0..3]=newfid [4..11]=req_mask [12..31]=inline path if body==NULL
 *   Rwalk   : [0..3]=newfid [4..11]=eff_rights [12..19]=qid_path [20..23]=mnt_id
 *   Topen   : hdr.flags=O_READ|O_WRITE|O_WATCH
 *   Ropen   : [0..7]=eff_rights [8..11]=watcher_id(NOFID=none) [12..15]=flags
 *   Tread   : [0..7]=offset [8..11]=count (hdr.flags may add O_WATCH)
 *   Rread   : [0..3]=nread [4..11]=offset [12..15]=coalesced (data in out_body,
 *             or fast_slot[0..nread-1] if out_body==NULL && count<=32)
 *   Twrite  : [0..7]=offset (data in in_body, or fast_slot[8..31] if <=24B)
 *   Rwrite  : [0..3]=nwritten [4..11]=epoch
 *   Tclone  : [0..3]=newfid [4..11]=atten_caps (optional seal_prefix in in_body)
 *   Rclone  : [0..3]=newfid [4..7]=view_id [8..15]=child_caps [16..23]=epoch
 *   Tmount  : [0..3]=src_fid(M_BIND) [4..11]=mount_cap (target path in in_body)
 *   Rmount  : [0..3]=mnt_id [4..11]=eff_mnt_cap
 *   Tunmount: [0..3]=mnt_id (when payload_len==0) or target path in in_body
 *   Rstat   : fast_slot[0..31]=oe_ns_stat_t (also copied to out_body if >=32B)
 */

/* Full 9PX RPC dispatcher (Tversion, Tauth, Tattach, Twalk, Topen, Tread,
 * Twrite, Tclunk, Tclone, Tmount, Tunmount, Tstat) */
int32_t oe_ns_dispatch(oe_ns_t *ns,
                       const ninepx_frame64_t *req,
                       const uint8_t *in_body,
                       uint32_t in_body_len,
                       ninepx_frame64_t *resp,
                       uint8_t *out_body,
                       uint32_t out_body_cap);

#endif /* BOOTSTRAP_OE_NS_H */
