/*
 * bootstrap v0.1 — B-ABI v1.0 Collapsed WASM Host/Guest Export Layer
 * Exact 1 non-shared env.memory + 10 "b".* host imports + 7 guest exports
 * Zero heap · zero libc · zero float · zero __int128 · zero raw slab pointers
 * All large state (oe_slab_t, oe_ns_t, oe_cap_table_t, snap bufs) in .bss
 */
#include "b_abi.h"
#include "oe_bios.h"
#include "oe_cap.h"
#include "oe_clu.h"
#include "oe_crypto.h"
#include "oe_net.h"
#include "oe_ns.h"
#include "oe_slab.h"
#include "oe_vm.h"

/* ── Static Configuration & Sizing Bounds (0 B in .wasm file) ─────────────── */
#define B_SNAP_MAX_BYTES         65536u
#define B_SNAP_CERT_MAX          16384u
#define B_STEP_MAX_BUDGET        4096u
#define B_NS_SNAP_BYTES          64u
#define B_NET_SNAP_BYTES         (sizeof(oe_bnc_shaper_t) + sizeof(oe_bnc_metrics_t))
#define B_APAG_META_BYTES        (sizeof(oe_boot_report_t) + sizeof(oe_machine_t))
#define B_APAG_RING_BYTES        (OE_SLAB_PAGE_BYTES * 2u)
#define B_APAG_TOTAL_BYTES       (B_APAG_META_BYTES + B_APAG_RING_BYTES)

_Static_assert(sizeof(oe_boot_report_t) <= B_ARENA_REPORT_CAP,
               "oe_boot_report_t fits B_ARENA_REPORT_CAP");
_Static_assert(sizeof(b_abi_status_t) <= B_ARENA_STATUS_CAP,
               "b_abi_status_t fits B_ARENA_STATUS_CAP");
_Static_assert(sizeof(b_ring_hdr_t) + (B_ABI_RING_SLOTS * 64u * 2u) <= B_ARENA_RING_CAP,
               "B-Ring fits B_ARENA_RING_CAP");
_Static_assert(B_APAG_TOTAL_BYTES < B_SNAP_MAX_BYTES,
               "APAG snapshot fits B_SNAP_MAX_BYTES");

/* ── Static Linear-Memory State (.bss only; never allocated on WASM stack) ── */
static alignas(64) uint8_t     g_arena[B_ARENA_TOTAL_BYTES];
static oe_slab_t               g_slab;
static oe_ns_t                 g_ns;
static oe_cap_table_t          g_caps;
static oe_key_vault_t          g_keys;
static oe_clu_ctx_t            g_clu_ctx;
static oe_bnc_shaper_t         g_net_shaper;
static oe_nat64_table_t        g_nat64;

/* Snapshot staging (atomic BOE1 pull-chunk export & streaming import) */
static alignas(64) uint8_t     g_snap_exp_buf[B_SNAP_MAX_BYTES];
static alignas(64) uint8_t     g_snap_imp_buf[B_SNAP_MAX_BYTES];
static alignas(64) uint8_t     g_boot_cert[B_SNAP_CERT_MAX];
static alignas(64) uint8_t     g_apag_stage[B_APAG_TOTAL_BYTES];
static boe1_parsed_t           g_snap_parsed;
static oe_boot_report_t        g_tmp_rep;
static bsw1_core_t             g_tmp_wits[4];

static uint32_t                g_snap_exp_len;
static uint32_t                g_snap_imp_len;
static uint32_t                g_boot_cert_len;
static uint64_t                g_root_cap_id;
static uint64_t                g_cfg_host_caps;
static uint32_t                g_cfg_t_clk_ns;
static uint32_t                g_cfg_mem_max_kib;
static uint16_t                g_cfg_enclave16;
static uint8_t                 g_cfg_inited;
static uint8_t                 g_booted;
static uint8_t                 g_host_caps_custom;

/* ── Native Host Hook Table (unused on pure wasm32 module "b" builds) ─────── */
#if !defined(__wasm__) || defined(B_ABI_NATIVE_HOST_TABLE)
static oe_host_table_t g_host_tbl;

void b_abi_set_host_table(const oe_host_table_t *tbl) {
    if (tbl == NULL) {
        oe_memset(&g_host_tbl, 0, sizeof(g_host_tbl));
    } else {
        oe_memcpy(&g_host_tbl, tbl, sizeof(g_host_tbl));
    }
}

int32_t oe_ring_kick(int32_t sq_count, int32_t flags) {
    if (g_host_tbl.ring_kick != NULL) {
        return g_host_tbl.ring_kick(g_host_tbl.user, sq_count, flags);
    }
    (void)sq_count; (void)flags;
    return 0;
}

int64_t oe_host_clock(int32_t clk_id) {
    if (g_host_tbl.host_clock != NULL) {
        return g_host_tbl.host_clock(g_host_tbl.user, clk_id);
    }
    (void)clk_id;
    return -1;
}

int32_t oe_host_entropy(uint32_t dst_off, uint32_t len) {
    if (g_host_tbl.host_entropy != NULL) {
        return g_host_tbl.host_entropy(g_host_tbl.user, dst_off, len);
    }
    (void)dst_off; (void)len;
    return B_ENOSYS;
}

int32_t oe_host_log_trap(int32_t level, int32_t code,
                         uint32_t msg_off, uint32_t msg_len) {
    if (g_host_tbl.host_log_trap != NULL) {
        return g_host_tbl.host_log_trap(g_host_tbl.user, level, code,
                                        msg_off, msg_len);
    }
    (void)level; (void)code; (void)msg_off; (void)msg_len;
    return 0;
}

int32_t oe_host_wait(int64_t timeout_ns, int32_t wait_mask) {
    if (g_host_tbl.host_wait != NULL) {
        return g_host_tbl.host_wait(g_host_tbl.user, timeout_ns, wait_mask);
    }
    (void)timeout_ns; (void)wait_mask;
    return B_EAGAIN;
}

int32_t oe_host_net_io(int32_t op, uint64_t cap_id,
                       uint32_t hdr_off, uint32_t hdr_len,
                       uint32_t buf_off, uint32_t buf_len) {
    if (g_host_tbl.host_net_io != NULL) {
        return g_host_tbl.host_net_io(g_host_tbl.user, op, cap_id,
                                      hdr_off, hdr_len, buf_off, buf_len);
    }
    (void)op; (void)cap_id; (void)hdr_off; (void)hdr_len;
    (void)buf_off; (void)buf_len;
    return B_ENOSYS;
}

int32_t oe_host_persist_io(int32_t op, uint32_t key_off, uint32_t key_len,
                           uint64_t off, uint32_t buf_off, uint32_t buf_len) {
    if (g_host_tbl.host_persist_io != NULL) {
        return g_host_tbl.host_persist_io(g_host_tbl.user, op, key_off, key_len,
                                          off, buf_off, buf_len);
    }
    (void)op; (void)key_off; (void)key_len;
    (void)off; (void)buf_off; (void)buf_len;
    return B_ENOSYS;
}

int32_t oe_host_synth_rpc(int32_t op, uint64_t cap_id,
                          uint32_t req_off, uint32_t req_len,
                          uint32_t resp_off, uint32_t resp_cap) {
    if (g_host_tbl.host_synth_rpc != NULL) {
        return g_host_tbl.host_synth_rpc(g_host_tbl.user, op, cap_id,
                                         req_off, req_len, resp_off, resp_cap);
    }
    (void)op; (void)cap_id; (void)req_off; (void)req_len;
    (void)resp_off; (void)resp_cap;
    return B_ENOSYS;
}

int32_t oe_host_present(int32_t surface_id, int32_t kind,
                        uint32_t cmd_off, uint32_t cmd_len) {
    if (g_host_tbl.host_present != NULL) {
        return g_host_tbl.host_present(g_host_tbl.user, surface_id, kind,
                                       cmd_off, cmd_len);
    }
    (void)surface_id; (void)kind; (void)cmd_off; (void)cmd_len;
    return B_ENOSYS;
}

int32_t oe_host_submod(int32_t op, int32_t mod_id,
                       uint32_t off, uint32_t len, int32_t aux) {
    if (g_host_tbl.host_submod != NULL) {
        return g_host_tbl.host_submod(g_host_tbl.user, op, mod_id,
                                      off, len, aux);
    }
    (void)op; (void)mod_id; (void)off; (void)len; (void)aux;
    return B_ENOSYS;
}
#else
void b_abi_set_host_table(const oe_host_table_t *tbl) {
    (void)tbl;
}
#endif

/* ── Address / Arena Helpers (Linear-Memory Byte Offsets on wasm32) ───────── */
static uint32_t b_pub_off(uint32_t rel_off) {
#if defined(__wasm__)
    return (uint32_t)(uintptr_t)&g_arena[0] + rel_off;
#else
    return rel_off;
#endif
}

static uint32_t b_pub_slab_off(void) {
#if defined(__wasm__)
    return (uint32_t)(uintptr_t)&g_slab.bytes[0];
#else
    return 0u;
#endif
}

static bool b_to_rel(uint32_t pub_off, uint32_t len, uint32_t *out_rel) {
#if defined(__wasm__)
    uint32_t base = (uint32_t)(uintptr_t)&g_arena[0];
    if (pub_off < base) {
        return false;
    }
    uint32_t rel = pub_off - base;
#else
    uint32_t rel = pub_off;
#endif
    if (rel > B_ARENA_TOTAL_BYTES || len > (B_ARENA_TOTAL_BYTES - rel)) {
        return false;
    }
    *out_rel = rel;
    return true;
}

uint8_t *b_abi_arena_ptr(uint32_t off, uint32_t len) {
    uint32_t rel = 0u;
    if (!b_to_rel(off, len, &rel)) {
        return NULL;
    }
    return g_arena + rel;
}

uint8_t *b_abi_slab_ptr(void) {
    return g_slab.bytes;
}

static b_abi_status_t *b_status(void) {
    return (b_abi_status_t *)(void *)(g_arena + B_ARENA_STATUS_OFF);
}

static oe_boot_report_t *b_report(void) {
    return (oe_boot_report_t *)(void *)(g_arena + B_ARENA_REPORT_OFF);
}

static b_ring_hdr_t *b_ring(void) {
    return (b_ring_hdr_t *)(void *)(g_arena + B_ARENA_RING_HDR_OFF);
}

static b_sqe_t *b_sq_slot(uint32_t idx) {
    return (b_sqe_t *)(void *)(g_arena + B_ARENA_RING_SQ_OFF +
                               ((idx & B_ABI_RING_MASK) * 64u));
}

static b_cqe_t *b_cq_slot(uint32_t idx) {
    return (b_cqe_t *)(void *)(g_arena + B_ARENA_RING_CQ_OFF +
                               ((idx & B_ABI_RING_MASK) * 64u));
}

static void b_ensure_cfg(void) {
    if (g_cfg_inited != 0u) {
        return;
    }
    g_cfg_inited = 1u;
    g_cfg_host_caps = OE_CAP_DEFAULT_ALL;
#if defined(__wasm__)
    g_cfg_t_clk_ns = 100000u;   /* Browser Spectre-safe 100 us floor */
#else
    g_cfg_t_clk_ns = 1000u;     /* Native 1 us floor                 */
#endif
    g_cfg_mem_max_kib = 4096u;
    g_cfg_enclave16 = 0u;
    b_abi_status_t *st = b_status();
    oe_memset(st, 0, sizeof(*st));
    st->magic = B_MAGIC_BCTL;
    st->abi_version = B_ABI_VERSION_WORD;
    st->t_clk_ns = g_cfg_t_clk_ns;
    st->mem_max_kib = g_cfg_mem_max_kib;
    st->host_caps = g_cfg_host_caps;
}

static void b_ring_init(uint64_t host_caps) {
    b_ring_hdr_t *rh = b_ring();
    oe_memset(g_arena + B_ARENA_RING_OFF, 0, B_ARENA_RING_CAP);
    rh->magic = B_MAGIC_RING;
    rh->ver = 1u;
    rh->entry_size = 64u;
    rh->sq_entries = B_ABI_RING_SLOTS;
    rh->cq_entries = B_ABI_RING_SLOTS;
    rh->sq_mask = B_ABI_RING_MASK;
    rh->cq_mask = B_ABI_RING_MASK;
    rh->sq_off.q8 = B_ARENA_RING_SQ_OFF >> 3;
    rh->cq_off.q8 = B_ARENA_RING_CQ_OFF >> 3;
    rh->slab_off.q8 = B_ARENA_SCRATCH_OFF >> 3;
    rh->slab_len = B_ARENA_SCRATCH_CAP;
    rh->mem_epoch = b_status()->mem_epoch;
    rh->host_caps_active = host_caps;
    rh->guest_features = 0u;
}

/* ── Lightweight 9PX Capability Hook & Synthetic Providers ────────────────── */
static bool b_ns_cap_check(void *cap_ctx, uint64_t cap_id, uint64_t epoch,
                           uint64_t req_rights, const char *path,
                           uint32_t path_len, uint64_t *out_eff_rights) {
    const oe_cap_table_t *caps = (const oe_cap_table_t *)cap_ctx;
    (void)path; (void)path_len;
    if (caps == NULL || out_eff_rights == NULL) {
        return false;
    }
    const oe_cap_slot64_t *slot = oe_cap_lookup(caps, cap_id);
    if (slot == NULL || (slot->flags & OE_CAP_F_ACTIVE) == 0u ||
        (slot->flags & OE_CAP_F_REVOKED) != 0u) {
        return false;
    }
    if (epoch != 0u && slot->epoch != epoch) {
        return false;
    }
    uint64_t low_req = req_rights & 0x3Fu;
    if ((slot->rights & low_req) != low_req) {
        return false;
    }
    *out_eff_rights = (slot->rights & low_req) | (req_rights & ~0x3Fu);
    return true;
}

static int32_t b_prov_slice_read(const void *src, uint32_t total,
                                 uint64_t offset, uint8_t *out_buf,
                                 uint32_t count, uint32_t *out_nread) {
    if (out_nread == NULL) {
        return OE_NS_E_BAD_ARG;
    }
    if (offset >= (uint64_t)total || count == 0u || out_buf == NULL) {
        *out_nread = 0u;
        return OE_NS_OK;
    }
    uint32_t rem = total - (uint32_t)offset;
    uint32_t n = (rem < count) ? rem : count;
    oe_memcpy(out_buf, ((const uint8_t *)src) + (uint32_t)offset, n);
    *out_nread = n;
    return OE_NS_OK;
}

static int32_t b_read_status(void *u, const char *p, uint32_t pl, uint64_t off,
                             uint8_t *ob, uint32_t cnt, uint32_t *onr) {
    (void)u; (void)p; (void)pl;
    return b_prov_slice_read(b_status(), (uint32_t)sizeof(b_abi_status_t),
                             off, ob, cnt, onr);
}

static int32_t b_stat_status(void *u, const char *p, uint32_t pl,
                             uint64_t *os, uint16_t *of) {
    (void)u; (void)p; (void)pl;
    *os = (uint64_t)sizeof(b_abi_status_t);
    *of = OE_NS_NODE_F_READONLY;
    return OE_NS_OK;
}

static int32_t b_read_net_calc(void *u, const char *p, uint32_t pl, uint64_t off,
                               uint8_t *ob, uint32_t cnt, uint32_t *onr) {
    oe_bnc_metrics_t m;
    (void)u; (void)p; (void)pl;
    if (oe_bnc_calc_snap(&g_net_shaper, &m) != OE_NET_OK) {
        *onr = 0u;
        return OE_NS_E_BAD_ARG;
    }
    return b_prov_slice_read(&m, (uint32_t)sizeof(m), off, ob, cnt, onr);
}

static int32_t b_stat_net_calc(void *u, const char *p, uint32_t pl,
                               uint64_t *os, uint16_t *of) {
    (void)u; (void)p; (void)pl;
    *os = (uint64_t)sizeof(oe_bnc_metrics_t);
    *of = OE_NS_NODE_F_READONLY;
    return OE_NS_OK;
}

static int32_t b_read_witness(void *u, const char *p, uint32_t pl, uint64_t off,
                              uint8_t *ob, uint32_t cnt, uint32_t *onr) {
    const oe_boot_report_t *rep = b_report();
    (void)u; (void)p; (void)pl;
    uint32_t sz = (rep->witness_count != 0u) ? 48u : 0u;
    return b_prov_slice_read(rep->bsw1_first, sz, off, ob, cnt, onr);
}

static int32_t b_stat_witness(void *u, const char *p, uint32_t pl,
                              uint64_t *os, uint16_t *of) {
    (void)u; (void)p; (void)pl;
    *os = (b_report()->witness_count != 0u) ? 48u : 0u;
    *of = OE_NS_NODE_F_READONLY;
    return OE_NS_OK;
}

static int32_t b_read_clu_regs(void *u, const char *p, uint32_t pl, uint64_t off,
                               uint8_t *ob, uint32_t cnt, uint32_t *onr) {
    (void)u; (void)p; (void)pl;
    return b_prov_slice_read(&g_clu_ctx, (uint32_t)sizeof(g_clu_ctx),
                             off, ob, cnt, onr);
}

static int32_t b_stat_clu_regs(void *u, const char *p, uint32_t pl,
                               uint64_t *os, uint16_t *of) {
    (void)u; (void)p; (void)pl;
    *os = (uint64_t)sizeof(g_clu_ctx);
    *of = OE_NS_NODE_F_READONLY;
    return OE_NS_OK;
}

static void b_mount_core_providers(void) {
    oe_ns_provider_t p;
    oe_memset(&p, 0, sizeof(p));
    p.read = b_read_status; p.stat = b_stat_status;
    (void)oe_ns_register_provider(&g_ns, "/ctl/status", g_root_cap_id,
                                  OE_NS_NODE_F_READONLY, &p);
    p.read = b_read_net_calc; p.stat = b_stat_net_calc;
    (void)oe_ns_register_provider(&g_ns, "/net/calc", g_root_cap_id,
                                  OE_NS_NODE_F_READONLY, &p);
    p.read = b_read_witness; p.stat = b_stat_witness;
    (void)oe_ns_register_provider(&g_ns, "/proof/witness", g_root_cap_id,
                                  OE_NS_NODE_F_READONLY, &p);
    p.read = b_read_clu_regs; p.stat = b_stat_clu_regs;
    (void)oe_ns_register_provider(&g_ns, "/clu/regs", g_root_cap_id,
                                  OE_NS_NODE_F_READONLY, &p);
}

/* ── Unified B-Ring SQE Dispatcher (Wires All 10 "b".* Host Imports) ──────── */
static int32_t b_sqe_pub_off(oe_off_t o, uint32_t len, uint32_t *out_pub) {
    uint64_t rel64 = (uint64_t)o.q8 << 3;
    if (len == 0u) {
        *out_pub = 0u;
        return B_OK;
    }
    if (rel64 > (uint64_t)B_ARENA_TOTAL_BYTES ||
        (uint64_t)len > (uint64_t)B_ARENA_TOTAL_BYTES - rel64) {
        return B_EFAULT;
    }
    *out_pub = b_pub_off((uint32_t)rel64);
    return B_OK;
}

static void b_cq_push(const b_cqe_t *cqe) {
    b_ring_hdr_t *rh = b_ring();
    uint32_t used = rh->cq_tail - rh->cq_head;
    if (used >= B_ABI_RING_SLOTS) {
        rh->cq_dropped++;
        return;
    }
    b_cqe_t *dst = b_cq_slot(rh->cq_tail);
    oe_memcpy(dst, cqe, sizeof(*dst));
    rh->cq_host_seq++;
    dst->host_seq = rh->cq_host_seq;
    rh->cq_tail++;
}

static int32_t b_dispatch_sqe(const b_sqe_t *sqe, uint64_t now_ns) {
    b_cqe_t cqe;
    oe_memset(&cqe, 0, sizeof(cqe));
    cqe.tag = sqe->tag;
    cqe.stream_id = sqe->stream_id;
    cqe.opcode_echo = sqe->opcode;
    cqe.u.ext.mem_gen = b_status()->mem_epoch;

    uint32_t p_off = 0u, h_off = 0u;
    int32_t rc = B_OK;
    if ((sqe->flags & B_SQE_F_INLINE) == 0u) {
        rc = b_sqe_pub_off(sqe->u.ext.off, sqe->u.ext.len, &p_off);
        if (rc == B_OK) {
            rc = b_sqe_pub_off(sqe->u.ext.hdr_off, sqe->u.ext.hdr_len, &h_off);
        }
    }
    if (rc != B_OK) {
        cqe.result = rc;
        b_cq_push(&cqe);
        return rc;
    }

    switch (sqe->opcode) {
    case B_OP_NOP:
        rc = B_OK;
        break;
    case B_OP_NET_IO:
        rc = oe_host_net_io((int32_t)sqe->subop, sqe->cap_id,
                            h_off, sqe->u.ext.hdr_len,
                            p_off, sqe->u.ext.len);
        break;
    case B_OP_PERSIST_IO:
        rc = oe_host_persist_io((int32_t)sqe->subop,
                                h_off, sqe->u.ext.hdr_len,
                                sqe->u.ext.offset, p_off, sqe->u.ext.len);
        break;
    case B_OP_SYNTH_RPC:
        rc = oe_host_synth_rpc((int32_t)sqe->subop, sqe->cap_id,
                               h_off, sqe->u.ext.hdr_len,
                               p_off, sqe->u.ext.len);
        break;
    case B_OP_PRESENT:
        rc = oe_host_present((int32_t)(sqe->stream_id & 0x7FFFFFFFu),
                             (int32_t)sqe->subop, p_off, sqe->u.ext.len);
        break;
    case B_OP_SUBMOD:
        rc = oe_host_submod((int32_t)sqe->subop,
                            (int32_t)(sqe->stream_id & 0x7FFFFFFFu),
                            p_off, sqe->u.ext.len,
                            (int32_t)(sqe->u.ext.offset & 0x7FFFFFFFu));
        break;
    case B_OP_CTL_EVENT:
        if (sqe->subop == 1u) {
            uint32_t elen = sqe->u.ext.len;
            if (elen > B_ABI_ENTROPY_MAX_LEN) {
                elen = B_ABI_ENTROPY_MAX_LEN;
            }
            if (b_status()->boot_mode == OE_BOOT_REPLAY) {
                rc = B_EREPLAY;
            } else {
                rc = oe_host_entropy(p_off, elen);
            }
        } else {
            rc = oe_host_log_trap((int32_t)(sqe->subop & 7u),
                                  (int32_t)(sqe->u.ext.offset & 0x7FFFFFFFu),
                                  p_off, sqe->u.ext.len);
        }
        break;
    case B_OP_TIMER: {
        int64_t t = oe_host_clock((int32_t)(sqe->subop & 3u));
        cqe.u.ext.aux0 = (t >= 0) ? (uint64_t)t : now_ns;
        rc = (t >= 0) ? B_OK : B_EIO;
        break;
    }
    case B_OP_9PX: {
        if (sqe->u.ext.len < 64u || sqe->u.ext.hdr_len < 64u) {
            rc = B_EINVAL;
        } else {
            rc = oe_ns_call(p_off, sqe->u.ext.len, h_off, sqe->u.ext.hdr_len);
        }
        break;
    }
    case B_OP_SNAP_PULL:
        rc = oe_snap_export((uint32_t)(sqe->u.ext.offset & 0xFFFFFFFFu),
                            p_off, sqe->u.ext.len);
        if (rc > 0) {
            cqe.flags |= B_CQE_F_MORE;
        } else if (rc == 0) {
            cqe.flags |= B_CQE_F_EOF;
        }
        break;
    default:
        rc = B_ENOSYS;
        break;
    }

    b_status()->last_host_rc = (uint32_t)rc;
    cqe.result = rc;
    b_cq_push(&cqe);
    return rc;
}

static uint32_t b_pump_b_ring(uint32_t limit, uint64_t now_ns) {
    b_ring_hdr_t *rh = b_ring();
    if (rh->magic != B_MAGIC_RING) {
        return 0u;
    }
    uint32_t used = rh->sq_tail - rh->sq_head;
    if (used > B_ABI_RING_SLOTS) {
        b_status()->last_trap_code = (uint32_t)(-B_EPROTO);
        (void)oe_host_log_trap(B_LOG_ERR, B_EPROTO,
                               b_pub_off(B_ARENA_STATUS_OFF),
                               (uint32_t)sizeof(b_abi_status_t));
        return 0u;
    }
    uint32_t done = 0u;
    while (done < limit && (rh->sq_tail - rh->sq_head) != 0u) {
        b_sqe_t sqe;
        oe_memcpy(&sqe, b_sq_slot(rh->sq_head), sizeof(sqe));
        rh->sq_head++;
        (void)b_dispatch_sqe(&sqe, now_ns);
        done++;
    }
    if (done != 0u) {
        (void)oe_ring_kick((int32_t)done, B_KICK_SYNC_FAST);
    }
    return done;
}

/* ── Export #1: oe_boot ───────────────────────────────────────────────────── */
int32_t oe_boot(uint32_t rom_off, uint32_t rom_len,
                uint32_t boe_off, uint32_t boe_len,
                uint32_t mode_flags) {
    b_ensure_cfg();
    b_abi_status_t *st = b_status();
    st->booted = 0u;
    g_booted = 0u;
    g_boot_cert_len = 0u;
    g_snap_exp_len = 0u;
    g_snap_imp_len = 0u;

    uint8_t mode = (uint8_t)(mode_flags & B_MODE_MASK);
    uint8_t *boe_ptr = NULL;
    uint32_t eff_boe_len = 0u;

    if (boe_len != 0u) {
        boe_ptr = b_abi_arena_ptr(boe_off, boe_len);
        if (boe_ptr == NULL) {
            st->last_rc = B_EFAULT;
            return B_EFAULT;
        }
        eff_boe_len = boe_len;
    } else if (rom_len != 0u) {
        uint8_t *rom_ptr = b_abi_arena_ptr(rom_off, rom_len);
        if (rom_ptr == NULL) {
            st->last_rc = B_EFAULT;
            return B_EFAULT;
        }
        boe1_sec_in_t sec;
        oe_memset(&sec, 0, sizeof(sec));
        sec.data = rom_ptr;
        sec.tag = OE_TAG_BRM1;
        sec.len = rom_len;
        sec.raw_len = rom_len;
        sec.align_log2 = 6u;
        int32_t wrc = boe1_write(g_snap_exp_buf, B_SNAP_MAX_BYTES,
                                 &sec, 1u, 0u, 0u, NULL, &eff_boe_len);
        if (wrc != OE_BIOS_OK) {
            st->last_rc = wrc;
            return wrc;
        }
        boe_ptr = g_snap_exp_buf;
    } else {
        st->last_rc = B_EINVAL;
        return B_EINVAL;
    }

    uint8_t seed32[32];
    oe_boot_opts_t opts;
    oe_memset(seed32, 0, sizeof(seed32));
    oe_memset(&opts, 0, sizeof(opts));
    opts.entropy_avail = 1u;
    opts.handoff_commit_ok = ((mode_flags & B_MODE_F_ALLOW_WARM) != 0u) ? 1u : 0u;
    opts.untrusted_boe = ((mode_flags & B_MODE_F_UNTRUSTED_BOE) != 0u) ? 1u : 0u;
#if defined(__wasm__)
    opts.host_class = OE_HOST_WASM32_BROWSER;
#elif defined(__aarch64__)
    opts.host_class = OE_HOST_NATIVE_ARM64;
#else
    opts.host_class = OE_HOST_NATIVE_X86_64;
#endif

    uint64_t host_caps = g_cfg_host_caps;
    uint32_t t_clk_ns = g_cfg_t_clk_ns;
    if ((mode_flags & B_MODE_F_USE_SEED_WIN) != 0u) {
        oe_memcpy(seed32, g_arena + B_SEED_OFF_SEED32, 32u);
        oe_memcpy(&opts, g_arena + B_SEED_OFF_OPTS, sizeof(opts));
        if (opts.host_class == 0u) {
#if defined(__wasm__)
            opts.host_class = OE_HOST_WASM32_BROWSER;
#else
            opts.host_class = OE_HOST_NATIVE_X86_64;
#endif
        }
        uint64_t win_caps = oe_load_le64(g_arena + B_SEED_OFF_HOST_CAPS);
        if (win_caps != 0u || g_host_caps_custom == 0u) {
            host_caps = win_caps;
        }
        uint32_t win_clk = oe_load_le32(g_arena + B_SEED_OFF_T_CLK_NS);
        if (win_clk != 0u) {
            t_clk_ns = win_clk;
        }
    }
    if ((mode_flags & B_MODE_F_NO_NET) != 0u) {
        host_caps &= ~OE_CAP_NET_OVERLAY;
    }
    if ((mode_flags & B_MODE_F_HOST_ENTROPY) != 0u &&
        (mode_flags & B_MODE_F_STRICT_REPLAY) == 0u &&
        mode != OE_BOOT_REPLAY) {
        int32_t er = oe_host_entropy(b_pub_off(B_ARENA_SCRATCH_OFF), 32u);
        if (er == 32) {
            for (uint32_t i = 0u; i < 32u; i++) {
                seed32[i] ^= g_arena[B_ARENA_SCRATCH_OFF + i];
            }
            oe_crypto_wipe(g_arena + B_ARENA_SCRATCH_OFF, 32u);
        }
    }

    int32_t s_rc = oe_slab_init(g_slab.bytes, (uint32_t)sizeof(g_slab.bytes));
    if (s_rc != OE_SLAB_OK) {
        st->last_rc = OE_BIOS_E_SLAB;
        oe_crypto_wipe(seed32, sizeof(seed32));
        return OE_BIOS_E_SLAB;
    }
    oe_memset(&g_tmp_rep, 0, sizeof(g_tmp_rep));

    int32_t rc = oe_genesis_boot_ex(g_slab.bytes, (uint32_t)sizeof(g_slab.bytes),
                                    boe_ptr, eff_boe_len,
                                    seed32, host_caps, t_clk_ns, &opts,
                                    &g_tmp_rep);
    oe_memcpy(b_report(), &g_tmp_rep, sizeof(g_tmp_rep));

    if (rc != OE_BIOS_OK) {
        st->last_rc = rc;
        st->last_trap_code = (uint32_t)(-rc);
        (void)oe_host_log_trap(B_LOG_ERR, rc,
                               b_pub_off(B_ARENA_REPORT_OFF),
                               (uint32_t)sizeof(g_tmp_rep));
        oe_crypto_wipe(seed32, sizeof(seed32));
        return rc;
    }

    /* Retain BSC1 certificate from booted BROM1 for snapshot re-verification */
    if (boe1_parse(boe_ptr, eff_boe_len, &g_snap_parsed) == OE_BIOS_OK) {
        const uint8_t *rom_sec = NULL;
        uint32_t rom_sec_len = 0u;
        if (boe1_find_section(&g_snap_parsed, OE_TAG_BRM1, boe_ptr,
                              &rom_sec, &rom_sec_len) == OE_BIOS_OK &&
            rom_sec_len >= 256u) {
            uint32_t c_off = oe_load_le32(rom_sec + 0x80u + (6u * 8u));
            uint32_t c_len = oe_load_le32(rom_sec + 0x80u + (6u * 8u) + 4u);
            if (c_off <= rom_sec_len && c_len <= (rom_sec_len - c_off) &&
                c_len <= B_SNAP_CERT_MAX) {
                oe_memcpy(g_boot_cert, rom_sec + c_off, c_len);
                g_boot_cert_len = c_len;
            }
        }
    }

    /* Initialize CapSlot64, /key vault, CLU-128, 9PX (10+1 - /bios), BNC */
    (void)oe_cap_table_init(&g_caps, g_tmp_rep.root_id, seed32,
                            g_tmp_rep.escrow_quota, g_tmp_rep.boot_mode);
    g_root_cap_id = 0u;
    uint64_t cap_rights = g_tmp_rep.eff_caps | OE_CAP_R_ALL_CORE;
    (void)oe_cap_mint_root(&g_caps, cap_rights,
                           OE_CLU_DOM_USER_BIT | OE_CLU_DOM_REFINE_BIT,
                           OE_DOM_BIOS, OE_CAP_F_DEFAULT_ROOT,
                           g_tmp_rep.escrow_quota, 0u, UINT64_MAX,
                           &g_root_cap_id);
    (void)oe_key_vault_init(&g_keys, g_tmp_rep.root_id, seed32);

    uint64_t clu_flags = 0u;
    if (g_tmp_rep.boot_mode == OE_BOOT_REPLAY) {
        clu_flags |= OE_CLU_CF_BOOT_REPLAY | OE_CLU_CF_AIRGAP;
    }
    if ((g_tmp_rep.eff_caps & OE_CAP_HOT_SWAP) != 0u) {
        clu_flags |= OE_CLU_CF_HAS_HOT_SWAP;
    }
    oe_clu_ctx_init(&g_clu_ctx, 4096u, g_tmp_rep.fork_epoch, clu_flags);

    (void)oe_ns_init(&g_ns, g_root_cap_id, OE_NS_R_ALL_USER);
    oe_ns_bind_cap_hook(&g_ns, b_ns_cap_check, &g_caps);
    if (g_tmp_rep.bios_unmounted != 0u) {
        (void)oe_ns_unmount_bios(&g_ns);
    }
    b_mount_core_providers();

    oe_bnc_alpha_t alpha = { 1000000ULL, 65536ULL };
    oe_bnc_beta_t beta = { 2000000ULL, 1000000ULL, 1u, { 0 } };
    (void)oe_bnc_shaper_init(&g_net_shaper, &alpha, &beta, 262144ULL,
                             OE_BNC_FLOW_F_POLICED);
    oe_nat64_table_init(&g_nat64);

    b_ring_init(host_caps);
    int64_t clk = oe_host_clock(B_CLK_MONO_NS);
    st->logical_tick = (clk >= 0) ? (uint64_t)clk : 0u;
    st->boot_mode = g_tmp_rep.boot_mode;
    st->host_caps = host_caps;
    st->t_clk_ns = t_clk_ns;
    st->booted = 1u;
    st->last_rc = B_OK;
    g_booted = 1u;

    oe_crypto_wipe(seed32, sizeof(seed32));
    return B_OK;
}

/* ── Export #2: oe_step ───────────────────────────────────────────────────── */
int32_t oe_step(uint32_t budget_steps) {
    b_ensure_cfg();
    b_abi_status_t *st = b_status();
    if (g_booted == 0u) {
        st->last_rc = B_EPERM;
        return B_EPERM;
    }
    if (budget_steps > B_STEP_MAX_BUDGET) {
        budget_steps = B_STEP_MAX_BUDGET;
    }

    int64_t clk = oe_host_clock(B_CLK_MONO_NS);
    uint64_t now_ns = (clk >= 0) ? (uint64_t)clk
                                 : (st->logical_tick + (uint64_t)st->t_clk_ns);

    /* Advance BNC-FDA shaper & drain pending host B-Ring SQEs */
    (void)oe_bnc_shaper_advance(&g_net_shaper, now_ns);
    uint32_t pumped = b_pump_b_ring((budget_steps != 0u) ? budget_steps : 1u,
                                    now_ns);
    st->bnc_packets_stepped += pumped;

    /* Advance slab 9PX queue deterministically (echo responses on ring) */
    uint32_t steps_done = 0u;
    while (steps_done < budget_steps && oe_ninepx_count(g_slab.bytes) != 0u) {
        ninepx_frame64_t req, resp;
        if (oe_ninepx_pop(g_slab.bytes, &req) != OE_SLAB_OK) {
            break;
        }
        oe_memset(&resp, 0, sizeof(resp));
        (void)oe_ns_dispatch(&g_ns, &req, NULL, 0u, &resp, NULL, 0u);
        (void)oe_ninepx_push(g_slab.bytes, &resp);
        steps_done++;
    }

    /* Advance deterministic CLU-128 logical quantum */
    if (steps_done < budget_steps) {
        uint32_t clu_rem = budget_steps - steps_done;
        st->clu_steps_total += clu_rem;
        steps_done += clu_rem;
    }
    st->step_count += (uint64_t)steps_done;
    st->logical_tick += (uint64_t)steps_done;

    uint32_t ev_avail = oe_ev64_count(g_slab.bytes);
    uint32_t cq_avail = b_ring()->cq_tail - b_ring()->cq_head;
    uint32_t state = (budget_steps == 0u && pumped == 0u) ? B_STEP_WAIT_RING
                                                          : B_STEP_IDLE;
    if (budget_steps == 0u && pumped == 0u && ev_avail == 0u && cq_avail == 0u) {
        (void)oe_host_wait(0, B_WAIT_EV_RING);
    }

    uint32_t hints = B_STEP_HINT_QSP_READY;
    if (ev_avail != 0u) {
        hints |= B_STEP_HINT_EV_PENDING;
    }
    if (cq_avail != 0u || pumped != 0u) {
        hints |= B_STEP_HINT_FLUSH_SQ;
    }
    st->last_rc = B_OK;
    return (int32_t)(state | hints);
}

/* ── Export #3: oe_ns_call ────────────────────────────────────────────────── */
int32_t oe_ns_call(uint32_t req_off, uint32_t req_len,
                   uint32_t resp_off, uint32_t resp_cap) {
    b_ensure_cfg();
    b_abi_status_t *st = b_status();
    if (g_booted == 0u) {
        st->last_rc = B_EPERM;
        return B_EPERM;
    }
    if (req_len < OE_NS_FRAME_BYTES || resp_cap < OE_NS_FRAME_BYTES) {
        st->last_rc = B_EINVAL;
        return B_EINVAL;
    }
    const uint8_t *req_ptr = b_abi_arena_ptr(req_off, req_len);
    uint8_t *resp_ptr = b_abi_arena_ptr(resp_off, resp_cap);
    if (req_ptr == NULL || resp_ptr == NULL) {
        st->last_rc = B_EFAULT;
        return B_EFAULT;
    }

    ninepx_frame64_t req, resp;
    int32_t drc = oe_ns_frame_decode(req_ptr, &req);
    if (drc != OE_NS_OK) {
        st->last_rc = B_EPROTO;
        return B_EPROTO;
    }
    uint32_t in_body_len = req_len - OE_NS_FRAME_BYTES;
    const uint8_t *in_body = (in_body_len != 0u) ? (req_ptr + OE_NS_FRAME_BYTES)
                                                 : NULL;
    uint32_t out_body_cap = resp_cap - OE_NS_FRAME_BYTES;
    uint8_t *out_body = (out_body_cap != 0u) ? (resp_ptr + OE_NS_FRAME_BYTES)
                                             : NULL;

    oe_memset(&resp, 0, sizeof(resp));
    int32_t nrc = oe_ns_dispatch(&g_ns, &req, in_body, in_body_len,
                                 &resp, out_body, out_body_cap);
    (void)nrc;
    oe_ns_frame_encode(&resp, resp_ptr);

    uint32_t ret_body = resp.hdr.payload_len;
    if (ret_body > out_body_cap) {
        st->last_rc = B_EMSGSIZE;
        return B_EMSGSIZE;
    }
    st->ns_call_count++;
    st->last_rc = B_OK;
    return (int32_t)(OE_NS_FRAME_BYTES + ret_body);
}

/* ── Export #4: oe_ring_poll ──────────────────────────────────────────────── */
int32_t oe_ring_poll(uint32_t ring_id, uint32_t out_off, uint32_t out_cap) {
    b_ensure_cfg();
    if (out_cap < 64u) {
        return B_EINVAL;
    }
    uint8_t *out_ptr = b_abi_arena_ptr(out_off, out_cap);
    if (out_ptr == NULL) {
        return B_EFAULT;
    }
    uint32_t max_slots = out_cap / 64u;
    uint32_t drained = 0u;

    switch (ring_id) {
    case B_RING_EV64: {
        oe_ev64_t ev;
        while (drained < max_slots && oe_ev64_pop(g_slab.bytes, &ev) == OE_SLAB_OK) {
            oe_memcpy(out_ptr + (drained * 64u), &ev, 64u);
            drained++;
        }
        break;
    }
    case B_RING_NINEPX: {
        ninepx_frame64_t fr;
        while (drained < max_slots &&
               oe_ninepx_pop(g_slab.bytes, &fr) == OE_SLAB_OK) {
            oe_ns_frame_encode(&fr, out_ptr + (drained * 64u));
            drained++;
        }
        break;
    }
    case B_RING_HOST_C: {
        b_ring_hdr_t *rh = b_ring();
        if (rh->magic != B_MAGIC_RING ||
            (rh->cq_tail - rh->cq_head) > B_ABI_RING_SLOTS) {
            return B_EPROTO;
        }
        while (drained < max_slots && (rh->cq_tail - rh->cq_head) != 0u) {
            oe_memcpy(out_ptr + (drained * 64u), b_cq_slot(rh->cq_head), 64u);
            rh->cq_head++;
            drained++;
        }
        break;
    }
    case B_RING_HOST_S: {
        b_ring_hdr_t *rh = b_ring();
        if (rh->magic != B_MAGIC_RING ||
            (rh->sq_tail - rh->sq_head) > B_ABI_RING_SLOTS) {
            return B_EPROTO;
        }
        while (drained < max_slots && (rh->sq_tail - rh->sq_head) != 0u) {
            oe_memcpy(out_ptr + (drained * 64u), b_sq_slot(rh->sq_head), 64u);
            rh->sq_head++;
            drained++;
        }
        break;
    }
    default:
        return B_EINVAL;
    }

    return (int32_t)(drained * 64u);
}

/* ── Export #5: oe_snap_export (Pull-Chunk BOE1 Container Streaming) ──────── */
static int32_t b_stage_snapshot_export(void) {
    const oe_boot_report_t *rep = b_report();

    /* 9PNS compact root metadata (64 B) */
    uint8_t ns_snap[B_NS_SNAP_BYTES];
    oe_memset(ns_snap, 0, sizeof(ns_snap));
    oe_memcpy(ns_snap, rep->ns_root, 32u);
    oe_store_le32(ns_snap + 32u, g_ns.mount_count);
    oe_store_le32(ns_snap + 36u, g_ns.bios_unmounted);
    oe_store_le64(ns_snap + 40u, g_ns.epoch);
    oe_store_le64(ns_snap + 48u, g_root_cap_id);

    /* APAG: oe_boot_report_t + oe_machine_t + Page 1 (OeEv64) + Page 2 (9PX) */
    oe_memcpy(g_apag_stage, rep, sizeof(*rep));
    oe_memcpy(g_apag_stage + sizeof(*rep), g_slab.bytes, sizeof(oe_machine_t));
    oe_memcpy(g_apag_stage + B_APAG_META_BYTES,
              g_slab.bytes + OE_SLAB_OFF_EV_SLOTS, OE_SLAB_PAGE_BYTES);
    oe_memcpy(g_apag_stage + B_APAG_META_BYTES + OE_SLAB_PAGE_BYTES,
              g_slab.bytes + OE_SLAB_OFF_PX_SLOTS, OE_SLAB_PAGE_BYTES);

    /* EXHD (128 B) */
    boe1_exhd_t exhd;
    oe_memset(&exhd, 0, sizeof(exhd));
    exhd.exhd_magic = OE_MAGIC_EXHD;
    exhd.boot_mode = rep->boot_mode;
    exhd.page_shift = 12u;
    exhd.arena_pages = OE_SLAB_COLD_PAGES;
    exhd.logical_cycle = b_status()->logical_tick;
    exhd.fork_epoch = rep->fork_epoch;
    exhd.lease_epoch = rep->lease_epoch;
    exhd.escrow_quota = rep->escrow_quota;
    exhd.enclave16 = rep->enclave16;
    oe_memcpy(exhd.genesis_id, rep->h_core, 32u);
    oe_memcpy(exhd.parent_root, rep->pcr_chain, 32u);

    /* NETS (shaper + metrics) */
    uint8_t net_snap[B_NET_SNAP_BYTES];
    oe_bnc_metrics_t metrics;
    oe_memset(&metrics, 0, sizeof(metrics));
    (void)oe_bnc_calc_snap(&g_net_shaper, &metrics);
    oe_memcpy(net_snap, &g_net_shaper, sizeof(g_net_shaper));
    oe_memcpy(net_snap + sizeof(g_net_shaper), &metrics, sizeof(metrics));

    /* Ascending 4CC order: 9PNS, APAG, CAPS, [CERT], EXHD, NETS, REGS */
    boe1_sec_in_t secs[7];
    uint16_t nsec = 0u;
    oe_memset(secs, 0, sizeof(secs));

    secs[nsec].tag = OE_TAG_9PNS; secs[nsec].data = ns_snap;
    secs[nsec].len = B_NS_SNAP_BYTES; secs[nsec].raw_len = B_NS_SNAP_BYTES;
    secs[nsec].align_log2 = 6u; nsec++;

    secs[nsec].tag = OE_TAG_APAG; secs[nsec].data = g_apag_stage;
    secs[nsec].len = (uint32_t)B_APAG_TOTAL_BYTES;
    secs[nsec].raw_len = (uint32_t)B_APAG_TOTAL_BYTES;
    secs[nsec].align_log2 = 6u; nsec++;

    secs[nsec].tag = OE_TAG_CAPS; secs[nsec].data = (const uint8_t *)&g_caps;
    secs[nsec].len = (uint32_t)sizeof(g_caps);
    secs[nsec].raw_len = (uint32_t)sizeof(g_caps);
    secs[nsec].align_log2 = 6u; nsec++;

    if (g_boot_cert_len != 0u) {
        secs[nsec].tag = OE_TAG_CERT; secs[nsec].data = g_boot_cert;
        secs[nsec].len = g_boot_cert_len; secs[nsec].raw_len = g_boot_cert_len;
        secs[nsec].align_log2 = 6u; nsec++;
    }

    secs[nsec].tag = OE_TAG_EXHD; secs[nsec].data = (const uint8_t *)&exhd;
    secs[nsec].len = (uint32_t)sizeof(exhd);
    secs[nsec].raw_len = (uint32_t)sizeof(exhd);
    secs[nsec].align_log2 = 6u; nsec++;

    secs[nsec].tag = OE_TAG_NETS; secs[nsec].data = net_snap;
    secs[nsec].len = (uint32_t)B_NET_SNAP_BYTES;
    secs[nsec].raw_len = (uint32_t)B_NET_SNAP_BYTES;
    secs[nsec].align_log2 = 6u; nsec++;

    secs[nsec].tag = OE_TAG_REGS; secs[nsec].data = (const uint8_t *)&g_clu_ctx;
    secs[nsec].len = (uint32_t)sizeof(g_clu_ctx);
    secs[nsec].raw_len = (uint32_t)sizeof(g_clu_ctx);
    secs[nsec].align_log2 = 6u; nsec++;

    uint32_t total = 0u;
    int32_t wrc = boe1_write(g_snap_exp_buf, B_SNAP_MAX_BYTES,
                             secs, nsec, OE_BOE1_F_HAS_LIVE_EXEC,
                             b_status()->logical_tick, NULL, &total);
    if (wrc != OE_BIOS_OK) {
        g_snap_exp_len = 0u;
        return wrc;
    }
    g_snap_exp_len = total;
    b_status()->snap_export_len = total;
    return B_OK;
}

int32_t oe_snap_export(uint32_t cursor, uint32_t out_off, uint32_t out_cap) {
    b_ensure_cfg();
    if (g_booted == 0u) {
        return B_EPERM;
    }
    if (cursor == 0u) {
        int32_t src = b_stage_snapshot_export();
        if (src != B_OK) {
            b_status()->last_rc = src;
            return src;
        }
        if (out_off == 0u && out_cap == 0u) {
            return (int32_t)g_snap_exp_len;
        }
    }
    if (cursor > g_snap_exp_len) {
        return B_EINVAL;
    }
    if (cursor == g_snap_exp_len) {
        return 0;
    }
    if (out_cap == 0u) {
        return B_EINVAL;
    }
    uint8_t *out_ptr = b_abi_arena_ptr(out_off, out_cap);
    if (out_ptr == NULL) {
        return B_EFAULT;
    }
    uint32_t rem = g_snap_exp_len - cursor;
    uint32_t n = (rem < out_cap) ? rem : out_cap;
    oe_memcpy(out_ptr, g_snap_exp_buf + cursor, n);
    b_status()->last_rc = B_OK;
    return (int32_t)n;
}

/* ── Export #6: oe_snap_import (Bounded Streaming BOE1 + BSC1 Commit) ─────── */
int32_t oe_snap_import(uint32_t chunk_off, uint32_t chunk_len, uint32_t flags) {
    b_ensure_cfg();
    b_abi_status_t *st = b_status();

    if ((flags & B_SNAP_IMP_ABORT) != 0u) {
        g_snap_imp_len = 0u;
        st->snap_import_len = 0u;
        return B_OK;
    }
    if ((flags & B_SNAP_IMP_BEGIN) != 0u) {
        g_snap_imp_len = 0u;
        st->snap_import_len = 0u;
    }
    if ((flags & B_SNAP_IMP_APPEND) != 0u && chunk_len != 0u) {
        const uint8_t *cp = b_abi_arena_ptr(chunk_off, chunk_len);
        if (cp == NULL) {
            st->last_rc = B_EFAULT;
            return B_EFAULT;
        }
        if (chunk_len > (B_SNAP_MAX_BYTES - g_snap_imp_len)) {
            g_snap_imp_len = 0u;
            st->snap_import_len = 0u;
            st->last_rc = B_EMSGSIZE;
            return B_EMSGSIZE;
        }
        oe_memcpy(g_snap_imp_buf + g_snap_imp_len, cp, chunk_len);
        g_snap_imp_len += chunk_len;
        st->snap_import_len = g_snap_imp_len;
    }
    if ((flags & B_SNAP_IMP_FINAL) == 0u) {
        return (int32_t)g_snap_imp_len;
    }

    /* Stage 1: Verify BOE1 structure, CRC32C, BLAKE3-256 roots, BFTR, ESIG */
    int32_t vrc = boe1_verify(g_snap_imp_buf, g_snap_imp_len, &g_snap_parsed);
    if (vrc != OE_BIOS_OK) {
        g_snap_imp_len = 0u;
        st->snap_import_len = 0u;
        st->last_rc = vrc;
        return vrc;
    }

    /* Stage 2: Extract & validate mandatory 9PNS, EXHD, APAG, CERT, CAPS, REGS, NETS */
    const uint8_t *ns_p = NULL, *ex_p = NULL, *ap_p = NULL, *ct_p = NULL;
    const uint8_t *ca_p = NULL, *rg_p = NULL, *nt_p = NULL;
    uint32_t ns_l = 0u, ex_l = 0u, ap_l = 0u, ct_l = 0u;
    uint32_t ca_l = 0u, rg_l = 0u, nt_l = 0u;

    if (boe1_find_section(&g_snap_parsed, OE_TAG_9PNS, g_snap_imp_buf, &ns_p, &ns_l) != 0 ||
        ns_l != B_NS_SNAP_BYTES || oe_load_le32(ns_p + 36u) > 1u ||
        boe1_find_section(&g_snap_parsed, OE_TAG_EXHD, g_snap_imp_buf, &ex_p, &ex_l) != 0 ||
        ex_l != sizeof(boe1_exhd_t) ||
        oe_load_le32(ex_p) != OE_MAGIC_EXHD ||
        boe1_find_section(&g_snap_parsed, OE_TAG_APAG, g_snap_imp_buf, &ap_p, &ap_l) != 0 ||
        ap_l != B_APAG_TOTAL_BYTES ||
        boe1_find_section(&g_snap_parsed, OE_TAG_CAPS, g_snap_imp_buf, &ca_p, &ca_l) != 0 ||
        ca_l != sizeof(g_caps) ||
        oe_load_le32(ca_p) != OE_MAGIC_CAPT ||
        boe1_find_section(&g_snap_parsed, OE_TAG_REGS, g_snap_imp_buf, &rg_p, &rg_l) != 0 ||
        rg_l != sizeof(g_clu_ctx) ||
        boe1_find_section(&g_snap_parsed, OE_TAG_NETS, g_snap_imp_buf, &nt_p, &nt_l) != 0 ||
        nt_l != B_NET_SNAP_BYTES ||
        boe1_find_section(&g_snap_parsed, OE_TAG_CERT, g_snap_imp_buf, &ct_p, &ct_l) != 0 ||
        ct_l < BSC1_HDR_BYTES) {
        g_snap_imp_len = 0u;
        st->snap_import_len = 0u;
        st->last_rc = B_EPROTO;
        return B_EPROTO;
    }

    oe_memcpy(&g_tmp_rep, ap_p, sizeof(g_tmp_rep));
    if (g_tmp_rep.magic != OE_MAGIC_BOOT_REP ||
        oe_load_le32(ap_p + sizeof(g_tmp_rep)) != OE_MAGIC_OES1) {
        g_snap_imp_len = 0u;
        st->snap_import_len = 0u;
        st->last_rc = B_EPROTO;
        return B_EPROTO;
    }

    /* Anti-rollback check against currently booted fork_epoch */
    uint64_t snap_fork_ep = oe_load_le64(ex_p + 0x18u);
    if (g_booted != 0u && snap_fork_ep < b_report()->fork_epoch) {
        g_snap_imp_len = 0u;
        st->snap_import_len = 0u;
        st->last_rc = OE_BIOS_E_ROLLBACK;
        return OE_BIOS_E_ROLLBACK;
    }

    /* Stage 3: Verify BSC1 proof certificate via bsv_cert_check BEFORE commit */
    uint32_t wit_cnt = 0u;
    oe_memset(g_tmp_wits, 0, sizeof(g_tmp_wits));
    int32_t brc = bsv_cert_check(g_tmp_rep.h_core, 32u, ct_p, ct_l,
                                 NULL, UINT64_MAX, g_tmp_wits, &wit_cnt);
    if (brc != BSV_OK) {
        if (wit_cnt != 0u) {
            (void)oe_ev64_push_bsw1(g_slab.bytes, OE_DOM_VERIFY,
                                    OE_BEV_B2_PROOF_FAIL,
                                    OE_EV_F_ERR | OE_EV_F_BSW1_ZC,
                                    (uint32_t)st->logical_tick, &g_tmp_wits[0]);
            (void)oe_host_log_trap(B_LOG_ERR, brc,
                                   b_pub_off(B_ARENA_REPORT_OFF),
                                   (uint32_t)sizeof(oe_boot_report_t));
        }
        g_snap_imp_len = 0u;
        st->snap_import_len = 0u;
        st->last_rc = B_EPROOF;
        return B_EPROOF;
    }

    /* Stage 4: Atomic commit (unless DRYRUN) */
    if ((flags & B_SNAP_IMP_DRYRUN) == 0u) {
        oe_memcpy(b_report(), &g_tmp_rep, sizeof(g_tmp_rep));
        oe_memcpy(g_slab.bytes, ap_p + sizeof(g_tmp_rep), sizeof(oe_machine_t));
        oe_memcpy(g_slab.bytes + OE_SLAB_OFF_EV_SLOTS,
                  ap_p + B_APAG_META_BYTES, OE_SLAB_PAGE_BYTES);
        oe_memcpy(g_slab.bytes + OE_SLAB_OFF_PX_SLOTS,
                  ap_p + B_APAG_META_BYTES + OE_SLAB_PAGE_BYTES,
                  OE_SLAB_PAGE_BYTES);
        oe_memcpy(&g_caps, ca_p, sizeof(g_caps));
        oe_memcpy(&g_clu_ctx, rg_p, sizeof(g_clu_ctx));
        oe_memcpy(&g_net_shaper, nt_p, sizeof(g_net_shaper));
        if (ct_l <= B_SNAP_CERT_MAX) {
            oe_memcpy(g_boot_cert, ct_p, ct_l);
            g_boot_cert_len = ct_l;
        }
        st->boot_mode = g_tmp_rep.boot_mode;
        st->booted = 1u;
        g_booted = 1u;
    }

    g_snap_imp_len = 0u;
    st->snap_import_len = 0u;
    st->last_rc = B_OK;
    return B_OK;
}

/* ── Export #7: oe_arena_ctl ──────────────────────────────────────────────── */
int32_t oe_arena_ctl(uint32_t op, uint32_t arg0, uint32_t arg1) {
    b_ensure_cfg();
    b_abi_status_t *st = b_status();

    switch (op) {
    case B_CTL_ABI_VERSION:
        return (int32_t)B_ABI_VERSION_WORD;
    case B_CTL_INPUT_OFF:
        return (int32_t)b_pub_off(B_ARENA_INPUT_OFF);
    case B_CTL_INPUT_CAP:
        return (int32_t)B_ARENA_INPUT_CAP;
    case B_CTL_OUTPUT_OFF:
        return (int32_t)b_pub_off(B_ARENA_OUTPUT_OFF);
    case B_CTL_OUTPUT_CAP:
        return (int32_t)B_ARENA_OUTPUT_CAP;
    case B_CTL_REPORT_OFF:
        return (int32_t)b_pub_off(B_ARENA_REPORT_OFF);
    case B_CTL_REPORT_SIZE:
        return (int32_t)sizeof(oe_boot_report_t);
    case B_CTL_RING_OFF:
        return (int32_t)b_pub_off(B_ARENA_RING_OFF);
    case B_CTL_TELEM_OFF:
        return (int32_t)(b_pub_slab_off() + OE_SLAB_OFF_EV_SLOTS);
    case B_CTL_SLAB_OFF:
        return (int32_t)b_pub_slab_off();
    case B_CTL_SLAB_SIZE:
        return (int32_t)sizeof(oe_slab_t);
    case B_CTL_SCRATCH_OFF:
        return (int32_t)b_pub_off(B_ARENA_SCRATCH_OFF);
    case B_CTL_SCRATCH_CAP:
        return (int32_t)B_ARENA_SCRATCH_CAP;
    case B_CTL_SEED_OFF:
        return (int32_t)b_pub_off(B_ARENA_SEED_OFF);
    case B_CTL_STATUS_OFF:
        return (int32_t)b_pub_off(B_ARENA_STATUS_OFF);
    case B_CTL_SNAP_SIZE:
        return (int32_t)g_snap_exp_len;
    case B_CTL_SNAP_ABORT:
        g_snap_exp_len = 0u;
        g_snap_imp_len = 0u;
        st->snap_export_len = 0u;
        st->snap_import_len = 0u;
        return B_OK;
    case B_CTL_MEM_GROW_ACK:
        st->mem_epoch++;
        b_ring()->mem_epoch = st->mem_epoch;
        return (int32_t)(st->mem_epoch & 0x7FFFFFFFu);
    case B_CTL_SET_HOST_CAPS_LO:
        g_cfg_host_caps = (g_cfg_host_caps & 0xFFFFFFFF00000000ULL) |
                          (uint64_t)arg0;
        g_host_caps_custom = 1u;
        st->host_caps = g_cfg_host_caps;
        return B_OK;
    case B_CTL_SET_HOST_CAPS_HI:
        g_cfg_host_caps = (g_cfg_host_caps & 0x00000000FFFFFFFFULL) |
                          ((uint64_t)arg0 << 32);
        g_host_caps_custom = 1u;
        st->host_caps = g_cfg_host_caps;
        return B_OK;
    case B_CTL_SET_T_CLK_NS:
        g_cfg_t_clk_ns = arg0;
        st->t_clk_ns = arg0;
        return B_OK;
    case B_CTL_SET_ENCLAVE16:
        g_cfg_enclave16 = (uint16_t)(arg0 & 0xFFFFu);
        st->enclave16 = g_cfg_enclave16;
        return B_OK;
    case B_CTL_SET_MEM_MAX_KIB:
        g_cfg_mem_max_kib = arg0;
        st->mem_max_kib = arg0;
        return B_OK;
    case B_CTL_HOST_DISPATCH: {
        b_sqe_t sqe;
        oe_memset(&sqe, 0, sizeof(sqe));
        sqe.opcode = (uint16_t)(arg0 & 0xFFFFu);
        sqe.subop = arg1;
        return b_dispatch_sqe(&sqe, st->logical_tick);
    }
    case B_CTL_GET_BASE_OFFSET:
        return 0;
    case B_CTL_PCR_OFF:
        return (int32_t)(b_pub_off(B_ARENA_REPORT_OFF) +
                         (uint32_t)offsetof(oe_boot_report_t, pcr));
    case B_CTL_PCR_SIZE:
        return (int32_t)sizeof(((oe_boot_report_t *)0)->pcr);
    default:
        return B_EINVAL;
    }
}
