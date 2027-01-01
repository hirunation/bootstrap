/*
 * bootstrap v0.1 — B-ABI v1.0 Collapsed WASM Host/Guest Export Layer
 * Exact 1 non-shared env.memory + 10 "b".* host imports + 7 guest exports
 * Wired to real P3 freestanding engines: BCL-1, BK-IR, GDG-1, LocalOracle
 * Zero heap · zero libc · zero float · zero __int128 · zero raw slab pointers
 * All large state (oe_slab_t, oe_flagship_ws_t, snap bufs) strictly in .bss
 */
#include "b_abi.h"
#include "oe_bcl.h"
#include "oe_bios.h"
#include "oe_bkc.h"
#include "oe_cap.h"
#include "oe_clu.h"
#include "oe_crypto.h"
#include "oe_gdg.h"
#include "oe_net.h"
#include "oe_ns.h"
#include "oe_oracle.h"
#include "oe_slab.h"
#include "oe_vm.h"

#define B_NI __attribute__((noinline))

/* ── Static Configuration & Sizing Bounds (0 B in .wasm file) ─────────────── */
#define B_SNAP_MAX_BYTES         32768u
#define B_SNAP_CERT_MAX          4096u
#define B_STEP_MAX_BUDGET        4096u
#define B_NS_SNAP_BYTES          64u
#define B_CONS_CAP               8192u
#define B_ORACLE_BUF_CAP         1024u
#define B_ORACLE_IN_CAP          (OE_BKC_MAX_INPUT + 2u)
#define B_BKC_SCRATCH_CAP        8192u
#define B_CMD_MAX_BYTES          OE_BCL_MAX_LINE
#define B_FIELD_MAX_STEPS        64u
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
static oe_slab_t               g_slab_tmp;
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

/* P3 freestanding runtime state (/ctl/cmd, /ctl/cons, /proof/lineage, /mem/fb, /synth/oracle) */
static oe_flagship_ws_t        g_ws;
static oe_bast1_t              g_bast;
static oe_bkc_ctx_t            g_bkc;
static oe_gdg_ctx_t            g_gdg;
static oe_bln1_log_t           g_bln_log;
static oe_f1_report_t          g_f1;
static oe_f2_report_t          g_f2;
static oe_f3_report_t          g_f3;
static oe_f4_report_t          g_f4;
static oe_f5_report_t          g_f5;
static uint8_t                 g_cons_buf[B_CONS_CAP];
static uint8_t                 g_oracle_buf[B_ORACLE_BUF_CAP];
static uint8_t                 g_oracle_in[B_ORACLE_IN_CAP];
static uint8_t                 g_bkc_out[B_BKC_SCRATCH_CAP];
static uint8_t                 g_bkc_tmp[B_BKC_SCRATCH_CAP];
static uint8_t                 g_ir_out[OE_ORACLE_MAX_BKIR_BYTES];
static char                    g_cmd_buf[B_CMD_MAX_BYTES];
static char                    g_wit_dsl[OE_GDG_WIT_BUF_CAP];
static uint8_t                 g_boot_seed32[32];
static oe_boot_opts_t          g_boot_opts;
static oe_ctx_digest_t         g_or_ctx;
static oe_decision_out_t       g_or_dec;
static oe_bkc_err_t            g_bkc_err;
static bsw1_core_t             g_bkc_wit;

typedef struct {
    uint64_t act;
    uint64_t lim;
    uint64_t need;
    uint64_t h_lo;
    uint64_t epoch;
    uint64_t dns;
    uint64_t buf;
    uint32_t ok;
    uint32_t rc;
    uint32_t bsv;
    uint32_t brom;
    uint32_t tok;
    uint32_t off;
    uint32_t dom;
    uint32_t obj;
    uint32_t clus;
    uint32_t cfl;
    uint32_t lin;
    uint32_t rsv0;
    uint8_t  root[8];
    uint8_t  pcr0[8];
    uint8_t  v6[16];
    char     op[4];
    uint8_t  base[4];
} b_or_view_t;

static b_or_view_t             g_ov;
static boe1_exhd_t             g_live_exhd;
static oe_bnc_metrics_t        g_tmp_bm;
static uint8_t                 g_old_root[32];
static uint64_t                g_boot_host_caps;
static uint32_t                g_boot_t_clk_ns;
static uint32_t                g_cons_len;
static uint32_t                g_oracle_len;
static uint32_t                g_oracle_in_len;
static uint32_t                g_bkc_out_len;
static uint32_t                g_or_ir_len;
static uint32_t                g_or_ir_tok;
static int32_t                 g_or_last_rc;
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
static uint8_t                 g_flab_ready;
static uint8_t                 g_oracle_mode;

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

/* ── Minimal Freestanding ASCII / Hex / Decimal Buffer Helpers ────────────── */
typedef struct {
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
} b_fmt_t;

static B_NI void b_putc(b_fmt_t *f, uint8_t c) {
    if (f->len < f->cap) {
        f->buf[f->len++] = c;
    }
}

static B_NI void b_puts(b_fmt_t *f, const char *s) {
    if (s == NULL) {
        return;
    }
    while (*s != '\0') {
        b_putc(f, (uint8_t)*s++);
    }
}

static B_NI void b_putn(b_fmt_t *f, const char *s, uint32_t n) {
    for (uint32_t i = 0u; i < n; i++) {
        b_putc(f, (uint8_t)s[i]);
    }
}

static B_NI void b_put_jstr(b_fmt_t *f, const char *s, uint32_t n) {
    for (uint32_t i = 0u; i < n && s[i] != '\0'; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c == (uint8_t)'"' || c == (uint8_t)'\\') {
            b_putc(f, (uint8_t)'\\');
            b_putc(f, c);
        } else if (c >= 0x20u) {
            b_putc(f, c);
        }
    }
}

static B_NI void b_put_num(b_fmt_t *f, uint64_t v, bool is_signed) {
    uint8_t tmp[24];
    uint32_t n = 0u;
    if (is_signed && (int64_t)v < 0) {
        b_putc(f, (uint8_t)'-');
        v = (uint64_t)(-((int64_t)v + 1)) + 1u;
    }
    do {
        tmp[n++] = (uint8_t)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u);
    while (n != 0u) {
        b_putc(f, tmp[--n]);
    }
}

static void b_put_u64(b_fmt_t *f, uint64_t v) {
    b_put_num(f, v, false);
}

static void b_put_i64(b_fmt_t *f, int64_t v) {
    b_put_num(f, (uint64_t)v, true);
}

static B_NI void b_put_hex_ex(b_fmt_t *f, const uint8_t *src, uint32_t n,
                              bool colons) {
    static const char k_h[17] = "0123456789abcdef";
    for (uint32_t i = 0u; i < n; i++) {
        if (colons && i != 0u && (i & 1u) == 0u) {
            b_putc(f, (uint8_t)':');
        }
        b_putc(f, (uint8_t)k_h[(src[i] >> 4) & 0x0Fu]);
        b_putc(f, (uint8_t)k_h[src[i] & 0x0Fu]);
    }
}

/* Compact template field specs: bits[15:4] = byte offset, bits[3:0] = type */
#define B_FT_U8   0u
#define B_FT_U16  1u
#define B_FT_U32  2u
#define B_FT_I32  3u
#define B_FT_U64  4u
#define B_FT_I64  5u
#define B_FT_H8   6u
#define B_FT_H32  7u
#define B_FT_H64  8u
#define B_FT_V6   9u
#define B_FT_DSL  10u
#define B_FT_STR  11u
#define B_FT_H4   12u
#define B_FS(T, M, K) (uint16_t)(((uint32_t)offsetof(T, M) << 4) | (uint32_t)(K))

/* Template escapes: 0x01..0x09 -> sp[0..8], 0x0B..0x1E -> sp[9..28], 0x1F -> LOCAL_OFFLINE */
static B_NI void b_fmt_tpl(b_fmt_t *f, const void *base, const char *tpl,
                           const uint16_t *sp) {
    const uint8_t *bp = (const uint8_t *)base;
    while (*tpl != '\0') {
        uint8_t c = (uint8_t)*tpl++;
        if (c == 0x1Fu) {
            b_puts(f, "LOCAL_OFFLINE");
        } else if (c >= 0x20u || c == (uint8_t)'\n') {
            b_putc(f, c);
        } else {
            uint32_t idx = (c >= 0x0Bu) ? (uint32_t)(c - 2u) : (uint32_t)(c - 1u);
            uint16_t sc = sp[idx];
            const uint8_t *p = bp + (sc >> 4);
            uint32_t k = sc & 0x0Fu;
            if (k <= B_FT_I64) {
                uint64_t v = (k == B_FT_U8)  ? p[0] :
                             (k == B_FT_U16) ? oe_load_le16(p) :
                             (k == B_FT_U32) ? oe_load_le32(p) :
                             (k == B_FT_I32) ? (uint64_t)(int64_t)(int32_t)oe_load_le32(p) :
                                               oe_load_le64(p);
                b_put_num(f, v, (k == B_FT_I32 || k == B_FT_I64));
            } else if (k == B_FT_H4 || k == B_FT_H8 || k == B_FT_H32) {
                b_put_hex_ex(f, p, (k == B_FT_H4) ? 4u : ((k == B_FT_H8) ? 8u : 32u), false);
            } else if (k == B_FT_H64) {
                uint64_t hv = oe_load_le64(p);
                uint8_t be[8];
                for (uint32_t i = 0u; i < 8u; i++) {
                    be[i] = (uint8_t)(hv >> ((7u - i) * 8u));
                }
                b_put_hex_ex(f, be, 8u, false);
            } else if (k == B_FT_V6) {
                b_put_hex_ex(f, p, 16u, true);
            } else if (k == B_FT_DSL) {
                b_put_jstr(f, g_wit_dsl, (uint32_t)0xFFFFFFFFu);
            } else {
                b_puts(f, (const char *)p);
            }
        }
    }
}

static B_NI bool b_match_lit(const char *s, uint32_t len, const char *lit,
                            bool prefix) {
    uint32_t i = 0u;
    while (i < len && lit[i] != '\0') {
        char a = s[i];
        if (a >= 'A' && a <= 'Z') {
            a = (char)(a + ('a' - 'A'));
        }
        if (a != lit[i]) {
            return false;
        }
        i++;
    }
    return prefix ? (lit[i] == '\0') : (i == len && lit[i] == '\0');
}

static bool b_eq_lit(const char *s, uint32_t len, const char *lit) {
    return b_match_lit(s, len, lit, false);
}

static bool b_starts_lit(const char *s, uint32_t len, const char *lit) {
    return b_match_lit(s, len, lit, true);
}

static B_NI bool b_arg_eq(const oe_bast1_t *ast, uint16_t idx, const char *lit) {
    if (idx >= ast->hdr.arg_count) {
        return false;
    }
    const oe_bcl_arg_t *a = &ast->args[idx];
    if ((uint32_t)a->off + (uint32_t)a->len > (uint32_t)ast->hdr.src_len) {
        return false;
    }
    return b_eq_lit(ast->src + a->off, a->len, lit);
}

static B_NI bool b_arg_u32(const oe_bast1_t *ast, uint16_t idx, uint32_t *out) {
    if (idx >= ast->hdr.arg_count) {
        return false;
    }
    const oe_bcl_arg_t *a = &ast->args[idx];
    if (a->len == 0u || (uint32_t)a->off + (uint32_t)a->len > (uint32_t)ast->hdr.src_len) {
        return false;
    }
    uint32_t v = 0u;
    for (uint16_t i = 0u; i < a->len; i++) {
        char c = ast->src[a->off + i];
        if (c < '0' || c > '9') {
            return false;
        }
        uint32_t d = (uint32_t)(c - '0');
        if (v > (UINT32_MAX - d) / 10u) {
            return false;
        }
        v = v * 10u + d;
    }
    *out = v;
    return true;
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

/* ── /synth/oracle Status Formatting & Console Helpers ────────────────────── */
static B_NI void b_oracle_refresh_buf(void) {
    static const uint16_t k_or_sp[9] = {
        B_FS(b_or_view_t, dom, B_FT_U32),  B_FS(b_or_view_t, obj, B_FT_U32),
        B_FS(b_or_view_t, off, B_FT_U32),  B_FS(b_or_view_t, brom, B_FT_U32),
        B_FS(b_or_view_t, rc, B_FT_I32),   B_FS(b_or_view_t, tok, B_FT_U32),
        B_FS(b_or_view_t, lin, B_FT_U32),  B_FS(b_or_view_t, epoch, B_FT_U64),
        B_FS(b_or_view_t, ok, B_FT_I32)
    };
    g_ov.dom = g_gdg.decide_calls;
    g_ov.obj = g_gdg.emit_calls;
    g_ov.off = g_or_dec.choice_idx;
    g_ov.brom = g_or_dec.prob_ppm;
    g_ov.rc = (uint32_t)g_or_dec.score_milli;
    g_ov.tok = g_or_ir_len;
    g_ov.lin = g_or_ir_tok;
    g_ov.epoch = b_report()->escrow_quota;
    g_ov.ok = (uint32_t)g_or_last_rc;
    b_fmt_t f = { g_oracle_buf, B_ORACLE_BUF_CAP, 0u };
    b_fmt_tpl(&f, &g_ov,
              "prov=\x1f decide=\x01 emit=\x02 choice=\x03 prob_ppm=\x04"
              " score_milli=\x05 ir_bytes=\x06 ir_tok=\x07 escrow=\x08 rc=\x09\n",
              k_or_sp);
    g_oracle_len = f.len;
    g_oracle_mode = 0u;
}

static void b_cons_begin_append(b_fmt_t *f) {
    if (g_cons_len > (B_CONS_CAP - 1024u)) {
        g_cons_len = 0u;
    }
    f->buf = g_cons_buf;
    f->cap = B_CONS_CAP;
    f->len = g_cons_len;
}

static B_NI void b_fmt_boot_summary(b_fmt_t *f, bool as_json) {
    static const uint16_t k_bj_sp[10] = {
        B_FS(oe_boot_report_t, status, B_FT_I32),
        B_FS(oe_boot_report_t, boot_count, B_FT_U32),
        B_FS(oe_boot_report_t, boot_mode, B_FT_U8),
        B_FS(oe_boot_report_t, enclave16, B_FT_U16),
        B_FS(oe_boot_report_t, bios_unmounted, B_FT_U32),
        B_FS(oe_boot_report_t, eff_caps, B_FT_U64),
        B_FS(oe_boot_report_t, escrow_quota, B_FT_U64),
        B_FS(oe_boot_report_t, pcr[0], B_FT_H32),
        B_FS(oe_boot_report_t, pcr_chain, B_FT_H32),
        B_FS(oe_boot_report_t, root_id, B_FT_H32)
    };
    static const uint16_t k_bt_sp[4] = {
        B_FS(oe_boot_report_t, boot_count, B_FT_U32),
        B_FS(oe_boot_report_t, bios_unmounted, B_FT_U32),
        B_FS(oe_boot_report_t, pcr[0], B_FT_H8),
        B_FS(oe_boot_report_t, pcr_chain, B_FT_H8)
    };
    const oe_boot_report_t *rep = b_report();
    if (as_json) {
        b_fmt_tpl(f, rep,
                  "{\"prov\":\"\x1f\",\"status\":\x01,\"boot_count\":\x02"
                  ",\"mode\":\x03,\"enclave16\":\x04,\"bios_unmounted\":\x05"
                  ",\"eff_caps\":\x06,\"escrow\":\x07,\"pcr0\":\"\x08\""
                  ",\"pcr_chain\":\"\x09\",\"root_id\":\"\x0b\"}\n", k_bj_sp);
    } else {
        b_fmt_tpl(f, rep,
                  "boot ok prov=\x1f count=\x01 bios_unmounted=\x02"
                  " pcr0=\x03 chain=\x04\n", k_bt_sp);
    }
}

static B_NI void b_fmt_demo(b_fmt_t *f, bool as_json, int32_t rc, uint32_t id) {
    static const uint16_t k_d1_sp[5] = {
        B_FS(oe_f1_report_t, dbs1.ac_pass_mask, B_FT_U32),
        B_FS(oe_f1_report_t, boot_count_on_fail, B_FT_U32),
        B_FS(oe_f1_report_t, patch_est_tokens, B_FT_U32),
        B_FS(oe_f1_report_t, reject_rc, B_FT_U32),
        B_FS(oe_f1_report_t, repaired_check_rc, B_FT_U32)
    };
    static const uint16_t k_d2_sp[5] = {
        B_FS(oe_f2_report_t, dbs1.ac_pass_mask, B_FT_U32),
        B_FS(oe_f2_report_t, node_count, B_FT_U32),
        B_FS(oe_f2_report_t, ctrl_frames_delivered, B_FT_U64),
        B_FS(oe_f2_report_t, ctrl_frames_dropped, B_FT_U64),
        B_FS(oe_f2_report_t, excess_policed, B_FT_U64)
    };
    static const uint16_t k_d3_sp[5] = {
        B_FS(oe_f3_report_t, dbs1.ac_pass_mask, B_FT_U32),
        B_FS(oe_f3_report_t, gas_before, B_FT_U32),
        B_FS(oe_f3_report_t, gas_after, B_FT_U32),
        B_FS(oe_f3_report_t, speedup_x100, B_FT_U32),
        B_FS(oe_f3_report_t, dropped_frames, B_FT_U32)
    };
    static const uint16_t k_d4_sp[4] = {
        B_FS(oe_f4_report_t, dbs1.ac_pass_mask, B_FT_U32),
        B_FS(oe_f4_report_t, boe_bytes, B_FT_U32),
        B_FS(oe_f4_report_t, tamper_rejected, B_FT_U32),
        B_FS(oe_f4_report_t, child_isolated, B_FT_U32)
    };
    static const uint16_t k_d5_sp[5] = {
        B_FS(oe_f5_report_t, dbs1.ac_pass_mask, B_FT_U32),
        B_FS(oe_f5_report_t, steps_run, B_FT_U32),
        B_FS(oe_f5_report_t, mass_drift, B_FT_I64),
        B_FS(oe_f5_report_t, repaired_dt_ms, B_FT_U64),
        B_FS(oe_f5_report_t, repair_est_tokens, B_FT_U32)
    };
    static const char k_dj[] =
        "\"mask\":\x01,\"boot_on_fail\":\x02,\"patch_tok\":\x03,\"reject_rc\":\x04,\"repair_rc\":\x05\0"
        "\"mask\":\x01,\"nodes\":\x02,\"ctrl_delivered\":\x03,\"ctrl_dropped\":\x04,\"policed\":\x05\0"
        "\"mask\":\x01,\"gas_before\":\x02,\"gas_after\":\x03,\"speedup_x100\":\x04,\"dropped\":\x05,\"bln1_count\":\0"
        "\"mask\":\x01,\"boe_bytes\":\x02,\"tamper_rejected\":\x03,\"isolated\":\x04\0"
        "\"mask\":\x01,\"steps\":\x02,\"mass_drift\":\x03,\"dt_ms\":\x04,\"repair_tok\":\x05";
    static const char k_dt[] =
        "mask=\x01 boot_on_fail=\x02 patch_tok=\x03\0"
        "mask=\x01 ctrl=\x03/\x04 policed=\x05\0"
        "gas=\x02->\x03 drop=\x05 bln1=\0"
        "boe_bytes=\x02 tamper_rej=\x03\0"
        "steps=\x02 mass_drift=\x03 dt_ms=\x04";
    static const char k_dl[] =
        "F1 CEGAR \0F2 MESH \0F3 EMERGE \0F4 TELEPORT \0F5 FIELDLAB ";
    static const void *const k_db[5] = { &g_f1, &g_f2, &g_f3, &g_f4, &g_f5 };
    static const uint16_t *const k_ds[5] = { k_d1_sp, k_d2_sp, k_d3_sp, k_d4_sp, k_d5_sp };
    uint32_t i = id - 1u;
    const char *dj = k_dj, *dt = k_dt, *dl = k_dl;
    for (uint32_t k = 0u; k < i; k++) {
        while (*dj++ != '\0') {}
        while (*dt++ != '\0') {}
        while (*dl++ != '\0') {}
    }
    if (as_json) {
        b_puts(f, "{\"demo\":\"f");
        b_putc(f, (uint8_t)('0' + id));
        b_puts(f, "\",\"prov\":\"LOCAL_OFFLINE\",\"rc\":");
        b_put_i64(f, rc);
        b_putc(f, (uint8_t)',');
        b_fmt_tpl(f, k_db[i], dj, k_ds[i]);
        if (id == 3u) {
            b_put_u64(f, g_bln_log.count);
        }
        b_puts(f, "}\n");
    } else {
        b_puts(f, dl);
        b_puts(f, (rc == 0) ? "PASS prov=LOCAL_OFFLINE " : "FAIL prov=LOCAL_OFFLINE ");
        b_fmt_tpl(f, k_db[i], dt, k_ds[i]);
        if (id == 3u) {
            b_put_u64(f, g_bln_log.count);
        }
        b_putc(f, (uint8_t)'\n');
    }
}

static B_NI void b_run_f3_with_lineage(void) {
    int32_t rc = oe_flagship_run_f3(&g_ws, 64u, true, &g_f3);
    if (rc == OE_ORACLE_OK) {
        (void)oe_bln1_append(&g_bln_log, g_f3.lineage.epoch_next,
                             g_f3.gas_before, g_f3.gas_after,
                             OE_PROV_LOCAL_OFFLINE, OE_BLN_ACT_QSP_SWAP,
                             BSV_OK, OE_BLN_F_ZERO_DROP,
                             (uint32_t)b_status()->logical_tick,
                             g_f3.lineage.parent_root,
                             g_f3.lineage.child_root,
                             g_f3.lineage.unit_digest,
                             g_f3.digest_after, NULL);
    }
}

static B_NI int32_t b_run_demo_one(uint32_t id, uint32_t fk) {
    int32_t rc = -1;
    if (id == 1u) {
        rc = oe_flagship_run_f1(&g_ws, (uint8_t)fk, &g_f1);
        g_or_dec = g_f1.decision;
        g_or_ir_len = g_f1.patch_bytes;
        g_or_ir_tok = g_f1.patch_est_tokens;
    } else if (id == 2u) {
        rc = oe_flagship_run_f2(&g_ws, 10u, &g_f2);
    } else if (id == 3u) {
        b_run_f3_with_lineage();
        rc = (g_f3.dbs1.ac_pass_mask == 0x1Fu) ? 0 : -1;
    } else if (id == 4u) {
        rc = oe_flagship_run_f4(&g_ws, true, &g_f4);
    } else {
        rc = oe_flagship_run_f5(&g_ws, OE_FLAB_DEFAULT_STEPS, &g_f5);
        if (rc == OE_ORACLE_OK) {
            g_flab_ready = 1u;
        }
        g_or_ir_tok = g_f5.repair_est_tokens;
    }
    g_or_last_rc = rc;
    return rc;
}

static B_NI void b_oracle_emit_patch(void) {
    uint32_t ir_cap = (uint32_t)sizeof(g_ir_out);
    g_or_last_rc = oe_gdg_oracle_emit_ir(&g_gdg, &g_or_ctx, OE_EMIT_PATCH_D,
                                         &g_f1.witness, g_ir_out, &ir_cap);
    if (g_or_last_rc == OE_GDG_OK) {
        g_or_ir_len = ir_cap;
        g_or_ir_tok = oe_oracle_estimate_tokens(g_ir_out, ir_cap);
    }
}

static B_NI int32_t b_oracle_decide_buf(const char *buf, uint32_t len) {
    g_or_last_rc = oe_gdg_oracle_decide(&g_gdg, &g_or_ctx, OE_DEC_CHOICE,
                                        (len >= 2u) ? buf : "ok\0no\0",
                                        (len >= 2u) ? len : 6u,
                                        &g_or_dec);
    return g_or_last_rc;
}

static void b_init_p3_subsystems(void) {
    const oe_boot_report_t *rep = b_report();
    (void)oe_gdg_init(&g_gdg, rep->pcr_chain, rep->fork_epoch + 1u);
    (void)oe_gdg_bind_oracle(&g_gdg, oe_local_oracle_get());
    (void)oe_bln1_log_init(&g_bln_log);
    (void)oe_bln1_append(&g_bln_log, rep->fork_epoch, 0u, 0u,
                         OE_PROV_LOCAL_OFFLINE, OE_BLN_ACT_BOOT_OK,
                         BSV_OK, 0u, 0u,
                         rep->h_core, rep->pcr_chain,
                         rep->h_rom, rep->ns_root, NULL);

    oe_memset(&g_or_ctx, 0, sizeof(g_or_ctx));
    oe_memcpy(g_or_ctx.ctx_hash, rep->pcr_chain, 32u);
    g_or_ctx.epoch = rep->fork_epoch + 1u;
    g_or_ctx.escrow_rem = (rep->escrow_quota > UINT32_MAX)
                          ? UINT32_MAX : (uint32_t)rep->escrow_quota;
    g_or_ctx.depth_rem = OE_GDG_DMAX_SYNTH;
    oe_memset(&g_or_dec, 0, sizeof(g_or_dec));
    g_or_ir_len = 0u;
    g_or_ir_tok = 0u;
    g_or_last_rc = 0;

    g_flab_ready = (oe_fieldlab_init(&g_ws.flab_main, OE_FLAB_DT_SAFE_MS,
                                     OE_FLAB_CULVERT_NARROW) == OE_ORACLE_OK &&
                    oe_fieldlab_step(&g_ws.flab_main) == OE_ORACLE_OK) ? 1u : 0u;
    g_cons_len = 0u;
    b_fmt_t cf;
    b_cons_begin_append(&cf);
    b_fmt_boot_summary(&cf, false);
    g_cons_len = cf.len;
    b_oracle_refresh_buf();
}

/* ── /ctl/cmd Command Executor (Uses Real BCL-1, BKC, GDG-1 & LocalOracle) ── */
static void b_exec_cmd(const char *raw, uint32_t raw_len) {
    /* Trim leading/trailing ASCII whitespace and CR/LF */
    uint32_t start = 0u, end = raw_len;
    while (start < end && (raw[start] == ' ' || raw[start] == '\t' ||
                           raw[start] == '\r' || raw[start] == '\n')) {
        start++;
    }
    while (end > start && (raw[end - 1u] == ' ' || raw[end - 1u] == '\t' ||
                           raw[end - 1u] == '\r' || raw[end - 1u] == '\n')) {
        end--;
    }

    b_fmt_t cf;
    b_cons_begin_append(&cf);
    if (start == end) {
        return;
    }

    const char *line = raw + start;
    uint32_t len = end - start;
    bool as_json = false;
    if (b_starts_lit(line, len, "json:")) {
        as_json = true;
        line += 5u;
        len -= 5u;
        while (len != 0u && (*line == ' ' || *line == '\t')) {
            line++;
            len--;
        }
    }

    int32_t prc = oe_bcl_parse(line, len, &g_bast);
    if (prc != (int32_t)OE_BCL_OK) {
        b_puts(&cf, "bcl_err=");
        b_puts(&cf, oe_bcl_err_name(g_bast.hdr.err_code));
        b_puts(&cf, " off=");
        b_put_u64(&cf, g_bast.hdr.err_off);
        b_putc(&cf, (uint8_t)'\n');
        g_cons_len = cf.len;
        return;
    }
    if (g_bast.hdr.fmt_mode == OE_BCL_FMT_JSON) {
        as_json = true;
    }
    if (g_bast.hdr.root_idx >= g_bast.hdr.node_count) {
        return;
    }

    const oe_bcl_node_t *root = &g_bast.nodes[g_bast.hdr.root_idx];
    uint16_t a0 = root->lhs;
    uint16_t ac = root->rhs;

    if (root->alias == OE_BCL_A_HELP) {
        b_puts(&cf, oe_bcl_help_text());
        b_putc(&cf, (uint8_t)'\n');
    } else if (root->alias == OE_BCL_A_STATUS || root->verb == OE_BCL_V_BOOT) {
        bool want_json = as_json || (ac >= 1u && b_arg_eq(&g_bast, a0, "json"));
        b_fmt_boot_summary(&cf, want_json);
    } else if (root->alias == OE_BCL_A_DEMO ||
               (root->verb == OE_BCL_V_RUN && ac >= 1u && b_arg_eq(&g_bast, a0, "demo"))) {
        uint16_t tidx = (root->alias == OE_BCL_A_DEMO) ? a0 : (uint16_t)(a0 + 1u);
        uint16_t rem = (tidx <= (uint16_t)(a0 + ac)) ? (uint16_t)(a0 + ac - tidx) : 0u;
        if (rem == 0u || b_arg_eq(&g_bast, tidx, "all")) {
            int32_t acc = 0;
            for (uint32_t i = 1u; i <= 5u; i++) {
                int32_t ri = b_run_demo_one(i, (uint32_t)OE_FAULT_CAP_ESCALATE);
                acc |= ri;
                b_fmt_demo(&cf, as_json, ri, i);
            }
            g_or_dec = g_f1.decision;
            g_or_ir_len = g_f1.patch_bytes;
            g_or_ir_tok = g_f1.patch_est_tokens;
            g_or_last_rc = acc;
            b_oracle_refresh_buf();
        } else {
            uint32_t did = 0u;
            static const char k_dtag[5][3] = { "f1", "f2", "f3", "f4", "f5" };
            for (uint32_t i = 0u; i < 5u; i++) {
                if (b_arg_eq(&g_bast, tidx, k_dtag[i])) {
                    did = i + 1u;
                    break;
                }
            }
            if (did != 0u) {
                uint32_t fk = OE_FAULT_CAP_ESCALATE;
                if (did == 1u && rem >= 2u) {
                    (void)b_arg_u32(&g_bast, (uint16_t)(tidx + 1u), &fk);
                }
                b_fmt_demo(&cf, as_json, b_run_demo_one(did, fk), did);
                b_oracle_refresh_buf();
            } else {
                b_puts(&cf, "demo: unknown target (use f1|f2|f3|f4|f5|all)\n");
            }
        }
    } else if (root->alias == OE_BCL_A_FIELD) {
        if (ac >= 1u && (b_arg_eq(&g_bast, a0, "reset") || b_arg_eq(&g_bast, a0, "init"))) {
            g_flab_ready = (oe_fieldlab_init(&g_ws.flab_main, OE_FLAB_DT_SAFE_MS,
                                             OE_FLAB_CULVERT_NARROW) == OE_ORACLE_OK) ? 1u : 0u;
            b_puts(&cf, "field init ok\n");
        } else {
            uint32_t steps = 1u;
            if (ac >= 2u && b_arg_eq(&g_bast, a0, "step")) {
                (void)b_arg_u32(&g_bast, (uint16_t)(a0 + 1u), &steps);
            } else if (ac >= 1u && !b_arg_eq(&g_bast, a0, "step")) {
                (void)b_arg_u32(&g_bast, a0, &steps);
            }
            if (steps == 0u) {
                steps = 1u;
            }
            if (steps > B_FIELD_MAX_STEPS) {
                steps = B_FIELD_MAX_STEPS;
            }
            if (g_flab_ready == 0u) {
                g_flab_ready = (oe_fieldlab_init(&g_ws.flab_main, OE_FLAB_DT_SAFE_MS,
                                                 OE_FLAB_CULVERT_NARROW) == OE_ORACLE_OK) ? 1u : 0u;
            }
            uint32_t ran = 0u;
            for (uint32_t i = 0u; i < steps; i++) {
                if (oe_fieldlab_step(&g_ws.flab_main) != OE_ORACLE_OK) {
                    break;
                }
                ran++;
            }
            b_puts(&cf, "field step ran=");
            b_put_u64(&cf, ran);
            b_puts(&cf, " total=");
            b_put_u64(&cf, g_ws.flab_main.step_count);
            b_puts(&cf, " drift=");
            b_put_i64(&cf, g_ws.flab_main.mass_drift);
            b_putc(&cf, (uint8_t)'\n');
        }
    } else if (root->verb == OE_BCL_V_WITNESS) {
        const oe_boot_report_t *rep = b_report();
        if (rep->witness_count != 0u) {
            bsw1_core_t w;
            oe_memcpy(&w, rep->bsw1_first, sizeof(w));
            uint32_t wn = bsw1_format_dsl(&w, g_wit_dsl, (uint32_t)sizeof(g_wit_dsl));
            b_putn(&cf, g_wit_dsl, wn);
            b_putc(&cf, (uint8_t)'\n');
        } else {
            b_puts(&cf, "witness: none\n");
        }
    } else if (root->verb == OE_BCL_V_SYNTH) {
        int32_t drc = b_oracle_decide_buf("fix|skip", 8u);
        b_oracle_emit_patch();
        if (drc != OE_GDG_OK) {
            g_or_last_rc = drc;
        }
        b_oracle_refresh_buf();
        b_putn(&cf, (const char *)g_oracle_buf, g_oracle_len);
    } else if (root->verb == OE_BCL_V_PROVE) {
        static const char k_bkir_min[] =
            "@1 d1l\n"
            "C u0 A1 g64 m4096\n"
            "N ring(3,10000B,1024B->50000B@1000us)\n"
            "K w0 ^net:tx+rx,^clu:u0\n"
            "P D<=200ms B<=16KB\n";
        uint32_t blen = 0u;
        oe_memset(&g_bkc_err, 0, sizeof(g_bkc_err));
        oe_memset(&g_bkc_wit, 0, sizeof(g_bkc_wit));
        int32_t crc = oe_bkc_compile((const uint8_t *)k_bkir_min,
                                     (uint32_t)(sizeof(k_bkir_min) - 1u),
                                     g_bkc_tmp, (uint32_t)sizeof(g_bkc_tmp),
                                     &blen, &g_bkc_err, &g_bkc_wit);
        g_ov.rc = (uint32_t)crc;
        g_ov.brom = blen;
        g_ov.bsv = g_bkc_err.bsv_code;
        static const uint16_t k_pv_sp[3] = {
            B_FS(b_or_view_t, rc, B_FT_I32),
            B_FS(b_or_view_t, brom, B_FT_U32),
            B_FS(b_or_view_t, bsv, B_FT_U32)
        };
        b_fmt_tpl(&cf, &g_ov, "prove rc=\x01 brom=\x02 bsv=\x03\n", k_pv_sp);
    } else if (root->verb == OE_BCL_V_NS || root->alias == OE_BCL_A_LS) {
        b_puts(&cf, "/ctl/cmd /ctl/cons /ctl/status /clu/regs /net/calc /proof/witness /proof/lineage /mem/fb /synth/oracle\n");
    } else {
        b_puts(&cf, "ok bcl=");
        b_putn(&cf, line, (len < 64u) ? len : 64u);
        b_putc( &cf, (uint8_t)'\n');
    }

    g_cons_len = cf.len;
}

/* ── Lightweight 9PX Capability Hook (S-0030 Fixed) & 9 Virtual Providers ─── */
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
    /* Slot must sit inside live cap-table epoch window and not post-date ns epoch. */
    if (slot->epoch < caps->min_live_epoch || slot->epoch > caps->auth_epoch) {
        return false;
    }
    if (epoch != 0u && slot->epoch > epoch) {
        return false;
    }
    if (slot->ext_idx < OE_CAP_TABLE_SLOTS &&
        caps->ext[slot->ext_idx].rev_epoch_min < caps->rev_epoch) {
        return false;
    }
    uint64_t low_req = req_rights & 0x3Fu;
    if ((slot->rights & low_req) != low_req) {
        return false;
    }
    *out_eff_rights = slot->rights;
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

static B_NI int32_t b_prov_info(uint32_t id, const void **src, uint32_t *sz,
                                oe_bnc_metrics_t *nm) {
    switch (id) {
    case 0u: *src = b_status(); *sz = (uint32_t)sizeof(b_abi_status_t); return OE_NS_OK;
    case 1u:
        if (nm != NULL) {
            if (oe_bnc_calc_snap(&g_net_shaper, nm) != OE_NET_OK) {
                return OE_NS_E_BAD_ARG;
            }
            *src = nm;
        }
        *sz = (uint32_t)sizeof(oe_bnc_metrics_t);
        return OE_NS_OK;
    case 2u:
        *src = b_report()->bsw1_first;
        *sz = (b_report()->witness_count != 0u) ? 48u : 0u;
        return OE_NS_OK;
    case 3u: *src = &g_clu_ctx; *sz = (uint32_t)sizeof(g_clu_ctx); return OE_NS_OK;
    case 5u: *src = g_cons_buf; *sz = g_cons_len; return OE_NS_OK;
    case 6u:
        *src = &g_bln_log;
        *sz = 64u + ((uint32_t)g_bln_log.count * (uint32_t)sizeof(oe_bln1_rec_t));
        return OE_NS_OK;
    case 7u:
        *src = g_ws.flab_main.fb;
        *sz = (g_flab_ready != 0u) ? OE_FLAB_CELLS : 0u;
        return OE_NS_OK;
    case 8u:
        if (g_oracle_mode == 0u) {
            b_oracle_refresh_buf();
        }
        *src = g_oracle_buf; *sz = g_oracle_len;
        return OE_NS_OK;
    default: *src = NULL; *sz = 0u; return OE_NS_OK;
    }
}

static int32_t b_prov_read(void *u, const char *p, uint32_t pl, uint64_t off,
                           uint8_t *ob, uint32_t cnt, uint32_t *onr) {
    const void *src = NULL;
    uint32_t sz = 0u;
    (void)p; (void)pl;
    int32_t rc = b_prov_info((uint32_t)(uintptr_t)u, &src, &sz, &g_tmp_bm);
    if (rc != OE_NS_OK) {
        *onr = 0u;
        return rc;
    }
    return b_prov_slice_read(src, sz, off, ob, cnt, onr);
}

static int32_t b_prov_stat(void *u, const char *p, uint32_t pl,
                           uint64_t *os, uint16_t *of) {
    uint32_t id = (uint32_t)(uintptr_t)u;
    const void *src = NULL;
    uint32_t sz = 0u;
    (void)p; (void)pl;
    (void)b_prov_info(id, &src, &sz, NULL);
    *os = (uint64_t)sz;
    *of = (id == 4u || id == 8u) ? 0u : OE_NS_NODE_F_READONLY;
    return OE_NS_OK;
}

static int32_t b_write_cmd(void *u, const char *p, uint32_t pl, uint64_t off,
                           const uint8_t *ib, uint32_t cnt, uint32_t *onw) {
    (void)u; (void)p; (void)pl; (void)off;
    if (onw == NULL) {
        return OE_NS_E_BAD_ARG;
    }
    if (cnt == 0u || ib == NULL) {
        *onw = 0u;
        return OE_NS_OK;
    }
    uint32_t n = (cnt < B_CMD_MAX_BYTES) ? cnt : B_CMD_MAX_BYTES;
    oe_memcpy(g_cmd_buf, ib, n);
    b_exec_cmd(g_cmd_buf, n);
    *onw = n;
    return OE_NS_OK;
}

static void b_mount_core_providers(void);

static B_NI void b_activate_runtime(const uint8_t *boe_ptr, uint32_t boe_len,
                                    bool full_reset) {
    g_boot_cert_len = 0u;
    if (boe1_parse(boe_ptr, boe_len, &g_snap_parsed) == OE_BIOS_OK) {
        const uint8_t *rom_sec = NULL;
        uint32_t rom_sec_len = 0u;
        if (boe1_find_section(&g_snap_parsed, OE_TAG_BRM1, boe_ptr,
                              &rom_sec, &rom_sec_len) == OE_BIOS_OK &&
            rom_sec_len >= 256u) {
            uint32_t c_off = oe_load_le32(rom_sec + 0xB0u);
            uint32_t c_len = oe_load_le32(rom_sec + 0xB4u);
            if (c_off <= rom_sec_len && c_len <= (rom_sec_len - c_off) &&
                c_len <= B_SNAP_CERT_MAX) {
                oe_memcpy(g_boot_cert, rom_sec + c_off, c_len);
                g_boot_cert_len = c_len;
            }
        }
    }

    (void)oe_cap_table_init(&g_caps, g_tmp_rep.root_id, g_boot_seed32,
                            g_tmp_rep.escrow_quota, g_tmp_rep.boot_mode);
    g_root_cap_id = 0u;
    uint64_t cap_rights = g_tmp_rep.eff_caps | OE_CAP_R_ALL_CORE;
    (void)oe_cap_mint_root(&g_caps, cap_rights,
                           OE_CLU_DOM_USER_BIT | OE_CLU_DOM_REFINE_BIT,
                           OE_DOM_BIOS, OE_CAP_F_DEFAULT_ROOT,
                           g_tmp_rep.escrow_quota, 0u, UINT64_MAX,
                           &g_root_cap_id);
    (void)oe_key_vault_init(&g_keys, g_tmp_rep.root_id, g_boot_seed32);

    uint64_t clu_flags = 0u;
    if (g_tmp_rep.boot_mode == OE_BOOT_REPLAY) {
        clu_flags |= OE_CLU_CF_BOOT_REPLAY | OE_CLU_CF_AIRGAP;
    }
    if ((g_tmp_rep.eff_caps & OE_CAP_HOT_SWAP) != 0u) {
        clu_flags |= OE_CLU_CF_HAS_HOT_SWAP;
    }
    oe_clu_ctx_init(&g_clu_ctx, 4096u, g_tmp_rep.fork_epoch, clu_flags);

    if (full_reset) {
        (void)oe_ns_init(&g_ns, g_root_cap_id, OE_NS_R_ALL_USER);
        oe_ns_bind_cap_hook(&g_ns, b_ns_cap_check, &g_caps);
        if (g_tmp_rep.bios_unmounted != 0u) {
            (void)oe_ns_unmount_bios(&g_ns);
        }
        b_mount_core_providers();
    } else {
        g_ns.root_cap_id = g_root_cap_id;
        if (g_tmp_rep.bios_unmounted != 0u) {
            (void)oe_ns_unmount_bios(&g_ns);
        }
    }

    oe_bnc_alpha_t alpha = { 1000000ULL, 65536ULL };
    oe_bnc_beta_t beta = { 2000000ULL, 1000000ULL, 1u, { 0 } };
    (void)oe_bnc_shaper_init(&g_net_shaper, &alpha, &beta, 262144ULL,
                             OE_BNC_FLOW_F_POLICED);
    oe_nat64_table_init(&g_nat64);

    if (full_reset) {
        b_init_p3_subsystems();
        b_ring_init(g_boot_host_caps);
        int64_t clk = oe_host_clock(B_CLK_MONO_NS);
        b_status()->logical_tick = (clk >= 0) ? (uint64_t)clk : 0u;
    }
    oe_memcpy(g_gdg.cur_root, g_tmp_rep.pcr_chain, 32u);
    g_gdg.cur_epoch = g_tmp_rep.fork_epoch + 1u;
    oe_memcpy(g_or_ctx.ctx_hash, g_tmp_rep.pcr_chain, 32u);
    g_or_ctx.epoch = g_tmp_rep.fork_epoch + 1u;
    g_or_ctx.escrow_rem = (g_tmp_rep.escrow_quota > UINT32_MAX)
                          ? UINT32_MAX : (uint32_t)g_tmp_rep.escrow_quota;

    b_abi_status_t *st = b_status();
    st->boot_mode = g_tmp_rep.boot_mode;
    st->enclave16 = g_tmp_rep.enclave16;
    st->host_caps = g_boot_host_caps;
    st->t_clk_ns = g_boot_t_clk_ns;
    st->booted = 1u;
    st->last_rc = B_OK;
    g_booted = 1u;
}

static B_NI int32_t b_wrap_boot_boe(uint8_t *slab, const uint8_t *brom,
                                    uint32_t blen, const boe1_exhd_t *exhd_opt,
                                    const uint8_t seed32[32],
                                    uint64_t host_caps, uint32_t t_clk_ns,
                                    const oe_boot_opts_t *opts,
                                    uint32_t *out_boe_len) {
    boe1_sec_in_t secs[2] = {
        { brom, OE_TAG_BRM1, blen, blen, 0u, 0u, 6u },
        { (const uint8_t *)exhd_opt, OE_TAG_EXHD,
          (uint32_t)sizeof(boe1_exhd_t), (uint32_t)sizeof(boe1_exhd_t), 0u, 0u, 6u }
    };
    uint16_t nsec = (exhd_opt != NULL) ? 2u : 1u;
    uint32_t boe_len = 0u;
    int32_t rc = boe1_write(g_snap_exp_buf, B_SNAP_MAX_BYTES,
                            secs, nsec, 0u, b_status()->logical_tick,
                            NULL, &boe_len);
    if (rc == OE_BIOS_OK) {
        rc = oe_slab_init(slab, (uint32_t)sizeof(oe_slab_t));
        if (rc != OE_SLAB_OK) {
            rc = OE_BIOS_E_SLAB;
        }
    }
    if (rc == OE_BIOS_OK) {
        rc = oe_genesis_boot_ex(slab, (uint32_t)sizeof(oe_slab_t),
                                g_snap_exp_buf, boe_len, seed32,
                                host_caps, t_clk_ns, opts, &g_tmp_rep);
    }
    if (out_boe_len != NULL) {
        *out_boe_len = boe_len;
    }
    return rc;
}

static B_NI int32_t b_live_boot_brom(const uint8_t *brom, uint32_t blen,
                                     bool is_delta) {
    oe_memset(&g_live_exhd, 0, sizeof(g_live_exhd));
    g_live_exhd.exhd_magic = OE_MAGIC_EXHD;
    g_live_exhd.page_shift = 12u;
    g_live_exhd.arena_pages = OE_SLAB_COLD_PAGES;
    g_live_exhd.logical_cycle = b_status()->logical_tick;
    g_live_exhd.fork_epoch = b_report()->fork_epoch + 1u;
    g_live_exhd.lease_epoch = b_report()->lease_epoch;
    g_live_exhd.escrow_quota = b_report()->escrow_quota;
    oe_memcpy(g_live_exhd.genesis_id, b_report()->h_core, 32u);
    oe_memcpy(g_live_exhd.parent_root, b_report()->pcr_chain, 32u);

    uint32_t boe_len = 0u;
    g_snap_exp_len = 0u;
    int32_t rc = b_wrap_boot_boe(g_slab_tmp.bytes, brom, blen, &g_live_exhd,
                                 g_boot_seed32, g_boot_host_caps,
                                 g_boot_t_clk_ns, &g_boot_opts, &boe_len);
    if (rc != OE_BIOS_OK) {
        return rc;
    }

    oe_memcpy(g_old_root, b_report()->pcr_chain, 32u);
    oe_memcpy(g_slab.bytes, g_slab_tmp.bytes, sizeof(g_slab.bytes));
    oe_memcpy(b_report(), &g_tmp_rep, sizeof(g_tmp_rep));
    b_activate_runtime(g_snap_exp_buf, boe_len, false);
    (void)oe_bln1_append(&g_bln_log, g_tmp_rep.fork_epoch, 0u, 0u,
                         OE_PROV_LOCAL_OFFLINE,
                         is_delta ? OE_BLN_ACT_CEGAR_REPAIR : OE_BLN_ACT_BOOT_OK,
                         BSV_OK, 0u, (uint32_t)b_status()->logical_tick,
                         g_old_root, g_tmp_rep.pcr_chain,
                         g_tmp_rep.h_rom, g_tmp_rep.ns_root, NULL);
    return OE_BIOS_OK;
}

static B_NI void b_oracle_emit_json(uint8_t op, bool ok, int32_t rc,
                                    uint32_t bsv, uint32_t brom, uint32_t tok) {
    static const uint16_t k_ok_sp[8] = {
        B_FS(b_or_view_t, op, B_FT_STR),   B_FS(b_or_view_t, brom, B_FT_U32),
        B_FS(b_or_view_t, tok, B_FT_U32),  B_FS(b_or_view_t, root, B_FT_H8),
        B_FS(b_or_view_t, pcr0, B_FT_H8),  B_FS(b_or_view_t, v6, B_FT_V6),
        B_FS(b_or_view_t, epoch, B_FT_U64), B_FS(b_or_view_t, lin, B_FT_U32)
    };
    static const uint16_t k_fl_sp[12] = {
        B_FS(b_or_view_t, op, B_FT_STR),   B_FS(b_or_view_t, rc, B_FT_I32),
        B_FS(b_or_view_t, bsv, B_FT_U32),  B_FS(b_or_view_t, off, B_FT_U32),
        B_FS(b_or_view_t, dom, B_FT_U32),  B_FS(b_or_view_t, obj, B_FT_U32),
        B_FS(b_or_view_t, act, B_FT_U64),  B_FS(b_or_view_t, lim, B_FT_U64),
        B_FS(b_or_view_t, need, B_FT_U64), B_FS(b_or_view_t, h_lo, B_FT_H64),
        B_FS(b_or_view_t, base, B_FT_H4),  B_FS(b_or_view_t, op, B_FT_DSL)
    };
    static const uint16_t k_pr_sp[12] = {
        B_FS(b_or_view_t, op, B_FT_STR),   B_FS(b_or_view_t, ok, B_FT_U32),
        B_FS(b_or_view_t, rc, B_FT_I32),   B_FS(b_or_view_t, bsv, B_FT_U32),
        B_FS(b_or_view_t, brom, B_FT_U32), B_FS(b_or_view_t, tok, B_FT_U32),
        B_FS(b_or_view_t, dns, B_FT_U64),  B_FS(b_or_view_t, buf, B_FT_U64),
        B_FS(b_or_view_t, clus, B_FT_U32), B_FS(b_or_view_t, cfl, B_FT_U32),
        B_FS(b_or_view_t, h_lo, B_FT_H64), B_FS(b_or_view_t, op, B_FT_DSL)
    };
    const oe_boot_report_t *rep = b_report();
    bool has_w = (bsv != 0u && g_bkc_wit.magic == OE_MAGIC_BSW1);
    bool bkc_ok = (g_bkc.magic == OE_BKC_MAGIC);
    oe_memset(&g_ov, 0, sizeof(g_ov));
    g_ov.op[0] = (char)op;
    g_ov.ok = ok ? 1u : 0u;
    g_ov.rc = (uint32_t)rc;
    g_ov.bsv = bsv;
    g_ov.brom = brom;
    g_ov.tok = tok;
    g_ov.off = g_bkc_err.offset;
    g_ov.epoch = rep->fork_epoch;
    g_ov.lin = g_bln_log.count;
    oe_memcpy(g_ov.root, rep->root_id, 8u);
    oe_memcpy(g_ov.pcr0, rep->pcr[0], 8u);
    oe_memcpy(g_ov.v6, rep->ipv6_ula, 16u);
    if (g_bkc_out_len >= 256u) {
        oe_memcpy(g_ov.base, g_bkc_out + 0x40u, 4u);
    }
    if (bkc_ok) {
        g_ov.dns = g_bkc.net.d_max_ns;
        g_ov.buf = g_bkc.net.buf_cap;
        g_ov.clus = g_bkc.clu_count;
        g_ov.cfl = (g_bkc.cfl.enabled != 0u) ? 1u : 0u;
    }
    g_wit_dsl[0] = '\0';
    if (has_w) {
        g_ov.dom = g_bkc_wit.domain;
        g_ov.obj = g_bkc_wit.obj_id;
        g_ov.act = g_bkc_wit.actual;
        g_ov.lim = g_bkc_wit.limit;
        g_ov.need = g_bkc_wit.need;
        g_ov.h_lo = g_bkc_wit.digest_lo;
        (void)bsw1_format_dsl(&g_bkc_wit, g_wit_dsl, (uint32_t)sizeof(g_wit_dsl));
    }
    b_fmt_t f = { g_oracle_buf, B_ORACLE_BUF_CAP, 0u };
    if (op == (uint8_t)'P') {
        b_fmt_tpl(&f, &g_ov,
                  "{\"op\":\"\x01\",\"ok\":\x02,\"rc\":\x03,\"bsv\":\x04,"
                  "\"brom\":\x05,\"tok\":\x06,\"d_ns\":\x07,\"buf\":\x08,"
                  "\"clus\":\x09,\"cfl\":\x0b,\"h\":\"\x0c\",\"dsl\":\"\x0d\"}\n",
                  k_pr_sp);
    } else if (ok) {
        b_fmt_tpl(&f, &g_ov,
                  "{\"op\":\"\x01\",\"ok\":1,\"rc\":0,\"bsv\":0,\"brom\":\x02,"
                  "\"tok\":\x03,\"root\":\"\x04\",\"pcr0\":\"\x05\","
                  "\"cga\":\"\x06\",\"epoch\":\x07,\"lineage\":\x08}\n",
                  k_ok_sp);
    } else {
        b_fmt_tpl(&f, &g_ov,
                  "{\"op\":\"\x01\",\"ok\":0,\"rc\":\x02,\"bsv\":\x03,"
                  "\"off\":\x04,\"dom\":\x05,\"obj\":\x06,\"act\":\x07,"
                  "\"lim\":\x08,\"need\":\x09,\"h\":\"\x0b\",\"base\":\"\x0c\","
                  "\"dsl\":\"\x0d\"}\n",
                  k_fl_sp);
    }
    g_oracle_len = f.len;
    g_oracle_mode = 1u;
}

static B_NI void b_oracle_exec_bkir(uint8_t kind, const uint8_t *ir, uint32_t ilen) {
    uint32_t blen = 0u, tok = oe_bkc_estimate_tokens(ir, ilen);
    int32_t rc = 0, bsv = 0;

    oe_memset(&g_bkc_err, 0, sizeof(g_bkc_err));
    oe_memset(&g_bkc_wit, 0, sizeof(g_bkc_wit));

    if (kind == (uint8_t)'P') {
        rc = oe_bkc_parse(&g_bkc, ir, ilen, 0u);
        if (rc == 0) {
            rc = oe_bkc_emit_brom(&g_bkc, g_bkc_tmp, B_BKC_SCRATCH_CAP,
                                  &blen, &g_bkc_wit);
        } else {
            g_bkc.magic = 0u;
        }
        g_bkc_err = g_bkc.err;
    } else if (kind == (uint8_t)'C') {
        rc = oe_bkc_compile(ir, ilen, g_bkc_tmp, B_BKC_SCRATCH_CAP,
                            &blen, &g_bkc_err, &g_bkc_wit);
    } else if (g_bkc_out_len == 0u) {
        rc = (int32_t)OE_BKC_E_BAD_BROM;
    } else {
        rc = oe_bkc_apply_delta_ex(g_bkc_out, g_bkc_out_len, ir, ilen,
                                   g_bkc_tmp, B_BKC_SCRATCH_CAP,
                                   &blen, &g_bkc_err, &g_bkc_wit);
    }

    bsv = (int32_t)g_bkc_err.bsv_code;
    if (rc == 0) {
        uint32_t coff = oe_load_le32(g_bkc_tmp + 0xB0u);
        uint32_t clen = oe_load_le32(g_bkc_tmp + 0xB4u);
        uint32_t wc = 0u;
        bsv = (blen < 256u || coff > blen || clen > (blen - coff))
              ? (int32_t)BSV_E_HDR_BAD
              : bsv_cert_check(g_bkc_tmp + 0x40u, 32u, g_bkc_tmp + coff, clen,
                               NULL, UINT64_MAX, g_tmp_wits, &wc);
        if (bsv != 0) {
            rc = (int32_t)OE_BKC_E_CERT_FAIL;
            if (wc != 0u) {
                g_bkc_wit = g_tmp_wits[0];
            }
        }
    }

    if (kind != (uint8_t)'P') {
        if (rc == 0 && bsv == 0) {
            rc = b_live_boot_brom(g_bkc_tmp, blen, kind == (uint8_t)'D');
            if (rc == OE_BIOS_OK) {
                oe_memcpy(g_bkc_out, g_bkc_tmp, blen);
                g_bkc_out_len = blen;
            }
        } else {
            if (kind == (uint8_t)'C' && rc == (int32_t)OE_BKC_E_CERT_FAIL &&
                blen >= 256u && blen <= B_BKC_SCRATCH_CAP) {
                oe_memcpy(g_bkc_out, g_bkc_tmp, blen);
                g_bkc_out_len = blen;
            }
            if (bsv != 0) {
                if (g_bkc_wit.magic != OE_MAGIC_BSW1) {
                    g_bkc_wit.magic = OE_MAGIC_BSW1;
                    g_bkc_wit.code = (uint16_t)bsv;
                    g_bkc_wit.domain = OE_DOM_VERIFY;
                }
                oe_memcpy(b_report()->bsw1_first, &g_bkc_wit, sizeof(g_bkc_wit));
                b_report()->witness_count = 1u;
            }
        }
        g_or_last_rc = rc;
    }
    b_oracle_emit_json(kind, (rc == 0 && bsv == 0), rc, (uint32_t)bsv, blen, tok);
}

static int32_t b_write_oracle(void *u, const char *p, uint32_t pl, uint64_t off,
                              const uint8_t *ib, uint32_t cnt, uint32_t *onw) {
    (void)u; (void)p; (void)pl;
    if (onw == NULL) {
        return OE_NS_E_BAD_ARG;
    }
    if (cnt > B_ORACLE_IN_CAP || off > (uint64_t)(B_ORACLE_IN_CAP - cnt)) {
        return OE_NS_E_BOUNDS;
    }
    if (off == 0u) {
        g_oracle_in_len = cnt;
    } else if ((uint32_t)off + cnt > g_oracle_in_len) {
        g_oracle_in_len = (uint32_t)off + cnt;
    }
    if (cnt != 0u && ib != NULL) {
        oe_memcpy(g_oracle_in + (uint32_t)off, ib, cnt);
    }

    const uint8_t *buf = g_oracle_in;
    uint32_t len = g_oracle_in_len;
    if (len >= 2u && buf[1] == (uint8_t)':' &&
        (buf[0] == (uint8_t)'C' || buf[0] == (uint8_t)'D' || buf[0] == (uint8_t)'P')) {
        b_oracle_exec_bkir(buf[0], buf + 2u, len - 2u);
    } else if (len >= 2u && buf[0] == (uint8_t)'I' && buf[1] == (uint8_t)':') {
        b_oracle_emit_patch();
        b_oracle_refresh_buf();
    } else {
        (void)b_oracle_decide_buf((const char *)buf, len);
        b_oracle_refresh_buf();
    }
    *onw = cnt;
    return OE_NS_OK;
}

static void b_mount_core_providers(void) {
    static const char k_paths[] =
        "/ctl/status\0/net/calc\0/proof/witness\0/clu/regs\0"
        "/ctl/cmd\0/ctl/cons\0/proof/lineage\0/mem/fb\0/synth/oracle";
    const uint64_t ro_r = OE_NS_R_READ | OE_NS_R_WALK | OE_NS_R_STAT;
    const uint64_t rw_r = ro_r | OE_NS_R_WRITE;
    const char *cp = k_paths;
    oe_ns_provider_t p;
    for (uint32_t i = 0u; i < 9u; i++) {
        oe_memset(&p, 0, sizeof(p));
        p.user = (void *)(uintptr_t)i;
        p.read = (i == 4u) ? NULL : b_prov_read;
        p.write = (i == 4u) ? b_write_cmd : ((i == 8u) ? b_write_oracle : NULL);
        p.stat = b_prov_stat;
        bool rw = (i == 4u || i == 8u);
        (void)oe_ns_register_provider(&g_ns, cp, rw ? rw_r : ro_r,
                                      rw ? 0u : OE_NS_NODE_F_READONLY, &p);
        while (*cp++ != '\0') {}
    }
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

    uint8_t *boe_ptr = g_snap_exp_buf;
    uint32_t eff_boe_len = 0u;
    int32_t rc = OE_BIOS_OK;
    if (boe_len != 0u) {
        boe_ptr = b_abi_arena_ptr(boe_off, boe_len);
        if (boe_ptr == NULL) {
            st->last_rc = B_EFAULT;
            return B_EFAULT;
        }
        eff_boe_len = boe_len;
        if (oe_slab_init(g_slab.bytes, (uint32_t)sizeof(g_slab.bytes)) != OE_SLAB_OK) {
            st->last_rc = OE_BIOS_E_SLAB;
            oe_crypto_wipe(seed32, sizeof(seed32));
            return OE_BIOS_E_SLAB;
        }
        rc = oe_genesis_boot_ex(g_slab.bytes, (uint32_t)sizeof(g_slab.bytes),
                                boe_ptr, eff_boe_len, seed32, host_caps,
                                t_clk_ns, &opts, &g_tmp_rep);
    } else if (rom_len != 0u) {
        uint8_t *rom_ptr = b_abi_arena_ptr(rom_off, rom_len);
        if (rom_ptr == NULL) {
            st->last_rc = B_EFAULT;
            return B_EFAULT;
        }
        rc = b_wrap_boot_boe(g_slab.bytes, rom_ptr, rom_len, NULL,
                             seed32, host_caps, t_clk_ns, &opts, &eff_boe_len);
    } else {
        uint32_t pf = OE_BROM_PF_ALLOW_WARM | OE_BROM_PF_ALLOW_FORK;
        if ((mode_flags & B_MODE_F_NO_NET) != 0u) {
            pf |= OE_BROM_PF_AIRGAP;
        }
        rc = oe_brom1_build_default(g_snap_exp_buf, B_SNAP_MAX_BYTES,
                                    &eff_boe_len, seed32,
                                    g_cfg_enclave16, pf, NULL);
        if (rc == OE_BIOS_OK) {
            if (oe_slab_init(g_slab.bytes, (uint32_t)sizeof(g_slab.bytes)) != OE_SLAB_OK) {
                rc = OE_BIOS_E_SLAB;
            } else {
                rc = oe_genesis_boot_ex(g_slab.bytes, (uint32_t)sizeof(g_slab.bytes),
                                        boe_ptr, eff_boe_len, seed32, host_caps,
                                        t_clk_ns, &opts, &g_tmp_rep);
            }
        }
    }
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

    /* Save boot params for live C:/D: recompilation & re-boot */
    oe_memcpy(g_boot_seed32, seed32, 32u);
    oe_memcpy(&g_boot_opts, &opts, sizeof(opts));
    g_boot_host_caps = host_caps;
    g_boot_t_clk_ns = t_clk_ns;
    g_bkc_out_len = 0u;
    g_oracle_in_len = 0u;
    g_oracle_mode = 0u;

    b_activate_runtime(boe_ptr, eff_boe_len, true);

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

    /* Advance slab 9PX queue deterministically */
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
    case B_RING_HOST_C:
    case B_RING_HOST_S: {
        b_ring_hdr_t *rh = b_ring();
        bool is_c = (ring_id == B_RING_HOST_C);
        uint32_t *hd = is_c ? &rh->cq_head : &rh->sq_head;
        uint32_t tl = is_c ? rh->cq_tail : rh->sq_tail;
        if (rh->magic != B_MAGIC_RING || (tl - *hd) > B_ABI_RING_SLOTS) {
            return B_EPROTO;
        }
        while (drained < max_slots && (tl - *hd) != 0u) {
            const void *slp = is_c ? (const void *)b_cq_slot(*hd)
                                   : (const void *)b_sq_slot(*hd);
            oe_memcpy(out_ptr + (drained * 64u), slp, 64u);
            (*hd)++;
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

    uint8_t ns_snap[B_NS_SNAP_BYTES];
    oe_memset(ns_snap, 0, sizeof(ns_snap));
    oe_memcpy(ns_snap, rep->ns_root, 32u);
    oe_store_le32(ns_snap + 32u, g_ns.mount_count);
    oe_store_le32(ns_snap + 36u, g_ns.bios_unmounted);
    oe_store_le64(ns_snap + 40u, g_ns.epoch);
    oe_store_le64(ns_snap + 48u, g_root_cap_id);

    oe_memcpy(g_apag_stage, rep, sizeof(*rep));
    oe_memcpy(g_apag_stage + sizeof(*rep), g_slab.bytes, sizeof(oe_machine_t));
    oe_memcpy(g_apag_stage + B_APAG_META_BYTES,
              g_slab.bytes + OE_SLAB_OFF_EV_SLOTS, OE_SLAB_PAGE_BYTES);
    oe_memcpy(g_apag_stage + B_APAG_META_BYTES + OE_SLAB_PAGE_BYTES,
              g_slab.bytes + OE_SLAB_OFF_PX_SLOTS, OE_SLAB_PAGE_BYTES);

    oe_memset(&g_live_exhd, 0, sizeof(g_live_exhd));
    g_live_exhd.exhd_magic = OE_MAGIC_EXHD;
    g_live_exhd.boot_mode = rep->boot_mode;
    g_live_exhd.page_shift = 12u;
    g_live_exhd.arena_pages = OE_SLAB_COLD_PAGES;
    g_live_exhd.logical_cycle = b_status()->logical_tick;
    g_live_exhd.fork_epoch = rep->fork_epoch;
    g_live_exhd.lease_epoch = rep->lease_epoch;
    g_live_exhd.escrow_quota = rep->escrow_quota;
    g_live_exhd.enclave16 = rep->enclave16;
    oe_memcpy(g_live_exhd.genesis_id, rep->h_core, 32u);
    oe_memcpy(g_live_exhd.parent_root, rep->pcr_chain, 32u);

    uint8_t net_snap[B_NET_SNAP_BYTES];
    (void)oe_bnc_calc_snap(&g_net_shaper, &g_tmp_bm);
    oe_memcpy(net_snap, &g_net_shaper, sizeof(g_net_shaper));
    oe_memcpy(net_snap + sizeof(g_net_shaper), &g_tmp_bm, sizeof(g_tmp_bm));

    static const uint32_t k_exp_tags[7] = {
        OE_TAG_9PNS, OE_TAG_APAG, OE_TAG_CAPS, OE_TAG_CERT,
        OE_TAG_EXHD, OE_TAG_NETS, OE_TAG_REGS
    };
    const uint8_t *ptrs[7] = {
        ns_snap, g_apag_stage, (const uint8_t *)&g_caps, g_boot_cert,
        (const uint8_t *)&g_live_exhd, net_snap, (const uint8_t *)&g_clu_ctx
    };
    const uint32_t lens[7] = {
        B_NS_SNAP_BYTES, (uint32_t)B_APAG_TOTAL_BYTES, (uint32_t)sizeof(g_caps),
        g_boot_cert_len, (uint32_t)sizeof(g_live_exhd),
        (uint32_t)B_NET_SNAP_BYTES, (uint32_t)sizeof(g_clu_ctx)
    };
    boe1_sec_in_t secs[7];
    uint16_t nsec = 0u;
    for (uint32_t i = 0u; i < 7u; i++) {
        if (lens[i] == 0u) {
            continue;
        }
        secs[nsec].data = ptrs[i];
        secs[nsec].tag = k_exp_tags[i];
        secs[nsec].len = lens[i];
        secs[nsec].raw_len = lens[i];
        secs[nsec].sec_flags = 0u;
        secs[nsec].sec_codec = 0u;
        secs[nsec].align_log2 = 6u;
        nsec++;
    }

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

    int32_t fail_rc = B_EPROTO;
    int32_t vrc = boe1_verify(g_snap_imp_buf, g_snap_imp_len, &g_snap_parsed);
    if (vrc != OE_BIOS_OK) {
        fail_rc = vrc;
        goto fail;
    }

    static const uint32_t k_tags[7] = {
        OE_TAG_9PNS, OE_TAG_EXHD, OE_TAG_APAG, OE_TAG_CAPS,
        OE_TAG_REGS, OE_TAG_NETS, OE_TAG_CERT
    };
    static const uint32_t k_sz[7] = {
        B_NS_SNAP_BYTES, (uint32_t)sizeof(boe1_exhd_t), (uint32_t)B_APAG_TOTAL_BYTES,
        (uint32_t)sizeof(g_caps), (uint32_t)sizeof(g_clu_ctx),
        (uint32_t)B_NET_SNAP_BYTES, BSC1_HDR_BYTES
    };
    const uint8_t *sp[7];
    uint32_t sl[7];
    for (uint32_t i = 0u; i < 7u; i++) {
        if (boe1_find_section(&g_snap_parsed, k_tags[i], g_snap_imp_buf,
                              &sp[i], &sl[i]) != 0 ||
            ((i == 6u) ? (sl[i] < k_sz[i]) : (sl[i] != k_sz[i]))) {
            goto fail;
        }
    }
    const uint8_t *ns_p = sp[0], *ex_p = sp[1], *ap_p = sp[2];
    const uint8_t *ca_p = sp[3], *rg_p = sp[4], *nt_p = sp[5], *ct_p = sp[6];
    uint32_t ct_l = sl[6];

    if (oe_load_le32(ns_p + 36u) > 1u ||
        oe_load_le32(ex_p) != OE_MAGIC_EXHD ||
        oe_load_le32(ca_p) != OE_MAGIC_CAPT) {
        goto fail;
    }

    oe_memcpy(&g_tmp_rep, ap_p, sizeof(g_tmp_rep));
    if (g_tmp_rep.magic != OE_MAGIC_BOOT_REP ||
        oe_load_le32(ap_p + sizeof(g_tmp_rep)) != OE_MAGIC_OES1) {
        goto fail;
    }

    uint64_t snap_fork_ep = oe_load_le64(ex_p + 0x18u);
    if (g_booted != 0u && snap_fork_ep < b_report()->fork_epoch) {
        fail_rc = OE_BIOS_E_ROLLBACK;
        goto fail;
    }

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
        fail_rc = B_EPROOF;
        goto fail;
    }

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
    fail_rc = B_OK;

fail:
    g_snap_imp_len = 0u;
    st->snap_import_len = 0u;
    st->last_rc = fail_rc;
    return fail_rc;
}

/* ── Export #7: oe_arena_ctl ──────────────────────────────────────────────── */
int32_t oe_arena_ctl(uint32_t op, uint32_t arg0, uint32_t arg1) {
    b_ensure_cfg();
    b_abi_status_t *st = b_status();

    static const uint32_t k_ctl_tbl[15] = {
        B_ABI_VERSION_WORD,
        B_ARENA_INPUT_OFF, B_ARENA_INPUT_CAP,
        B_ARENA_OUTPUT_OFF, B_ARENA_OUTPUT_CAP,
        B_ARENA_REPORT_OFF, (uint32_t)sizeof(oe_boot_report_t),
        B_ARENA_RING_OFF, OE_SLAB_OFF_EV_SLOTS,
        0u, (uint32_t)sizeof(oe_slab_t),
        B_ARENA_SCRATCH_OFF, B_ARENA_SCRATCH_CAP,
        B_ARENA_SEED_OFF, B_ARENA_STATUS_OFF
    };
    if (op <= B_CTL_STATUS_OFF) {
        uint32_t v = k_ctl_tbl[op];
        if (op == B_CTL_TELEM_OFF || op == B_CTL_SLAB_OFF) {
            return (int32_t)(b_pub_slab_off() + v);
        }
        return (int32_t)(((0x68AAu >> op) & 1u) != 0u ? b_pub_off(v) : v);
    }

    switch (op) {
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
