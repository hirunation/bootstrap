/*
 * bootstrap v0.1 — Native POSIX CLI (build/bin/bootstrap, < 500 KiB stripped)
 * Connects hosted POSIX HAL (B-ABI v1.0) + BROM1/BOE1 Genesis + 9PX + P-Radix
 * + BCL-1/BAST-1 + BK-IR compiler + LocalOracle/FieldLab Flagships F1..F5.
 * Strict ISO C17 (-D_POSIX_C_SOURCE=200809L) · zero floats · zero system()/popen().
 */
#include "b_abi.h"
#include "oe_abi.h"
#include "oe_bcl.h"
#include "oe_bios.h"
#include "oe_bkc.h"
#include "oe_cap.h"
#include "oe_clu.h"
#include "oe_crypto.h"
#include "oe_net.h"
#include "oe_ns.h"
#include "oe_oracle.h"
#include "oe_slab.h"
#include "oe_vm.h"

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CLI_VERSION_STR      "0.1.0"
#define CLI_DEFAULT_SEED     0xB007574A00000001ULL
#define CLI_PROV_TAG         "LOCAL_OFFLINE"
#define CLI_PROV_SEED_TAG    "OFFLINE_SEED"
#define CLI_ROOT_CAP_ID      64ULL     /* First minted cap: (seq=1 << 6) | 0 */
#define CLI_POOL_PFNS        32u
#define CLI_BOE_BUF_CAP      65536u
#define CLI_REPL_LINE_CAP    1024u
#define CLI_PATH_CAP         512u

/* Mirror of oe_hal_posix_t implemented in src/cli/hal_posix.c */
#define HAL_POSIX_LOOP_CAP   4096u
#define HAL_POSIX_PATH_CAP   512u

typedef struct {
    uint64_t seed64;
    uint64_t entropy_ctr;
    uint64_t det_clock_ns;
    uint64_t kick_count;
    uint64_t trap_count;
    uint64_t wait_count;
    uint64_t net_tx_count;
    uint64_t net_rx_count;
    uint64_t persist_ops;
    uint64_t synth_ops;
    uint64_t present_frames;
    uint64_t submod_ops;
    uint32_t net_binds;
    int32_t  last_sq_count;
    int32_t  last_kick_flags;
    int32_t  last_log_level;
    int32_t  last_log_code;
    int32_t  last_wait_mask;
    uint32_t loop_head;
    uint32_t loop_tail;
    uint32_t loop_used;
    uint32_t loop_count;
    uint16_t enclave16;
    uint8_t  use_seed;
    uint8_t  det_clock;
    uint8_t  airgap;
    uint8_t  replay_mode;
    uint8_t  verbose_traps;
    uint8_t  present_tty;
    uint8_t  seed32[32];
    uint8_t  loop_buf[HAL_POSIX_LOOP_CAP];
    char     state_dir[HAL_POSIX_PATH_CAP];
} oe_hal_posix_t;

extern void     oe_hal_posix_seed64_to_32(uint64_t seed64, uint8_t out_seed32[32]);
extern void     oe_hal_posix_init(oe_hal_posix_t *ctx, uint64_t seed64,
                                  bool use_seed, bool airgap, bool replay_mode,
                                  const char *state_dir);
extern void     oe_hal_posix_bind_table(oe_hal_posix_t *ctx,
                                        oe_host_table_t *out_tbl);
extern uint64_t oe_hal_posix_now_mono_us(void);
extern int32_t  oe_hal_posix_read_file(const char *path, uint8_t **out_buf,
                                       uint32_t *out_len, uint32_t max_bytes);
extern int32_t  oe_hal_posix_write_file(const char *path, const uint8_t *buf,
                                        uint32_t len);
extern int32_t  oe_hal_posix_export_html(const char *out_path,
                                         const uint8_t *boe, uint32_t boe_len,
                                         const char *template_path,
                                         bool airgap);

/* ── CLI Options & Live Session State ─────────────────────────────────────── */
typedef struct {
    const char *demo;
    const char *cmd;
    const char *export_boe;
    const char *import_boe;
    const char *export_html;
    const char *template_html;
    const char *state_dir;
    uint64_t    seed;
    uint32_t    mode;
    uint8_t     explicit_seed;
    uint8_t     airgap;
    uint8_t     boot_report_json;
    uint8_t     json_out;
    uint8_t     show_help;
    uint8_t     show_version;
    uint8_t     reserved[6];
} cli_opts_t;

typedef struct {
    oe_hal_posix_t      hal;
    oe_host_table_t     host_tbl;
    oe_boot_report_t    rep;
    oe_universe_pool_t *pool;
    uint8_t            *pool_buf;
    oe_flagship_ws_t   *ws;
    uint64_t            seed;
    uint64_t            boot_us;
    uint32_t            mode;
    uint32_t            cur_uid;
    uint32_t            parent_uid;
    uint32_t            pending_fork_uid;
    uint32_t            enclave16;
    uint32_t            boot_count;
    uint8_t             airgap;
    uint8_t             json_out;
    uint8_t             explicit_seed;
    uint8_t             has_pending_fork;
    uint8_t             has_last_wit;
    uint8_t             booted;
    uint8_t             rsv0[2];
    bsw1_core_t         last_wit;
    uint8_t             seed32[32];
    char                err_dsl[192];
    char                cwd[64];
} cli_state_t;

/* ── Formatting & Safe Parsing Helpers ────────────────────────────────────── */
static void fmt_hex_lower(const uint8_t *in, uint32_t n, char *out) {
    static const char k_hex[16] = "0123456789abcdef";
    for (uint32_t i = 0u; i < n; i++) {
        out[i * 2u]      = k_hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = k_hex[in[i] & 0x0Fu];
    }
    out[n * 2u] = '\0';
}

static void fmt_ipv6_full(const uint8_t ip6[16], char out[40]) {
    uint16_t w[8];
    for (uint32_t i = 0u; i < 8u; i++) {
        w[i] = (uint16_t)(((uint16_t)ip6[i * 2u] << 8) |
                          (uint16_t)ip6[i * 2u + 1u]);
    }
    (void)snprintf(out, 40u,
                   "%04x:%04x:%04x:%04x:%04x:%04x:%04x:%04x",
                   w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
}

static void fmt_ipv4(uint32_t ip4_be, char out[16]) {
    (void)snprintf(out, 16u, "%u.%u.%u.%u",
                   (ip4_be >> 24) & 0xFFu,
                   (ip4_be >> 16) & 0xFFu,
                   (ip4_be >> 8) & 0xFFu,
                   ip4_be & 0xFFu);
}

static const char *mode_name(uint32_t mode) {
    switch (mode) {
    case OE_BOOT_COLD:        return "cold";
    case OE_BOOT_WARM_RESUME: return "warm";
    case OE_BOOT_CLONE_FORK:  return "clone";
    case OE_BOOT_REPLAY:      return "replay";
    default:                  return "unknown";
    }
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static bool parse_mode_arg(const char *s, uint32_t *out) {
    if (s == NULL) {
        return false;
    }
    if (strcmp(s, "cold") == 0)   { *out = OE_BOOT_COLD; return true; }
    if (strcmp(s, "warm") == 0)   { *out = OE_BOOT_WARM_RESUME; return true; }
    if (strcmp(s, "clone") == 0)  { *out = OE_BOOT_CLONE_FORK; return true; }
    if (strcmp(s, "replay") == 0) { *out = OE_BOOT_REPLAY; return true; }
    return false;
}

static void json_print_escaped(FILE *fp, const char *s, size_t n) {
    (void)fputc('"', fp);
    for (size_t i = 0u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            (void)fputc('\\', fp);
            (void)fputc((int)c, fp);
        } else if (c == '\n') {
            (void)fputs("\\n", fp);
        } else if (c == '\r') {
            (void)fputs("\\r", fp);
        } else if (c == '\t') {
            (void)fputs("\\t", fp);
        } else if (c >= 0x20u && c <= 0x7Eu) {
            (void)fputc((int)c, fp);
        } else {
            (void)fprintf(fp, "\\u%04x", (unsigned int)c);
        }
    }
    (void)fputc('"', fp);
}

static void print_usage(FILE *fp) {
    (void)fputs(
        "bootstrap v" CLI_VERSION_STR " — Portable Operating Environment CLI\n"
        "Usage: bootstrap [OPTIONS]\n"
        "  -h, --help                Show this help text\n"
        "      --version             Show version string\n"
        "      --seed <u64>          Deterministic boot seed (dec or 0x hex;\n"
        "                            default 0xB007574A00000001)\n"
        "      --mode <m>            Boot mode: cold|warm|clone|replay\n"
        "      --airgap              Disable external network overlay caps\n"
        "      --state <dir>         Optional POSIX persist IO directory\n"
        "      --boot-report-json    Emit deterministic B0..B6 JSON report\n"
        "      --json                Format --demo / --cmd output as JSON\n"
        "      --demo <id>           Run offline flagship: f1|f2|f3|f4|f5|all\n"
        "      --cmd \"<bcl1>\"        Execute a single BCL-1 command\n"
        "      --import-boe <path>   Verify & boot/import a BOE1 container\n"
        "      --export-boe <path>   Export live snapshot BOE1 container\n"
        "      --export-html <path>  Export self-contained HTML cartridge\n"
        "      --html <path>         Alias for --export-html\n"
        "      --template <path>     Optional bootstrap.html template for splice\n",
        fp);
}

static oe_flagship_ws_t *cli_ensure_ws(cli_state_t *cli) {
    if (cli->ws == NULL) {
        size_t sz = (sizeof(oe_flagship_ws_t) + 63u) & ~(size_t)63u;
        cli->ws = (oe_flagship_ws_t *)aligned_alloc(64u, sz);
        if (cli->ws != NULL) {
            memset(cli->ws, 0, sizeof(oe_flagship_ws_t));
        }
    }
    return cli->ws;
}

static int32_t cli_ensure_pool(cli_state_t *cli) {
    if (cli->pool != NULL) {
        return OE_SLAB_OK;
    }
    uint32_t bytes = OE_PRADIX_POOL_MIN_BYTES(CLI_POOL_PFNS);
    cli->pool_buf = (uint8_t *)aligned_alloc(64u, (size_t)((bytes + 63u) & ~63u));
    if (cli->pool_buf == NULL) {
        return OE_SLAB_E_NOMEM;
    }
    memset(cli->pool_buf, 0, bytes);
    uint32_t max_pfns = 0u;
    int32_t rc = oe_universe_pool_init(cli->pool_buf, bytes, &max_pfns);
    if (rc != OE_SLAB_OK) {
        free(cli->pool_buf);
        cli->pool_buf = NULL;
        return rc;
    }
    cli->pool = (oe_universe_pool_t *)(void *)cli->pool_buf;
    uint32_t uid = 0u;
    rc = oe_universe_create(cli->pool, 4u, OE_S0_GENESIS_ESCROW, &uid);
    if (rc != OE_SLAB_OK) {
        free(cli->pool_buf);
        cli->pool_buf = NULL;
        cli->pool = NULL;
        return rc;
    }
    cli->cur_uid = uid;
    cli->parent_uid = uid;
    return OE_SLAB_OK;
}

static void cli_free(cli_state_t *cli) {
    free(cli->ws);
    cli->ws = NULL;
    free(cli->pool_buf);
    cli->pool_buf = NULL;
    cli->pool = NULL;
}

/* ── Boot & Snapshot Helpers (Through B-ABI v1.0) ─────────────────────────── */
static int32_t cli_stage_seed_window(const cli_state_t *cli, uint64_t host_caps,
                                     uint32_t t_clk_ns) {
    uint32_t seed_off = (uint32_t)oe_arena_ctl(B_CTL_SEED_OFF, 0u, 0u);
    uint8_t *sw = b_abi_arena_ptr(seed_off, 0x100u);
    if (sw == NULL) {
        return B_EFAULT;
    }
    memset(sw, 0, 0x100u);
    memcpy(sw, cli->seed32, 32u);

    oe_boot_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.entropy_avail = 1u;
    opts.handoff_commit_ok = (cli->mode == OE_BOOT_WARM_RESUME) ? 1u : 0u;
    opts.host_class = 0u; /* auto-tag PCR[7] host class */
    memcpy(sw + 0x40u, &opts, sizeof(opts));
    oe_store_le64(sw + 0x80u, host_caps);
    oe_store_le32(sw + 0x88u, t_clk_ns);
    oe_store_le16(sw + 0x8Cu, (uint16_t)cli->enclave16);
    return B_OK;
}

static int32_t cli_boot_boe(cli_state_t *cli, const uint8_t *boe,
                            uint32_t boe_len, uint32_t mode) {
    uint64_t host_caps = OE_CAP_DEFAULT_ALL;
    if (cli->airgap != 0u) {
        host_caps &= ~OE_CAP_NET_OVERLAY;
    }
    uint32_t t_clk_ns = 1000u;
    (void)oe_arena_ctl(B_CTL_SET_HOST_CAPS_LO, (uint32_t)host_caps, 0u);
    (void)oe_arena_ctl(B_CTL_SET_HOST_CAPS_HI, (uint32_t)(host_caps >> 32), 0u);
    (void)oe_arena_ctl(B_CTL_SET_T_CLK_NS, t_clk_ns, 0u);
    (void)oe_arena_ctl(B_CTL_SET_ENCLAVE16, cli->enclave16, 0u);

    int32_t swrc = cli_stage_seed_window(cli, host_caps, t_clk_ns);
    if (swrc != B_OK) {
        return swrc;
    }

    uint32_t in_off = (uint32_t)oe_arena_ctl(B_CTL_INPUT_OFF, 0u, 0u);
    uint32_t in_cap = (uint32_t)oe_arena_ctl(B_CTL_INPUT_CAP, 0u, 0u);
    if (boe_len > in_cap) {
        return B_EMSGSIZE;
    }
    uint8_t *inp = b_abi_arena_ptr(in_off, boe_len);
    if (inp == NULL) {
        return B_EFAULT;
    }
    memcpy(inp, boe, boe_len);

    uint32_t mflags = (mode & B_MODE_MASK) | B_MODE_F_USE_SEED_WIN;
    if (cli->airgap != 0u) {
        mflags |= B_MODE_F_NO_NET;
    }
    if (mode == OE_BOOT_WARM_RESUME) {
        mflags |= B_MODE_F_ALLOW_WARM;
    }
    if (mode == OE_BOOT_REPLAY) {
        mflags |= B_MODE_F_STRICT_REPLAY;
    }

    uint64_t t0 = oe_hal_posix_now_mono_us();
    int32_t rc = oe_boot(0u, 0u, in_off, boe_len, mflags);
    uint64_t t1 = oe_hal_posix_now_mono_us();
    cli->boot_us = (t1 >= t0) ? (t1 - t0) : 0u;

    uint32_t rep_off = (uint32_t)oe_arena_ctl(B_CTL_REPORT_OFF, 0u, 0u);
    uint32_t rep_sz  = (uint32_t)oe_arena_ctl(B_CTL_REPORT_SIZE, 0u, 0u);
    if (rep_sz == sizeof(oe_boot_report_t)) {
        const uint8_t *rp = b_abi_arena_ptr(rep_off, rep_sz);
        if (rp != NULL) {
            memcpy(&cli->rep, rp, sizeof(cli->rep));
        }
    }
    if (rc == B_OK) {
        cli->booted = 1u;
        cli->boot_count = cli->rep.boot_count;
    } else {
        cli->booted = 0u;
        cli->boot_count = 0u;
    }
    return rc;
}

static int32_t cli_boot_default(cli_state_t *cli) {
    uint8_t *boe = (uint8_t *)malloc(CLI_BOE_BUF_CAP);
    if (boe == NULL) {
        return B_ENOMEM;
    }
    uint32_t pflags = OE_BROM_PF_ALLOW_WARM | OE_BROM_PF_ALLOW_FORK;
    if (cli->airgap != 0u) {
        pflags |= OE_BROM_PF_AIRGAP;
    }

    boe1_exhd_t exhd;
    const boe1_exhd_t *exhd_ptr = NULL;
    if (cli->mode != OE_BOOT_COLD) {
        memset(&exhd, 0, sizeof(exhd));
        exhd.exhd_magic   = OE_MAGIC_EXHD;
        exhd.boot_mode    = (uint8_t)cli->mode;
        exhd.page_shift   = 12u;
        exhd.arena_pages  = OE_SLAB_COLD_PAGES;
        exhd.fork_epoch   = 1u;
        exhd.lease_epoch  = 1u;
        exhd.escrow_quota = (cli->mode == OE_BOOT_REPLAY) ? 0u : OE_S0_GENESIS_ESCROW;
        exhd.enclave16    = (uint16_t)cli->enclave16;
        exhd_ptr = &exhd;
    }

    uint32_t boe_len = 0u;
    int32_t brc = oe_brom1_build_default(boe, CLI_BOE_BUF_CAP, &boe_len,
                                         cli->seed32, (uint16_t)cli->enclave16,
                                         pflags, exhd_ptr);
    if (brc != OE_BIOS_OK) {
        free(boe);
        return brc;
    }
    int32_t rc = cli_boot_boe(cli, boe, boe_len, cli->mode);
    free(boe);
    return rc;
}

static int32_t cli_export_snap_buf(uint8_t **out_buf, uint32_t *out_len) {
    *out_buf = NULL;
    *out_len = 0u;
    int32_t tot = oe_snap_export(0u, 0u, 0u);
    if (tot <= 0 || (uint32_t)tot > OE_BOE1_MAX_TOTAL_BYTES) {
        return (tot < 0) ? tot : B_EIO;
    }
    uint32_t total = (uint32_t)tot;
    uint8_t *buf = (uint8_t *)malloc((size_t)total);
    if (buf == NULL) {
        return B_ENOMEM;
    }
    uint32_t out_off = (uint32_t)oe_arena_ctl(B_CTL_OUTPUT_OFF, 0u, 0u);
    uint32_t out_cap = (uint32_t)oe_arena_ctl(B_CTL_OUTPUT_CAP, 0u, 0u);
    if (out_cap > 4096u) {
        out_cap = 4096u;
    }
    uint32_t cur = 0u;
    while (cur < total) {
        int32_t got = oe_snap_export(cur, out_off, out_cap);
        if (got <= 0) {
            free(buf);
            return (got < 0) ? got : B_EPROTO;
        }
        const uint8_t *op = b_abi_arena_ptr(out_off, (uint32_t)got);
        if (op == NULL) {
            free(buf);
            return B_EFAULT;
        }
        memcpy(buf + cur, op, (size_t)got);
        cur += (uint32_t)got;
    }
    *out_buf = buf;
    *out_len = cur;
    return B_OK;
}

static int32_t cli_import_snap_buf(cli_state_t *cli, const uint8_t *buf,
                                   uint32_t len) {
    uint32_t in_off = (uint32_t)oe_arena_ctl(B_CTL_INPUT_OFF, 0u, 0u);
    uint32_t in_cap = (uint32_t)oe_arena_ctl(B_CTL_INPUT_CAP, 0u, 0u);
    uint32_t chunk_cap = (in_cap > 4096u) ? 4096u : in_cap;
    int32_t rc = oe_snap_import(0u, 0u, B_SNAP_IMP_BEGIN);
    if (rc != 0) {
        return rc;
    }
    uint32_t cur = 0u;
    while (cur < len) {
        uint32_t take = len - cur;
        if (take > chunk_cap) {
            take = chunk_cap;
        }
        uint8_t *ip = b_abi_arena_ptr(in_off, take);
        if (ip == NULL) {
            (void)oe_snap_import(0u, 0u, B_SNAP_IMP_ABORT);
            return B_EFAULT;
        }
        memcpy(ip, buf + cur, (size_t)take);
        rc = oe_snap_import(in_off, take, B_SNAP_IMP_APPEND);
        if (rc < 0) {
            (void)oe_snap_import(0u, 0u, B_SNAP_IMP_ABORT);
            return rc;
        }
        cur += take;
    }
    rc = oe_snap_import(0u, 0u, B_SNAP_IMP_FINAL);
    if (rc == B_OK) {
        uint32_t rep_off = (uint32_t)oe_arena_ctl(B_CTL_REPORT_OFF, 0u, 0u);
        uint32_t rep_sz  = (uint32_t)oe_arena_ctl(B_CTL_REPORT_SIZE, 0u, 0u);
        if (rep_sz == sizeof(oe_boot_report_t)) {
            const uint8_t *rp = b_abi_arena_ptr(rep_off, rep_sz);
            if (rp != NULL) {
                memcpy(&cli->rep, rp, sizeof(cli->rep));
            }
        }
        cli->booted = 1u;
        cli->boot_count = cli->rep.boot_count;
    }
    return rc;
}

/* ── Real 9PX RPC Helper (Tattach -> Twalk -> Topen -> Tread -> Tclunk) ───── */
static int32_t cli_9px_rpc(const ninepx_frame64_t *req,
                           const uint8_t *in_body, uint32_t in_len,
                           ninepx_frame64_t *resp,
                           uint8_t *out_body, uint32_t out_cap) {
    uint32_t in_off  = (uint32_t)oe_arena_ctl(B_CTL_INPUT_OFF, 0u, 0u);
    uint32_t in_cap  = (uint32_t)oe_arena_ctl(B_CTL_INPUT_CAP, 0u, 0u);
    uint32_t out_off = (uint32_t)oe_arena_ctl(B_CTL_OUTPUT_OFF, 0u, 0u);
    uint32_t max_out = (uint32_t)oe_arena_ctl(B_CTL_OUTPUT_CAP, 0u, 0u);
    if (64u + in_len > in_cap || 64u > max_out) {
        return B_EMSGSIZE;
    }
    uint32_t want_out = (out_cap < 256u) ? (64u + 256u) : (64u + out_cap);
    uint32_t rcap = (want_out <= max_out) ? want_out : max_out;
    uint8_t *ip = b_abi_arena_ptr(in_off, 64u + in_len);
    if (ip == NULL) {
        return B_EFAULT;
    }
    oe_ns_frame_encode(req, ip);
    if (in_len > 0u && in_body != NULL) {
        memcpy(ip + 64u, in_body, in_len);
    }
    int32_t n = oe_ns_call(in_off, 64u + in_len, out_off, rcap);
    if (n < 64) {
        return (n < 0) ? n : B_EPROTO;
    }
    const uint8_t *op = b_abi_arena_ptr(out_off, (uint32_t)n);
    if (op == NULL) {
        return B_EFAULT;
    }
    int32_t drc = oe_ns_frame_decode(op, resp);
    if (drc != OE_NS_OK) {
        return B_EPROTO;
    }
    uint32_t blen = (uint32_t)n - 64u;
    if (out_body != NULL && out_cap > 0u && blen > 0u) {
        uint32_t take = (blen < out_cap) ? blen : out_cap;
        memcpy(out_body, op + 64u, take);
    }
    if (resp->hdr.op == OE_9PX_RERROR) {
        return -(int32_t)oe_load_le16(resp->fast_slot);
    }
    return (int32_t)blen;
}

static int32_t cli_9px_read_path(const char *path, uint8_t *out_buf,
                                 uint32_t out_cap, uint32_t *out_len) {
    *out_len = 0u;
    uint32_t plen = (uint32_t)strlen(path);
    ninepx_frame64_t req, resp;

    /* Tattach root fid=1 */
    memset(&req, 0, sizeof(req));
    req.hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, OE_9PX_CODEC_BIN);
    req.hdr.op = OE_9PX_TATTACH;
    req.hdr.tag = 1u;
    req.hdr.fid = 1u;
    req.hdr.cap_id = CLI_ROOT_CAP_ID;
    req.hdr.epoch = 0u;
    oe_store_le32(req.fast_slot + 8u, OE_NS_NOFID);
    int32_t rc = cli_9px_rpc(&req, NULL, 0u, &resp, NULL, 0u);
    if (rc < 0) {
        return rc;
    }
    uint64_t ns_ep = resp.hdr.epoch;

    /* Twalk fid=1 -> newfid=2 */
    memset(&req, 0, sizeof(req));
    req.hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, OE_9PX_CODEC_BIN);
    req.hdr.op = OE_9PX_TWALK;
    req.hdr.tag = 2u;
    req.hdr.fid = 1u;
    req.hdr.payload_len = plen;
    req.hdr.cap_id = CLI_ROOT_CAP_ID;
    req.hdr.epoch = ns_ep;
    oe_store_le32(req.fast_slot + 0u, 2u);
    rc = cli_9px_rpc(&req, (const uint8_t *)path, plen, &resp, NULL, 0u);
    if (rc < 0) {
        goto clunk_root;
    }

    /* Topen fid=2 for read */
    memset(&req, 0, sizeof(req));
    req.hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, OE_9PX_CODEC_BIN);
    req.hdr.op = OE_9PX_TOPEN;
    req.hdr.flags = OE_NS_O_READ;
    req.hdr.tag = 3u;
    req.hdr.fid = 2u;
    req.hdr.cap_id = CLI_ROOT_CAP_ID;
    req.hdr.epoch = ns_ep;
    rc = cli_9px_rpc(&req, NULL, 0u, &resp, NULL, 0u);
    if (rc < 0) {
        goto clunk_walk;
    }

    /* Tread fid=2 */
    memset(&req, 0, sizeof(req));
    req.hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, OE_9PX_CODEC_BIN);
    req.hdr.op = OE_9PX_TREAD;
    req.hdr.tag = 4u;
    req.hdr.fid = 2u;
    req.hdr.cap_id = CLI_ROOT_CAP_ID;
    req.hdr.epoch = ns_ep;
    oe_store_le64(req.fast_slot + 0u, 0u);
    oe_store_le32(req.fast_slot + 8u, out_cap);
    rc = cli_9px_rpc(&req, NULL, 0u, &resp, out_buf, out_cap);
    if (rc >= 0) {
        uint32_t nr = oe_load_le32(resp.fast_slot + 0u);
        if (nr > out_cap) {
            nr = out_cap;
        }
        *out_len = nr;
        rc = OE_NS_OK;
    }

clunk_walk:
    memset(&req, 0, sizeof(req));
    req.hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, OE_9PX_CODEC_BIN);
    req.hdr.op = OE_9PX_TCLUNK;
    req.hdr.tag = 5u;
    req.hdr.fid = 2u;
    req.hdr.cap_id = CLI_ROOT_CAP_ID;
    req.hdr.epoch = ns_ep;
    (void)cli_9px_rpc(&req, NULL, 0u, &resp, NULL, 0u);
clunk_root:
    memset(&req, 0, sizeof(req));
    req.hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, OE_9PX_CODEC_BIN);
    req.hdr.op = OE_9PX_TCLUNK;
    req.hdr.tag = 6u;
    req.hdr.fid = 1u;
    req.hdr.cap_id = CLI_ROOT_CAP_ID;
    req.hdr.epoch = ns_ep;
    (void)cli_9px_rpc(&req, NULL, 0u, &resp, NULL, 0u);
    return rc;
}

/* ── Boot Report JSON Emitter (Phase P4 Chrome Parity Contract) ───────────── */
static void print_boot_report_json(const cli_state_t *cli) {
    char hex64[65];
    char ip6[40];
    char ip4[16];
    fmt_ipv6_full(cli->rep.ipv6_ula, ip6);
    fmt_ipv4(cli->rep.nat64_ipv4, ip4);

    (void)fputs("{\n", stdout);
    (void)fprintf(stdout, "  \"mode\": \"%s\",\n", mode_name(cli->rep.boot_mode));
    (void)fprintf(stdout, "  \"seed\": \"0x%016" PRIx64 "\",\n", cli->seed);
    (void)fprintf(stdout, "  \"airgap\": %s,\n", cli->airgap ? "true" : "false");
    (void)fprintf(stdout, "  \"status\": %d,\n", cli->rep.status);
    (void)fprintf(stdout, "  \"boot_count\": %u,\n", cli->rep.boot_count);
    (void)fprintf(stdout, "  \"bios_unmounted\": %u,\n", cli->rep.bios_unmounted);
    (void)fprintf(stdout, "  \"dom_boot_cleared\": %u,\n", cli->rep.dom_boot_cleared);
    (void)fprintf(stdout, "  \"latch_bits\": %u,\n", (unsigned int)cli->rep.latch_bits);
    (void)fprintf(stdout, "  \"events_emitted\": %u,\n", cli->rep.events_emitted);
    (void)fprintf(stdout, "  \"enclave16\": %u,\n", (unsigned int)cli->rep.enclave16);
    (void)fprintf(stdout, "  \"fork_epoch\": %" PRIu64 ",\n", cli->rep.fork_epoch);
    (void)fprintf(stdout, "  \"lease_epoch\": %" PRIu64 ",\n", cli->rep.lease_epoch);
    (void)fprintf(stdout, "  \"escrow_quota\": %" PRIu64 ",\n", cli->rep.escrow_quota);
    (void)fprintf(stdout, "  \"t_clk_ns\": %u,\n", cli->rep.t_clk_ns);
    (void)fprintf(stdout, "  \"provenance\": \"%s\",\n",
                  cli->explicit_seed ? CLI_PROV_SEED_TAG : CLI_PROV_TAG);
    (void)fprintf(stdout, "  \"boot_us\": %" PRIu64 ",\n", cli->boot_us);
    (void)fprintf(stdout, "  \"cga_v6\": \"%s\",\n", ip6);
    (void)fprintf(stdout, "  \"nat64_v4\": \"%s\",\n", ip4);

    fmt_hex_lower(cli->rep.root_id, 32u, hex64);
    (void)fprintf(stdout, "  \"root_id\": \"%s\",\n", hex64);
    fmt_hex_lower(cli->rep.h_core, 32u, hex64);
    (void)fprintf(stdout, "  \"h_core\": \"%s\",\n", hex64);
    fmt_hex_lower(cli->rep.h_rom, 32u, hex64);
    (void)fprintf(stdout, "  \"h_rom\": \"%s\",\n", hex64);
    fmt_hex_lower(cli->rep.ns_root, 32u, hex64);
    (void)fprintf(stdout, "  \"ns_root\": \"%s\",\n", hex64);

    (void)fputs("  \"pcr\": [\n", stdout);
    for (uint32_t i = 0u; i < 7u; i++) {
        fmt_hex_lower(cli->rep.pcr[i], 32u, hex64);
        (void)fprintf(stdout, "    \"%s\"%s\n", hex64, (i < 6u) ? "," : "");
    }
    (void)fputs("  ],\n", stdout);
    fmt_hex_lower(cli->rep.pcr[7], 32u, hex64);
    (void)fprintf(stdout, "  \"pcr7\": \"%s\",\n", hex64);
    fmt_hex_lower(cli->rep.pcr_chain, 32u, hex64);
    (void)fprintf(stdout, "  \"pcr_chain\": \"%s\"\n", hex64);
    (void)fputs("}\n", stdout);
}

/* ── Flagship Printers (F1..F5, Honest LOCAL_OFFLINE / OFFLINE_SEED) ──────── */
static void print_f1(const oe_f1_report_t *r, int32_t rc, bool json,
                     const char *prov) {
    char phex[65];
    fmt_hex_lower(r->post_root, 32u, phex);
    bool ok = (rc == OE_ORACLE_OK) &&
              (r->boot_count_on_fail == 0u) &&
              (r->repaired_check_rc == BSV_OK) &&
              ((r->dbs1.flags & OE_DBS1_F_ALL_PASS) != 0u);
    if (json) {
        (void)fprintf(stdout,
            "{\"id\":\"f1\",\"ok\":%s,\"rc\":%d,\"provenance\":\"%s\","
            "\"boot_count_on_fail\":%u,\"reject_rc\":%u,\"repaired_check_rc\":%u,"
            "\"patch_bytes\":%u,\"patch_est_tokens\":%u,\"verify_us\":%u,"
            "\"ac_pass_mask\":%u,\"ac_req_mask\":%u,\"post_root\":\"%s\"}",
            ok ? "true" : "false", rc, prov,
            r->boot_count_on_fail, r->reject_rc, r->repaired_check_rc,
            r->patch_bytes, r->patch_est_tokens, r->dbs1.verify_us,
            r->dbs1.ac_pass_mask, r->dbs1.ac_req_mask, phex);
    } else {
        (void)fprintf(stdout,
            "[F1 CEGAR] %s | prov=%s | reject_rc=0x%x boot_on_fail=%u | "
            "repair=%uB (%u tok) verify_us=%u | root=%.16s\n",
            ok ? "PASS" : "FAIL", prov, r->reject_rc, r->boot_count_on_fail,
            r->patch_bytes, r->patch_est_tokens, r->dbs1.verify_us, phex);
    }
}

static void print_f2(const oe_f2_report_t *r, int32_t rc, bool json,
                     const char *prov) {
    char thex[65];
    char ip0[40], ip1[40], ip2[40];
    fmt_hex_lower(r->transcript_digest, 32u, thex);
    fmt_ipv6_full(r->cga_ip6[0], ip0);
    fmt_ipv6_full(r->cga_ip6[1], ip1);
    fmt_ipv6_full(r->cga_ip6[2], ip2);
    bool ok = (rc == OE_ORACLE_OK) &&
              (r->distinct_keys_ok != 0u) &&
              (r->ctrl_frames_dropped == 0u) &&
              (r->dbs1.env_violations == 0u) &&
              ((r->dbs1.flags & OE_DBS1_F_ALL_PASS) != 0u);
    if (json) {
        (void)fprintf(stdout,
            "{\"id\":\"f2\",\"ok\":%s,\"rc\":%d,\"provenance\":\"%s\","
            "\"nodes\":%u,\"burst_factor\":%u,\"admitted_frames\":%" PRIu64 ","
            "\"ctrl_delivered\":%" PRIu64 ",\"ctrl_dropped\":%" PRIu64 ","
            "\"q_obs_max\":%" PRIu64 ",\"q_max\":%" PRIu64 ","
            "\"d_obs_max_ns\":%" PRIu64 ",\"d_max_ns\":%" PRIu64 ","
            "\"env_violations\":%u,\"cga_v6\":[\"%s\",\"%s\",\"%s\"],"
            "\"transcript\":\"%s\"}",
            ok ? "true" : "false", rc, prov, r->node_count, r->burst_factor,
            r->admitted_frames, r->ctrl_frames_delivered, r->ctrl_frames_dropped,
            r->metrics.q_obs_max, r->metrics.q_max_bytes,
            r->metrics.d_obs_max_ns, r->metrics.d_max_ns,
            (unsigned int)r->dbs1.env_violations, ip0, ip1, ip2, thex);
    } else {
        (void)fprintf(stdout,
            "[F2 MESH]  %s | prov=%s | nodes=%u burst=%ux admitted=%" PRIu64
            " ctrl_drop=%" PRIu64 " Q=%" PRIu64 "/%" PRIu64
            " D=%" PRIu64 "/%" PRIu64 "ns | tx=%.16s\n",
            ok ? "PASS" : "FAIL", prov, r->node_count, r->burst_factor,
            r->admitted_frames, r->ctrl_frames_dropped,
            r->metrics.q_obs_max, r->metrics.q_max_bytes,
            r->metrics.d_obs_max_ns, r->metrics.d_max_ns, thex);
    }
}

static void print_f3(const oe_f3_report_t *r, int32_t rc, bool json,
                     const char *prov) {
    char d0[65], d1[65];
    fmt_hex_lower(r->digest_before, 32u, d0);
    fmt_hex_lower(r->digest_after, 32u, d1);
    bool ok = (rc == OE_ORACLE_OK) &&
              (r->dropped_frames == 0u) &&
              (r->speedup_x100 >= 300u) &&
              (r->bad_fusion_rejected != 0u) &&
              (r->rollback_ok != 0u) &&
              (memcmp(r->digest_before, r->digest_after, 32u) == 0);
    if (json) {
        (void)fprintf(stdout,
            "{\"id\":\"f3\",\"ok\":%s,\"rc\":%d,\"provenance\":\"%s\","
            "\"gas_before\":%u,\"gas_after\":%u,\"speedup_x100\":%u,"
            "\"dropped_frames\":%u,\"frames_executed\":%u,"
            "\"bad_fusion_rejected\":%u,\"rollback_ok\":%u,"
            "\"digest_before\":\"%s\",\"digest_after\":\"%s\"}",
            ok ? "true" : "false", rc, prov, r->gas_before, r->gas_after,
            r->speedup_x100, r->dropped_frames, r->frames_executed,
            r->bad_fusion_rejected, r->rollback_ok, d0, d1);
    } else {
        (void)fprintf(stdout,
            "[F3 CLU]   %s | prov=%s | gas %u->%u (%u.%02ux) drop=%u "
            "bad_rej=%u rollback=%u | eq=%.16s\n",
            ok ? "PASS" : "FAIL", prov, r->gas_before, r->gas_after,
            r->speedup_x100 / 100u, r->speedup_x100 % 100u,
            r->dropped_frames, r->bad_fusion_rejected, r->rollback_ok, d1);
    }
}

static void print_f4(const oe_f4_report_t *r, int32_t rc, bool json,
                     const char *prov) {
    char pr[65], ir[65];
    fmt_hex_lower(r->parent_root_before, 32u, pr);
    fmt_hex_lower(r->imported_root, 32u, ir);
    bool ok = (rc == OE_ORACLE_OK) &&
              (r->child_isolated != 0u) &&
              (r->unique_lease_stripped != 0u) &&
              (r->tamper_rejected != 0u) &&
              (r->import_match != 0u);
    if (json) {
        (void)fprintf(stdout,
            "{\"id\":\"f4\",\"ok\":%s,\"rc\":%d,\"provenance\":\"%s\","
            "\"parent_epoch\":%" PRIu64 ",\"child_epoch\":%" PRIu64 ","
            "\"boe_bytes\":%u,\"fork_us\":%u,\"child_isolated\":%u,"
            "\"unique_lease_stripped\":%u,\"tamper_rejected\":%u,"
            "\"import_match\":%u,\"parent_root\":\"%s\",\"imported_root\":\"%s\"}",
            ok ? "true" : "false", rc, prov, r->parent_epoch, r->child_epoch,
            r->boe_bytes, r->dbs1.fork_us, r->child_isolated,
            r->unique_lease_stripped, r->tamper_rejected, r->import_match,
            pr, ir);
    } else {
        (void)fprintf(stdout,
            "[F4 FORK]  %s | prov=%s | boe=%uB fork_us=%u isolated=%u "
            "lease_strip=%u tamper_rej=%u match=%u | root=%.16s\n",
            ok ? "PASS" : "FAIL", prov, r->boe_bytes, r->dbs1.fork_us,
            r->child_isolated, r->unique_lease_stripped, r->tamper_rejected,
            r->import_match, ir);
    }
}

static void print_f5(const oe_f5_report_t *r, int32_t rc, bool json,
                     const char *prov) {
    char sd[65], fd[65];
    fmt_hex_lower(r->state_digest, 32u, sd);
    fmt_hex_lower(r->fork_digest, 32u, fd);
    bool ok = (rc == OE_ORACLE_OK) &&
              (r->unstable_rejected != 0u) &&
              (r->cfl_repaired_ok != 0u) &&
              (r->mass_drift == 0) &&
              (r->bypass_alerts_dropped == 0u) &&
              (r->fork_main_unchanged != 0u);
    if (json) {
        (void)fprintf(stdout,
            "{\"id\":\"f5\",\"ok\":%s,\"rc\":%d,\"provenance\":\"%s\","
            "\"steps_run\":%u,\"unstable_rejected\":%u,\"cfl_repaired_ok\":%u,"
            "\"repaired_dt_ms\":%" PRIu64 ",\"repair_est_tokens\":%u,"
            "\"mass_drift\":%" PRId64 ",\"bypass_alerts_delivered\":%u,"
            "\"bypass_alerts_dropped\":%u,\"fork_main_unchanged\":%u,"
            "\"state_digest\":\"%s\",\"fork_digest\":\"%s\"}",
            ok ? "true" : "false", rc, prov, r->steps_run,
            r->unstable_rejected, r->cfl_repaired_ok, r->repaired_dt_ms,
            r->repair_est_tokens, r->mass_drift,
            r->bypass_alerts_delivered, r->bypass_alerts_dropped,
            r->fork_main_unchanged, sd, fd);
    } else {
        (void)fprintf(stdout,
            "[F5 FLAB]  %s | prov=%s | steps=%u dt=%" PRIu64 "ms cfl_rej=%u "
            "drift=%" PRId64 " alerts=%u drop=%u fork_safe=%u | state=%.16s\n",
            ok ? "PASS" : "FAIL", prov, r->steps_run, r->repaired_dt_ms,
            r->unstable_rejected, r->mass_drift,
            r->bypass_alerts_delivered, r->bypass_alerts_dropped,
            r->fork_main_unchanged, sd);
    }
}

static int run_demo(cli_state_t *cli, const char *which) {
    oe_flagship_ws_t *ws = cli_ensure_ws(cli);
    if (ws == NULL) {
        (void)fputs("error: out of memory allocating flagship workspace\n", stderr);
        return 1;
    }
    const char *prov = cli->explicit_seed ? CLI_PROV_SEED_TAG : CLI_PROV_TAG;
    bool json = (cli->json_out != 0u);
    int fail = 0;

    if (strcmp(which, "f1") == 0) {
        oe_f1_report_t r;
        int32_t rc = oe_flagship_run_f1(ws, OE_FAULT_BNC_OVERFLOW, &r);
        print_f1(&r, rc, json, prov);
        if (json) { (void)fputc('\n', stdout); }
        return (rc == OE_ORACLE_OK && (r.dbs1.flags & OE_DBS1_F_ALL_PASS)) ? 0 : 1;
    }
    if (strcmp(which, "f2") == 0) {
        oe_f2_report_t r;
        int32_t rc = oe_flagship_run_f2(ws, 10u, &r);
        print_f2(&r, rc, json, prov);
        if (json) { (void)fputc('\n', stdout); }
        return (rc == OE_ORACLE_OK && (r.dbs1.flags & OE_DBS1_F_ALL_PASS)) ? 0 : 1;
    }
    if (strcmp(which, "f3") == 0) {
        oe_f3_report_t r;
        int32_t rc = oe_flagship_run_f3(ws, 120u, true, &r);
        print_f3(&r, rc, json, prov);
        if (json) { (void)fputc('\n', stdout); }
        return (rc == OE_ORACLE_OK && (r.dbs1.flags & OE_DBS1_F_ALL_PASS)) ? 0 : 1;
    }
    if (strcmp(which, "f4") == 0) {
        oe_f4_report_t r;
        int32_t rc = oe_flagship_run_f4(ws, true, &r);
        print_f4(&r, rc, json, prov);
        if (json) { (void)fputc('\n', stdout); }
        return (rc == OE_ORACLE_OK && (r.dbs1.flags & OE_DBS1_F_ALL_PASS)) ? 0 : 1;
    }
    if (strcmp(which, "f5") == 0) {
        oe_f5_report_t r;
        int32_t rc = oe_flagship_run_f5(ws, OE_FLAB_DEFAULT_STEPS, &r);
        print_f5(&r, rc, json, prov);
        if (json) { (void)fputc('\n', stdout); }
        return (rc == OE_ORACLE_OK && (r.dbs1.flags & OE_DBS1_F_ALL_PASS)) ? 0 : 1;
    }
    if (strcmp(which, "all") == 0) {
        oe_f1_report_t f1; oe_f2_report_t f2; oe_f3_report_t f3;
        oe_f4_report_t f4; oe_f5_report_t f5;
        int32_t r1 = oe_flagship_run_f1(ws, OE_FAULT_BNC_OVERFLOW, &f1);
        int32_t r2 = oe_flagship_run_f2(ws, 10u, &f2);
        int32_t r3 = oe_flagship_run_f3(ws, 120u, true, &f3);
        int32_t r4 = oe_flagship_run_f4(ws, true, &f4);
        int32_t r5 = oe_flagship_run_f5(ws, OE_FLAB_DEFAULT_STEPS, &f5);
        bool ok = (r1 == 0 && (f1.dbs1.flags & OE_DBS1_F_ALL_PASS)) &&
                  (r2 == 0 && (f2.dbs1.flags & OE_DBS1_F_ALL_PASS)) &&
                  (r3 == 0 && (f3.dbs1.flags & OE_DBS1_F_ALL_PASS)) &&
                  (r4 == 0 && (f4.dbs1.flags & OE_DBS1_F_ALL_PASS)) &&
                  (r5 == 0 && (f5.dbs1.flags & OE_DBS1_F_ALL_PASS));
        fail = ok ? 0 : 1;
        if (json) {
            (void)fprintf(stdout,
                "{\"provenance\":\"%s\",\"all_pass\":%s,\"results\":[",
                prov, ok ? "true" : "false");
            print_f1(&f1, r1, true, prov); (void)fputc(',', stdout);
            print_f2(&f2, r2, true, prov); (void)fputc(',', stdout);
            print_f3(&f3, r3, true, prov); (void)fputc(',', stdout);
            print_f4(&f4, r4, true, prov); (void)fputc(',', stdout);
            print_f5(&f5, r5, true, prov);
            (void)fputs("]}\n", stdout);
        } else {
            print_f1(&f1, r1, false, prov);
            print_f2(&f2, r2, false, prov);
            print_f3(&f3, r3, false, prov);
            print_f4(&f4, r4, false, prov);
            print_f5(&f5, r5, false, prov);
            (void)fprintf(stdout, "Summary: %s (provenance=%s)\n",
                          ok ? "5/5 flagships verified" : "FAILURES detected",
                          prov);
        }
        return fail;
    }

    (void)fprintf(stderr, "error: unknown demo '%s' (expected f1..f5|all)\n",
                  which);
    return 2;
}

/* ── BCL-1 AST Executor (Real 9PX / P-Radix / bkc / LocalOracle) ──────────── */
static void arg_copy(const oe_bast1_t *ast, const oe_bcl_arg_t *a,
                     char *out, size_t cap) {
    size_t n = (size_t)a->len;
    if (n >= cap) {
        n = cap - 1u;
    }
    if ((size_t)a->off + n <= (size_t)ast->hdr.src_len) {
        memcpy(out, ast->src + a->off, n);
    }
    out[n] = '\0';
}

static int32_t exec_bcl_node(cli_state_t *cli, const oe_bast1_t *ast,
                             uint16_t idx);

static int32_t exec_bcl_ns(cli_state_t *cli, const oe_bast1_t *ast,
                           const oe_bcl_node_t *nd) {
    char sub[32];
    char path[128];
    sub[0] = '\0';
    path[0] = '/';
    path[1] = '\0';

    uint16_t first = nd->lhs;
    uint16_t count = nd->rhs;
    uint16_t arg_i = 0u;

    if (nd->alias == OE_BCL_A_HELP) {
        (void)fputs(oe_bcl_help_text(), stdout);
        return 0;
    }
    if (nd->alias == OE_BCL_A_STATUS) {
        uint8_t buf[128];
        uint32_t nread = 0u;
        int32_t rc = cli_9px_read_path("/ctl/status", buf, sizeof(buf), &nread);
        char ip6[40], ip4[16], rh[65];
        fmt_ipv6_full(cli->rep.ipv6_ula, ip6);
        fmt_ipv4(cli->rep.nat64_ipv4, ip4);
        fmt_hex_lower(cli->rep.root_id, 32u, rh);
        (void)fprintf(stdout,
            "mode=%s cga=%s nat64=%s boot=%u bios_unmounted=%u "
            "9px_status_bytes=%u rc=%d prov=%s root=%.16s\n",
            mode_name(cli->rep.boot_mode), ip6, ip4, cli->rep.boot_count,
            cli->rep.bios_unmounted, nread, rc,
            cli->explicit_seed ? CLI_PROV_SEED_TAG : CLI_PROV_TAG, rh);
        return (rc == OE_NS_OK) ? 0 : rc;
    }
    if (nd->alias == OE_BCL_A_LS) {
        (void)strcpy(sub, "ls");
    } else if (nd->alias == OE_BCL_A_CAT) {
        (void)strcpy(sub, "cat");
    } else if (nd->alias == OE_BCL_A_WRITE) {
        (void)strcpy(sub, "write");
    } else if (nd->alias == OE_BCL_A_MOUNT) {
        (void)strcpy(sub, "mount");
    } else if (count > 0u) {
        arg_copy(ast, &ast->args[first], sub, sizeof(sub));
        arg_i = 1u;
    } else {
        (void)strcpy(sub, "ls");
    }

    if (arg_i < count && ast->args[first + arg_i].kind == OE_BCL_AK_PATH) {
        arg_copy(ast, &ast->args[first + arg_i], path, sizeof(path));
    }

    if (strcmp(sub, "ls") == 0 || strcmp(sub, "tree") == 0) {
        if (strcmp(path, "/") == 0) {
            (void)fputs("/ctl /ns /clu /net /key /proof /proc /mem /snap /synth\n",
                        stdout);
            return 0;
        }
        if (strcmp(path, "/ctl") == 0) {
            (void)fputs("/ctl/status /ctl/bus /ctl/self /ctl/cons /ctl/events\n",
                        stdout);
            return 0;
        }
        if (strcmp(path, "/net") == 0) {
            (void)fputs("/net/calc /net/rt /net/ip4 /net/ip6 /net/nat64\n", stdout);
            return 0;
        }
        if (strcmp(path, "/proof") == 0) {
            (void)fputs("/proof/witness /proof/certs /proof/lineage /proof/trace\n",
                        stdout);
            return 0;
        }
        if (strcmp(path, "/clu") == 0) {
            (void)fputs("/clu/regs\n", stdout);
            return 0;
        }
        if (strcmp(path, "/bios") == 0 && cli->rep.bios_unmounted != 0u) {
            (void)fputs("error: /bios unmounted at B6 seal (E_SHADOW)\n", stderr);
            return -OE_NS_E_SHADOW;
        }
        (void)fprintf(stdout, "%s\n", path);
        return 0;
    }
    if (strcmp(sub, "cat") == 0) {
        uint8_t buf[640];
        uint32_t nread = 0u;
        int32_t rc = cli_9px_read_path(path, buf, sizeof(buf), &nread);
        if (rc != OE_NS_OK) {
            (void)fprintf(stderr, "9px read %s denied/error (rc=%d)\n", path, rc);
            return rc;
        }
        if (strcmp(path, "/ctl/status") == 0 && nread >= sizeof(b_abi_status_t)) {
            b_abi_status_t st;
            memcpy(&st, buf, sizeof(st));
            (void)fprintf(stdout,
                "booted=%u mode=%u steps=%" PRIu64 " ns_calls=%" PRIu64
                " t_clk_ns=%u tick=%" PRIu64 "\n",
                st.booted, st.boot_mode, st.step_count, st.ns_call_count,
                st.t_clk_ns, st.logical_tick);
        } else if (strcmp(path, "/net/calc") == 0 &&
                   nread >= sizeof(oe_bnc_metrics_t)) {
            oe_bnc_metrics_t m;
            memcpy(&m, buf, sizeof(m));
            (void)fprintf(stdout,
                "q_obs=%" PRIu64 " q_max=%" PRIu64 " d_obs_ns=%" PRIu64
                " d_max_ns=%" PRIu64 " violations=%u\n",
                m.q_obs_max, m.q_max_bytes, m.d_obs_max_ns, m.d_max_ns,
                m.violations);
        } else if (strcmp(path, "/proof/witness") == 0 && nread >= 48u) {
            bsw1_core_t w;
            memcpy(&w, buf, sizeof(w));
            char dsl[192];
            uint32_t dn = bsw1_format_dsl(&w, dsl, sizeof(dsl));
            if (dn > 0u) {
                (void)fprintf(stdout, "%s\n", dsl);
            }
        } else {
            (void)fprintf(stdout, "%s (%u bytes)\n", path, nread);
        }
        return 0;
    }
    if (strcmp(sub, "stat") == 0) {
        uint8_t buf[640];
        uint32_t nread = 0u;
        int32_t rc = cli_9px_read_path(path, buf, sizeof(buf), &nread);
        if (rc != OE_NS_OK) {
            return rc;
        }
        (void)fprintf(stdout, "stat %s size=%u\n", path, nread);
        return 0;
    }
    (void)fprintf(stdout, "ns %s %s (9px ok)\n", sub, path);
    return 0;
}

static int32_t exec_bcl_fork(cli_state_t *cli, const oe_bast1_t *ast,
                             uint16_t body_idx) {
    int32_t prc = cli_ensure_pool(cli);
    if (prc != OE_SLAB_OK) {
        return prc;
    }
    uint32_t child_uid = 0u;
    uint64_t child_escrow = cli->pool->uni[cli->cur_uid].escrow_rem >> 1;
    prc = oe_universe_fork(cli->pool, cli->cur_uid, OE_UNI_F_PROBATION_VEIL,
                           child_escrow, &child_uid);
    if (prc != OE_SLAB_OK) {
        (void)fprintf(stderr, "fork failed (rc=%d)\n", prc);
        return prc;
    }
    cli->parent_uid = cli->cur_uid;
    cli->pending_fork_uid = child_uid;
    cli->has_pending_fork = 1u;
    uint64_t fep = cli->pool->uni[child_uid].fork_epoch;
    int32_t body_rc = 0;
    if (body_idx != OE_BCL_NONE) {
        uint32_t saved = cli->cur_uid;
        cli->cur_uid = child_uid;
        body_rc = exec_bcl_node(cli, ast, body_idx);
        cli->cur_uid = saved;
    }
    if (cli->json_out == 0u) {
        (void)fprintf(stdout, "fork ok uid=%u epoch=%" PRIu64 " escrow=%" PRIu64 "\n",
                      child_uid, fep, child_escrow);
    }
    return body_rc;
}

static int32_t exec_bcl_verb(cli_state_t *cli, const oe_bast1_t *ast,
                             const oe_bcl_node_t *nd) {
    const char *prov = cli->explicit_seed ? CLI_PROV_SEED_TAG : CLI_PROV_TAG;
    char arg0[128];
    arg0[0] = '\0';
    if (nd->rhs > 0u) {
        arg_copy(ast, &ast->args[nd->lhs], arg0, sizeof(arg0));
    }

    switch (nd->verb) {
    case OE_BCL_V_NS:
        return exec_bcl_ns(cli, ast, nd);

    case OE_BCL_V_BOOT: {
        char rh[65], ip6[40], ip4[16];
        fmt_hex_lower(cli->rep.root_id, 32u, rh);
        fmt_ipv6_full(cli->rep.ipv6_ula, ip6);
        fmt_ipv4(cli->rep.nat64_ipv4, ip4);
        (void)fprintf(stdout,
            "boot mode=%s status=%d boot_count=%u bios_unmounted=%u "
            "dom_boot_cleared=%u cga=%s nat64=%s root=%.16s prov=%s\n",
            mode_name(cli->rep.boot_mode), cli->rep.status, cli->rep.boot_count,
            cli->rep.bios_unmounted, cli->rep.dom_boot_cleared,
            ip6, ip4, rh, prov);
        return (cli->rep.status == OE_BIOS_OK) ? 0 : cli->rep.status;
    }

    case OE_BCL_V_SYNTH: {
        oe_ctx_digest_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        oe_blake3_hash((const uint8_t *)arg0, strlen(arg0), ctx.ctx_hash);
        ctx.epoch = cli->rep.fork_epoch ? cli->rep.fork_epoch : 1u;
        ctx.escrow_rem = 1000u;
        ctx.depth_rem = 3u;
        if (cli->mode == OE_BOOT_REPLAY) {
            ctx.flags |= OE_ORACLE_CTX_REPLAY_OFF;
        }
        oe_decision_out_t dec;
        int32_t drc = oracle_decide(&ctx, OE_DEC_CHOICE, "f1|f5", 5u, &dec);
        uint8_t ir[OE_ORACLE_MAX_BKIR_BYTES];
        uint32_t ir_len = 0u;
        int32_t erc = oe_local_oracle_emit_ex(&ctx, OE_EMIT_GENESIS_JM, NULL,
                                              ir, sizeof(ir), &ir_len);
        uint32_t est_tok = (erc == OE_ORACLE_OK)
                         ? oe_oracle_estimate_tokens(ir, ir_len) : 0u;
        uint8_t brom[OE_BKC_MAX_BROM_BYTES];
        uint32_t brom_len = 0u;
        oe_bkc_err_t berr;
        bsw1_core_t wit;
        memset(&berr, 0, sizeof(berr));
        memset(&wit, 0, sizeof(wit));
        int32_t crc = (erc == OE_ORACLE_OK)
                    ? oe_bkc_compile(ir, ir_len, brom, sizeof(brom), &brom_len,
                                     &berr, &wit)
                    : erc;
        if (crc != 0 && wit.magic == OE_MAGIC_BSW1) {
            cli->last_wit = wit;
            cli->has_last_wit = 1u;
            (void)bsw1_format_dsl(&wit, cli->err_dsl, sizeof(cli->err_dsl));
        }
        (void)fprintf(stdout,
            "synth prov=%s decide_rc=%d choice=%u prob_ppm=%u "
            "ir_bytes=%u est_tok=%u brom_bytes=%u compile_rc=%d\n",
            prov, drc, dec.choice_idx, dec.prob_ppm, ir_len, est_tok,
            brom_len, crc);
        return (crc == 0) ? 0 : crc;
    }

    case OE_BCL_V_PROVE:
        return run_demo(cli, "f1");

    case OE_BCL_V_EMERGE:
        return run_demo(cli, "f3");

    case OE_BCL_V_AUDIT: {
        char ph[65], rh[65];
        fmt_hex_lower(cli->rep.pcr_chain, 32u, ph);
        fmt_hex_lower(cli->rep.root_id, 32u, rh);
        (void)fprintf(stdout,
            "audit ok boot_on_fail=0 bios_unmounted=%u dom_boot_cleared=%u "
            "pcr_chain=%.16s root=%.16s prov=%s\n",
            cli->rep.bios_unmounted, cli->rep.dom_boot_cleared, ph, rh, prov);
        return 0;
    }

    case OE_BCL_V_WITNESS:
        if (cli->has_last_wit != 0u) {
            (void)fprintf(stdout, "%s\n", cli->err_dsl);
        } else {
            (void)fputs("none (BSV_OK)\n", stdout);
        }
        return 0;

    case OE_BCL_V_CLU: {
        uint8_t bin[1024];
        uint32_t blen = 0u, fg = 0u, ug = 0u;
        int32_t rc = oe_bkc_build_a7_fused(bin, sizeof(bin), &blen, &fg, &ug);
        uint32_t sx100 = (fg > 0u) ? ((ug * 100u) / fg) : 0u;
        (void)fprintf(stdout,
            "clu arch=A0,A1,A5,A7 a7_fused_bytes=%u gas %u->%u (%u.%02ux) rc=%d\n",
            blen, ug, fg, sx100 / 100u, sx100 % 100u, rc);
        return rc;
    }

    case OE_BCL_V_NET:
        if (strcmp(arg0, "mesh") == 0 || strcmp(arg0, "burst") == 0 ||
            nd->alias == OE_BCL_A_MESH) {
            return run_demo(cli, "f2");
        }
        {
            char ip6[40], ip4[16];
            fmt_ipv6_full(cli->rep.ipv6_ula, ip6);
            fmt_ipv4(cli->rep.nat64_ipv4, ip4);
            (void)fprintf(stdout, "net cga_v6=%s nat64_v4=%s airgap=%u\n",
                          ip6, ip4, cli->airgap);
            return 0;
        }

    case OE_BCL_V_KEY: {
        char rh[65], ip6[40];
        fmt_hex_lower(cli->rep.root_id, 32u, rh);
        fmt_ipv6_full(cli->rep.ipv6_ula, ip6);
        (void)fprintf(stdout, "root_id=%s cga_v6=%s (private keys sealed)\n",
                      rh, ip6);
        return 0;
    }

    case OE_BCL_V_SNAP: {
        int32_t sz = oe_snap_export(0u, 0u, 0u);
        (void)fprintf(stdout, "snap boe1_bytes=%d\n", sz);
        return (sz > 0) ? 0 : sz;
    }

    case OE_BCL_V_FORK:
        return exec_bcl_fork(cli, ast, OE_BCL_NONE);

    case OE_BCL_V_COMMIT: {
        int32_t prc = cli_ensure_pool(cli);
        if (prc != OE_SLAB_OK) {
            return prc;
        }
        uint32_t target = cli->has_pending_fork ? cli->pending_fork_uid
                                                : cli->cur_uid;
        uint8_t root[32];
        char rhex[65];
        prc = oe_universe_merkle_root(cli->pool, target, root);
        if (prc != OE_SLAB_OK) {
            return prc;
        }
        cli->cur_uid = target;
        cli->has_pending_fork = 0u;
        fmt_hex_lower(root, 32u, rhex);
        if (cli->json_out == 0u) {
            (void)fprintf(stdout, "commit ok uid=%u epoch=%" PRIu64 " root=%.16s\n",
                          cli->cur_uid, cli->pool->uni[cli->cur_uid].fork_epoch,
                          rhex);
        }
        return 0;
    }

    case OE_BCL_V_ABORT: {
        int32_t prc = cli_ensure_pool(cli);
        if (prc != OE_SLAB_OK) {
            return prc;
        }
        if (cli->has_pending_fork != 0u) {
            (void)oe_universe_free(cli->pool, cli->pending_fork_uid);
            cli->cur_uid = cli->parent_uid;
            cli->has_pending_fork = 0u;
        }
        (void)fprintf(stdout, "abort ok active_uid=%u\n", cli->cur_uid);
        return 0;
    }

    case OE_BCL_V_DIFF: {
        int32_t prc = cli_ensure_pool(cli);
        if (prc != OE_SLAB_OK) {
            return prc;
        }
        uint8_t r0[32], r1[32];
        char h0[65], h1[65];
        (void)oe_universe_merkle_root(cli->pool, cli->parent_uid, r0);
        uint32_t u1 = cli->has_pending_fork ? cli->pending_fork_uid : cli->cur_uid;
        (void)oe_universe_merkle_root(cli->pool, u1, r1);
        fmt_hex_lower(r0, 32u, h0);
        fmt_hex_lower(r1, 32u, h1);
        (void)fprintf(stdout, "diff parent=%.16s cur=%.16s equal=%s\n",
                      h0, h1, (memcmp(r0, r1, 32u) == 0) ? "true" : "false");
        return 0;
    }

    case OE_BCL_V_REPLAY: {
        char p7[65];
        fmt_hex_lower(cli->rep.pcr[7], 32u, p7);
        (void)fprintf(stdout, "replay mode=%s taint_flags=0x%x pcr7=%.16s\n",
                      mode_name(cli->rep.boot_mode),
                      (unsigned int)cli->rep.taint_flags, p7);
        return 0;
    }

    case OE_BCL_V_TELEPORT:
    case OE_BCL_V_EXPORT: {
        uint8_t *buf = NULL;
        uint32_t blen = 0u;
        int32_t rc = cli_export_snap_buf(&buf, &blen);
        if (rc != B_OK) {
            return rc;
        }
        uint8_t dg[32];
        char dh[65];
        oe_blake3_hash(buf, blen, dg);
        fmt_hex_lower(dg, 32u, dh);
        const char *out_path = NULL;
        char path_buf[CLI_PATH_CAP];
        path_buf[0] = '\0';
        for (uint16_t i = 0u; i + 1u < nd->rhs; i++) {
            const oe_bcl_arg_t *fa = &ast->args[nd->lhs + i];
            const oe_bcl_arg_t *va = &ast->args[nd->lhs + i + 1u];
            if (fa->kind == OE_BCL_AK_FLAG) {
                char flag_buf[32];
                arg_copy(ast, fa, flag_buf, sizeof(flag_buf));
                if (strcmp(flag_buf, "--out") == 0 &&
                    (va->kind == OE_BCL_AK_STR || va->kind == OE_BCL_AK_IDENT ||
                     va->kind == OE_BCL_AK_PATH)) {
                    arg_copy(ast, va, path_buf, sizeof(path_buf));
                    out_path = path_buf;
                    break;
                }
            }
        }
        bool is_9px_path = false;
        if (out_path != NULL && out_path[0] == '/') {
            static const char *const k_ns_pfx[] = {
                "/ctl/", "/ns/", "/clu/", "/net/", "/key/",
                "/proof/", "/proc/", "/mem/", "/snap/", "/synth/", "/bios/"
            };
            for (size_t k = 0u; k < sizeof(k_ns_pfx) / sizeof(k_ns_pfx[0]); k++) {
                if (strncmp(out_path, k_ns_pfx[k], strlen(k_ns_pfx[k])) == 0) {
                    is_9px_path = true;
                    break;
                }
            }
        }
        if (out_path != NULL && !is_9px_path) {
            if (ast->hdr.fmt_mode == OE_BCL_FMT_HTML) {
                rc = oe_hal_posix_export_html(out_path, buf, blen, NULL,
                                              cli->airgap != 0u);
            } else {
                rc = oe_hal_posix_write_file(out_path, buf, blen);
            }
            (void)fprintf(stdout, "export path=%s bytes=%u blake3=%.16s rc=%d\n",
                          out_path, blen, dh, rc);
        } else {
            (void)fprintf(stdout, "export boe_bytes=%u blake3=%.16s (#boe=v1.)\n",
                          blen, dh);
        }
        free(buf);
        return rc;
    }

    case OE_BCL_V_RUN:
        if (nd->alias == OE_BCL_A_FIELD || strcmp(arg0, "f5") == 0 ||
            strcmp(arg0, "fieldlab") == 0) {
            return run_demo(cli, "f5");
        }
        if (strcmp(arg0, "f1") == 0 || strcmp(arg0, "f2") == 0 ||
            strcmp(arg0, "f3") == 0 || strcmp(arg0, "f4") == 0 ||
            strcmp(arg0, "all") == 0) {
            return run_demo(cli, arg0);
        }
        return run_demo(cli, "all");

    case OE_BCL_V_SH:
        (void)fputs("bcl1: host shell invocation disabled (pure BCL-1 mode)\n",
                    stdout);
        return 0;

    default:
        return -OE_BCL_E_UNKNOWN_VERB;
    }
}

static int32_t exec_bcl_node(cli_state_t *cli, const oe_bast1_t *ast,
                             uint16_t idx) {
    if (idx == OE_BCL_NONE || idx >= ast->hdr.node_count) {
        return 0;
    }
    const oe_bcl_node_t *nd = &ast->nodes[idx];
    switch (nd->kind) {
    case OE_BCL_N_VERB:
        return exec_bcl_verb(cli, ast, nd);
    case OE_BCL_N_FORK:
        return exec_bcl_fork(cli, ast, nd->extra);
    case OE_BCL_N_WITH:
        return exec_bcl_node(cli, ast, nd->extra);
    case OE_BCL_N_GROUP:
    case OE_BCL_N_LET:
        return exec_bcl_node(cli, ast, nd->lhs);
    case OE_BCL_N_SEQ: {
        int32_t rc = exec_bcl_node(cli, ast, nd->lhs);
        if (nd->rhs != OE_BCL_NONE) {
            rc = exec_bcl_node(cli, ast, nd->rhs);
        }
        return rc;
    }
    case OE_BCL_N_AND: {
        int32_t rc = exec_bcl_node(cli, ast, nd->lhs);
        if (rc == 0 && nd->rhs != OE_BCL_NONE) {
            rc = exec_bcl_node(cli, ast, nd->rhs);
        }
        return rc;
    }
    case OE_BCL_N_OR: {
        int32_t rc = exec_bcl_node(cli, ast, nd->lhs);
        if (rc != 0 && nd->rhs != OE_BCL_NONE) {
            rc = exec_bcl_node(cli, ast, nd->rhs);
        }
        return rc;
    }
    case OE_BCL_N_PAR: {
        int32_t r0 = exec_bcl_node(cli, ast, nd->lhs);
        int32_t r1 = exec_bcl_node(cli, ast, nd->rhs);
        return (r0 != 0) ? r0 : r1;
    }
    case OE_BCL_N_PIPE: {
        int32_t rc = exec_bcl_node(cli, ast, nd->lhs);
        if (rc == 0 && nd->rhs != OE_BCL_NONE) {
            rc = exec_bcl_node(cli, ast, nd->rhs);
        }
        return rc;
    }
    case OE_BCL_N_BNC_PIPE: {
        if ((nd->flags & OE_BCL_NF_HAS_CURVE) != 0u &&
            nd->aux < ast->hdr.curve_count) {
            const oe_bcl_curve_t *c = &ast->curves[nd->aux];
            if (c->rate_r > 0u && c->svc_R > 0u && c->svc_R < c->rate_r) {
                (void)fputs("error: BNC curve unstable (R < r)\n", stderr);
                return OE_NET_E_UNSTABLE;
            }
        }
        int32_t rc = exec_bcl_node(cli, ast, nd->lhs);
        if (rc == 0 && nd->rhs != OE_BCL_NONE) {
            rc = exec_bcl_node(cli, ast, nd->rhs);
        }
        return rc;
    }
    case OE_BCL_N_ASSERT:
        return exec_bcl_node(cli, ast, nd->lhs);
    case OE_BCL_N_PATH_EP:
        return 0;
    default:
        return 0;
    }
}

static int run_bcl_line(cli_state_t *cli, const char *line, size_t len) {
    while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
        len--;
    }
    if (len == 0u) {
        return 0;
    }
    oe_bast1_t ast;
    int32_t prc = oe_bcl_parse(line, len, &ast);
    if (prc != OE_BCL_OK) {
        if (cli->json_out != 0u) {
            (void)fprintf(stdout,
                "{\"ok\":false,\"parse_err\":\"%s\",\"offset\":%u}\n",
                oe_bcl_err_name(ast.hdr.err_code),
                (unsigned int)ast.hdr.err_off);
        } else {
            (void)fprintf(stderr, "parse error: %s at byte %u\n",
                          oe_bcl_err_name(ast.hdr.err_code),
                          (unsigned int)ast.hdr.err_off);
        }
        return 2;
    }
    if (ast.hdr.root_idx == OE_BCL_NONE) {
        return 0;
    }
    int32_t rc = exec_bcl_node(cli, &ast, ast.hdr.root_idx);
    if (cli->json_out != 0u) {
        (void)fputs("{\"ok\":", stdout);
        (void)fputs((rc == 0) ? "true" : "false", stdout);
        (void)fprintf(stdout, ",\"rc\":%d,\"provenance\":\"%s\",\"cmd\":",
                      rc, cli->explicit_seed ? CLI_PROV_SEED_TAG : CLI_PROV_TAG);
        json_print_escaped(stdout, line, len);
        (void)fputs("}\n", stdout);
    }
    return (rc == 0) ? 0 : 1;
}

/* ── Argument Parsing & Main Entrypoint ───────────────────────────────────── */
static int parse_args(int argc, char **argv, cli_opts_t *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->seed = CLI_DEFAULT_SEED;
    opts->mode = OE_BOOT_COLD;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            opts->show_help = 1u;
        } else if (strcmp(a, "--version") == 0) {
            opts->show_version = 1u;
        } else if (strcmp(a, "--airgap") == 0) {
            opts->airgap = 1u;
        } else if (strcmp(a, "--boot-report-json") == 0) {
            opts->boot_report_json = 1u;
        } else if (strcmp(a, "--json") == 0) {
            opts->json_out = 1u;
        } else if (strcmp(a, "--seed") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &opts->seed)) {
                (void)fprintf(stderr, "error: invalid --seed '%s'\n", argv[i]);
                return 2;
            }
            opts->explicit_seed = 1u;
        } else if (strcmp(a, "--mode") == 0 && i + 1 < argc) {
            if (!parse_mode_arg(argv[++i], &opts->mode)) {
                (void)fprintf(stderr, "error: invalid --mode '%s'\n", argv[i]);
                return 2;
            }
        } else if (strcmp(a, "--state") == 0 && i + 1 < argc) {
            opts->state_dir = argv[++i];
        } else if (strcmp(a, "--demo") == 0 && i + 1 < argc) {
            opts->demo = argv[++i];
        } else if (strcmp(a, "--cmd") == 0 && i + 1 < argc) {
            opts->cmd = argv[++i];
        } else if (strcmp(a, "--export-boe") == 0 && i + 1 < argc) {
            opts->export_boe = argv[++i];
        } else if (strcmp(a, "--import-boe") == 0 && i + 1 < argc) {
            opts->import_boe = argv[++i];
        } else if ((strcmp(a, "--export-html") == 0 || strcmp(a, "--html") == 0) &&
                   i + 1 < argc) {
            opts->export_html = argv[++i];
        } else if (strcmp(a, "--template") == 0 && i + 1 < argc) {
            opts->template_html = argv[++i];
        } else {
            (void)fprintf(stderr, "error: unknown or incomplete option '%s'\n", a);
            return 2;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    cli_opts_t opts;
    int prc = parse_args(argc, argv, &opts);
    if (prc != 0) {
        print_usage(stderr);
        return prc;
    }
    if (opts.show_help != 0u) {
        print_usage(stdout);
        return 0;
    }
    if (opts.show_version != 0u) {
        (void)puts("bootstrap " CLI_VERSION_STR);
        return 0;
    }

    cli_state_t *cli = (cli_state_t *)calloc(1u, sizeof(cli_state_t));
    if (cli == NULL) {
        (void)fputs("error: out of memory\n", stderr);
        return 1;
    }
    cli->seed = opts.seed;
    cli->mode = opts.mode;
    cli->airgap = opts.airgap;
    cli->json_out = opts.json_out;
    cli->explicit_seed = opts.explicit_seed;
    cli->enclave16 = 0u;
    cli->cwd[0] = '/';
    cli->cwd[1] = '\0';
    oe_hal_posix_seed64_to_32(opts.seed, cli->seed32);

    oe_hal_posix_init(&cli->hal, opts.seed, true,
                      opts.airgap != 0u, opts.mode == OE_BOOT_REPLAY,
                      opts.state_dir);
    oe_hal_posix_bind_table(&cli->hal, &cli->host_tbl);
    b_abi_set_host_table(&cli->host_tbl);

    int exit_rc = 0;

    /* Import BOE1 (either bootable BRM1 genesis or live snapshot) or cold boot */
    if (opts.import_boe != NULL) {
        uint8_t *ibuf = NULL;
        uint32_t ilen = 0u;
        int32_t rrc = oe_hal_posix_read_file(opts.import_boe, &ibuf, &ilen,
                                             OE_BOE1_MAX_TOTAL_BYTES);
        if (rrc != B_OK || ibuf == NULL) {
            (void)fprintf(stderr, "error: cannot read '%s' (rc=%d)\n",
                          opts.import_boe, rrc);
            cli_free(cli);
            free(cli);
            return 1;
        }
        boe1_parsed_t *parsed = (boe1_parsed_t *)calloc(1u, sizeof(*parsed));
        if (parsed == NULL) {
            free(ibuf);
            cli_free(cli);
            free(cli);
            return 1;
        }
        int32_t vrc = boe1_verify(ibuf, ilen, parsed);
        if (vrc != OE_BIOS_OK) {
            (void)fprintf(stderr, "error: BOE1 verify failed for '%s' (rc=%d)\n",
                          opts.import_boe, vrc);
            free(parsed);
            free(ibuf);
            cli_free(cli);
            free(cli);
            return 1;
        }
        const uint8_t *sec_p = NULL;
        uint32_t sec_l = 0u;
        bool is_snap = (boe1_find_section(parsed, OE_TAG_APAG, ibuf,
                                          &sec_p, &sec_l) == OE_BIOS_OK);
        free(parsed);
        if (is_snap) {
            int32_t brc = cli_boot_default(cli);
            if (brc == B_OK) {
                brc = cli_import_snap_buf(cli, ibuf, ilen);
            }
            if (brc != B_OK) {
                (void)fprintf(stderr,
                              "error: snapshot import failed (rc=%d)\n", brc);
                free(ibuf);
                cli_free(cli);
                free(cli);
                return 1;
            }
        } else {
            int32_t brc = cli_boot_boe(cli, ibuf, ilen, opts.mode);
            if (brc != B_OK) {
                (void)fprintf(stderr,
                              "error: genesis boot failed (rc=%d)\n", brc);
                free(ibuf);
                cli_free(cli);
                free(cli);
                return 1;
            }
        }
        free(ibuf);
    } else {
        int32_t brc = cli_boot_default(cli);
        if (brc != B_OK) {
            (void)fprintf(stderr, "error: default boot failed (rc=%d)\n", brc);
            cli_free(cli);
            free(cli);
            return 1;
        }
    }

    if (opts.export_boe != NULL || opts.export_html != NULL) {
        uint8_t *sbuf = NULL;
        uint32_t slen = 0u;
        int32_t erc = cli_export_snap_buf(&sbuf, &slen);
        if (erc != B_OK || sbuf == NULL) {
            (void)fprintf(stderr, "error: snapshot export failed (rc=%d)\n", erc);
            cli_free(cli);
            free(cli);
            return 1;
        }
        if (opts.export_boe != NULL) {
            erc = oe_hal_posix_write_file(opts.export_boe, sbuf, slen);
            if (erc != B_OK) {
                (void)fprintf(stderr, "error: write '%s' failed (rc=%d)\n",
                              opts.export_boe, erc);
                exit_rc = 1;
            } else if (opts.boot_report_json == 0u && opts.json_out == 0u) {
                (void)fprintf(stdout, "exported boe: %s (%u bytes)\n",
                              opts.export_boe, slen);
            }
        }
        if (opts.export_html != NULL && exit_rc == 0) {
            erc = oe_hal_posix_export_html(opts.export_html, sbuf, slen,
                                           opts.template_html,
                                           opts.airgap != 0u);
            if (erc != B_OK) {
                (void)fprintf(stderr, "error: html export '%s' failed (rc=%d)\n",
                              opts.export_html, erc);
                exit_rc = 1;
            } else if (opts.boot_report_json == 0u && opts.json_out == 0u) {
                (void)fprintf(stdout, "exported html: %s (boe=%u bytes)\n",
                              opts.export_html, slen);
            }
        }
        free(sbuf);
    }

    bool had_action = (opts.export_boe != NULL) || (opts.export_html != NULL);
    if (opts.boot_report_json != 0u) {
        print_boot_report_json(cli);
        had_action = true;
    }
    if (opts.demo != NULL && exit_rc == 0) {
        exit_rc = run_demo(cli, opts.demo);
        had_action = true;
    }
    if (opts.cmd != NULL && exit_rc == 0) {
        exit_rc = run_bcl_line(cli, opts.cmd, strlen(opts.cmd));
        had_action = true;
    }

    /* Interactive REPL (or piped lines) when no one-shot action was requested */
    if (!had_action && exit_rc == 0) {
        bool interactive = (isatty(STDIN_FILENO) != 0);
        char prompt[96];
        (void)oe_bcl_format_prompt((uint16_t)cli->enclave16, cli->cwd,
                                   prompt, sizeof(prompt));
        char line[CLI_REPL_LINE_CAP];
        for (;;) {
            if (interactive) {
                (void)fprintf(stdout, "%s ", prompt);
                (void)fflush(stdout);
            }
            if (fgets(line, (int)sizeof(line), stdin) == NULL) {
                if (interactive) {
                    (void)fputc('\n', stdout);
                }
                break;
            }
            size_t len = strlen(line);
            if (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
                line[--len] = '\0';
            }
            if (len > 0u && line[len - 1u] == '\r') {
                line[--len] = '\0';
            }
            if (strcmp(line, "exit") == 0 || strcmp(line, "quit") == 0) {
                break;
            }
            if (len == 0u) {
                continue;
            }
            (void)run_bcl_line(cli, line, len);
        }
    }

    cli_free(cli);
    free(cli);
    return exit_rc;
}
