/*
 * bootstrap v0.1 — Phase P2 K5 Deterministic Fuzz Referee (100,000 steps)
 * Covers: CLU-128 · CapSlot64 · /key · 9PX · BNC-FDA · P-Radix · B-ABI v1.0
 * Enforces: 0 UB, 0 leaks, 0 ABA, 0 wt_tlb aliasing, 0 escalation,
 *           0 M_LOCKED_SYSTEM shadowing / traversal / existence oracle,
 *           0 BNC Q_obs>Q_max or D_obs>D_max on admissible traffic,
 *           A7 fused CLU gas cut >= 3x, and P-Radix fork < 15.0 us.
 */
#include "b_abi.h"
#include "oe_abi.h"
#include "oe_bios.h"
#include "oe_cap.h"
#include "oe_clu.h"
#include "oe_crypto.h"
#include "oe_net.h"
#include "oe_ns.h"
#include "oe_slab.h"
#include "oe_vm.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define K5_FUZZ_STEPS       100000u
#define K5_PRADIX_FORK_ITERS 2048u
#define K5_PRADIX_CAP_US    15.0
#define K5_PRADIX_PFNS      256u
#define K5_PRADIX_MAX_VPGS  8u
#define K5_CLU_SLOTS        8u

static uint64_t g_checks = 0u;
static uint64_t g_fails  = 0u;

#define CHECK(cond, msg) do {                                                \
    g_checks++;                                                              \
    if (!(cond)) {                                                           \
        g_fails++;                                                           \
        if (g_fails <= 25u) {                                                \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));\
        }                                                                    \
    }                                                                        \
} while (0)

/* Deterministic splitmix64 PRNG (zero rand(), zero wall-clock jitter) */
static uint64_t rng_next(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void *alloc_aligned64(size_t size) {
    void *p = NULL;
    size_t rounded = (size + 63u) & ~(size_t)63u;
    if (posix_memalign(&p, 64u, rounded) != 0 || p == NULL) {
        fprintf(stderr, "[FAIL] posix_memalign(%zu) failed\n", rounded);
        exit(2);
    }
    memset(p, 0, rounded);
    return p;
}

/* ── CLU-BIN Builders (A0 LUT, A1 DAG, A5 DSP, A7 COMP) ──────────────────── */
static void clu_hdr_init(uint8_t *buf, uint8_t arch, uint8_t flags,
                         uint16_t in_a, uint16_t out_a,
                         uint32_t gas_const, uint16_t body_len) {
    oe_clu_bin_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic        = OE_MAGIC_CLU1;
    hdr.ver          = OE_CLU_VER;
    hdr.archetype    = arch;
    hdr.hash_alg_id  = OE_HASH_BLAKE3_256;
    hdr.flags        = flags;
    hdr.in_arity     = in_a;
    hdr.out_arity    = out_a;
    hdr.gas_const    = gas_const;
    hdr.gas_per_unit = 0u;
    hdr.arena_cap_words = 16u;
    hdr.body_len     = body_len;
    hdr.req_cap_mask = 1u;
    oe_clu_hdr_seal_crc(&hdr);
    memcpy(buf, &hdr, 64u);
}

static uint32_t build_clu_a0_lut(uint8_t *out, uint8_t xor_mask, bool ct_anf) {
    /* 4-bit input, 4-bit output bijection x ^ (xor_mask & 0xF) */
    uint8_t body[64];
    memset(body, 0, sizeof(body));
    body[0] = 4u; /* n_in = 4 -> 16 entries */
    body[1] = 4u; /* m_out = 4 */
    body[2] = ct_anf ? OE_CLU_LUT_MODE_ANF_BS : OE_CLU_LUT_MODE_TBL;
    body[3] = 0u;
    uint16_t blen = 0u;
    if (!ct_anf) {
        for (uint32_t x = 0u; x < 16u; x++) {
            body[4u + x] = (uint8_t)((x ^ xor_mask) & 0x0Fu);
        }
        blen = 20u;
    } else {
        /* ANF of bit b = x_b ^ m_b: constant term m=0 if m_b=1, linear term m=(1<<b) */
        for (uint32_t b = 0u; b < 4u; b++) {
            uint8_t *row = body + 4u + b * 2u;
            if (((xor_mask >> b) & 1u) != 0u) {
                row[0] |= 1u; /* monomial 0 */
            }
            uint32_t lin = 1u << b;
            row[lin >> 3] |= (uint8_t)(1u << (lin & 7u));
        }
        blen = 12u;
    }
    clu_hdr_init(out, OE_CLU_ARCH_A0_LUT, ct_anf ? OE_CLU_UF_CT_PURE : 0u,
                 1u, 1u, 4u, blen);
    memcpy(out + 64u, body, blen);
    return 64u + (uint32_t)blen;
}

static uint32_t build_clu_a1_dag(uint8_t *out) {
    /* 2 inputs (0,1) -> 3 nodes: n2=XOR(0,1), n3=ADD(n2,0), n4=ROTL(n3,3) */
    uint8_t body[32];
    memset(body, 0, sizeof(body));
    body[0] = 2u; /* n_in */
    body[1] = 1u; /* n_out */
    body[2] = 3u; /* n_nodes */
    body[3] = 0u; /* 64-bit */
    body[4]  = OE_CLU_DAG_XOR;  body[5]  = 0u; body[6]  = 1u; body[7]  = 0u;
    body[8]  = OE_CLU_DAG_ADD;  body[9]  = 2u; body[10] = 0u; body[11] = 0u;
    body[12] = OE_CLU_DAG_ROTL; body[13] = 3u; body[14] = 0u; body[15] = 3u;
    body[16] = 4u; /* output = node 4 */
    clu_hdr_init(out, OE_CLU_ARCH_A1_DAG, 0u, 2u, 1u, 3u, 17u);
    memcpy(out + 64u, body, 17u);
    return 64u + 17u;
}

static uint32_t build_clu_a5_dsp(uint8_t *out, uint8_t w, uint8_t h,
                                 bool cfl_ok) {
    uint8_t body[48];
    memset(body, 0, sizeof(body));
    body[0] = OE_CLU_DSP_FMT_Q32_32;
    body[1] = (h == 1u) ? 1u : 2u;
    body[2] = OE_CLU_DSP_F_CONS_FLUX | OE_CLU_DSP_F_CFL_GUARD;
    body[3] = (h == 1u) ? 2u : 4u;
    body[4] = w;
    body[5] = h;
    /* dt, g, h_max, dx in matching scaled units so 2*g*h*dt^2 < dx^2 fits u64 */
    uint64_t one = 1ULL << 32;
    uint64_t dt_q = cfl_ok ? 100ULL : 200ULL;
    uint64_t g_q  = 10ULL;
    uint64_t h_q  = 1ULL;
    uint64_t dx_q = 500ULL;
    uint64_t coeff_q = one >> 4; /* 1/16 <= 1/4 */
    oe_store_le64(body + 8u,  dt_q);
    oe_store_le64(body + 16u, g_q);
    oe_store_le64(body + 24u, h_q);
    oe_store_le64(body + 32u, dx_q);
    oe_store_le64(body + 40u, coeff_q);
    clu_hdr_init(out, OE_CLU_ARCH_A5_DSP, 0u, (uint16_t)(w * h),
                 (uint16_t)(w * h), (uint32_t)(w * h), 48u);
    memcpy(out + 64u, body, 48u);
    return 64u + 48u;
}

static uint32_t build_clu_a7_seq(uint8_t *out, const uint8_t *c0, uint32_t l0,
                                 const uint8_t *c1, uint32_t l1,
                                 const uint8_t *c2, uint32_t l2) {
    /* 3-stage SEQ chain for fused superop (>= 3x gas cut vs unfused) */
    uint8_t body[1024];
    memset(body, 0, sizeof(body));
    body[0] = OE_CLU_COMP_SEQ;
    body[1] = 3u;
    oe_store_le16(body + 2u, 0u);
    uint16_t off0 = (uint16_t)(8u + 3u * 4u);
    uint16_t off1 = (uint16_t)(off0 + l0);
    uint16_t off2 = (uint16_t)(off1 + l1);
    uint16_t blen = (uint16_t)(off2 + l2);
    oe_store_le16(body + 8u,  off0); oe_store_le16(body + 10u, (uint16_t)l0);
    oe_store_le16(body + 12u, off1); oe_store_le16(body + 14u, (uint16_t)l1);
    oe_store_le16(body + 16u, off2); oe_store_le16(body + 18u, (uint16_t)l2);
    memcpy(body + off0, c0, l0);
    memcpy(body + off1, c1, l1);
    memcpy(body + off2, c2, l2);
    clu_hdr_init(out, OE_CLU_ARCH_A7_COMP, 0u, 2u, 1u, 1u, blen);
    memcpy(out + 64u, body, blen);
    return 64u + (uint32_t)blen;
}

/* ── CLU Hook Callbacks ───────────────────────────────────────────────────── */
typedef struct {
    uint32_t px_calls;
    uint32_t synth_calls;
} clu_hook_st_t;

static int32_t clu_test_9px_hook(void *user, oe_clu_ctx_t *ctx,
                                 uint64_t *out_status, uint64_t *out_gas_used) {
    clu_hook_st_t *st = (clu_hook_st_t *)user;
    (void)ctx;
    st->px_calls++;
    *out_status = 42u;
    *out_gas_used = 2u;
    return OE_CLU_OK;
}

static int32_t clu_test_synth_hook(void *user, oe_clu_ctx_t *ctx,
                                   const oe_clu_synth_req_t *req) {
    clu_hook_st_t *st = (clu_hook_st_t *)user;
    (void)ctx;
    (void)req;
    st->synth_calls++;
    return OE_CLU_TRAP_SYNTH;
}

/* ── 9PX Test Cap Hook & Virtual Providers ────────────────────────────────── */
typedef struct {
    oe_cap_table_t *caps;
    uint64_t        auth_epoch;
} ns_cap_bridge_t;

static bool ns_cap_check_cb(void *cap_ctx, uint64_t cap_id, uint64_t epoch,
                            uint64_t req_rights, const char *path,
                            uint32_t path_len, uint64_t *out_eff_rights) {
    ns_cap_bridge_t *b = (ns_cap_bridge_t *)cap_ctx;
    (void)path; (void)path_len;
    if (b == NULL || b->caps == NULL || out_eff_rights == NULL) {
        return false;
    }
    if (epoch != 0u && epoch != b->auth_epoch) {
        return false;
    }
    const oe_cap_slot64_t *s = oe_cap_lookup(b->caps, cap_id);
    if (s == NULL || (s->flags & OE_CAP_F_ACTIVE) == 0u ||
        (s->flags & OE_CAP_F_REVOKED) != 0u) {
        return false;
    }
    int32_t vrc = oe_cap_verify(b->caps, cap_id, req_rights & 0x3Fu,
                                0u, 0u, 0xFFFFu, 100u, s->epoch_hint8);
    if (vrc != OE_CAP_OK) {
        return false;
    }
    *out_eff_rights = (req_rights == 0u)
                    ? s->rights
                    : ((s->rights & req_rights) | (req_rights & OE_NS_R_WATCH));
    return true;
}

typedef struct {
    uint8_t  data[128];
    uint32_t len;
    uint32_t pad;
} ns_prov_buf_t;

static int32_t ns_prov_read(void *u, const char *p, uint32_t pl, uint64_t off,
                            uint8_t *ob, uint32_t cnt, uint32_t *onr) {
    ns_prov_buf_t *b = (ns_prov_buf_t *)u;
    (void)p; (void)pl;
    if (off >= b->len) {
        *onr = 0u;
        return OE_NS_OK;
    }
    uint32_t rem = b->len - (uint32_t)off;
    uint32_t n = (rem < cnt) ? rem : cnt;
    memcpy(ob, b->data + (uint32_t)off, n);
    *onr = n;
    return OE_NS_OK;
}

static int32_t ns_prov_write(void *u, const char *p, uint32_t pl, uint64_t off,
                             const uint8_t *ib, uint32_t cnt, uint32_t *onw) {
    ns_prov_buf_t *b = (ns_prov_buf_t *)u;
    (void)p; (void)pl;
    if (off > sizeof(b->data) || cnt > (uint32_t)(sizeof(b->data) - off)) {
        return OE_NS_E_BOUNDS;
    }
    memcpy(b->data + (uint32_t)off, ib, cnt);
    if ((uint32_t)off + cnt > b->len) {
        b->len = (uint32_t)off + cnt;
    }
    *onw = cnt;
    return OE_NS_OK;
}

static int32_t ns_prov_stat(void *u, const char *p, uint32_t pl,
                            uint64_t *os, uint16_t *of) {
    ns_prov_buf_t *b = (ns_prov_buf_t *)u;
    (void)p; (void)pl;
    *os = (uint64_t)b->len;
    *of = 0u;
    return OE_NS_OK;
}

static int32_t ns_rpc(oe_ns_t *ns, uint8_t op, uint16_t flags, uint32_t fid,
                      uint64_t cap_id, uint64_t epoch,
                      const uint8_t fast[32],
                      const uint8_t *body, uint32_t body_len,
                      ninepx_frame64_t *resp,
                      uint8_t *out_body, uint32_t out_cap) {
    ninepx_frame64_t req;
    memset(&req, 0, sizeof(req));
    req.hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, OE_9PX_CODEC_BIN);
    req.hdr.op = op;
    req.hdr.flags = flags;
    req.hdr.tag = 0x100u + (uint32_t)op;
    req.hdr.fid = fid;
    req.hdr.payload_len = body_len;
    req.hdr.cap_id = cap_id;
    req.hdr.epoch = epoch;
    if (fast != NULL) {
        memcpy(req.fast_slot, fast, 32u);
    }
    memset(resp, 0, sizeof(*resp));
    return oe_ns_dispatch(ns, &req, body, body_len, resp, out_body, out_cap);
}

/* ── Native Mock Host Table for B-ABI v1.0 ────────────────────────────────── */
typedef struct {
    uint64_t clock_ns;
    uint32_t kicks;
    uint32_t clocks;
    uint32_t entropies;
    uint32_t logs;
    uint32_t waits;
    uint32_t net_ios;
    uint32_t persist_ios;
    uint32_t synth_rpcs;
    uint32_t presents;
    uint32_t submods;
} mock_host_t;

static int32_t dummy_net_tx(void *user, const uint8_t *wire,
                            uint32_t wire_len, uint32_t flow_id) {
    (void)wire; (void)wire_len; (void)flow_id;
    (*(uint32_t *)user)++;
    return 0;
}

static int32_t mh_kick(void *u, int32_t sqc, int32_t fl) {
    (void)sqc; (void)fl;
    ((mock_host_t *)u)->kicks++;
    return 0;
}
static int64_t mh_clock(void *u, int32_t cid) {
    mock_host_t *m = (mock_host_t *)u;
    (void)cid;
    m->clocks++;
    m->clock_ns += 1000ULL;
    return (int64_t)m->clock_ns;
}
static int32_t mh_entropy(void *u, uint32_t off, uint32_t len) {
    mock_host_t *m = (mock_host_t *)u;
    m->entropies++;
    uint8_t *p = b_abi_arena_ptr(off, len);
    if (p == NULL) {
        return B_EFAULT;
    }
    for (uint32_t i = 0u; i < len; i++) {
        p[i] = (uint8_t)((0xA5u + i * 17u + m->entropies) & 0xFFu);
    }
    return (int32_t)len;
}
static int32_t mh_log(void *u, int32_t lvl, int32_t code,
                      uint32_t off, uint32_t len) {
    (void)lvl; (void)code; (void)off; (void)len;
    ((mock_host_t *)u)->logs++;
    return 0;
}
static int32_t mh_wait(void *u, int64_t tmo, int32_t mask) {
    (void)tmo; (void)mask;
    ((mock_host_t *)u)->waits++;
    return 0;
}
static int32_t mh_net(void *u, int32_t op, uint64_t cid,
                      uint32_t ho, uint32_t hl, uint32_t bo, uint32_t bl) {
    (void)op; (void)cid; (void)ho; (void)hl; (void)bo; (void)bl;
    ((mock_host_t *)u)->net_ios++;
    return 0;
}
static int32_t mh_persist(void *u, int32_t op, uint32_t ko, uint32_t kl,
                          uint64_t off, uint32_t bo, uint32_t bl) {
    (void)op; (void)ko; (void)kl; (void)off; (void)bo; (void)bl;
    ((mock_host_t *)u)->persist_ios++;
    return 0;
}
static int32_t mh_synth(void *u, int32_t op, uint64_t cid,
                        uint32_t ro, uint32_t rl, uint32_t po, uint32_t pc) {
    (void)op; (void)cid; (void)ro; (void)rl; (void)po; (void)pc;
    ((mock_host_t *)u)->synth_rpcs++;
    return 0;
}
static int32_t mh_present(void *u, int32_t sid, int32_t kind,
                          uint32_t co, uint32_t cl) {
    (void)sid; (void)kind; (void)co; (void)cl;
    ((mock_host_t *)u)->presents++;
    return 0;
}
static int32_t mh_submod(void *u, int32_t op, int32_t mid,
                         uint32_t off, uint32_t len, int32_t aux) {
    (void)op; (void)mid; (void)off; (void)len; (void)aux;
    ((mock_host_t *)u)->submods++;
    return 0;
}

/* ── Deterministic Targeted Pre-Checks (All 6 Subsystems) ─────────────────── */
static void run_targeted_checks(const uint8_t *clu_a0, uint32_t a0_len,
                                const uint8_t *clu_a1, uint32_t a1_len,
                                const uint8_t *clu_a5_ok, uint32_t a5_ok_len,
                                const uint8_t *clu_a5_bad, uint32_t a5_bad_len,
                                const uint8_t *clu_a7, uint32_t a7_len,
                                const uint8_t *seed32,
                                double *out_fork_us) {
    /* 1. CLU-128: verify A0/A1/A5/A7, reject A2/A3/A4/A6, A7 >=3x cut, traps, ABA */
    uint32_t fgas = 0u, ugas = 0u;
    CHECK(oe_clu_verify(clu_a0, a0_len, &fgas, &ugas) == OE_CLU_OK, "clu A0 verify");
    CHECK(oe_clu_verify(clu_a1, a1_len, &fgas, &ugas) == OE_CLU_OK, "clu A1 verify");
    CHECK(oe_clu_verify(clu_a5_ok, a5_ok_len, &fgas, &ugas) == OE_CLU_OK, "clu A5 ok");
    CHECK(oe_clu_verify(clu_a5_bad, a5_bad_len, &fgas, &ugas) == OE_CLU_E_CFL_UNSTABLE,
          "clu A5 CFL bad rejected");
    CHECK(oe_clu_verify(clu_a7, a7_len, &fgas, &ugas) == OE_CLU_OK, "clu A7 verify");
    CHECK(ugas >= fgas * 3u, "clu A7 fused gas cut >= 3x (verify)");

    /* Reject extension archetypes A2, A3, A4, A6 */
    uint8_t bad_arch[128];
    const uint8_t ext_arches[4] = {
        OE_CLU_ARCH_A2_FIELD, OE_CLU_ARCH_A3_REWRITE,
        OE_CLU_ARCH_A4_REL, OE_CLU_ARCH_A6_REV
    };
    for (uint32_t i = 0u; i < 4u; i++) {
        memset(bad_arch, 0, sizeof(bad_arch));
        clu_hdr_init(bad_arch, ext_arches[i], 0u, 1u, 1u, 1u, 0u);
        CHECK(oe_clu_verify(bad_arch, 64u, &fgas, &ugas) == OE_CLU_E_BAD_ARCH,
              "clu ext archetype rejected");
    }

    /* Execute A7 fused vs unfused and confirm live gas cut >= 3x */
    oe_clu_ctx_t *cctx = (oe_clu_ctx_t *)alloc_aligned64(sizeof(*cctx));
    uint64_t g_fused = 0u, g_unfused = 0u;
    oe_clu_ctx_init(cctx, 4096u, 7u, 0u);
    cctx->d[1] = oe_clu_word_pack(0u, OE_CLU_TAG_UINT, 0u, 0u, 0u, 0u, 5u);
    cctx->d[2] = oe_clu_word_pack(0u, OE_CLU_TAG_UINT, 0u, 0u, 0u, 0u, 9u);
    CHECK(oe_clu_exec_unit(cctx, clu_a7, a7_len, true, &g_fused) == OE_CLU_OK,
          "clu A7 exec fused");
    oe_clu_ctx_init(cctx, 4096u, 7u, 0u);
    cctx->d[1] = oe_clu_word_pack(0u, OE_CLU_TAG_UINT, 0u, 0u, 0u, 0u, 5u);
    cctx->d[2] = oe_clu_word_pack(0u, OE_CLU_TAG_UINT, 0u, 0u, 0u, 0u, 9u);
    CHECK(oe_clu_exec_unit(cctx, clu_a7, a7_len, false, &g_unfused) == OE_CLU_OK,
          "clu A7 exec unfused");
    CHECK(g_fused > 0u && g_unfused >= g_fused * 3u, "clu A7 live gas cut >= 3x");

    /* A5 conservative telescoping flux sum */
    int64_t in_h[16];
    int64_t out_h[16];
    int64_t sum_in = 0, sum_out = 0;
    for (uint32_t i = 0u; i < 16u; i++) {
        in_h[i] = (int64_t)((uint64_t)(i + 1u) << 30);
        out_h[i] = 0;
        sum_in += in_h[i];
    }
    uint64_t dsp_gas = 0u;
    CHECK(oe_clu_dsp_step_q32(clu_a5_ok, a5_ok_len, in_h, out_h, 16u, &dsp_gas) == OE_CLU_OK,
          "clu A5 dsp step ok");
    for (uint32_t i = 0u; i < 16u; i++) {
        sum_out += out_h[i];
    }
    CHECK(sum_in == sum_out, "clu A5 telescoping mass conserved");

    /* Double-banked fused install requires HOT_SWAP & proof_ref_id != 0 */
    oe_clu_fused_slot_t *fslots = (oe_clu_fused_slot_t *)alloc_aligned64(
        sizeof(oe_clu_fused_slot_t) * OE_CLU_FUSED_SLOTS);
    CHECK(oe_clu_install_fused(fslots, OE_CLU_FUSED_SLOTS, 0u, clu_a7, a7_len,
                               1u, 10u, 0xFFu, 0u, 0u) == OE_CLU_E_CAP_DENIED,
          "fused install without HOT_SWAP denied");
    CHECK(oe_clu_install_fused(fslots, OE_CLU_FUSED_SLOTS, 0u, clu_a7, a7_len,
                               0u, 10u, 0xFFu, 0u, OE_CLU_R_HOT_SWAP) == OE_CLU_E_UNVERIFIED,
          "fused install proof_ref_id=0 denied");
    CHECK(oe_clu_install_fused(fslots, OE_CLU_FUSED_SLOTS, 0u, clu_a7, a7_len,
                               11u, 10u, 0xFFu, 0u, OE_CLU_R_HOT_SWAP) == OE_CLU_OK,
          "fused install v1 ok");
    CHECK(oe_clu_install_fused(fslots, OE_CLU_FUSED_SLOTS, 0u, clu_a7, a7_len,
                               12u, 11u, 0x7Fu, 0u, OE_CLU_R_HOT_SWAP) == OE_CLU_OK,
          "fused install v2 ok");
    CHECK(oe_clu_rollback_fused(fslots, OE_CLU_FUSED_SLOTS, 0u) == OE_CLU_OK,
          "fused rollback ok");
    CHECK(fslots[0].bank[fslots[0].active].epoch64 == 10u,
          "fused rollback restored epoch 10");

    /* 0x10 SYS_9PX_STEP and 0xFF TRAP_SYNTH_UNIT gating */
    clu_hook_st_t hst;
    memset(&hst, 0, sizeof(hst));
    oe_clu_rt_t rt;
    memset(&rt, 0, sizeof(rt));
    rt.on_9px_step = clu_test_9px_hook;
    rt.on_synth_trap = clu_test_synth_hook;
    rt.user = &hst;
    uint32_t insns[3];
    insns[0] = oe_clu_insn_i(OE_CLU_OP_SYS_9PX_STEP, 0u, 0u, 0u);
    insns[1] = oe_clu_insn_i(OE_CLU_OP_TRAP_SYNTH, 0u, 0u, 77u);
    insns[2] = oe_clu_insn_i(OE_CLU_OP_RET, 0u, 0u, 0u);
    oe_clu_prog_t prog = { insns, 3u, 256u };
    uint32_t mgas = 0u;
    CHECK(oe_clu_verify_prog(&prog, &mgas) == OE_CLU_OK, "clu prog verify ok");
    oe_clu_ctx_init(cctx, 256u, 5u, OE_CLU_CF_BOOT_REPLAY | OE_CLU_CF_HAS_CAP_SYNTH);
    CHECK(oe_clu_step(cctx, &prog, &rt) == OE_CLU_OK && hst.px_calls == 1u,
          "clu 0x10 hook ran");
    CHECK(oe_clu_step(cctx, &prog, &rt) == OE_CLU_E_SYNTH_REPLAY,
          "clu 0xFF denied in REPLAY");
    oe_clu_ctx_init(cctx, 256u, 5u, OE_CLU_CF_HAS_CAP_SYNTH);
    cctx->pc = 1u;
    CHECK(oe_clu_step(cctx, &prog, &rt) == OE_CLU_TRAP_SYNTH && hst.synth_calls == 1u,
          "clu 0xFF clean synth trap ok");

    /* Anti-ABA arena table: retire at 0xFFFE -> BSV_E_GEN_EXHAUST (0x23u) */
    oe_clu_arena_slot_t *aslots = (oe_clu_arena_slot_t *)alloc_aligned64(
        sizeof(oe_clu_arena_slot_t) * K5_CLU_SLOTS);
    oe_u128_t refw, wide_sent;
    oe_off_t boff = { 8u };
    CHECK(oe_clu_arena_alloc_slot(aslots, K5_CLU_SLOTS, 0u, boff, 64u,
                                  1u, 100u, &refw) == OE_CLU_OK,
          "clu arena alloc slot 0");
    uint64_t byte_off = 0u;
    CHECK(oe_clu_ref_check(aslots, K5_CLU_SLOTS, refw, 100u, 0u, 16u, &byte_off) == OE_CLU_OK,
          "clu ref check valid");
    CHECK(oe_clu_ref_check(aslots, K5_CLU_SLOTS, refw, 101u, 0u, 16u, &byte_off) == OE_CLU_E_STALE_EPOCH,
          "clu ref check rejects stale u64 epoch");
    /* Fast-forward gen16 to 0xFFFD, free triggers retirement -> 0x23u */
    aslots[0].gen16 = 0xFFFDu;
    CHECK(oe_clu_arena_free_slot(aslots, K5_CLU_SLOTS, 0u, 0xFFFDu) == (int32_t)BSV_E_GEN_EXHAUST,
          "clu arena retires at 0xFFFE returning 0x23");
    CHECK(oe_clu_retire_arena(aslots, K5_CLU_SLOTS, 0u, &wide_sent) == (int32_t)BSV_E_GEN_EXHAUST,
          "clu retire returns 0x23");
    CHECK(oe_clu_ref_check(aslots, K5_CLU_SLOTS, wide_sent, 100u, 0u, 16u, &byte_off) == OE_CLU_E_WIDE_REF,
          "clu 0xFFFF sentinel forwards to WIDE_REF");
    free(aslots);
    free(fslots);
    free(cctx);

    /* 2. CapSlot64: gen16 retire, MAC forgery, remote 500ms TTL, escrow D<=3, CLONE_FORK */
    oe_cap_table_t *caps = (oe_cap_table_t *)alloc_aligned64(sizeof(*caps));
    uint8_t root_id[32];
    memset(root_id, 0x33, sizeof(root_id));
    CHECK(oe_cap_table_init(caps, root_id, seed32, 1000u, OE_BOOT_COLD) == OE_CAP_OK,
          "cap table init");
    uint64_t rcap = 0u;
    CHECK(oe_cap_mint_root(caps, OE_CAP_R_ALL_CORE, 0xFFFFULL, 1u,
                           OE_CAP_F_DEFAULT_ROOT | OE_CAP_F_REMOTE, 1000u,
                           0u, OE_CAP_REMOTE_LEASE_TTL_NS, &rcap) == OE_CAP_OK,
          "cap mint root");
    CHECK(oe_cap_remote_renew(caps, rcap, 100u, OE_CAP_REMOTE_LEASE_TTL_NS + 1u)
          == OE_CAP_E_LEASE_TTL, "remote lease > 500ms rejected");
    /* Tamper MAC and verify OE_CAP_E_MAC */
    caps->ext[rcap & OE_CAP_SLOT_MASK].mac[0] ^= 0x80u;
    CHECK(oe_cap_verify(caps, rcap, OE_CAP_R_READ, 0u, 0u, 0xFFFFu, 100u,
                        caps->slots[rcap & OE_CAP_SLOT_MASK].epoch_hint8) == OE_CAP_E_MAC,
          "forged MAC rejected");
    caps->ext[rcap & OE_CAP_SLOT_MASK].mac[0] ^= 0x80u;
    /* gen16 exhaustion on cap table */
    caps->gen16_next = OE_GEN16_RETIRE;
    uint16_t og16 = 0u;
    uint64_t og64 = 0u;
    CHECK(oe_cap_gen16_next(caps, &og16, &og64) == OE_CAP_E_GEN_EXHAUST,
          "cap gen16 retires at 0xFFFE returning 0x23");
    /* Escrow depth <= 3 */
    CHECK(oe_cap_table_init(caps, root_id, seed32, 1000u, OE_BOOT_COLD) == OE_CAP_OK,
          "cap re-init for escrow");
    CHECK(oe_cap_mint_root(caps, OE_CAP_R_ALL_CORE & ~OE_CAP_R_DELEG_REMOTE,
                           0xFFFFULL, 1u, OE_CAP_F_DEFAULT_ROOT, 1000u,
                           0u, UINT64_MAX, &rcap) == OE_CAP_OK,
          "cap mint root escrow");
    uint64_t e1 = 0u, e2 = 0u, e3 = 0u, e4 = 0u;
    CHECK(oe_cap_escrow_fork(caps, rcap, OE_CAP_ESCROW_SPLIT_HALF, 10u, &e1) == OE_CAP_OK, "escrow d1");
    CHECK(oe_cap_escrow_fork(caps, e1,   OE_CAP_ESCROW_SPLIT_HALF, 10u, &e2) == OE_CAP_OK, "escrow d2");
    CHECK(oe_cap_escrow_fork(caps, e2,   OE_CAP_ESCROW_SPLIT_HALF, 10u, &e3) == OE_CAP_OK, "escrow d3");
    CHECK(oe_cap_escrow_fork(caps, e3,   OE_CAP_ESCROW_SPLIT_HALF, 10u, &e4) == OE_CAP_E_ESCROW_DEPTH,
          "escrow d4 blocked");
    oe_cap_table_t *fork_caps = (oe_cap_table_t *)alloc_aligned64(sizeof(*fork_caps));
    uint8_t child_id[32];
    memset(child_id, 0x44, sizeof(child_id));
    CHECK(oe_cap_clone_fork(fork_caps, caps, child_id, seed32) == OE_CAP_OK,
          "cap clone_fork ok");
    uint64_t froot = fork_caps->slots[rcap & OE_CAP_SLOT_MASK].rights;
    CHECK((froot & OE_CAP_R_UNIQUE_LEASE) == 0u, "clone_fork stripped UNIQUE_LEASE");
    free(fork_caps);
    free(caps);

    /* 3. P-Radix Fork Latency Benchmark (< 15.0 us) */
    uint32_t pool_bytes = OE_PRADIX_POOL_MIN_BYTES(K5_PRADIX_PFNS);
    uint8_t *pool_buf = (uint8_t *)alloc_aligned64(pool_bytes);
    uint32_t max_pfns = 0u;
    CHECK(oe_universe_pool_init(pool_buf, pool_bytes, &max_pfns) == OE_SLAB_OK,
          "pradix bench init");
    oe_universe_pool_t *pool = (oe_universe_pool_t *)(void *)pool_buf;
    uint32_t ruid = 0u;
    CHECK(oe_universe_create(pool, K5_PRADIX_MAX_VPGS, 100000u, &ruid) == OE_SLAB_OK,
          "pradix bench root");
    uint8_t pg[OE_SLAB_PAGE_BYTES];
    memset(pg, 0x5A, sizeof(pg));
    CHECK(oe_universe_write_page(pool, ruid, 0u, pg) == OE_SLAB_OK, "pradix seed page");
    uint64_t t0 = now_ns();
    for (uint32_t i = 0u; i < K5_PRADIX_FORK_ITERS; i++) {
        uint32_t cuid = 0u;
        int32_t frc = oe_universe_fork(pool, ruid, 0u, 0u, &cuid);
        CHECK(frc == OE_SLAB_OK, "pradix bench fork ok");
        CHECK(oe_universe_free(pool, cuid) == OE_SLAB_OK, "pradix bench free ok");
    }
    uint64_t elapsed_ns = now_ns() - t0;
    double fork_us = (double)elapsed_ns / (double)K5_PRADIX_FORK_ITERS / 1000.0;
    *out_fork_us = fork_us;
    CHECK(fork_us < K5_PRADIX_CAP_US, "P-Radix fork latency < 15 us");
    free(pool_buf);

    /* 4. BNC-FDA topology admission, NAT64, BNW1 CRC, veil, PHY_COOP_RING */
    oe_bnc_node_t nodes[3];
    oe_bnc_edge_t edges[2];
    memset(nodes, 0, sizeof(nodes));
    memset(edges, 0, sizeof(edges));
    for (uint32_t i = 0u; i < 3u; i++) {
        nodes[i].node_id = (uint16_t)i;
        nodes[i].rank = (uint16_t)i;
        nodes[i].l_max = 1500u;
        nodes[i].r_cap_bps = 10000000ULL;
        nodes[i].t_lat_ns = 100000ULL;
    }
    for (uint32_t i = 0u; i < 2u; i++) {
        edges[i].edge_id = (uint16_t)i;
        edges[i].src_node = (uint16_t)i;
        edges[i].dst_node = (uint16_t)(i + 1u);
        edges[i].flags = OE_NET_E_SHAPED | OE_NET_E_NAT64_V4;
        edges[i].phy_id = OE_PHY_COOP_RING;
        edges[i].amp_num = 1u;
        edges[i].amp_den = 1u;
        edges[i].l_min = 64u;
        edges[i].clu_wcet_ns = 1000u;
        edges[i].r0_bps = 1000000ULL;
        edges[i].b0_bytes = 4096ULL;
        edges[i].r_res_bps = 5000000ULL;
        edges[i].t_res_ns = 100000ULL;
        edges[i].buf_cap_bytes = 65536ULL;
        edges[i].d_max_ns = 50000000ULL;
    }
    bsw1_core_t wit;
    memset(&wit, 0, sizeof(wit));
    CHECK(oe_bnc_admit_topology(nodes, 3u, edges, 2u, false, &wit) == OE_NET_OK,
          "bnc valid DAG topology admitted");
    /* NAT64 expansion +20 / +44 */
    CHECK(oe_bnc_nat64_expansion(OE_NET_E_NAT64_V4) == 20u, "nat64 +20B");
    CHECK(oe_bnc_nat64_expansion(OE_NET_E_NAT64_V4 | OE_NET_E_NAT64_DESTOPT) == 44u,
          "nat64 +44B");
    /* RFC 6598 100.64.0.0/10 round-trip */
    uint8_t ip4[4], ip6[16];
    uint16_t enc_out = 0u;
    uint8_t host_out = 0u;
    CHECK(oe_bnc_nat64_v4_from_enclave(0x0123u, 7u, ip4) == OE_NET_OK, "nat64 v4 enc");
    CHECK(ip4[0] == 100u && ip4[1] >= 64u && ip4[1] <= 127u, "nat64 in 100.64/10");
    CHECK(oe_bnc_nat64_enclave_from_v4(ip4, &enc_out, &host_out) == OE_NET_OK &&
          enc_out == 0x0123u && host_out == 7u, "nat64 v4 decode round-trip");
    CHECK(oe_bnc_nat64_ip4_to_ip6(ip4, true, ip6) == OE_NET_OK, "nat64 v4->v6");
    /* Amplification > 1 rejected */
    edges[0].amp_num = 2u;
    edges[0].amp_den = 1u;
    CHECK(oe_bnc_admit_topology(nodes, 3u, edges, 2u, false, &wit) == OE_NET_E_AMP,
          "bnc amp>1 rejected");
    /* BNW1 CRC corruption rejected */
    oe_bnw1_hdr_t bh;
    memset(&bh, 0, sizeof(bh));
    bh.magic = OE_MAGIC_BNW1;
    bh.version = OE_BNW1_VERSION;
    bh.phy_id = OE_PHY_LOOP;
    bh.hop_limit = OE_BNW1_DEFAULT_HOP_LIMIT;
    bh.payload_len = 4u;
    uint8_t wire[64], pay[4] = { 1u, 2u, 3u, 4u };
    uint32_t wlen = 0u;
    CHECK(oe_bnw1_encode(&bh, pay, wire, sizeof(wire), &wlen) == OE_NET_OK, "bnw1 enc");
    wire[12] ^= 0x01u;
    const uint8_t *rp = NULL;
    CHECK(oe_bnw1_decode(wire, wlen, &bh, &rp) == OE_NET_E_CRC, "bnw1 crc reject");
    /* Veil blocks PHY >= WEBRTC */
    oe_bnc_chan_t ch;
    uint32_t tx_calls = 0u;
    CHECK(oe_bnc_chan_init(&ch, OE_PHY_WEBRTC, dummy_net_tx, NULL, &tx_calls) == OE_NET_OK,
          "chan init");
    CHECK(oe_bnc_chan_set_veil(&ch, OE_VEIL_PROBATION) == OE_NET_OK, "chan veil");
    uint8_t scratch[128];
    CHECK(oe_bnc_chan_send(&ch, 1u, 0u, pay, 4u, scratch, sizeof(scratch)) == OE_NET_E_VEIL &&
          tx_calls == 0u, "veil blocks WEBRTC egress");

    /* 5. B-ABI v1.0 Native Host Table Lifecycle */
    mock_host_t mh;
    memset(&mh, 0, sizeof(mh));
    oe_host_table_t htbl;
    memset(&htbl, 0, sizeof(htbl));
    htbl.user            = &mh;
    htbl.ring_kick       = mh_kick;
    htbl.host_clock      = mh_clock;
    htbl.host_entropy    = mh_entropy;
    htbl.host_log_trap   = mh_log;
    htbl.host_wait       = mh_wait;
    htbl.host_net_io     = mh_net;
    htbl.host_persist_io = mh_persist;
    htbl.host_synth_rpc  = mh_synth;
    htbl.host_present    = mh_present;
    htbl.host_submod     = mh_submod;
    b_abi_set_host_table(&htbl);

    CHECK((uint32_t)oe_arena_ctl(B_CTL_ABI_VERSION, 0u, 0u) == B_ABI_VERSION_WORD,
          "b_abi version word");
    CHECK(oe_arena_ctl(B_CTL_SET_HOST_CAPS_LO, (uint32_t)OE_CAP_DEFAULT_ALL, 0u) == B_OK,
          "b_abi set caps lo");
    CHECK(oe_arena_ctl(B_CTL_SET_HOST_CAPS_HI, (uint32_t)(OE_CAP_DEFAULT_ALL >> 32), 0u) == B_OK,
          "b_abi set caps hi");
    CHECK(oe_arena_ctl(B_CTL_SET_T_CLK_NS, 1000u, 0u) == B_OK, "b_abi set t_clk");
    CHECK(oe_arena_ctl(B_CTL_MEM_GROW_ACK, 0u, 0u) == 1, "b_abi mem_grow_ack");

    uint8_t *boe = (uint8_t *)alloc_aligned64(65536u);
    uint32_t boe_len = 0u;
    CHECK(oe_brom1_build_default(boe, 65536u, &boe_len, seed32, 0x0001u,
                                 OE_BROM_PF_ALLOW_WARM | OE_BROM_PF_ALLOW_FORK,
                                 NULL) == OE_BIOS_OK, "b_abi build default BOE1");
    uint32_t in_off = (uint32_t)oe_arena_ctl(B_CTL_INPUT_OFF, 0u, 0u);
    uint32_t in_cap = (uint32_t)oe_arena_ctl(B_CTL_INPUT_CAP, 0u, 0u);
    uint32_t out_off = (uint32_t)oe_arena_ctl(B_CTL_OUTPUT_OFF, 0u, 0u);
    uint32_t out_cap = (uint32_t)oe_arena_ctl(B_CTL_OUTPUT_CAP, 0u, 0u);
    CHECK(boe_len <= in_cap, "boe fits arena input");
    memcpy(b_abi_arena_ptr(in_off, boe_len), boe, boe_len);
    CHECK(oe_boot(0u, 0u, in_off, boe_len,
                  OE_BOOT_COLD | B_MODE_F_HOST_ENTROPY) == B_OK, "b_abi oe_boot ok");
    CHECK(mh.entropies >= 1u && mh.clocks >= 1u, "b_abi boot called host imports");

    /* b_abi oe_ns_call: Tversion */
    ninepx_frame64_t tv;
    memset(&tv, 0, sizeof(tv));
    tv.hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, OE_9PX_CODEC_BIN);
    tv.hdr.op = OE_9PX_TVERSION;
    tv.hdr.tag = 1u;
    oe_ns_frame_encode(&tv, b_abi_arena_ptr(in_off, 64u));
    int32_t nrc = oe_ns_call(in_off, 64u, out_off, out_cap);
    CHECK(nrc >= 64, "b_abi oe_ns_call Tversion ok");
    ninepx_frame64_t rv;
    CHECK(oe_ns_frame_decode(b_abi_arena_ptr(out_off, 64u), &rv) == OE_NS_OK &&
          rv.hdr.op == OE_9PX_RVERSION, "b_abi Tversion returned RVERSION");

    /* b_abi oe_step + oe_ring_poll */
    int32_t src = oe_step(8u);
    CHECK(src >= 0 && (src & 0x0F) == (int32_t)B_STEP_IDLE, "b_abi oe_step ok");
    int32_t evb = oe_ring_poll(B_RING_EV64, out_off, out_cap);
    CHECK(evb >= 0 && (evb % 64) == 0, "b_abi oe_ring_poll EV64 ok");

    /* b_abi pull-chunk oe_snap_export + streaming oe_snap_import */
    int32_t snap_tot = oe_snap_export(0u, 0u, 0u);
    CHECK(snap_tot > 192 && snap_tot <= 65536, "b_abi snap_export query size ok");
    CHECK(oe_arena_ctl(B_CTL_SNAP_SIZE, 0u, 0u) == snap_tot, "b_abi B_CTL_SNAP_SIZE matches");
    if (snap_tot > 192 && snap_tot <= 65536) {
        uint8_t *snap_buf = (uint8_t *)alloc_aligned64((size_t)snap_tot);
        uint32_t cursor = 0u;
        uint32_t chunk_sz = 1024u;
        while (cursor < (uint32_t)snap_tot) {
            int32_t got = oe_snap_export(cursor, out_off, chunk_sz);
            CHECK(got > 0, "b_abi snap_export chunk > 0");
            if (got <= 0) {
                break;
            }
            memcpy(snap_buf + cursor, b_abi_arena_ptr(out_off, (uint32_t)got), (size_t)got);
            cursor += (uint32_t)got;
        }
        CHECK(oe_snap_export(cursor, out_off, chunk_sz) == 0, "b_abi snap_export EOF == 0");

        /* Streaming import: BEGIN -> APPEND chunks -> FINAL|DRYRUN */
        CHECK(oe_snap_import(0u, 0u, B_SNAP_IMP_BEGIN) == 0, "b_abi snap_import BEGIN");
        uint32_t icur = 0u;
        while (icur < cursor) {
            uint32_t n = (cursor - icur < 2048u) ? (cursor - icur) : 2048u;
            memcpy(b_abi_arena_ptr(in_off, n), snap_buf + icur, n);
            CHECK(oe_snap_import(in_off, n, B_SNAP_IMP_APPEND) == (int32_t)(icur + n),
                  "b_abi snap_import APPEND");
            icur += n;
        }
        int32_t irc = oe_snap_import(0u, 0u, B_SNAP_IMP_FINAL | B_SNAP_IMP_DRYRUN);
        CHECK(irc == B_OK, "b_abi snap_import FINAL|DRYRUN ok");

        /* ABORT discards staging cleanly */
        CHECK(oe_snap_import(0u, 0u, B_SNAP_IMP_BEGIN) == 0, "b_abi snap_import re-begin");
        CHECK(oe_snap_import(0u, 0u, B_SNAP_IMP_ABORT) == B_OK, "b_abi snap_import ABORT");

        /* Tamper 1 bit -> rejected */
        snap_buf[cursor / 2u] ^= 0x01u;
        memcpy(b_abi_arena_ptr(in_off, cursor), snap_buf, cursor);
        CHECK(oe_snap_import(in_off, cursor, B_SNAP_IMP_ONESHOT | B_SNAP_IMP_DRYRUN) != B_OK,
              "b_abi tampered snap_import rejected");
        free(snap_buf);
    }
    free(boe);
}

/* ── Main 100,000-Step Deterministic Multi-Subsystem Fuzz Engine ──────────── */
int main(void) {
    uint64_t rng = 0xB007572A900D1005ULL;
    uint8_t seed32[32];
    for (uint32_t i = 0u; i < 32u; i++) {
        seed32[i] = (uint8_t)(0x11u + i * 7u);
    }

    /* Pre-build verified CLU-BIN fixtures */
    uint8_t clu_a0[128], clu_a0_ct[128], clu_a1[128], clu_a5_ok[128], clu_a5_bad[128], clu_a7[1024];
    uint32_t a0_len     = build_clu_a0_lut(clu_a0, 0x0Au, false);
    uint32_t a0_ct_len  = build_clu_a0_lut(clu_a0_ct, 0x05u, true);
    uint32_t a1_len     = build_clu_a1_dag(clu_a1);
    uint32_t a5_ok_len  = build_clu_a5_dsp(clu_a5_ok, 4u, 4u, true);
    uint32_t a5_bad_len = build_clu_a5_dsp(clu_a5_bad, 4u, 4u, false);
    uint32_t a7_len     = build_clu_a7_seq(clu_a7, clu_a0, a0_len, clu_a1, a1_len,
                                           clu_a0_ct, a0_ct_len);

    double fork_us = 999.0;
    run_targeted_checks(clu_a0, a0_len, clu_a1, a1_len, clu_a5_ok, a5_ok_len,
                        clu_a5_bad, a5_bad_len, clu_a7, a7_len, seed32, &fork_us);

    /* Allocate persistent fuzz states on heap (64B-aligned, zero stack risk) */
    oe_clu_ctx_t        *cctx  = (oe_clu_ctx_t *)alloc_aligned64(sizeof(*cctx));
    oe_clu_arena_slot_t *aslot = (oe_clu_arena_slot_t *)alloc_aligned64(
        sizeof(oe_clu_arena_slot_t) * K5_CLU_SLOTS);
    oe_u128_t            arefs[K5_CLU_SLOTS];
    uint64_t             aep[K5_CLU_SLOTS];
    uint8_t              alive[K5_CLU_SLOTS];
    memset(arefs, 0, sizeof(arefs));
    memset(aep, 0, sizeof(aep));
    memset(alive, 0, sizeof(alive));

    oe_cap_table_t *caps = (oe_cap_table_t *)alloc_aligned64(sizeof(*caps));
    uint8_t root_id[32];
    memset(root_id, 0x22, sizeof(root_id));
    CHECK(oe_cap_table_init(caps, root_id, seed32, 1000000ULL, OE_BOOT_COLD) == OE_CAP_OK,
          "fuzz cap init");
    uint64_t root_cap = 0u;
    CHECK(oe_cap_mint_root(caps, OE_CAP_R_ALL_CORE & ~OE_CAP_R_DELEG_REMOTE,
                           0xFFFFFFFFULL, 1u, OE_CAP_F_DEFAULT_ROOT, 1000000ULL,
                           0u, UINT64_MAX, &root_cap) == OE_CAP_OK, "fuzz cap mint root");
    uint64_t live_caps[16];
    uint32_t n_live_caps = 1u;
    live_caps[0] = root_cap;

    /* 9PX namespace bound to live cap table + restricted secret provider */
    oe_ns_t *ns = (oe_ns_t *)alloc_aligned64(sizeof(*ns));
    ns_cap_bridge_t bridge = { caps, caps->auth_epoch };
    CHECK(oe_ns_init(ns, root_cap, OE_NS_R_ALL_USER) == OE_NS_OK, "fuzz ns init");
    oe_ns_bind_cap_hook(ns, ns_cap_check_cb, &bridge);
    ns_prov_buf_t pub_buf, sec_buf;
    memset(&pub_buf, 0, sizeof(pub_buf));
    memset(&sec_buf, 0, sizeof(sec_buf));
    memcpy(pub_buf.data, "pub", 3u); pub_buf.len = 3u;
    memcpy(sec_buf.data, "sec", 3u); sec_buf.len = 3u;
    oe_ns_provider_t pub_prov = { ns_prov_read, ns_prov_write, ns_prov_stat, &pub_buf };
    oe_ns_provider_t sec_prov = { ns_prov_read, NULL, ns_prov_stat, &sec_buf };
    CHECK(oe_ns_register_provider(ns, "/ctl/fuzz", root_cap, 0u, &pub_prov) == OE_NS_OK,
          "fuzz ns reg pub");
    CHECK(oe_ns_register_provider(ns, "/key/secret", root_cap,
                                  OE_NS_NODE_F_RESTRICTED | OE_NS_NODE_F_READONLY,
                                  &sec_prov) == OE_NS_OK, "fuzz ns reg sec");
    CHECK(oe_ns_unmount_bios(ns) == OE_NS_OK, "fuzz ns unmount /bios");
    bridge.auth_epoch = ns->epoch;

    /* Attach root fid=1 on 9PX (auth_fid = OE_NS_NOFID for direct attach) */
    ninepx_frame64_t nresp;
    uint8_t nfast[32], nbody[128];
    memset(nfast, 0, sizeof(nfast));
    oe_store_le32(nfast + 8u, OE_NS_NOFID);
    CHECK(ns_rpc(ns, OE_9PX_TATTACH, 0u, 1u, root_cap, ns->epoch, nfast,
                 NULL, 0u, &nresp, nbody, sizeof(nbody)) == OE_NS_OK &&
          nresp.hdr.op == OE_9PX_RATTACH, "fuzz ns root attach");

    /* BNC-FDA live shaper for admissible traffic invariant checks */
    oe_bnc_alpha_t alpha = { 2000000ULL, 16384ULL };
    oe_bnc_beta_t  beta  = { 4000000ULL, 500000ULL, 1u, { 0 } };
    oe_bnc_shaper_t shaper;
    CHECK(oe_bnc_shaper_init(&shaper, &alpha, &beta, 65536ULL, 0u) == OE_NET_OK,
          "fuzz shaper init");
    uint64_t sim_ns = 0u;
    uint64_t q_enq_t[64];
    uint64_t q_enq_sz[64];
    uint32_t q_head = 0u, q_tail = 0u;
    memset(q_enq_t, 0, sizeof(q_enq_t));
    memset(q_enq_sz, 0, sizeof(q_enq_sz));

    /* P-Radix pool + shadow byte map (zero aliasing oracle) */
    uint32_t pool_bytes = OE_PRADIX_POOL_MIN_BYTES(K5_PRADIX_PFNS);
    uint8_t *pool_buf = (uint8_t *)alloc_aligned64(pool_bytes);
    uint32_t max_pfns = 0u;
    CHECK(oe_universe_pool_init(pool_buf, pool_bytes, &max_pfns) == OE_SLAB_OK,
          "fuzz pradix init");
    oe_universe_pool_t *pool = (oe_universe_pool_t *)(void *)pool_buf;
    uint8_t shadow[OE_PRADIX_MAX_UNIVERSES][K5_PRADIX_MAX_VPGS];
    uint8_t u_live[OE_PRADIX_MAX_UNIVERSES];
    memset(shadow, 0, sizeof(shadow));
    memset(u_live, 0, sizeof(u_live));
    uint32_t ruid = 0u;
    CHECK(oe_universe_create(pool, K5_PRADIX_MAX_VPGS, 10000u, &ruid) == OE_SLAB_OK,
          "fuzz pradix root");
    u_live[ruid] = 1u;

    /* Native B-ABI state already booted in targeted checks */
    uint32_t b_out_off = (uint32_t)oe_arena_ctl(B_CTL_OUTPUT_OFF, 0u, 0u);
    uint32_t b_out_cap = (uint32_t)oe_arena_ctl(B_CTL_OUTPUT_CAP, 0u, 0u);

    /* Low-privilege cap for existence-oracle & escalation fuzzing */
    uint64_t low_cap = 0u;
    oe_cap_derive_spec_t dspec;
    memset(&dspec, 0, sizeof(dspec));
    dspec.rights = OE_CAP_R_NS_WALK | OE_CAP_R_NS_STAT;
    dspec.clu_mask = 0xFFFFULL;
    dspec.exp_ns = UINT64_MAX;
    dspec.owner_dom = 2u;
    dspec.flags = OE_CAP_F_REVOCABLE;
    dspec.scope_lo = 1u;
    dspec.scope_hi = 10u;
    CHECK(oe_cap_derive(caps, root_cap, &dspec, 10u, &low_cap) == OE_CAP_OK,
          "fuzz derive low_cap");

    /* ── 100,000-Step PRNG Loop ───────────────────────────────────────────── */
    uint32_t retired_seen = 0u;
    uint32_t cap_esc_blocked = 0u;
    uint32_t shadow_blocked = 0u;
    uint32_t oracle_checked = 0u;
    uint32_t bnc_admitted = 0u;
    uint32_t pr_ops = 0u;
    uint32_t b_abi_ops = 0u;

    const char *bad_paths[8] = {
        "../ctl", "/ctl/../key", "/ctl/./x", "/ctl//x",
        "/ctl/", "/ctl\\x", "relpath", "/bios"
    };
    const char *locked_roots[5] = { "/ctl", "/ns", "/key", "/proof", "/bios" };

    for (uint32_t step = 0u; step < K5_FUZZ_STEPS; step++) {
        uint64_t r = rng_next(&rng);
        uint32_t bucket = (uint32_t)(r % 100u);

        if (bucket < 22u) {
            /* ── CLU-128: exec, gas accounting, anti-ABA alloc/free/retire ── */
            uint32_t sub = (uint32_t)((r >> 8) % 4u);
            if (sub == 0u) {
                oe_clu_ctx_init(cctx, 4096u, (uint64_t)step + 1u, 0u);
                cctx->d[1] = oe_clu_word_pack(0u, OE_CLU_TAG_UINT, 0u, 0u, 0u, 0u, r);
                cctx->d[2] = oe_clu_word_pack(0u, OE_CLU_TAG_UINT, 0u, 0u, 0u, 0u, r >> 17);
                uint64_t gf = 0u, gu = 0u;
                CHECK(oe_clu_exec_unit(cctx, clu_a7, a7_len, true, &gf) == OE_CLU_OK,
                      "fuzz clu A7 fused");
                cctx->gas_rem = 4096u;
                CHECK(oe_clu_exec_unit(cctx, clu_a7, a7_len, false, &gu) == OE_CLU_OK,
                      "fuzz clu A7 unfused");
                CHECK(gu >= gf * 3u, "fuzz clu A7 >= 3x gas cut");
            } else if (sub == 1u) {
                uint32_t sid = (uint32_t)((r >> 16) % K5_CLU_SLOTS);
                if (!alive[sid]) {
                    oe_off_t bo = { (uint32_t)(sid * 16u + 8u) };
                    uint64_t ep = (uint64_t)step + 1u;
                    int32_t arc = oe_clu_arena_alloc_slot(
                        aslot, K5_CLU_SLOTS, sid, bo, 128u, 1u, ep, &arefs[sid]);
                    if (arc == (int32_t)BSV_E_GEN_EXHAUST) {
                        retired_seen++;
                        CHECK((aslot[sid].flags & OE_CLU_AF_RETIRED) != 0u,
                              "retired slot stays retired");
                    } else {
                        CHECK(arc == OE_CLU_OK, "clu arena alloc ok");
                        aep[sid] = ep;
                        alive[sid] = 1u;
                    }
                } else {
                    uint16_t gen = oe_clu_ref_gen_lo(arefs[sid]);
                    uint64_t off_out = 0u;
                    CHECK(oe_clu_ref_check(aslot, K5_CLU_SLOTS, arefs[sid],
                                           aep[sid], 0u, 32u, &off_out) == OE_CLU_OK,
                          "clu arena valid ref ok");
                    /* Wrong u64 epoch MUST fail even if hint8 happens to collide */
                    CHECK(oe_clu_ref_check(aslot, K5_CLU_SLOTS, arefs[sid],
                                           aep[sid] + 256u, 0u, 32u, &off_out)
                          == OE_CLU_E_STALE_EPOCH, "clu ABA hint8 collision blocked");
                    int32_t frc = oe_clu_arena_free_slot(aslot, K5_CLU_SLOTS, sid, gen);
                    if (frc == (int32_t)BSV_E_GEN_EXHAUST) {
                        retired_seen++;
                    } else {
                        CHECK(frc == OE_CLU_OK, "clu arena free ok");
                    }
                    /* Old ref MUST fail post-free */
                    int32_t prc = oe_clu_ref_check(aslot, K5_CLU_SLOTS, arefs[sid],
                                                   aep[sid], 0u, 32u, &off_out);
                    CHECK(prc == OE_CLU_E_STALE_GEN || prc == (int32_t)BSV_E_GEN_EXHAUST,
                          "clu freed ref invalid");
                    alive[sid] = 0u;
                }
            } else if (sub == 2u) {
                oe_clu_ctx_init(cctx, 4096u, 1u, 0u);
                cctx->d[1] = oe_clu_word_pack(0u, OE_CLU_TAG_UINT, 0u, 0u, 0u, 0u, r & 0x0Fu);
                uint64_t g0 = 0u, g1 = 0u;
                CHECK(oe_clu_exec_unit(cctx, clu_a0, a0_len, true, &g0) == OE_CLU_OK,
                      "fuzz clu A0 tbl");
                uint64_t v0 = cctx->d[1].lo;
                CHECK(v0 == ((r & 0x0Fu) ^ 0x0Au), "fuzz clu A0 exact xor");
                cctx->d[1] = oe_clu_word_pack(0u, OE_CLU_TAG_UINT, 0u, 0u, 0u, 0u, r & 0x0Fu);
                CHECK(oe_clu_exec_unit(cctx, clu_a0_ct, a0_ct_len, true, &g1) == OE_CLU_OK,
                      "fuzz clu A0 ANF");
                CHECK(cctx->d[1].lo == ((r & 0x0Fu) ^ 0x05u), "fuzz clu A0 ANF exact");
            } else {
                /* Verify CFL guard rejects unstable dt and accepts stable dt */
                CHECK(oe_clu_cfl_check_q32(200ULL, 10ULL, 1ULL, 500ULL) == false,
                      "fuzz cfl unstable rejected");
                CHECK(oe_clu_cfl_check_q32(100ULL, 10ULL, 1ULL, 500ULL) == true,
                      "fuzz cfl stable accepted");
            }
        } else if (bucket < 42u) {
            /* ── CapSlot64: escalation, MAC forgery, escrow conservation ──── */
            uint32_t sub = (uint32_t)((r >> 8) % 4u);
            if (sub == 0u) {
                /* Attempt escalation from low_cap */
                oe_cap_derive_spec_t bad;
                memset(&bad, 0, sizeof(bad));
                bad.rights = OE_CAP_R_NS_WALK | OE_CAP_R_KEY_SIGN; /* forbidden! */
                bad.clu_mask = 0xFFFFULL;
                bad.exp_ns = UINT64_MAX;
                bad.owner_dom = 3u;
                bad.scope_lo = 1u;
                bad.scope_hi = 10u;
                uint64_t out_c = 0u;
                int32_t erc = oe_cap_derive(caps, low_cap, &bad, 20u, &out_c);
                CHECK(erc != OE_CAP_OK, "fuzz cap escalation blocked");
                cap_esc_blocked++;
            } else if (sub == 1u) {
                /* Scope widening attempt */
                oe_cap_derive_spec_t bad;
                memset(&bad, 0, sizeof(bad));
                bad.rights = OE_CAP_R_NS_WALK;
                bad.clu_mask = 0xFFFFULL;
                bad.exp_ns = UINT64_MAX;
                bad.owner_dom = 3u;
                bad.scope_lo = 0u; /* wider than parent lo=1 */
                bad.scope_hi = 11u;
                uint64_t out_c = 0u;
                CHECK(oe_cap_derive(caps, low_cap, &bad, 20u, &out_c) != OE_CAP_OK,
                      "fuzz cap scope widen blocked");
                cap_esc_blocked++;
            } else if (sub == 2u) {
                /* Derive valid child or revoke + escrow conservation audit */
                uint64_t lr = 0u, ls = 0u, tot = 0u;
                CHECK(oe_cap_escrow_audit(caps, &lr, &ls, &tot) == OE_CAP_OK,
                      "fuzz escrow audit ok");
                CHECK(tot == caps->escrow_root_total, "fuzz escrow exact conservation");
                if (n_live_caps < 12u) {
                    uint64_t child = 0u;
                    oe_cap_derive_spec_t ok;
                    memset(&ok, 0, sizeof(ok));
                    ok.rights = OE_CAP_R_READ | OE_CAP_R_NS_WALK;
                    ok.clu_mask = 0xFFULL;
                    ok.exp_ns = UINT64_MAX;
                    ok.owner_dom = 2u;
                    ok.flags = OE_CAP_F_REVOCABLE;
                    ok.scope_lo = 0u;
                    ok.scope_hi = 100u;
                    if (oe_cap_derive(caps, root_cap, &ok, 20u, &child) == OE_CAP_OK) {
                        live_caps[n_live_caps++] = child;
                    }
                } else {
                    uint64_t victim = live_caps[--n_live_caps];
                    if (victim != root_cap && victim != low_cap) {
                        CHECK(oe_cap_revoke(caps, victim) == OE_CAP_OK, "fuzz cap revoke ok");
                        CHECK(oe_cap_verify(caps, victim, OE_CAP_R_READ, 0u, 0u,
                                            100u, 20u, 0u) != OE_CAP_OK,
                              "fuzz revoked cap rejected");
                    }
                }
            } else {
                /* Forged MAC check on low_cap */
                uint32_t idx = (uint32_t)(low_cap & OE_CAP_SLOT_MASK);
                uint8_t h8 = caps->slots[idx].epoch_hint8;
                caps->ext[idx].mac[step & 31u] ^= 0x01u;
                CHECK(oe_cap_verify(caps, low_cap, OE_CAP_R_NS_WALK, 0u, 1u, 10u,
                                    20u, h8) == OE_CAP_E_MAC,
                      "fuzz cap forged MAC rejected");
                caps->ext[idx].mac[step & 31u] ^= 0x01u;
            }
        } else if (bucket < 62u) {
            /* ── 9PX: traversal, M_LOCKED_SYSTEM shadow, zero oracle, codec ── */
            uint32_t sub = (uint32_t)((r >> 8) % 4u);
            if (sub == 0u) {
                const char *bp = bad_paths[(r >> 16) & 7u];
                uint32_t bl = (uint32_t)strlen(bp);
                if (strcmp(bp, "/bios") != 0) {
                    CHECK(!oe_ns_path_valid(bp, bl), "fuzz bad path invalid");
                }
                memset(nfast, 0, sizeof(nfast));
                oe_store_le32(nfast + 0u, 10u);
                oe_store_le64(nfast + 4u, OE_NS_R_WALK);
                (void)ns_rpc(ns, OE_9PX_TWALK, 0u, 1u, root_cap, ns->epoch,
                             nfast, (const uint8_t *)bp, bl, &nresp, nbody, sizeof(nbody));
                CHECK(nresp.hdr.op == OE_9PX_RERROR, "fuzz bad/bios Twalk rejected");
            } else if (sub == 1u) {
                const char *lp = locked_roots[(r >> 16) % 5u];
                memset(nfast, 0, sizeof(nfast));
                oe_store_le32(nfast + 0u, 1u);
                oe_store_le64(nfast + 4u, OE_NS_R_MOUNT);
                (void)ns_rpc(ns, OE_9PX_TMOUNT, OE_NS_M_REPL | OE_NS_M_BIND, 1u,
                             root_cap, ns->epoch, nfast,
                             (const uint8_t *)lp, (uint32_t)strlen(lp),
                             &nresp, nbody, sizeof(nbody));
                CHECK(nresp.hdr.op == OE_9PX_RERROR &&
                      oe_load_le16(nresp.fast_slot) == OE_NS_E_SHADOW,
                      "fuzz M_LOCKED_SYSTEM shadow blocked");
                shadow_blocked++;
            } else if (sub == 2u) {
                /* Existence oracle test: restricted existing vs missing under /key */
                const char *p_exists = "/key/secret";
                const char *p_absent = "/key/no_such_item";
                ninepx_frame64_t r1, r2;
                memset(nfast, 0, sizeof(nfast));
                oe_store_le32(nfast + 0u, 11u);
                oe_store_le64(nfast + 4u, OE_NS_R_WALK);
                (void)ns_rpc(ns, OE_9PX_TWALK, 0u, 1u, low_cap, ns->epoch,
                             nfast, (const uint8_t *)p_exists,
                             (uint32_t)strlen(p_exists), &r1, nbody, sizeof(nbody));
                oe_store_le32(nfast + 0u, 12u);
                (void)ns_rpc(ns, OE_9PX_TWALK, 0u, 1u, low_cap, ns->epoch,
                             nfast, (const uint8_t *)p_absent,
                             (uint32_t)strlen(p_absent), &r2, nbody, sizeof(nbody));
                CHECK(r1.hdr.op == OE_9PX_RERROR && r2.hdr.op == OE_9PX_RERROR,
                      "fuzz oracle both RERROR");
                CHECK(memcmp(r1.fast_slot, r2.fast_slot, 32u) == 0,
                      "fuzz zero existence oracle fast_slot match");
                oracle_checked++;
            } else {
                /* Stream 72B codec + 1-bit CRC reject */
                ninepx_frame64_t f, df;
                memset(&f, 0, sizeof(f));
                f.hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, OE_9PX_CODEC_BIN);
                f.hdr.op = OE_9PX_TSTAT;
                f.hdr.tag = (uint32_t)r;
                f.hdr.fid = 1u;
                f.hdr.cap_id = root_cap;
                f.hdr.epoch = ns->epoch;
                uint8_t s72[72];
                oe_ns_stream_encode(&f, s72);
                CHECK(oe_ns_stream_decode(s72, &df) == OE_NS_OK &&
                      df.hdr.tag == f.hdr.tag, "fuzz 9px stream round-trip");
                s72[8u + (step % 60u)] ^= 0x01u;
                CHECK(oe_ns_stream_decode(s72, &df) == -OE_NS_E_BAD_CRC,
                      "fuzz 9px stream crc reject");
            }
        } else if (bucket < 80u) {
            /* ── BNC-FDA: admissible traffic Q_obs <= Q_max & D_obs <= D_max ─ */
            uint64_t dt = 500000ULL + (r & 0xFFFFFu); /* 0.5..1.5 ms step */
            sim_ns += dt;
            CHECK(oe_bnc_shaper_advance(&shaper, sim_ns) == OE_NET_OK,
                  "fuzz shaper advance");
            /* Drain departed frames proportionally to service rate */
            while (q_head != q_tail && (sim_ns - q_enq_t[q_head & 63u]) >= 500000ULL) {
                uint64_t fsz = q_enq_sz[q_head & 63u];
                uint64_t enq = q_enq_t[q_head & 63u];
                int32_t drc = oe_bnc_shaper_depart(&shaper, fsz, enq, sim_ns);
                if (drc == OE_NET_OK) {
                    q_head++;
                } else {
                    break;
                }
            }
            /* Only inject admissible traffic fitting token bucket */
            uint64_t fsz = 256ULL + ((r >> 16) & 0x3FFu);
            if ((q_tail - q_head) < 48u && shaper.tok_bytes >= fsz &&
                shaper.q_bytes + fsz <= shaper.q_max_bytes) {
                int32_t arc = oe_bnc_shaper_admit(&shaper, fsz, sim_ns);
                CHECK(arc == OE_NET_OK, "fuzz admissible frame admitted");
                if (arc == OE_NET_OK) {
                    q_enq_t[q_tail & 63u] = sim_ns;
                    q_enq_sz[q_tail & 63u] = fsz;
                    q_tail++;
                    bnc_admitted++;
                }
            }
            oe_bnc_metrics_t m;
            CHECK(oe_bnc_calc_snap(&shaper, &m) == OE_NET_OK, "fuzz calc snap");
            CHECK(m.q_obs_max <= m.q_max_bytes, "fuzz BNC Q_obs <= Q_max");
            CHECK(m.d_obs_max_ns <= m.d_max_ns, "fuzz BNC D_obs <= D_max");
            CHECK(m.violations == 0u, "fuzz BNC violations == 0");
        } else if (bucket < 95u) {
            /* ── P-Radix CoW & wt_tlb anti-aliasing oracle ────────────────── */
            pr_ops++;
            uint32_t live_cnt = 0u;
            uint32_t live_list[OE_PRADIX_MAX_UNIVERSES];
            for (uint32_t u = 0u; u < OE_PRADIX_MAX_UNIVERSES; u++) {
                if (u_live[u]) {
                    live_list[live_cnt++] = u;
                }
            }
            uint32_t pick = live_list[(uint32_t)((r >> 8) % live_cnt)];
            uint32_t vpg  = (uint32_t)((r >> 16) % K5_PRADIX_MAX_VPGS);
            uint32_t op   = (uint32_t)((r >> 24) % 4u);
            uint8_t pg[OE_SLAB_PAGE_BYTES];

            if (op == 0u && live_cnt < 8u) {
                uint32_t cuid = 0u;
                if (oe_universe_fork(pool, pick, 0u, 0u, &cuid) == OE_SLAB_OK) {
                    u_live[cuid] = 1u;
                    memcpy(shadow[cuid], shadow[pick], K5_PRADIX_MAX_VPGS);
                    /* Shared frames MUST NOT report wt_tlb write-ok before CoW split */
                    uint32_t pfn = 0u;
                    bool wok = oe_universe_tlb_write_ok(pool, cuid, vpg, &pfn);
                    if (wok) {
                        CHECK(pool->pfn_refcnt[pfn] == 1u,
                              "fuzz wt_tlb never allows write to shared pfn");
                    }
                }
            } else if (op == 1u) {
                uint8_t val = (uint8_t)((r >> 32) & 0xFFu);
                memset(pg, val, sizeof(pg));
                if (oe_universe_write_page(pool, pick, vpg, pg) == OE_SLAB_OK) {
                    shadow[pick][vpg] = val;
                }
            } else if (op == 2u) {
                CHECK(oe_universe_read_page(pool, pick, vpg, pg) == OE_SLAB_OK,
                      "fuzz pradix read ok");
                CHECK(pg[0] == shadow[pick][vpg] &&
                      pg[OE_SLAB_PAGE_BYTES - 1u] == shadow[pick][vpg],
                      "fuzz pradix zero aliasing mismatch");
            } else if (live_cnt > 1u && pick != ruid) {
                CHECK(oe_universe_free(pool, pick) == OE_SLAB_OK, "fuzz pradix free");
                u_live[pick] = 0u;
            }
        } else {
            /* ── B-ABI v1.0 live step & ring poll ─────────────────────────── */
            b_abi_ops++;
            if ((b_abi_ops & 1u) == 0u) {
                int32_t src = oe_step(2u);
                CHECK(src >= 0, "fuzz b_abi oe_step ok");
            } else {
                int32_t prc = oe_ring_poll((uint32_t)(step & 3u), b_out_off, b_out_cap);
                CHECK(prc >= 0 && (prc % 64) == 0, "fuzz b_abi ring_poll ok");
            }
        }
    }

    /* Clean heap teardown (ASan detect_leaks=1) */
    free(pool_buf);
    free(ns);
    free(caps);
    free(aslot);
    free(cctx);

    printf("[INFO] k5: fuzz_steps=%u pradix_fork_us=%.3f retired=%u esc_blocked=%u "
           "shadow_blocked=%u oracle_chk=%u bnc_admitted=%u pr_ops=%u b_abi_ops=%u\n",
           K5_FUZZ_STEPS, fork_us, retired_seen, cap_esc_blocked,
           shadow_blocked, oracle_checked, bnc_admitted, pr_ops, b_abi_ops);
    printf("[SUMMARY] test_p2_fuzz: %llu checks, %llu failures\n",
           (unsigned long long)g_checks, (unsigned long long)g_fails);
    return (g_fails == 0u) ? 0 : 1;
}
