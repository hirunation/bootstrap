/*
 * bootstrap v0.1 — Phase P3 Offline Flagships (F1..F5), BCL-1 & BK-IR Suite
 * Exercises: bkc + gdg + oracle_local + bcl1 + bsv_cert_check + genesis +
 *            P-Radix + BOE1 + BNC-FDA + CLU-128 + BLN1 + FieldLab 32x32 Q32.32.
 * Strict ISO C17 (-std=c17 -Wall -Wextra -Werror -Wpedantic -Wpadded -Werror).
 */
#include "oe_abi.h"
#include "oe_bcl.h"
#include "oe_bios.h"
#include "oe_bkc.h"
#include "oe_cap.h"
#include "oe_clu.h"
#include "oe_crypto.h"
#include "oe_gdg.h"
#include "oe_net.h"
#include "oe_oracle.h"
#include "oe_slab.h"
#include "oe_vm.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define P3_BCL_FUZZ_STEPS 2000u

static uint64_t g_checks = 0u;
static uint64_t g_fails  = 0u;

#define CHECK(cond, msg) do {                                                \
    g_checks++;                                                              \
    if (!(cond)) {                                                           \
        g_fails++;                                                           \
        if (g_fails <= 32u) {                                                \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));\
        }                                                                    \
    }                                                                        \
} while (0)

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

static uint64_t now_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    uint64_t sec = (ts.tv_sec > 0) ? (uint64_t)ts.tv_sec : 0u;
    uint64_t nsec = (ts.tv_nsec > 0) ? (uint64_t)ts.tv_nsec : 0u;
    return sec * 1000000ULL + (nsec / 1000ULL);
}

static uint64_t rng_next(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* ── GDG-1 <-> bkc Compiler Adapter for Cross-Module F1 CEGAR Test ────────── */
typedef struct {
    uint8_t base_brom[OE_BKC_MAX_BROM_BYTES];
    uint32_t base_len;
    uint32_t calls;
    uint8_t  out_brom[OE_BKC_MAX_BROM_BYTES];
    uint32_t out_len;
} bkc_cegar_bridge_t;

static int32_t bkc_gdg_compile_cb(void *user,
                                  const uint8_t *bkir, uint32_t bkir_len,
                                  uint8_t *img_buf, uint32_t img_cap,
                                  uint32_t *img_len,
                                  uint8_t *cert_buf, uint32_t cert_cap,
                                  uint32_t *cert_len) {
    bkc_cegar_bridge_t *br = (bkc_cegar_bridge_t *)user;
    br->calls++;
    uint32_t out_len = 0u;
    bsw1_core_t wit;
    memset(&wit, 0, sizeof(wit));
    int32_t rc = oe_bkc_apply_delta(br->base_brom, br->base_len,
                                    bkir, bkir_len,
                                    br->out_brom, (uint32_t)sizeof(br->out_brom),
                                    &out_len, &wit);
    if (rc != (int32_t)OE_BKC_OK) {
        oe_bkc_err_t err;
        memset(&err, 0, sizeof(err));
        rc = oe_bkc_compile(bkir, bkir_len,
                            br->out_brom, (uint32_t)sizeof(br->out_brom),
                            &out_len, &err, &wit);
    }
    if (rc != (int32_t)OE_BKC_OK) {
        /* Keep previous valid layout for caller inspection if delta rejected */
        return -1;
    }
    br->out_len = out_len;
    brom1_hdr_t bh;
    if (oe_brom1_verify(br->out_brom, out_len, &bh) != OE_BIOS_OK) {
        return -1;
    }
    uint32_t c_len = bh.sec_tbl[OE_BROM_SEC_CERT].len;
    uint32_t c_off = bh.sec_tbl[OE_BROM_SEC_CERT].off;
    if (img_cap < 32u || cert_cap < c_len || c_off + c_len > out_len) {
        return -1;
    }
    memcpy(img_buf, bh.h_core, 32u);
    *img_len = 32u;
    memcpy(cert_buf, br->out_brom + c_off, c_len);
    *cert_len = c_len;
    return 0;
}

/* ── Helper: Build Healthy Seed + Faulted BROM1 and Verify F1 Seam ────────── */
static void test_f1_cegar(oe_flagship_ws_t *ws, uint64_t *out_reject_us,
                          uint32_t *out_repair_tok, uint32_t *out_boot_on_fail) {
    /* 1. Built-in deterministic LocalOracle F1 across multiple fault kinds */
    oe_f1_report_t *f1 = (oe_f1_report_t *)alloc_aligned64(sizeof(*f1));
    CHECK(f1 != NULL, "f1 alloc");
    if (f1 == NULL) {
        return;
    }

    int32_t rc = oe_flagship_run_f1(ws, OE_FAULT_CFL_UNSTABLE, f1);
    if (rc != OE_ORACLE_OK) {
        fprintf(stderr, "       [diag] F1 CFL rc=%d reject=0x%x repair=%u repaired=0x%x boot=%d bof=%u tok=%u\n",
                rc, f1->reject_rc, f1->repair_rc, f1->repaired_check_rc, (int32_t)f1->boot_status,
                f1->boot_count_on_fail, f1->patch_est_tokens);
    }
    CHECK(rc == OE_ORACLE_OK, "F1 fixture CFL ok");
    CHECK(f1->reject_rc != 0u, "F1 broken seed rejected");
    CHECK(f1->boot_count_on_fail == 0u, "F1 boot_count_on_fail == 0");
    CHECK(f1->witness.magic == OE_MAGIC_BSW1, "F1 BSW1 magic valid");
    CHECK(f1->repair_rc == 0u, "F1 repair ok");
    CHECK(f1->repaired_check_rc == BSV_OK, "F1 repaired bsv_cert_check == 0");
    CHECK(f1->boot_status == 0u, "F1 repaired oe_genesis_boot == 0");
    CHECK(f1->patch_est_tokens > 0u && f1->patch_est_tokens <= 60u,
          "F1 patch <= 60 tokens");
    CHECK(f1->provenance == OE_PROV_LOCAL_OFFLINE, "F1 honest LOCAL_OFFLINE");
    CHECK((f1->dbs1.flags & OE_DBS1_F_ALL_PASS) != 0u, "F1 DBS1 all pass");
    CHECK(f1->dbs1.verify_us <= 5000u, "F1 fixture verify_us <= 5000");

    uint64_t max_rej_us = (uint64_t)f1->dbs1.verify_us;
    uint32_t max_tok = f1->patch_est_tokens;
    uint32_t max_bof = f1->boot_count_on_fail;

    static const uint8_t extra_faults[3] = {
        OE_FAULT_BNC_OVERFLOW,
        OE_FAULT_CAP_ESCALATE,
        OE_FAULT_CLU_BOUNDS
    };
    for (uint32_t i = 0u; i < 3u; i++) {
        memset(f1, 0, sizeof(*f1));
        rc = oe_flagship_run_f1(ws, extra_faults[i], f1);
        CHECK(rc == OE_ORACLE_OK, "F1 extra fault ok");
        CHECK(f1->boot_count_on_fail == 0u, "F1 extra fault boot_on_fail == 0");
        CHECK(f1->repaired_check_rc == BSV_OK, "F1 extra fault repaired BSV_OK");
        if (f1->patch_est_tokens > max_tok) {
            max_tok = f1->patch_est_tokens;
        }
        if ((uint64_t)f1->dbs1.verify_us > max_rej_us) {
            max_rej_us = (uint64_t)f1->dbs1.verify_us;
        }
        if (f1->boot_count_on_fail > max_bof) {
            max_bof = f1->boot_count_on_fail;
        }
    }

    /* 2. Cross-module bkc -> bsv_cert_check (timed) -> GDG-1 -> BOE1 boot */
    static const char k_seed_ir[] =
        "@1 d1l\n"
        "C u0 A1 g64 m4096\n"
        "N ring(3,10000B,1024B->50000B@1000us)\n"
        "K w0 ^net:tx+rx,^clu:u0\n"
        "P D<=200ms B<=16KB\n";

    bkc_cegar_bridge_t *br = (bkc_cegar_bridge_t *)alloc_aligned64(sizeof(*br));
    oe_gdg_ctx_t *gdg = (oe_gdg_ctx_t *)alloc_aligned64(sizeof(*gdg));
    oe_boot_report_t *rep = (oe_boot_report_t *)alloc_aligned64(sizeof(*rep));
    CHECK(br != NULL && gdg != NULL && rep != NULL, "f1 bridge alloc");
    if (br != NULL && gdg != NULL && rep != NULL) {
        oe_bkc_err_t berr;
        bsw1_core_t fwit;
        memset(&berr, 0, sizeof(berr));
        memset(&fwit, 0, sizeof(fwit));

        /* Intentional broken seed (MULTI_F1: BNC unstable + cap escalate + gas) */
        int32_t crc = oe_bkc_compile_faulted(
            (const uint8_t *)k_seed_ir, (uint32_t)(sizeof(k_seed_ir) - 1u),
            OE_BKC_FAULT_MULTI_F1,
            br->base_brom, (uint32_t)sizeof(br->base_brom), &br->base_len,
            &berr, &fwit);
        CHECK(crc == (int32_t)OE_BKC_E_CERT_FAIL, "bkc faulted seed rejected");
        CHECK(fwit.magic == OE_MAGIC_BSW1, "bkc faulted witness magic");
        CHECK(br->base_len >= 256u, "bkc faulted brom emitted");

        brom1_hdr_t bh;
        CHECK(oe_brom1_verify(br->base_brom, br->base_len, &bh) == OE_BIOS_OK,
              "faulted brom structurally valid");

        uint32_t c_off = bh.sec_tbl[OE_BROM_SEC_CERT].off;
        uint32_t c_len = bh.sec_tbl[OE_BROM_SEC_CERT].len;
        bsw1_core_t wits[4];
        uint32_t wcnt = 0u;
        uint64_t t0 = now_us();
        int32_t brc = bsv_cert_check(bh.h_core, 32u,
                                     br->base_brom + c_off, c_len,
                                     NULL, UINT64_MAX, wits, &wcnt);
        uint64_t rej_us = now_us() - t0;
        CHECK(brc != BSV_OK && wcnt >= 1u && wits[0].magic == OE_MAGIC_BSW1,
              "bsv_cert_check rejected faulted seed with BSW1");
        CHECK(rej_us <= 5000u, "bsv_cert_check reject <= 5 ms");
        if (rej_us > max_rej_us) {
            max_rej_us = rej_us;
        }

        /* Verify healthy BK-IR/S compiles cleanly, wraps in BOE1, and boots */
        uint8_t ok_brom[OE_BKC_MAX_BROM_BYTES];
        uint32_t ok_len = 0u;
        memset(&berr, 0, sizeof(berr));
        memset(&fwit, 0, sizeof(fwit));
        crc = oe_bkc_compile((const uint8_t *)k_seed_ir,
                             (uint32_t)(sizeof(k_seed_ir) - 1u),
                             ok_brom, (uint32_t)sizeof(ok_brom), &ok_len,
                             &berr, &fwit);
        if (crc != (int32_t)OE_BKC_OK) {
            fprintf(stderr, "       [diag] bkc healthy compile crc=%d err.code=%u line=%u col=%u bsv=0x%x\n",
                    crc, berr.code, berr.line, berr.col, berr.bsv_code);
        }
        CHECK(crc == (int32_t)OE_BKC_OK, "bkc healthy compile ok");

        uint8_t boe[OE_BKC_MAX_BROM_BYTES];
        uint32_t boe_len = 0u;
        uint8_t seed32[32];
        memset(seed32, 0x51, sizeof(seed32));
        CHECK(oe_bkc_wrap_boe1(ok_brom, ok_len,
                               (const uint8_t *)k_seed_ir,
                               (uint32_t)(sizeof(k_seed_ir) - 1u),
                               NULL, seed32, boe, (uint32_t)sizeof(boe),
                               &boe_len) == (int32_t)OE_BKC_OK,
              "bkc wrap_boe1 ok");
        CHECK(oe_genesis_boot(ws->slab_a.bytes, (uint32_t)sizeof(ws->slab_a),
                              boe, boe_len, seed32, OE_CAP_DEFAULT_ALL,
                              1000u, rep) == OE_BIOS_OK,
              "bkc BOE1 genesis boot ok");
        CHECK(rep->boot_count == 1u, "bkc BOE1 boot_count == 1");

        /* Drive GDG-1 two-stroke LocalOracle directly on faulted cert */
        CHECK(oe_gdg_init(gdg, bh.h_core, 1u) == OE_GDG_OK, "gdg init ok");
        oe_oracle_vtable_t vt;
        oe_local_oracle_vtable(&vt);
        CHECK(oe_gdg_bind_oracle(gdg, &vt) == OE_GDG_OK, "gdg bind LocalOracle");

        uint8_t img_buf[64];
        uint8_t cert_buf[4096];
        uint8_t ir_scratch[OE_GDG_MAX_IR_BYTES];
        memcpy(img_buf, bh.h_core, 32u);
        CHECK(c_len <= sizeof(cert_buf), "cert fits buf");
        memcpy(cert_buf, br->base_brom + c_off, c_len);

        oe_gdg_cegar_req_t creq;
        oe_gdg_cegar_out_t cout;
        memset(&creq, 0, sizeof(creq));
        memset(&cout, 0, sizeof(cout));
        creq.img_buf = img_buf;
        creq.img_cap = (uint32_t)sizeof(img_buf);
        creq.img_len = 32u;
        creq.cert_buf = cert_buf;
        creq.cert_cap = (uint32_t)sizeof(cert_buf);
        creq.cert_len = c_len;
        creq.slab = ws->slab_b.bytes;
        oe_bln1_log_t *blog = (oe_bln1_log_t *)alloc_aligned64(sizeof(*blog));
        CHECK(blog != NULL, "f1 bln1 alloc");
        if (blog != NULL) {
            creq.log = blog;
            creq.compile_fn = bkc_gdg_compile_cb;
            creq.compile_user = br;
            creq.ir_scratch = ir_scratch;
            creq.host_caps = UINT64_MAX;
            creq.epoch = 1u;
            creq.escrow_rem = OE_ORACLE_DEFAULT_ESCROW;
            creq.depth_rem = OE_GDG_DMAX_SYNTH;
            creq.max_rounds = OE_GDG_MAX_ROUNDS;
            CHECK(oe_slab_init(ws->slab_b.bytes, (uint32_t)sizeof(ws->slab_b)) == OE_SLAB_OK,
                  "slab_b init for gdg witness");
            CHECK(oe_bln1_log_init(blog) == OE_GDG_OK, "bln1 init ok");
            (void)oe_gdg_cegar_run(gdg, &creq, &cout);
            CHECK(cout.decide_calls >= 1u && cout.emit_calls >= 1u,
                  "GDG-1 invoked both LocalOracle strokes (decide + emit_ir)");
            CHECK(cout.boot_count_on_fail == 0u, "GDG-1 boot_count_on_fail == 0");
            CHECK(cout.provenance == OE_PROV_LOCAL_OFFLINE, "GDG-1 provenance offline");
            CHECK(oe_ev64_count(ws->slab_b.bytes) >= 1u, "GDG-1 wrote BSW1 into OeEv64");
            free(blog);
        }

        /* Also exercise direct two-stroke LocalOracle patch delta <= 60 tok */
        oe_ctx_digest_t dctx;
        oe_decision_out_t dec;
        uint8_t patch[OE_ORACLE_MAX_DELTA_BYTES];
        uint32_t plen = (uint32_t)sizeof(patch);
        memset(&dctx, 0, sizeof(dctx));
        memcpy(dctx.ctx_hash, bh.h_core, 32u);
        dctx.epoch = 1u;
        dctx.escrow_rem = OE_ORACLE_DEFAULT_ESCROW;
        dctx.depth_rem = 3u;
        CHECK(oracle_decide(&dctx, OE_DEC_CHOICE, "a\nb\nc", 5u, &dec) == OE_ORACLE_OK,
              "oracle_decide direct ok");
        CHECK(oracle_emit_ir(&dctx, OE_EMIT_PATCH_D, &wits[0], patch, &plen) == OE_ORACLE_OK,
              "oracle_emit_ir PATCH_D direct ok");
        uint32_t ptok = oe_bkc_estimate_tokens(patch, plen);
        CHECK(ptok > 0u && ptok <= 60u, "direct PATCH_D <= 60 tok");
        if (ptok > max_tok) {
            max_tok = ptok;
        }
    }

    free(rep);
    free(gdg);
    free(br);
    free(f1);

    *out_reject_us = max_rej_us;
    *out_repair_tok = max_tok;
    *out_boot_on_fail = max_bof;
}

/* ── F2: 3-OE PHY_COOP_RING 10x Burst Mesh ────────────────────────────────── */
static void test_f2_mesh(oe_flagship_ws_t *ws, uint32_t *out_viol,
                         uint64_t *out_ctrl_drops) {
    oe_f2_report_t *f2 = (oe_f2_report_t *)alloc_aligned64(sizeof(*f2));
    CHECK(f2 != NULL, "f2 alloc");
    if (f2 == NULL) {
        return;
    }
    int32_t rc = oe_flagship_run_f2(ws, 10u, f2);
    if (rc != OE_ORACLE_OK) {
        fprintf(stderr, "       [diag] F2 rc=%d admit_rc=%d nodes=%u distinct=%u admitted=%" PRIu64 " ctrl_del=%" PRIu64 " ctrl_drop=%" PRIu64 " viol=%u\n",
                rc, (int32_t)f2->admit_rc, f2->node_count, f2->distinct_keys_ok,
                f2->admitted_frames, f2->ctrl_frames_delivered, f2->ctrl_frames_dropped, f2->metrics.violations);
    }
    CHECK(rc == OE_ORACLE_OK, "F2 10x burst mesh ok");
    CHECK(f2->node_count == 3u, "F2 3 OE nodes");
    CHECK(f2->burst_factor == 10u, "F2 10x burst");
    CHECK(f2->distinct_keys_ok == 1u, "F2 distinct CGA keys");
    CHECK(f2->admit_rc == 0u, "F2 BNC admit ok");
    CHECK(f2->admitted_frames > 0u, "F2 admitted frames > 0");
    CHECK(f2->ctrl_frames_delivered > 0u, "F2 ctrl frames delivered");
    CHECK(f2->ctrl_frames_dropped == 0u, "F2 0 ctrl drops");
    CHECK(f2->metrics.violations == 0u, "F2 0 BNC violations");
    CHECK(f2->metrics.q_obs_max <= f2->metrics.q_max_bytes, "F2 Q_obs <= Q_max");
    CHECK(f2->metrics.d_obs_max_ns <= f2->metrics.d_max_ns, "F2 D_obs <= D_max");
    CHECK((f2->dbs1.flags & OE_DBS1_F_ALL_PASS) != 0u, "F2 DBS1 all pass");

    *out_viol = f2->metrics.violations;
    *out_ctrl_drops = f2->ctrl_frames_dropped;
    free(f2);
}

/* ── F3: QSP Double-Bank Fused A7 Emergence + Chained BLN1 ────────────────── */
static void test_f3_emerge(oe_flagship_ws_t *ws, uint32_t *out_ratio_x100,
                           uint32_t *out_drops) {
    oe_f3_report_t *f3 = (oe_f3_report_t *)alloc_aligned64(sizeof(*f3));
    CHECK(f3 != NULL, "f3 alloc");
    if (f3 == NULL) {
        return;
    }

    int32_t rc = oe_flagship_run_f3(ws, 64u, true, f3);
    if (rc != OE_ORACLE_OK) {
        fprintf(stderr, "       [diag] F3 rc=%d gas=%u->%u drop=%u bad_rej=%u rollback_ok=%u\n",
                rc, f3->gas_before, f3->gas_after, f3->dropped_frames,
                f3->bad_fusion_rejected, f3->rollback_ok);
    }
    CHECK(rc == OE_ORACLE_OK, "F3 fused emergence ok");
    CHECK(f3->gas_after > 0u && f3->gas_before >= f3->gas_after * 3u,
          "F3 gas_before / gas_after >= 3");
    CHECK(f3->dropped_frames == 0u, "F3 0 dropped frames");
    CHECK(f3->frames_executed == 64u, "F3 executed 64 frames");
    CHECK(memcmp(f3->digest_before, f3->digest_after, 32u) == 0,
          "F3 bit-exact output digest preserved");
    CHECK(f3->bad_fusion_rejected == 1u, "F3 bad fusion rejected");
    CHECK(f3->rollback_ok == 1u, "F3 rollback ok");
    CHECK(f3->lineage.magic == OE_MAGIC_BLN1, "F3 BLN1 magic");
    CHECK(f3->lineage.gas_before == f3->gas_before &&
          f3->lineage.gas_after == f3->gas_after, "F3 BLN1 gas match");
    uint8_t expect_dig[32];
    oe_blake3_hash((const uint8_t *)&f3->lineage, 224u, expect_dig);
    CHECK(memcmp(expect_dig, f3->lineage.entry_digest, 32u) == 0,
          "F3 BLN1 entry BLAKE3-256 digest valid");

    /* Direct GDG-1 BLN1 chain export + 1-bit tamper rejection test */
    oe_bln1_log_t *blog = (oe_bln1_log_t *)alloc_aligned64(sizeof(*blog));
    CHECK(blog != NULL, "bln1 log alloc");
    if (blog != NULL) {
        CHECK(oe_bln1_log_init(blog) == OE_GDG_OK, "bln1 chain init");
        uint8_t r0[32], r1[32], r2[32], cd[32], wd[32];
        memset(r0, 0x10, 32u);
        memset(r1, 0x20, 32u);
        memset(r2, 0x30, 32u);
        memset(cd, 0x40, 32u);
        memset(wd, 0x50, 32u);
        oe_bln1_rec_t rec;
        CHECK(oe_bln1_append(blog, 1u, 42u, 4u, OE_PROV_LOCAL_OFFLINE,
                             OE_BLN_ACT_QSP_SWAP, 0u, OE_BLN_F_ZERO_DROP, 10u,
                             r0, r1, cd, wd, &rec) == OE_GDG_OK, "bln1 append 0");
        CHECK(oe_bln1_append(blog, 2u, 4u, 4u, OE_PROV_LOCAL_OFFLINE,
                             OE_BLN_ACT_PROMOTE, 0u, OE_BLN_F_ZERO_DROP, 20u,
                             r1, r2, cd, wd, &rec) == OE_GDG_OK, "bln1 append 1");
        CHECK(oe_bln1_log_verify(blog) == OE_GDG_OK, "bln1 log verify ok");

        uint8_t chain_buf[1024];
        uint32_t chain_len = 0u, cnt = 0u;
        CHECK(oe_bln1_export(blog, chain_buf, (uint32_t)sizeof(chain_buf),
                             &chain_len) == OE_GDG_OK, "bln1 export ok");
        CHECK(chain_len == 512u, "bln1 export 2 x 256B");
        CHECK(oe_bln1_verify_chain(chain_buf, chain_len, &cnt) == OE_GDG_OK && cnt == 2u,
              "bln1 verify chain ok");
        chain_buf[270u] ^= 0x01u;
        CHECK(oe_bln1_verify_chain(chain_buf, chain_len, &cnt) == OE_GDG_E_BLN_TAMPER,
              "bln1 1-bit tamper rejected");
        free(blog);
    }

    uint32_t ratio = (f3->gas_after > 0u)
                   ? ((f3->gas_before * 100u) / f3->gas_after) : 0u;
    *out_ratio_x100 = ratio;
    *out_drops = f3->dropped_frames;
    free(f3);
}

/* ── F4: P-Radix Fork Isolation & BOE1 Export/Import Teleport ─────────────── */
static void test_f4_teleport(oe_flagship_ws_t *ws, uint32_t *out_match,
                             uint32_t *out_tamper_rej) {
    oe_f4_report_t *f4 = (oe_f4_report_t *)alloc_aligned64(sizeof(*f4));
    CHECK(f4 != NULL, "f4 alloc");
    if (f4 == NULL) {
        return;
    }

    int32_t rc = oe_flagship_run_f4(ws, true, f4);
    if (rc != OE_ORACLE_OK) {
        fprintf(stderr, "       [diag] F4 rc=%d boe=%u iso=%u strip=%u tamper=%u match=%u\n",
                rc, f4->boe_bytes, f4->child_isolated, f4->unique_lease_stripped,
                f4->tamper_rejected, f4->import_match);
    }
    CHECK(rc == OE_ORACLE_OK, "F4 fork + teleport + tamper ok");
    CHECK(f4->boe_bytes > 0u, "F4 BOE1 snapshot emitted");
    CHECK(f4->child_isolated == 1u, "F4 P-Radix fork isolated");
    CHECK(f4->unique_lease_stripped == 1u, "F4 UNIQUE_LEASE stripped on fork");
    CHECK(f4->import_match == 1u, "F4 fresh OE import digest matches");
    CHECK(f4->tamper_rejected == 1u, "F4 1-bit BOE1 tamper rejected");
    CHECK(memcmp(f4->parent_root_before, f4->parent_root_after, 32u) == 0,
          "F4 parent root unchanged by child write");
    CHECK(memcmp(f4->child_root, f4->imported_root, 32u) == 0,
          "F4 imported root bit-exact with teleported child");

    *out_match = f4->import_match;
    *out_tamper_rej = f4->tamper_rejected;
    free(f4);
}

/* ── F5: FieldLab 32x32 Q32.32 Shallow-Water CFL & FLOW_BYPASS_VEIL ───────── */
static void test_f5_fieldlab(oe_flagship_ws_t *ws, int64_t *out_drift,
                             uint32_t *out_cfl_ok, uint32_t *out_bypass_ok) {
    oe_f5_report_t *f5 = (oe_f5_report_t *)alloc_aligned64(sizeof(*f5));
    CHECK(f5 != NULL, "f5 alloc");
    if (f5 == NULL) {
        return;
    }

    CHECK(!oe_fieldlab_cfl_ok(OE_FLAB_DT_UNSAFE_MS, OE_FLAB_G_MM_S2,
                              OE_FLAB_H_MAX_MM, OE_FLAB_DX_MM),
          "FieldLab unsafe dt rejected by CFL");
    CHECK(oe_fieldlab_cfl_ok(OE_FLAB_DT_SAFE_MS, OE_FLAB_G_MM_S2,
                             OE_FLAB_H_MAX_MM, OE_FLAB_DX_MM),
          "FieldLab safe dt accepted by CFL");

    int32_t rc = oe_flagship_run_f5(ws, OE_FLAB_DEFAULT_STEPS, f5);
    if (rc != OE_ORACLE_OK) {
        fprintf(stderr, "       [diag] F5 rc=%d cfl_rej=%u cfl_ok=%u drift=%" PRId64 " alerts=%u drop=%u fork=%u\n",
                rc, f5->unstable_rejected, f5->cfl_repaired_ok, f5->mass_drift,
                f5->bypass_alerts_delivered, f5->bypass_alerts_dropped, f5->fork_main_unchanged);
    }
    CHECK(rc == OE_ORACLE_OK, "F5 FieldLab ok");
    CHECK(f5->unstable_rejected == 1u, "F5 unstable CFL rejected");
    CHECK(f5->cfl_witness.code == BSV_E_SCALAR_INEQ, "F5 INV_SCALAR_INEQ 0x80");
    CHECK(f5->cfl_repaired_ok == 1u, "F5 repaired dt passes CFL");
    CHECK(f5->repair_est_tokens <= 60u, "F5 repair <= 60 tok");
    CHECK(f5->mass_initial == f5->mass_final && f5->mass_drift == 0,
          "F5 0-bit mass conservation");
    CHECK(f5->bypass_alerts_delivered > 0u && f5->bypass_alerts_dropped == 0u,
          "F5 FLOW_BYPASS_VEIL alerts delivered");
    CHECK(f5->fork_main_unchanged == 1u, "F5 counterfactual fork isolated");

    /* Direct GDG-1 FLOW_BYPASS_VEIL egress policy verification */
    oe_gdg_ctx_t *gdg = (oe_gdg_ctx_t *)calloc(1u, sizeof(*gdg));
    CHECK(gdg != NULL, "f5 gdg alloc");
    uint32_t bypass_ok = 0u;
    if (gdg != NULL) {
        CHECK(oe_gdg_init(gdg, f5->state_digest, 1u) == OE_GDG_OK, "f5 gdg init");
        gdg->veil_mode = OE_VEIL_PROBATION;
        CHECK(oe_gdg_set_flow_bypass(gdg, NULL, true, 0u, 1u) == OE_GDG_OK,
              "FLOW_BYPASS_VEIL enable ok");
        CHECK(oe_gdg_set_flow_bypass(gdg, NULL, true, 1u, 2u) == OE_GDG_E_TAINT,
              "FLOW_BYPASS_VEIL rejects tainted");
        bool allow_local = oe_gdg_egress_allowed(gdg, OE_PHY_SHMEM, true, 0u);
        bool deny_ext    = !oe_gdg_egress_allowed(gdg, OE_PHY_WEBRTC, false, 0u);
        bool deny_taint  = !oe_gdg_egress_allowed(gdg, OE_PHY_SHMEM, true, 1u);
        CHECK(allow_local && deny_ext && deny_taint, "FLOW_BYPASS_VEIL exact gating");
        bypass_ok = (allow_local && deny_ext && deny_taint &&
                     f5->bypass_alerts_delivered > 0u &&
                     f5->bypass_alerts_dropped == 0u) ? 1u : 0u;
        free(gdg);
    }

    *out_drift = f5->mass_drift;
    *out_cfl_ok = f5->cfl_repaired_ok;
    *out_bypass_ok = bypass_ok;
    free(f5);
}

/* ── BCL-1 20-Verb / 6-Sigil / Pipe / BOM / PRNG Fuzz Checks ──────────────── */
static void test_bcl1(uint32_t *out_fuzz_steps) {
    oe_bast1_t *ast = (oe_bast1_t *)calloc(1u, sizeof(*ast));
    CHECK(ast != NULL, "bcl ast alloc");
    if (ast == NULL) {
        return;
    }

    static const char *const k_verbs[OE_BCL_VERB_COUNT] = {
        "synth", "boot", "emerge", "prove", "audit",
        "witness", "clu", "ns", "net", "key",
        "snap", "fork", "commit", "abort", "diff",
        "replay", "teleport", "export", "run", "sh"
    };
    for (uint32_t i = 0u; i < OE_BCL_VERB_COUNT; i++) {
        int32_t rc = oe_bcl_parse(k_verbs[i], strlen(k_verbs[i]), ast);
        CHECK(rc == OE_BCL_OK, "BCL verb parse ok");
        CHECK(ast->hdr.node_count >= 1u, "BCL verb produced node");
        CHECK(ast->nodes[ast->hdr.root_idx].verb == (uint8_t)(i + 1u),
              "BCL canonical verb ID matches");
        CHECK(oe_bcl_verb_name((uint8_t)(i + 1u)) != NULL, "BCL verb name present");
    }

    /* All 6 sigils + typed pipe + BNC pipe + witness bind + fork/commit + |= */
    static const char k_rich[] =
        "bootstrap fork @cell #deadbeef ^net:tx /net/calc $err [frame] "
        "|~[b=4096,r=1000,R=2000,T=50000,pi=1]~> prove |= ok || $w && commit";
    CHECK(oe_bcl_parse(k_rich, sizeof(k_rich) - 1u, ast) == OE_BCL_OK,
          "BCL rich multi-sigil BNC pipe ok");
    CHECK(ast->hdr.curve_count == 1u, "BCL parsed 1 BNC curve");
    CHECK(ast->curves[0].burst_b == 4096u && ast->curves[0].rate_r == 1000u &&
          ast->curves[0].svc_R == 2000u && ast->curves[0].latency_T == 50000u,
          "BCL BNC curve values exact");

    /* BOM smuggling, non-ASCII, control chars, floats, oversized, unmatched */
    static const char k_bom8[]  = "\xEF\xBB\xBF" "boot";
    static const char k_bom16[] = "\xFF\xFE" "boot";
    static const char k_nonascii[] = "boot \xC3\xA9";
    static const char k_ctrl[]  = "boot \x07";
    static const char k_float[] = "ns |~[b=1.5,r=1,R=2,T=1]~> net";
    static const char k_quote[] = "synth \"unterminated";
    static const char k_brace[] = "fork { boot";
    CHECK(oe_bcl_parse(k_bom8, sizeof(k_bom8) - 1u, ast) == OE_BCL_E_BOM, "BOM8 rejected");
    CHECK(oe_bcl_parse(k_bom16, sizeof(k_bom16) - 1u, ast) == OE_BCL_E_BOM, "BOM16 rejected");
    CHECK(oe_bcl_parse(k_nonascii, sizeof(k_nonascii) - 1u, ast) == OE_BCL_E_NON_ASCII,
          "non-ASCII rejected");
    CHECK(oe_bcl_parse(k_ctrl, sizeof(k_ctrl) - 1u, ast) == OE_BCL_E_CTRL, "ctrl rejected");
    CHECK(oe_bcl_parse(k_float, sizeof(k_float) - 1u, ast) == OE_BCL_E_FLOAT,
          "float curve rejected");
    CHECK(oe_bcl_parse(k_quote, sizeof(k_quote) - 1u, ast) == OE_BCL_E_QUOTE,
          "unmatched quote rejected");
    CHECK(oe_bcl_parse(k_brace, sizeof(k_brace) - 1u, ast) == OE_BCL_E_BRACE,
          "unmatched brace rejected");

    char big[OE_BCL_MAX_LINE + 8u];
    memset(big, 'a', sizeof(big));
    CHECK(oe_bcl_parse(big, sizeof(big), ast) == OE_BCL_E_OVERSIZED, "oversized rejected");

    char prompt[64];
    size_t pn = oe_bcl_format_prompt(0u, "/", prompt, sizeof(prompt));
    CHECK(pn > 0u && strcmp(prompt, "oe[fd00:b007::1]:/ $") == 0,
          "BCL canonical loopback prompt");
    CHECK(oe_bcl_help_text() != NULL && strlen(oe_bcl_help_text()) <= OE_BCL_HELP_MAX_BYTES,
          "BCL help text bounded");

    /* Deterministic PRNG fuzzing (2,000 inputs) */
    uint64_t rng = 0xB007574A12345678ULL;
    static const char k_alphabet[] =
        "abcdefghijklmnopqrstuvwxyz0123456789 @#^/$[]{}()|~;,=&:'\"-_=+<>\t";
    char fbuf[160];
    for (uint32_t i = 0u; i < P3_BCL_FUZZ_STEPS; i++) {
        uint32_t len = (uint32_t)(rng_next(&rng) % 140u);
        for (uint32_t j = 0u; j < len; j++) {
            uint64_t r = rng_next(&rng);
            if ((r & 0x3Fu) == 0u) {
                fbuf[j] = (char)(r >> 8); /* occasional arbitrary byte */
            } else {
                fbuf[j] = k_alphabet[(r >> 8) % (sizeof(k_alphabet) - 1u)];
            }
        }
        int32_t rc = oe_bcl_parse(fbuf, len, ast);
        CHECK(rc == OE_BCL_OK || (rc >= 1 && rc <= 16), "BCL fuzz rc in valid range");
    }

    *out_fuzz_steps = P3_BCL_FUZZ_STEPS;
    free(ast);
}

/* ── BK-IR Compact Ratio vs Verbose JSON & Round-Trip Check ───────────────── */
static void test_bkc_ratio(uint32_t *out_ratio_x100) {
    static const char k_compact[] =
        "@1 d1l\n"
        "C u0 A1 g64 m4096\n"
        "C u1 A5 g128 m8192\n"
        "C u2 A7 g32 m4096\n"
        "N ring(3,10000B,1024B->50000B@1000us)\n"
        "K w0 ^net:tx+rx,^clu:u0\n"
        "K w1 ^net:tx,^clu:u0\n"
        "P D<=200ms B<=16KB\n";

    static const char k_verbose_json[] =
        "{\n"
        "  \"schema_version\": \"bootstrap-kernel-manifest-v1.0.0\",\n"
        "  \"dictionary_profile\": \"free_tier_prefix_d1l\",\n"
        "  \"proof_policy\": {\n"
        "    \"strict_verification\": true,\n"
        "    \"forbid_floating_point\": true,\n"
        "    \"forbid_capability_escalation\": true,\n"
        "    \"require_total_termination\": true\n"
        "  },\n"
        "  \"custom_logic_units\": [\n"
        "    { \"unit_id\": \"u0\", \"archetype\": \"A1_DAG\", \"max_gas_budget\": 64, \"scratch_memory_bytes\": 4096 },\n"
        "    { \"unit_id\": \"u1\", \"archetype\": \"A5_DSP\", \"max_gas_budget\": 128, \"scratch_memory_bytes\": 8192 },\n"
        "    { \"unit_id\": \"u2\", \"archetype\": \"A7_COMP\", \"max_gas_budget\": 32, \"scratch_memory_bytes\": 4096 }\n"
        "  ],\n"
        "  \"network_calculus_topology\": {\n"
        "    \"topology_kind\": \"cooperative_ring\",\n"
        "    \"node_count\": 3,\n"
        "    \"arrival_rate_bytes_per_sec\": 10000,\n"
        "    \"arrival_burst_bytes\": 1024,\n"
        "    \"service_rate_bytes_per_sec\": 50000,\n"
        "    \"service_latency_microseconds\": 1000,\n"
        "    \"max_end_to_end_delay_ms\": 200,\n"
        "    \"max_backlog_buffer_bytes\": 16384\n"
        "  },\n"
        "  \"capability_grants\": [\n"
        "    { \"cap_id\": \"w0\", \"network_transmit\": true, \"network_receive\": true, \"exec_unit\": \"u0\" },\n"
        "    { \"cap_id\": \"w1\", \"network_transmit\": true, \"network_receive\": false, \"exec_unit\": \"u0\" }\n"
        "  ]\n"
        "}\n";

    uint32_t t_compact = oe_bkc_estimate_tokens(
        (const uint8_t *)k_compact, (uint32_t)(sizeof(k_compact) - 1u));
    uint32_t t_verbose = oe_bkc_estimate_tokens(
        (const uint8_t *)k_verbose_json, (uint32_t)(sizeof(k_verbose_json) - 1u));
    uint32_t ratio_x100 = (t_compact > 0u) ? ((t_verbose * 100u) / t_compact) : 0u;
    CHECK(ratio_x100 >= 350u, "BK-IR/S token ratio >= 3.50x vs verbose JSON");

    /* Compile -> decompile round-trip */
    uint8_t brom[OE_BKC_MAX_BROM_BYTES];
    uint32_t brom_len = 0u;
    oe_bkc_err_t err;
    bsw1_core_t wit;
    memset(&err, 0, sizeof(err));
    memset(&wit, 0, sizeof(wit));
    CHECK(oe_bkc_compile((const uint8_t *)k_compact,
                         (uint32_t)(sizeof(k_compact) - 1u),
                         brom, (uint32_t)sizeof(brom), &brom_len,
                         &err, &wit) == (int32_t)OE_BKC_OK,
          "BK-IR/S 3-CLU compile ok");
    uint8_t decomp[1024];
    uint32_t dlen = 0u;
    CHECK(oe_bkc_decompile(brom, brom_len, decomp, (uint32_t)sizeof(decomp),
                           &dlen) == (int32_t)OE_BKC_OK && dlen > 0u,
          "BK-IR/S decompile ok");

    /* Build A7 fused binary and confirm >= 3x gas cut */
    uint8_t a7[512];
    uint32_t a7_len = 0u, fg = 0u, ug = 0u;
    CHECK(oe_bkc_build_a7_fused(a7, (uint32_t)sizeof(a7), &a7_len, &fg, &ug)
          == (int32_t)OE_BKC_OK, "bkc build_a7_fused ok");
    CHECK(fg > 0u && ug >= fg * 3u, "bkc A7 fused >= 3x gas cut");

    *out_ratio_x100 = ratio_x100;
}

int main(void) {
    oe_flagship_ws_t *ws = (oe_flagship_ws_t *)alloc_aligned64(sizeof(*ws));
    if (ws == NULL) {
        fprintf(stderr, "[FAIL] unable to allocate oe_flagship_ws_t\n");
        return 2;
    }

    uint64_t f1_reject_us = 0u;
    uint32_t f1_repair_tok = 0u;
    uint32_t f1_boot_on_fail = 0u;
    uint32_t f2_violations = 0u;
    uint64_t f2_ctrl_drops = 0u;
    uint32_t f3_ratio_x100 = 0u;
    uint32_t f3_drops = 0u;
    uint32_t f4_import_match = 0u;
    uint32_t f4_tamper_rej = 0u;
    int64_t  f5_mass_drift = 0;
    uint32_t f5_cfl_ok = 0u;
    uint32_t f5_bypass_ok = 0u;
    uint32_t bcl_fuzz_steps = 0u;
    uint32_t bkc_ratio_x100 = 0u;

    test_f1_cegar(ws, &f1_reject_us, &f1_repair_tok, &f1_boot_on_fail);
    test_f2_mesh(ws, &f2_violations, &f2_ctrl_drops);
    test_f3_emerge(ws, &f3_ratio_x100, &f3_drops);
    test_f4_teleport(ws, &f4_import_match, &f4_tamper_rej);
    test_f5_fieldlab(ws, &f5_mass_drift, &f5_cfl_ok, &f5_bypass_ok);
    test_bcl1(&bcl_fuzz_steps);
    test_bkc_ratio(&bkc_ratio_x100);

    free(ws);

    printf("f1_reject_us=%" PRIu64 " f1_repair_tok=%u f1_boot_on_fail=%u\n",
           f1_reject_us, f1_repair_tok, f1_boot_on_fail);
    printf("f2_violations=%u f2_ctrl_drops=%" PRIu64 "\n",
           f2_violations, f2_ctrl_drops);
    printf("f3_gas_ratio_x100=%u f3_drops=%u\n",
           f3_ratio_x100, f3_drops);
    printf("f4_import_match=%u f4_tamper_rejected=%u\n",
           f4_import_match, f4_tamper_rej);
    printf("f5_mass_drift=%" PRId64 " f5_cfl_ok=%u f5_bypass_ok=%u\n",
           f5_mass_drift, f5_cfl_ok, f5_bypass_ok);
    printf("bkc_ratio_x100=%u bcl_fuzz_steps=%u\n",
           bkc_ratio_x100, bcl_fuzz_steps);
    printf("checks=%" PRIu64 " fails=%" PRIu64 "\n", g_checks, g_fails);

    return (g_fails == 0u) ? 0 : 1;
}
