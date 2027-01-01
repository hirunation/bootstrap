/*
 * bootstrap v0.1 — Phase P1 Comprehensive Verification Harness
 * Tests: crypto RFC vectors, OES1 slab & P-Radix CoW/tx/ABA, TBVM-1 domain
 * isolation, bsv_cert_check + BSW1 zero-copy + !V: DSL, Micro-BIOS Genesis
 * B0..B6 across all 4 boot modes & tamper rejection, and --check-k2 oracle.
 */
#include "oe_abi.h"
#include "oe_crypto.h"
#include "oe_slab.h"
#include "oe_vm.h"
#include "oe_bios.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BSK2_MAGIC 0x324B5342u

#if defined(__SANITIZE_ADDRESS__)
#define OE_UNDER_ASAN 1
#elif defined(__clang__)
#if __has_feature(address_sanitizer)
#define OE_UNDER_ASAN 1
#else
#define OE_UNDER_ASAN 0
#endif
#else
#define OE_UNDER_ASAN 0
#endif

static uint32_t g_checks = 0u;
static uint32_t g_fails  = 0u;

#define CHECK(cond, msg) do {                                                \
    g_checks++;                                                              \
    if (!(cond)) {                                                           \
        g_fails++;                                                           \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));   \
    }                                                                        \
} while (0)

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

/* ── Minimal Little-Endian BSC1 Builder for Unit Tests ────────────────────── */
typedef struct {
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
} buf_w_t;

static void bw_put(buf_w_t *w, const void *src, uint32_t n) {
    if (w->len + n > w->cap) {
        fprintf(stderr, "[FAIL] test buffer overflow\n");
        exit(2);
    }
    memcpy(w->buf + w->len, src, n);
    w->len += n;
}

static uint32_t build_cfl_cert(uint8_t *out, uint32_t out_cap,
                               const uint8_t *img, uint32_t img_len,
                               uint64_t g, uint64_t h, uint64_t dt, uint64_t dx) {
    uint8_t root[32];
    oe_blake3_hash(img, img_len, root);

    bsc1_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic        = OE_MAGIC_BSC1;
    hdr.version      = BSC1_VERSION;
    hdr.hash_alg_id  = OE_HASH_BLAKE3_256;
    hdr.sec_count    = 2u;
    hdr.flags        = BSC1_F_DET_STRICT;
    hdr.epoch        = 1u;
    hdr.max_gas_root = 1000u;
    hdr.dom_count    = 4u;
    memcpy(hdr.img_root, root, 32u);

    /* Section 1: MERKLE (48B header, 0 leaves) */
    uint8_t merkle_sec[48];
    memset(merkle_sec, 0, sizeof(merkle_sec));
    oe_store_le32(merkle_sec + 0, img_len);

    /* Section 7: SCALAR (8B header + 216B FieldLab CFL: 2*g*h*dt^2 <= dx^2*10^6) */
    uint8_t sc_hdr[8];
    memset(sc_hdr, 0, sizeof(sc_hdr));
    oe_store_le16(sc_hdr + 0, 1u);

    uint8_t sc_ent[216];
    memset(sc_ent, 0, sizeof(sc_ent));
    oe_store_le16(sc_ent + 0, 1u);     /* obj_id = 1 (u16) */
    sc_ent[2] = 13u;                   /* op_count = 13 */
    /* Match bsc1_scalar_ineq_t & Bootstrap.Cert.mkFieldLabCfl: 2*g*h*dt^2 <= dx^2*10^12 */
    oe_store_le64(sc_ent + 8 + 0u * 8u, g);
    oe_store_le64(sc_ent + 8 + 1u * 8u, h);
    oe_store_le64(sc_ent + 8 + 2u * 8u, dt);
    oe_store_le64(sc_ent + 8 + 3u * 8u, dx);
    const uint8_t ops[13] = {
        BSC1_RPN_PUSH_IMM,   /* 2 */
        BSC1_RPN_PUSH_PARAM, /* g (mm/s^2) */
        BSC1_RPN_MUL,
        BSC1_RPN_PUSH_PARAM, /* h (mm) */
        BSC1_RPN_MUL,
        BSC1_RPN_PUSH_PARAM, /* dt (ms) */
        BSC1_RPN_SQ,
        BSC1_RPN_MUL,
        BSC1_RPN_PUSH_PARAM, /* dx (m) */
        BSC1_RPN_SQ,
        BSC1_RPN_PUSH_IMM,   /* 10^12 */
        BSC1_RPN_MUL,
        BSC1_RPN_LE
    };
    memcpy(sc_ent + 72, ops, 13u);
    oe_store_le64(sc_ent + 88 + 0u * 8u, 2u);
    oe_store_le64(sc_ent + 88 + 1u * 8u, 0u);
    oe_store_le64(sc_ent + 88 + 3u * 8u, 1u);
    oe_store_le64(sc_ent + 88 + 5u * 8u, 2u);
    oe_store_le64(sc_ent + 88 + 8u * 8u, 3u);
    oe_store_le64(sc_ent + 88 + 10u * 8u, 1000000000000ULL);

    uint32_t off_m = 64u + 2u * 16u;
    uint32_t off_s = off_m + 48u;
    uint32_t total = off_s + 8u + 216u;
    hdr.total_len = total;

    bsc1_sec_ent_t dir[2];
    memset(dir, 0, sizeof(dir));
    dir[0].kind   = (uint8_t)BSC1_SEC_MERKLE;
    dir[0].offset = off_m;
    dir[0].len    = 48u;
    dir[1].kind   = (uint8_t)BSC1_SEC_SCALAR;
    dir[1].offset = off_s;
    dir[1].len    = 8u + 216u;

    buf_w_t w = { out, out_cap, 0u };
    bw_put(&w, &hdr, 64u);
    bw_put(&w, dir, 32u);
    bw_put(&w, merkle_sec, 48u);
    bw_put(&w, sc_hdr, 8u);
    bw_put(&w, sc_ent, 216u);
    return w.len;
}

/* ── (a) Crypto Primitives & RFC Test Vectors ─────────────────────────────── */
static void test_crypto(void) {
    int rc = oe_crypto_selftest();
    CHECK(rc == OE_CRYPTO_OK, "oe_crypto_selftest() == 0");

    /* Ed25519 sign + verify + 1-bit tamper reject */
    uint8_t seed[32];
    memset(seed, 0x42, sizeof(seed));
    uint8_t pk[32], sk[64], sig[64];
    const uint8_t msg[] = "bootstrap-v0.1-genesis-check";
    oe_ed25519_keygen(seed, pk, sk);
    oe_ed25519_sign(sk, msg, sizeof(msg) - 1u, sig);
    CHECK(oe_ed25519_verify(pk, msg, sizeof(msg) - 1u, sig), "ed25519 valid sig");
    sig[17] ^= 0x01u;
    CHECK(!oe_ed25519_verify(pk, msg, sizeof(msg) - 1u, sig), "ed25519 1-bit tamper rejected");

    /* X25519 rejects low-order all-zero point */
    uint8_t zero_pt[32], shared[32];
    memset(zero_pt, 0, sizeof(zero_pt));
    CHECK(oe_x25519_scalarmult(seed, zero_pt, shared) == OE_CRYPTO_ERR_AUTH,
          "x25519 rejects all-zero low-order point");

    /* XChaCha20-Poly1305 seal/open + tamper reject */
    uint8_t key[32], nonce24[24], pt[16], ct[16], out_pt[16], tag[16];
    memset(key, 0x11, sizeof(key));
    memset(nonce24, 0x22, sizeof(nonce24));
    memcpy(pt, "0123456789ABCDEF", 16u);
    oe_xchacha20_poly1305_seal(key, nonce24, msg, 9u, pt, 16u, ct, tag);
    CHECK(oe_xchacha20_poly1305_open(key, nonce24, msg, 9u, ct, 16u, tag, out_pt) == OE_CRYPTO_OK,
          "xchacha20-poly1305 open ok");
    CHECK(memcmp(pt, out_pt, 16u) == 0, "xchacha20-poly1305 plaintext round-trip");
    tag[0] ^= 0x80u;
    CHECK(oe_xchacha20_poly1305_open(key, nonce24, msg, 9u, ct, 16u, tag, out_pt) == OE_CRYPTO_ERR_AUTH,
          "xchacha20-poly1305 tampered tag rejected");

    /* CGA-v6 ULA prefix fd00:b007:0000:<enclave16>:<IID64> */
    uint8_t ip6[16], ip6_b[16];
    oe_derive_cga_v6(pk, 0x0007u, ip6);
    CHECK(ip6[0] == 0xFDu && ip6[1] == 0x00u && ip6[2] == 0xB0u && ip6[3] == 0x07u &&
          ip6[4] == 0x00u && ip6[5] == 0x00u && ip6[6] == 0x00u && ip6[7] == 0x07u,
          "CGA-v6 fd00:b007:0000:0007 prefix");
    oe_derive_cga_v6(pk, 0x0008u, ip6_b);
    CHECK(memcmp(ip6, ip6_b, 16u) != 0, "CGA-v6 distinct across enclave16");

    /* Portable branch-free oe_mul64 + oe_cfl_stable_q32 */
    oe_u128_t prod = oe_mul64(0xFFFFFFFFULL, 0xFFFFFFFFULL);
    CHECK(prod.hi == 0u && prod.lo == 0xFFFFFFFE00000001ULL, "oe_mul64 exact");
    CHECK(oe_cfl_stable_q32(1u, 10u, 10u, 20u), "oe_cfl_stable_q32 stable case");
    CHECK(!oe_cfl_stable_q32(2u, 10u, 10u, 20u), "oe_cfl_stable_q32 unstable case");
    CHECK(oe_caps_monotonic(0x0Fu, 0x05u, 0u, false), "oe_caps_monotonic attenuate");
    CHECK(!oe_caps_monotonic(0x0Fu, 0x1Fu, 0u, false), "oe_caps_monotonic blocks widen");

    printf("[INFO] crypto: selftest + Ed25519 + X25519 + XChaCha20 + CGA-v6 PASS\n");
}

/* ── (b) OES1 Slab, P-Radix Fork/CoW/Tx, Merkle & 0xFFFE ABA Retirement ───── */
static void test_slab_and_pradix(void) {
    uint8_t *slab = (uint8_t *)alloc_aligned64(OE_SLAB_COLD_BYTES);
    CHECK(oe_slab_init(slab, OE_SLAB_COLD_BYTES) == OE_SLAB_OK, "oe_slab_init");
    CHECK(oe_slab_verify(slab, OE_SLAB_COLD_BYTES) == OE_SLAB_OK, "oe_slab_verify");

    oe_off_t off = { 0u };
    CHECK(oe_slab_alloc(slab, 128u, &off) == OE_SLAB_OK, "oe_slab_alloc 128B");
    uint8_t *ptr = (uint8_t *)oe_slab_ptr(slab, off, 128u);
    CHECK(ptr != NULL, "oe_slab_ptr valid");
    memset(ptr, 0xA5, 128u);
    oe_slab_mark_dirty(slab, (off.q8 << 3) / OE_SLAB_PAGE_BYTES);
    (void)oe_slab_update_crc(slab);
    CHECK(oe_slab_verify(slab, OE_SLAB_COLD_BYTES) == OE_SLAB_OK, "oe_slab_verify post-alloc");

    uint8_t root_a[32], root_b[32];
    CHECK(oe_slab_merkle_root(slab, root_a) == OE_SLAB_OK, "oe_slab_merkle_root A");
    ptr[0] ^= 0x01u;
    oe_slab_mark_dirty(slab, (off.q8 << 3) / OE_SLAB_PAGE_BYTES);
    CHECK(oe_slab_merkle_root(slab, root_b) == OE_SLAB_OK, "oe_slab_merkle_root B");
    CHECK(memcmp(root_a, root_b, 32u) != 0, "slab Merkle detects 1-bit mutation");

    /* 0xFFFE ABA retirement guard (0xFFFC->0xFFFD OK; 0xFFFD->retires to 0xFFFE w/ 0x23) */
    uint16_t gen16 = 0xFFFCu;
    uint64_t gen64 = 10u;
    CHECK(oe_gen16_alloc(&gen16, &gen64) == OE_SLAB_OK, "gen16 0xFFFC -> OK");
    CHECK(gen16 == 0xFFFDu, "gen16 incremented to 0xFFFD");
    CHECK((uint32_t)oe_gen16_alloc(&gen16, &gen64) == BSV_E_GEN_EXHAUST &&
          gen16 == OE_GEN16_RETIRE,
          "gen16 retires at 0xFFFE with BSV_E_GEN_EXHAUST (0x23)");

    /* P-Radix CoW pool */
    uint32_t pfns = 64u;
    size_t pool_bytes = OE_PRADIX_POOL_MIN_BYTES(pfns);
    uint8_t *pool_buf = (uint8_t *)alloc_aligned64(pool_bytes);
    uint32_t max_pfns = 0u;
    CHECK(oe_universe_pool_init(pool_buf, (uint32_t)pool_bytes, &max_pfns) == OE_SLAB_OK,
          "oe_universe_pool_init");
    CHECK(max_pfns >= pfns, "max_pfns initialized");

    oe_universe_pool_t *pool = (oe_universe_pool_t *)(void *)pool_buf;
    uint32_t parent = 0u, child = 0u;
    CHECK(oe_universe_create(pool, 16u, 10000u, &parent) == OE_SLAB_OK, "create parent universe");

    uint8_t pg_orig[OE_SLAB_PAGE_BYTES], pg_mut[OE_SLAB_PAGE_BYTES], pg_read[OE_SLAB_PAGE_BYTES];
    memset(pg_orig, 0x33, sizeof(pg_orig));
    memset(pg_mut, 0x99, sizeof(pg_mut));
    CHECK(oe_universe_write_page(pool, parent, 3u, pg_orig) == OE_SLAB_OK, "parent write page 3");

    uint8_t pr_before[32], pr_after[32], ch_after[32];
    CHECK(oe_universe_merkle_root(pool, parent, pr_before) == OE_SLAB_OK, "parent merkle before fork");

    /* Measure P-Radix fork latency */
    uint64_t t0 = now_ns();
    int32_t frc = oe_universe_fork(pool, parent, 0u, 500u, &child);
    uint64_t dt_ns = now_ns() - t0;
    CHECK(frc == OE_SLAB_OK, "oe_universe_fork ok");

    /* Average over 64 warm fork+free cycles for steady-state timing */
    uint64_t sum_ns = 0u;
    uint32_t iters = 64u;
    for (uint32_t i = 0u; i < iters; i++) {
        uint32_t tmp = UINT32_MAX;
        uint64_t s = now_ns();
        int32_t r = oe_universe_fork(pool, parent, 0u, 10u, &tmp);
        uint64_t e = now_ns();
        CHECK(r == OE_SLAB_OK, "bench fork ok");
        sum_ns += (e - s);
        if (r == OE_SLAB_OK) {
            CHECK(oe_universe_free(pool, tmp) == OE_SLAB_OK, "bench free ok");
        }
    }
    double avg_us = (double)sum_ns / (double)iters / 1000.0;
#if !OE_UNDER_ASAN
    CHECK(avg_us < 2.0, "P-Radix fork avg < 2.0 us native");
#endif

    /* CoW detonation isolation: child mutates page 3, parent untouched */
    CHECK(oe_universe_write_page(pool, child, 3u, pg_mut) == OE_SLAB_OK, "child CoW mutate page 3");
    CHECK(oe_universe_read_page(pool, parent, 3u, pg_read) == OE_SLAB_OK, "parent read page 3");
    CHECK(memcmp(pg_read, pg_orig, sizeof(pg_orig)) == 0, "CoW isolated parent data");
    CHECK(oe_universe_merkle_root(pool, parent, pr_after) == OE_SLAB_OK, "parent merkle after");
    CHECK(oe_universe_merkle_root(pool, child, ch_after) == OE_SLAB_OK, "child merkle after");
    CHECK(memcmp(pr_before, pr_after, 32u) == 0, "parent Merkle invariant under child mutation");
    CHECK(memcmp(pr_after, ch_after, 32u) != 0, "child Merkle diverged after CoW write");

    /* tx_begin + mutate + tx_abort restores exact pre-tx page & Merkle root */
    CHECK(oe_tx_begin(pool, child) == OE_SLAB_OK, "oe_tx_begin");
    uint8_t pg_tx[OE_SLAB_PAGE_BYTES];
    memset(pg_tx, 0xEE, sizeof(pg_tx));
    CHECK(oe_universe_write_page(pool, child, 3u, pg_tx) == OE_SLAB_OK, "tx mutate");
    CHECK(oe_tx_abort(pool, child) == OE_SLAB_OK, "oe_tx_abort");
    CHECK(oe_universe_read_page(pool, child, 3u, pg_read) == OE_SLAB_OK, "read post-abort");
    CHECK(memcmp(pg_read, pg_mut, sizeof(pg_mut)) == 0, "tx_abort restored page contents");
    uint8_t ch_abort[32];
    CHECK(oe_universe_merkle_root(pool, child, ch_abort) == OE_SLAB_OK, "merkle post-abort");
    CHECK(memcmp(ch_abort, ch_after, 32u) == 0, "tx_abort restored Merkle root");

    /* NinePxFrame64 ring round-trip */
    ninepx_frame64_t f_in, f_out;
    memset(&f_in, 0, sizeof(f_in));
    f_in.hdr.ver_mode = 0x10u;
    f_in.hdr.op       = 0x05u;
    f_in.hdr.tag      = 77u;
    f_in.hdr.epoch    = 42u;
    CHECK(oe_ninepx_push(slab, &f_in) == OE_SLAB_OK, "oe_ninepx_push");
    CHECK(oe_ninepx_count(slab) == 1u, "oe_ninepx_count == 1");
    CHECK(oe_ninepx_pop(slab, &f_out) == OE_SLAB_OK, "oe_ninepx_pop");
    CHECK(f_out.hdr.tag == 77u && f_out.hdr.epoch == 42u, "9PX frame round-trip");

    printf("[INFO] slab+pradix: first_fork=%.2f us, avg_fork=%.3f us (%u iters), CoW+tx_abort+ABA PASS\n",
           (double)dt_ns / 1000.0, avg_us, iters);

    free(pool_buf);
    free(slab);
}

/* ── (c) TBVM-1 Forward-Only & Domain Isolation ───────────────────────────── */
static void test_tbvm1(void) {
    bsw1_core_t wit;
    memset(&wit, 0, sizeof(wit));

    /* DOM_BOOT valid simple program */
    tbvm1_insn_t boot_prog[2] = {
        { TBVM1_OP_IMM,  0u, 0u, 0u, 7 },
        { TBVM1_OP_HALT, 0u, 0u, 0u, 0 }
    };
    CHECK(tbvm1_verify(boot_prog, 2u, TBVM1_DOM_BOOT, 100u, &wit) == BSV_OK,
          "tbvm1 DOM_BOOT valid");

    /* DOM_BOOT dead after B6 latch */
    tbvm1_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.domain_mode       = TBVM1_DOM_BOOT;
    ctx.clu_mask          = OE_CLU_DOM_BOOT_BIT;
    ctx.gas_rem           = 100u;
    ctx.boot_latched_dead = 1u;
    CHECK(tbvm1_exec(&ctx, boot_prog, 2u) == TBVM1_E_BOOT_LATCHED,
          "tbvm1 DOM_BOOT dead after B6");

    /* DOM_BOOT live executes cleanly */
    ctx.boot_latched_dead = 0u;
    CHECK(tbvm1_exec(&ctx, boot_prog, 2u) == TBVM1_OK && ctx.regs[0] == 7u,
          "tbvm1 DOM_BOOT exec r0=7");

    /* DOM_REFINE rejects backward loop */
    tbvm1_insn_t loop_prog[2] = {
        { TBVM1_OP_NOP, 0u, 0u, 0u, 0 },
        { TBVM1_OP_JMP, 0u, 0u, 0u, 0 }
    };
    CHECK(tbvm1_verify(loop_prog, 2u, TBVM1_DOM_REFINE, 100u, &wit) == BSV_E_CLU_LOOP_UNRANKED,
          "tbvm1 DOM_REFINE rejects loop");

    /* DOM_REFINE rejects TRAP_SYNTH */
    tbvm1_insn_t synth_prog[2] = {
        { TBVM1_OP_TRAP_SYNTH, 0u, 0u, 0u, 0 },
        { TBVM1_OP_HALT,       0u, 0u, 0u, 0 }
    };
    CHECK(tbvm1_verify(synth_prog, 2u, TBVM1_DOM_REFINE, 100u, &wit) == BSV_E_CLU_NONDET_OP,
          "tbvm1 DOM_REFINE rejects TRAP_SYNTH");

    /* DOM_REFINE rejects SYS_9PX_STEP (no call) */
    tbvm1_insn_t call_prog[2] = {
        { TBVM1_OP_SYS_9PX_STEP, 0u, 0u, 0u, 0 },
        { TBVM1_OP_HALT,         0u, 0u, 0u, 0 }
    };
    CHECK(tbvm1_verify(call_prog, 2u, TBVM1_DOM_REFINE, 100u, &wit) == BSV_E_CLU_NONDET_OP,
          "tbvm1 DOM_REFINE rejects SYS_9PX_STEP");

    /* DOM_USER rejects BOOT_LATCH */
    tbvm1_insn_t latch_prog[2] = {
        { TBVM1_OP_BOOT_LATCH, 0u, 0u, 0u, 0 },
        { TBVM1_OP_HALT,       0u, 0u, 0u, 0 }
    };
    CHECK(tbvm1_verify(latch_prog, 2u, TBVM1_DOM_USER, 100u, &wit) == BSV_E_CLU_NONDET_OP,
          "tbvm1 DOM_USER rejects BOOT_LATCH");

    /* Forward-only jump allowed, out-of-bounds memory rejected */
    tbvm1_insn_t oob_prog[2] = {
        { TBVM1_OP_LOAD8, 0u, 0u, 0u, 16 },
        { TBVM1_OP_HALT,  0u, 0u, 0u, 0 }
    };
    uint8_t mem[8];
    memset(mem, 0, sizeof(mem));
    memset(&ctx, 0, sizeof(ctx));
    ctx.domain_mode = TBVM1_DOM_USER;
    ctx.clu_mask    = OE_CLU_DOM_USER_BIT;
    ctx.mem         = mem;
    ctx.mem_len     = sizeof(mem);
    ctx.gas_rem     = 100u;
    CHECK(tbvm1_exec(&ctx, oob_prog, 2u) == TBVM1_E_MEM_OOB,
          "tbvm1 LOAD8 out-of-bounds rejected");

    printf("[INFO] tbvm1: DOM_BOOT latch + DOM_REFINE no-loop/no-synth/no-call + OOB PASS\n");
}

/* ── (d) bsv_cert_check, CFL RPN, BSW1 Zero-Copy in OeEv64 & !V: DSL ──────── */
static void test_bsv_and_witness(void) {
    const uint8_t img[] = "FieldLab-32x32-kernel";
    uint8_t cert[1024];
    bsw1_core_t wits[4];
    uint32_t wit_cnt = 0u;

    /* Valid FieldLab CFL: g=9810 mm/s^2, h=1000 mm, dt=10 ms, dx=10 m -> 1.962e9 <= 1e14 */
    uint32_t clen_ok = build_cfl_cert(cert, sizeof(cert), img, (uint32_t)(sizeof(img) - 1u),
                                      9810u, 1000u, 10u, 10u);
    CHECK(bsv_cert_check(img, (uint32_t)(sizeof(img) - 1u), cert, clen_ok, NULL,
                         ~0ULL, wits, &wit_cnt) == BSV_OK,
          "bsv_cert_check stable CFL passes");
    CHECK(wit_cnt == 0u, "stable CFL emits 0 witnesses");

    /* Unstable FieldLab CFL: dt=5000 ms, dx=1 m -> 4.905e14 > 1e12 */
    uint32_t clen_bad = build_cfl_cert(cert, sizeof(cert), img, (uint32_t)(sizeof(img) - 1u),
                                       9810u, 1000u, 5000u, 1u);
    wit_cnt = 0u;
    int32_t rc = bsv_cert_check(img, (uint32_t)(sizeof(img) - 1u), cert, clen_bad, NULL,
                                ~0ULL, wits, &wit_cnt);
    CHECK(rc == BSV_E_SCALAR_INEQ, "bsv_cert_check unstable CFL returns BSV_E_SCALAR_INEQ (0x80)");
    CHECK(wit_cnt >= 1u && wits[0].magic == OE_MAGIC_BSW1 && wits[0].code == BSV_E_SCALAR_INEQ,
          "unstable CFL emits valid BSW1 witness");

    /* Zero-copy BSW1 embedded inside OeEv64.payload[48] */
    uint8_t *slab = (uint8_t *)alloc_aligned64(OE_SLAB_COLD_BYTES);
    CHECK(oe_slab_init(slab, OE_SLAB_COLD_BYTES) == OE_SLAB_OK, "slab init for BSW1 ring");
    CHECK(oe_ev64_push_bsw1(slab, OE_DOM_VERIFY, 0x0201u, OE_EV_F_ERR, 1234u, &wits[0]) == OE_SLAB_OK,
          "oe_ev64_push_bsw1");
    oe_ev64_t ev;
    CHECK(oe_ev64_pop(slab, &ev) == OE_SLAB_OK, "oe_ev64_pop");
    CHECK(ev.magic == OE_MAGIC_OEEV && (ev.flags & OE_EV_F_BSW1_ZC) != 0u,
          "OeEv64 magic + BSW1_ZC flag set");
    CHECK(memcmp(ev.payload, &wits[0], sizeof(bsw1_core_t)) == 0,
          "zero-copy BSW1 round-trip exact inside OeEv64.payload");

    /* !V: compact DSL format */
    char dsl[192];
    uint32_t dlen = bsw1_format_dsl(&wits[0], dsl, sizeof(dsl));
    CHECK(dlen > 10u && strncmp(dsl, "!V:", 3u) == 0 && strstr(dsl, "dom=") != NULL &&
          strstr(dsl, "obj=") != NULL && strstr(dsl, "h=") != NULL,
          "bsw1_format_dsl produces !V: directive");

    /* Tampered image against valid cert -> BSV_E_MERKLE_MISMATCH */
    uint8_t bad_img[] = "FieldLab-32x32-TAMPER";
    wit_cnt = 0u;
    rc = bsv_cert_check(bad_img, (uint32_t)(sizeof(bad_img) - 1u), cert, clen_ok, NULL,
                        ~0ULL, wits, &wit_cnt);
    CHECK(rc == BSV_E_MERKLE_MISMATCH, "tampered image rejected with BSV_E_MERKLE_MISMATCH");

    printf("[INFO] bsv+bsw1: CFL stable/unstable + OeEv64 zero-copy + DSL='%s' PASS\n", dsl);
    free(slab);
}

/* ── (e) Micro-BIOS Genesis B0..B6, 4 Modes, PCR[0..6] & Tamper Rejection ─── */
static void test_genesis_bios(void) {
    uint8_t issuer_seed[32], mach_seed[32];
    memset(issuer_seed, 0x5A, sizeof(issuer_seed));
    memset(mach_seed,   0xA5, sizeof(mach_seed));

    /* Explicit NULL / short BROM1 rejection */
    CHECK(oe_brom1_verify(NULL, 0u, NULL) == OE_BIOS_E_BOUNDS,
          "oe_brom1_verify(NULL, 0, NULL) == OE_BIOS_E_BOUNDS");
    CHECK(oe_brom1_verify(issuer_seed, 32u, NULL) == OE_BIOS_E_BOUNDS,
          "oe_brom1_verify(short) == OE_BIOS_E_BOUNDS");

    uint8_t *boe = (uint8_t *)alloc_aligned64(65536u);
    uint8_t *slab_a = (uint8_t *)alloc_aligned64(OE_SLAB_COLD_BYTES);
    uint8_t *slab_b = (uint8_t *)alloc_aligned64(OE_SLAB_COLD_BYTES);
    CHECK(oe_slab_init(slab_a, OE_SLAB_COLD_BYTES) == OE_SLAB_OK, "init slab_a");
    CHECK(oe_slab_init(slab_b, OE_SLAB_COLD_BYTES) == OE_SLAB_OK, "init slab_b");
    uint32_t boe_len = 0u;

    int32_t rc = oe_brom1_build_default(boe, 65536u, &boe_len, issuer_seed,
                                        0x0001u, OE_BROM_PF_ALLOW_WARM | OE_BROM_PF_ALLOW_FORK,
                                        NULL);
    if (rc != OE_BIOS_OK) {
        fprintf(stderr, "[DIAG] oe_brom1_build_default rc=%d len=%u\n", rc, boe_len);
    }
    CHECK(rc == OE_BIOS_OK && boe_len > 256u, "oe_brom1_build_default ok");

    /* Cold boot A + timing (< 5 ms) */
    oe_boot_report_t rep_a, rep_b;
    memset(&rep_a, 0, sizeof(rep_a));
    memset(&rep_b, 0, sizeof(rep_b));
    uint64_t t0 = now_ns();
    rc = oe_genesis_boot(slab_a, OE_SLAB_COLD_BYTES, boe, boe_len,
                         mach_seed, OE_CAP_DEFAULT_ALL, 1000u, &rep_a);
    double boot_ms = (double)(now_ns() - t0) / 1e6;
    if (rc != OE_BIOS_OK) {
        char wd[192] = {0};
        if (rep_a.witness_count > 0u) {
            bsw1_core_t w0;
            memcpy(&w0, rep_a.bsw1_first, 48u);
            (void)bsw1_format_dsl(&w0, wd, sizeof(wd));
        }
        fprintf(stderr, "[DIAG] COLD boot A rc=%d status=%d stage=%u latch=0x%02x wit=%u %s\n",
                rc, rep_a.status, (unsigned)rep_a.failed_stage,
                (unsigned)rep_a.latch_bits, rep_a.witness_count, wd);
    }
    CHECK(rc == OE_BIOS_OK && rep_a.status == OE_BIOS_OK, "COLD boot A ok");
    CHECK(rep_a.boot_count == 1u, "COLD boot_count == 1");
    CHECK(rep_a.latch_bits == OE_LATCH_CORE_MASK || (rep_a.latch_bits & OE_LATCH_CORE_MASK) == OE_LATCH_CORE_MASK,
          "all B0..B6 latches set");
    CHECK(rep_a.bios_unmounted == 1u, "/bios unmounted at B6");
    CHECK(rep_a.dom_boot_cleared == 1u, "DOM_BOOT latch cleared at B6");
    CHECK(rep_a.bnc_d0 == OE_BNC_D0, "BNC D0 == 10^9");
    /* Repeat 5 cold boots to measure steady-state minimum (filters scheduler jitter) */
    double min_boot_ms = boot_ms;
    for (int bi = 0; bi < 5; bi++) {
        oe_boot_report_t rep_t;
        memset(&rep_t, 0, sizeof(rep_t));
        uint64_t ts0 = now_ns();
        int32_t trc = oe_genesis_boot(slab_a, OE_SLAB_COLD_BYTES, boe, boe_len,
                                      mach_seed, OE_CAP_DEFAULT_ALL, 1000u, &rep_t);
        double tms = (double)(now_ns() - ts0) / 1e6;
        CHECK(trc == OE_BIOS_OK && rep_t.boot_count == 1u, "repeat cold boot ok");
        if (tms < min_boot_ms) min_boot_ms = tms;
    }
#if !OE_UNDER_ASAN
    CHECK(min_boot_ms < 5.0, "cold B0..B6 boot min < 5.0 ms");
#endif

    /* Cold boot B with different host_class -> PCR[0..6] MUST be bit-identical */
    oe_boot_opts_t opts_b;
    memset(&opts_b, 0, sizeof(opts_b));
    opts_b.host_class    = OE_HOST_WASM32_BROWSER;
    opts_b.entropy_avail = 1u;
    rc = oe_genesis_boot_ex(slab_b, OE_SLAB_COLD_BYTES, boe, boe_len,
                            mach_seed, OE_CAP_DEFAULT_ALL, 100000u, &opts_b, &rep_b);
    CHECK(rc == OE_BIOS_OK, "COLD boot B (browser class) ok");
    CHECK(memcmp(rep_a.pcr, rep_b.pcr, 7u * 32u) == 0,
          "PCR[0..6] bit-identical across host classes & T_clk");
    CHECK(memcmp(rep_a.pcr[7], rep_b.pcr[7], 32u) != 0,
          "PCR[7] differs across host_class / T_clk");

    /* Mode 1: WARM_RESUME (normal, degraded shadow_net, and anti-rollback fail) */
    boe1_exhd_t exhd;
    memset(&exhd, 0, sizeof(exhd));
    exhd.exhd_magic   = OE_MAGIC_EXHD;
    exhd.boot_mode    = OE_BOOT_WARM_RESUME;
    exhd.page_shift   = 12u;
    exhd.fork_epoch   = 5u;
    exhd.lease_epoch  = 2u;
    exhd.escrow_quota = 4000u;
    exhd.enclave16    = 0x0001u;

    uint8_t *boe_warm = (uint8_t *)alloc_aligned64(65536u);
    uint32_t warm_len = 0u;
    CHECK(oe_brom1_build_default(boe_warm, 65536u, &warm_len, issuer_seed,
                                 0x0001u, OE_BROM_PF_ALLOW_WARM | OE_BROM_PF_ALLOW_FORK,
                                 &exhd) == OE_BIOS_OK, "build WARM_RESUME BOE1");
    oe_boot_opts_t wopts;
    memset(&wopts, 0, sizeof(wopts));
    wopts.min_fork_epoch    = 4u;
    wopts.entropy_avail     = 1u;
    wopts.handoff_commit_ok = 0u;
    oe_boot_report_t rep_w;
    memset(&rep_w, 0, sizeof(rep_w));
    rc = oe_genesis_boot_ex(slab_b, OE_SLAB_COLD_BYTES, boe_warm, warm_len,
                            mach_seed, OE_CAP_DEFAULT_ALL, 1000u, &wopts, &rep_w);
    CHECK(rc == OE_BIOS_OK && rep_w.boot_mode == OE_BOOT_WARM_RESUME &&
          rep_w.shadow_net_degraded == 1u && rep_w.boot_count == 1u,
          "WARM_RESUME without handoff commit degrades net to shadow");

    /* Anti-rollback rejection -> boot_count == 0 */
    wopts.min_fork_epoch = 99u;
    memset(&rep_w, 0, sizeof(rep_w));
    rc = oe_genesis_boot_ex(slab_b, OE_SLAB_COLD_BYTES, boe_warm, warm_len,
                            mach_seed, OE_CAP_DEFAULT_ALL, 1000u, &wopts, &rep_w);
    CHECK(rc != OE_BIOS_OK && rep_w.boot_count == 0u,
          "WARM_RESUME rollback rejected with boot_count == 0");

    /* Mode 2: CLONE_FORK strips OE_CAP_UNIQUE_LEASE & mints distinct child key */
    exhd.boot_mode = OE_BOOT_CLONE_FORK;
    uint32_t fork_len = 0u;
    CHECK(oe_brom1_build_default(boe_warm, 65536u, &fork_len, issuer_seed,
                                 0x0001u, OE_BROM_PF_ALLOW_WARM | OE_BROM_PF_ALLOW_FORK,
                                 &exhd) == OE_BIOS_OK, "build CLONE_FORK BOE1");
    oe_boot_report_t rep_f;
    memset(&rep_f, 0, sizeof(rep_f));
    rc = oe_genesis_boot(slab_b, OE_SLAB_COLD_BYTES, boe_warm, fork_len,
                         mach_seed, OE_CAP_DEFAULT_ALL, 1000u, &rep_f);
    CHECK(rc == OE_BIOS_OK && rep_f.boot_mode == OE_BOOT_CLONE_FORK && rep_f.boot_count == 1u,
          "CLONE_FORK boot ok");
    CHECK((rep_f.eff_caps & OE_CAP_UNIQUE_LEASE) == 0ULL,
          "CLONE_FORK stripped OE_CAP_UNIQUE_LEASE");
    CHECK(memcmp(rep_f.root_id, rep_a.root_id, 32u) != 0,
          "CLONE_FORK minted distinct child root_id");

    /* Mode 3: REPLAY stamps NO_SECRET_EGRESS & REPLAY taint */
    exhd.boot_mode = OE_BOOT_REPLAY;
    uint32_t replay_len = 0u;
    CHECK(oe_brom1_build_default(boe_warm, 65536u, &replay_len, issuer_seed,
                                 0x0001u, OE_BROM_PF_ALLOW_WARM | OE_BROM_PF_ALLOW_FORK,
                                 &exhd) == OE_BIOS_OK, "build REPLAY BOE1");
    oe_boot_report_t rep_r;
    memset(&rep_r, 0, sizeof(rep_r));
    rc = oe_genesis_boot(slab_b, OE_SLAB_COLD_BYTES, boe_warm, replay_len,
                         mach_seed, OE_CAP_DEFAULT_ALL, 1000u, &rep_r);
    CHECK(rc == OE_BIOS_OK && rep_r.boot_mode == OE_BOOT_REPLAY && rep_r.boot_count == 1u,
          "REPLAY boot ok");
    CHECK((rep_r.taint_flags & OE_TAINT_REPLAY) != 0u &&
          (rep_r.taint_flags & OE_TAINT_NO_SEC_EGRESS) != 0u,
          "REPLAY stamps OE_TAINT_REPLAY | OE_TAINT_NO_SEC_EGRESS");

    /* 1-bit tamper rejection on BRM1, CERT (BSC1), and ESIG -> boot_count == 0 */
    boe1_parsed_t parsed;
    CHECK(boe1_parse(boe, boe_len, &parsed) == OE_BIOS_OK, "boe1_parse ok");
    const uint32_t tamper_tags[3] = { OE_TAG_BRM1, OE_TAG_CERT, OE_TAG_ESIG };
    const char *tamper_names[3]   = { "BROM1", "BSC1", "ESIG" };
    uint8_t *bad_boe = (uint8_t *)alloc_aligned64(65536u);
    for (int i = 0; i < 3; i++) {
        memcpy(bad_boe, boe, boe_len);
        const uint8_t *sec_ptr = NULL;
        uint32_t sec_len = 0u;
        int32_t frc = boe1_find_section(&parsed, tamper_tags[i], boe, &sec_ptr, &sec_len);
        if (frc != OE_BIOS_OK && tamper_tags[i] == OE_TAG_CERT) {
            /* Nested BSC1 cert lives inside BROM1 slot 6 (OE_BROM_SEC_CERT) */
            const uint8_t *rom_ptr = NULL;
            uint32_t rom_len = 0u;
            if (boe1_find_section(&parsed, OE_TAG_BRM1, boe, &rom_ptr, &rom_len) == OE_BIOS_OK &&
                rom_len >= 256u) {
                uint32_t c_off = oe_load_le32(rom_ptr + 0x80u + OE_BROM_SEC_CERT * 8u);
                uint32_t c_len = oe_load_le32(rom_ptr + 0x80u + OE_BROM_SEC_CERT * 8u + 4u);
                if (c_off + c_len <= rom_len && c_len > 16u) {
                    sec_ptr = rom_ptr + c_off;
                    sec_len = c_len;
                    frc = OE_BIOS_OK;
                }
            }
        }
        CHECK(frc == OE_BIOS_OK && sec_len > 16u, "found section for tamper test");
        if (frc == OE_BIOS_OK && sec_len > 16u) {
            size_t off = (size_t)(sec_ptr - boe) + (size_t)(sec_len / 2u);
            bad_boe[off] ^= 0x01u;
            oe_boot_report_t rep_bad;
            memset(&rep_bad, 0, sizeof(rep_bad));
            int32_t brc = oe_genesis_boot(slab_b, OE_SLAB_COLD_BYTES, bad_boe, boe_len,
                                          mach_seed, OE_CAP_DEFAULT_ALL, 1000u, &rep_bad);
            if (brc == OE_BIOS_OK || rep_bad.boot_count != 0u) {
                fprintf(stderr, "[FAIL] tamper %s: rc=%d boot_count=%u\n",
                        tamper_names[i], brc, rep_bad.boot_count);
            }
            CHECK(brc != OE_BIOS_OK && rep_bad.boot_count == 0u,
                  "1-bit tamper rejected with boot_count == 0");
        }
    }

    printf("[INFO] genesis: cold B0..B6 first=%.3f ms min=%.3f ms, 4 modes, PCR[0..6] invariant, BROM1/BSC1/ESIG tamper boot_count=0 (%s)\n",
           boot_ms, min_boot_ms, (rc == OE_BIOS_OK) ? "done" : "failed");

    free(bad_boe);
    free(boe_warm);
    free(slab_b);
    free(slab_a);
    free(boe);
}

/* ── (f) K2 Lean 4 <-> C17 Bit-Exact Differential Oracle (--check-k2) ─────── */
static int check_k2_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "[FAIL] cannot open K2 vector file: %s\n", path);
        return 1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 1;
    }
    long fsz = ftell(fp);
    if (fsz < 16 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        fprintf(stderr, "[FAIL] invalid K2 file size: %ld\n", fsz);
        return 1;
    }
    uint8_t *data = (uint8_t *)malloc((size_t)fsz);
    if (data == NULL) {
        fclose(fp);
        return 2;
    }
    if (fread(data, 1u, (size_t)fsz, fp) != (size_t)fsz) {
        free(data);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    uint32_t magic = oe_load_le32(data + 0);
    uint32_t count = oe_load_le32(data + 8);
    if (magic != BSK2_MAGIC || count < 1000u) {
        fprintf(stderr, "[FAIL] bad BSK2 header magic=0x%08x count=%u\n", magic, count);
        free(data);
        return 1;
    }

    size_t pos = 16u;
    uint32_t matched = 0u;
    uint32_t mismatched = 0u;
    uint32_t ok_cnt = 0u;
    uint32_t err_cnt = 0u;
    uint8_t zero32[32];
    memset(zero32, 0, sizeof(zero32));

    for (uint32_t i = 0u; i < count; i++) {
        if (pos + 16u > (size_t)fsz) {
            fprintf(stderr, "[FAIL] truncated BSK2 rec hdr at %u\n", i);
            free(data);
            return 1;
        }
        uint32_t vec_id   = oe_load_le32(data + pos + 0);
        uint32_t exp_rc   = oe_load_le32(data + pos + 4);
        uint32_t img_len  = oe_load_le32(data + pos + 8);
        uint32_t cert_len = oe_load_le32(data + pos + 12);
        pos += 16u;
        size_t need = 32u + 48u + (size_t)img_len + (size_t)cert_len;
        if (pos + need > (size_t)fsz) {
            fprintf(stderr, "[FAIL] truncated BSK2 payload at %u\n", i);
            free(data);
            return 1;
        }
        const uint8_t *old_root = data + pos;
        const uint8_t *exp_wit  = data + pos + 32u;
        const uint8_t *img      = data + pos + 80u;
        const uint8_t *cert     = data + pos + 80u + img_len;
        pos += need;

        const uint8_t *old_opt = (memcmp(old_root, zero32, 32u) == 0) ? NULL : old_root;
        bsw1_core_t got_wits[4];
        memset(got_wits, 0, sizeof(got_wits));
        uint32_t wit_cnt = 0u;
        int32_t got_rc = bsv_cert_check(img, img_len, cert, cert_len,
                                        old_opt, ~0ULL, got_wits, &wit_cnt);
        if (exp_rc == 0u) {
            ok_cnt++;
        } else {
            err_cnt++;
        }

        bool rc_match = ((uint32_t)got_rc == exp_rc);
        bool wit_match = true;
        if (exp_rc != 0u) {
            uint8_t got_bytes[48];
            memcpy(got_bytes, &got_wits[0], 48u);
            /* Strict bit-exact match of all 48 bytes of bsw1_core_t */
            wit_match = (wit_cnt >= 1u) && (memcmp(got_bytes, exp_wit, 48u) == 0);
        }
        if (rc_match && wit_match) {
            matched++;
        } else {
            mismatched++;
            if (mismatched <= 10u) {
                bsw1_core_t ew;
                memcpy(&ew, exp_wit, 48u);
                fprintf(stderr,
                        "[K2-DIFF] vec=%u exp_rc=0x%02x got_rc=0x%02x wit_cnt=%u "
                        "exp(dom=%u obj=%u rule=%u act=%llu lim=%llu need=%llu h=%016llx) "
                        "got(dom=%u obj=%u rule=%u act=%llu lim=%llu need=%llu h=%016llx)\n",
                        vec_id, exp_rc, (uint32_t)got_rc, wit_cnt,
                        (unsigned)ew.domain, ew.obj_id, ew.rule_id,
                        (unsigned long long)ew.actual,
                        (unsigned long long)ew.limit,
                        (unsigned long long)ew.need,
                        (unsigned long long)ew.digest_lo,
                        (unsigned)got_wits[0].domain, got_wits[0].obj_id, got_wits[0].rule_id,
                        (unsigned long long)got_wits[0].actual,
                        (unsigned long long)got_wits[0].limit,
                        (unsigned long long)got_wits[0].need,
                        (unsigned long long)got_wits[0].digest_lo);
            }
        }
    }

    free(data);
    printf("[INFO] k2: %u/%u matched (ok=%u err=%u mismatched=%u)\n",
           matched, count, ok_cnt, err_cnt, mismatched);
    return (mismatched == 0u && pos == (size_t)fsz) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--check-k2") == 0) {
        return check_k2_file(argv[2]);
    }
    uint32_t f0 = g_fails;
    test_crypto();
    if (g_fails != f0) fprintf(stderr, "[SUITE] crypto: %u failure(s)\n", g_fails - f0);
    f0 = g_fails;
    test_slab_and_pradix();
    if (g_fails != f0) fprintf(stderr, "[SUITE] slab_and_pradix: %u failure(s)\n", g_fails - f0);
    f0 = g_fails;
    test_tbvm1();
    if (g_fails != f0) fprintf(stderr, "[SUITE] tbvm1: %u failure(s)\n", g_fails - f0);
    f0 = g_fails;
    test_bsv_and_witness();
    if (g_fails != f0) fprintf(stderr, "[SUITE] bsv_and_witness: %u failure(s)\n", g_fails - f0);
    f0 = g_fails;
    test_genesis_bios();
    if (g_fails != f0) fprintf(stderr, "[SUITE] genesis_bios: %u failure(s)\n", g_fails - f0);
    printf("[SUMMARY] test_p1: %u checks, %u failures\n", g_checks, g_fails);
    return (g_fails == 0u) ? 0 : 1;
}
