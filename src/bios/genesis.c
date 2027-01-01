/*
 * bootstrap v0.1 — Stage-0 Micro-BIOS Genesis Engine (B0..B6) & BROM1 Verifier
 * Self-contained TCB: ZERO slab.c/P-Radix, ZERO x25519/xchacha, ZERO ed25519_sign
 * Dual PCR[0..7] (PCR[0..6] cross-platform bit-identical, PCR[7] host/mode taint)
 * Freestanding ISO C17 · zero malloc · zero libc · zero float · zero raw slab ptrs
 */
#include "oe_bios.h"
#include "oe_crypto.h"
#include "oe_slab.h"
#include "oe_vm.h"

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define G_LE 1
#else
#define G_LE 0
#endif

static __attribute__((noinline)) void g_cpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d;
    const uint8_t *sp = (const uint8_t *)s;
    while (n-- != 0u) *dp++ = *sp++;
}

static __attribute__((noinline)) void g_set(void *d, uint8_t v, size_t n) {
    uint8_t *dp = (uint8_t *)d;
    while (n-- != 0u) *dp++ = v;
}

static uint16_t g_r16(const uint8_t *p) {
#if G_LE
    uint16_t v; __builtin_memcpy(&v, p, 2u); return v;
#else
    return oe_load_le16(p);
#endif
}
static uint32_t g_r32(const uint8_t *p) {
#if G_LE
    uint32_t v; __builtin_memcpy(&v, p, 4u); return v;
#else
    return oe_load_le32(p);
#endif
}
static uint64_t g_r64(const uint8_t *p) {
#if G_LE
    uint64_t v; __builtin_memcpy(&v, p, 8u); return v;
#else
    return oe_load_le64(p);
#endif
}
static void g_w16(uint8_t *p, uint16_t v) {
#if G_LE
    __builtin_memcpy(p, &v, 2u);
#else
    oe_store_le16(p, v);
#endif
}
static void g_w32(uint8_t *p, uint32_t v) {
#if G_LE
    __builtin_memcpy(p, &v, 4u);
#else
    oe_store_le32(p, v);
#endif
}
static void g_w64(uint8_t *p, uint64_t v) {
#if G_LE
    __builtin_memcpy(p, &v, 8u);
#else
    oe_store_le64(p, v);
#endif
}

static __attribute__((noinline)) uint32_t g_crc_m(const uint8_t *b, uint32_t len, uint32_t off) {
    static const uint8_t z4[4] = { 0u, 0u, 0u, 0u };
    return oe_crc32c(oe_crc32c(oe_crc32c(0u, b, off), z4, 4u),
                     b + off + 4u, len - off - 4u);
}

/* Exact overflow-free ceil(a * b / d) for all uint64_t — zero mul64 / __multi3 */
static __attribute__((noinline)) bool g_div_ceil(uint64_t a, uint64_t b, uint64_t d, uint64_t *o) {
    if (d == 0u) return false;
    uint64_t hi = 0u, lo = 0u, q = 0u;
    for (uint32_t i = 64u; i-- != 0u; ) {
        hi = (hi << 1) | (lo >> 63);
        lo <<= 1;
        if (((b >> i) & 1u) != 0u) {
            uint64_t t = lo + a;
            hi += (uint64_t)(t < lo);
            lo = t;
        }
    }
    if (hi >= d) return false;
    for (uint32_t i = 64u; i-- != 0u; ) {
        uint64_t cy = hi >> 63;
        hi = (hi << 1) | (lo >> 63);
        lo <<= 1;
        q <<= 1;
        if (cy != 0u || hi >= d) { hi -= d; q |= 1u; }
    }
    if (hi != 0u) {
        if (q == UINT64_MAX) return false;
        q++;
    }
    *o = q;
    return true;
}

static __attribute__((noinline)) void g_b3(const char *t, size_t tl,
                                           const void *a, size_t al,
                                           const void *b, size_t bl, uint8_t out[32]) {
    oe_blake3_hasher_t h;
    oe_blake3_init(&h);
    oe_blake3_update(&h, (const uint8_t *)t, tl);
    if (al != 0u) oe_blake3_update(&h, a, al);
    if (bl != 0u) oe_blake3_update(&h, b, bl);
    oe_blake3_finalize(&h, out, 32u);
}

static __attribute__((noinline)) void g_ev(uint8_t *slab, uint32_t cap,
                                           uint16_t kind, uint8_t flags,
                                           uint32_t tick, const void *pay, size_t pl,
                                           oe_boot_report_t *rep) {
    oe_ring_hdr_t *rh = (oe_ring_hdr_t *)(void *)(slab + OE_SLAB_OFF_EV_RING_HDR);
    uint32_t so = rh->slots_off.q8 << 3, ns = rh->mask + 1u;
    if (cap < OE_SLAB_OFF_EV_SLOTS + OE_SLAB_PAGE_BYTES || rh->magic != OE_MAGIC_RNG1 ||
        rh->slot_bytes != 64u || so > cap || (ns << 6) > cap - so) return;
    if ((uint32_t)(rh->head - rh->tail) >= ns) { rh->dropped++; return; }
    uint8_t *s = slab + so + ((rh->head & rh->mask) << 6);
    g_set(s, 0u, 64u);
    g_w32(s, OE_MAGIC_OEEV); s[4] = OE_DOM_BIOS; s[5] = flags;
    g_w16(s + 6u, kind); g_w32(s + 8u, ++rep->events_emitted); g_w32(s + 12u, tick);
    g_cpy(s + 16u, pay, pl);
    rh->head++;
}

static __attribute__((noinline)) void g_wit(uint8_t *slab, uint32_t cap,
                                            const bsw1_core_t *w, oe_boot_report_t *rep) {
    if (rep->witness_count++ == 0u) g_cpy(rep->bsw1_first, w, 48u);
    g_ev(slab, cap, OE_BEV_B2_PROOF_FAIL,
         (uint8_t)(OE_EV_F_ERR | OE_EV_F_CRIT | OE_EV_F_BSW1_ZC), 2u, w, 48u, rep);
}

static __attribute__((noinline)) void g_seal(uint8_t *slab, uint32_t cap,
                                             oe_boot_report_t *rep, uint8_t idx,
                                             const void *pd, size_t pl, size_t evl) {
    uint8_t hdr[33]; hdr[0] = idx; g_cpy(hdr + 1u, rep->pcr[idx], 32u);
    g_b3("PCR-EXT-V1", 10u, hdr, 33u, pd, pl, rep->pcr[idx]);
    if (idx < 6u) rep->latch_bits |= (uint8_t)(1u << idx);
    if (evl != 0u) g_ev(slab, cap, (uint16_t)(OE_BEV_B0_POST + idx), OE_EV_F_DET, idx, pd, evl, rep);
}

/* ── Acyclic BROM1 Digest & Header Verification ───────────────────────────── */
int32_t oe_brom1_compute_digests(const uint8_t *rom, uint32_t rom_len,
                                 uint8_t out_core[32], uint8_t out_rom[32]) {
    if (rom == NULL || out_core == NULL || out_rom == NULL ||
        rom_len < 256u || g_r32(rom + 0x18u) != OE_BROM1_SEC_COUNT) return OE_BIOS_E_BOUNDS;
    uint8_t lv[8][32];
    for (uint32_t i = 0u; i < 8u; i++) {
        uint32_t off = g_r32(rom + 0x80u + i * 8u), len = g_r32(rom + 0x84u + i * 8u);
        if (off < 256u || off > rom_len || len > rom_len - off) return OE_BIOS_E_BOUNDS;
        uint8_t m8[8]; g_w32(m8, i); g_w32(m8 + 4u, len);
        g_b3("BROM1-SEC-V1", 12u, m8, 8u, rom + off, len, lv[i]);
    }
    static const uint8_t seg[4][2] = { { 0u, 0x34u }, { 0x38u, 8u }, { 0x80u, 48u }, { 0xC0u, 64u } };
    oe_blake3_hasher_t h;
    oe_blake3_init(&h);
    oe_blake3_update(&h, (const uint8_t *)"BROM1-CORE-V1", 13u);
    for (uint32_t i = 0u; i < 4u; i++) oe_blake3_update(&h, rom + seg[i][0], seg[i][1]);
    oe_blake3_update(&h, lv[0], 192u);
    oe_blake3_finalize(&h, out_core, 32u);
    for (uint32_t sz = 4u; sz != 0u; sz >>= 1) {
        for (uint32_t i = 0u; i < sz; i++) {
            g_b3("BROM1-NODE-V1", 13u, lv[i * 2u], 32u, lv[i * 2u + 1u], 32u, lv[i]);
        }
    }
    g_cpy(out_rom, lv[0], 32u);
    return OE_BIOS_OK;
}

int32_t oe_brom1_verify(const uint8_t *rom, uint32_t rom_len, brom1_hdr_t *out_hdr) {
    if (rom == NULL || rom_len < 256u || rom_len > 65536u || (rom_len & 63u) != 0u) {
        return OE_BIOS_E_BOUNDS;
    }
    if (g_r32(rom) != OE_MAGIC_BROM1) return OE_BIOS_E_MAGIC;
    if (rom[6] != OE_HASH_BLAKE3_256) return OE_BIOS_E_HASH_ALG;
    if (g_r16(rom + 4u) != OE_BROM1_VERSION || rom[7] < 1u || rom[7] > 3u ||
        g_r32(rom + 0xC0u) > OE_BROM1_SIGMA0_VER ||
        ((g_r32(rom + 0xC4u) - 1u) | (g_r32(rom + 0xC8u) - 1u) | (g_r32(rom + 0xCCu) - 1u)) != 0u) {
        return OE_BIOS_E_VERSION;
    }
    uint32_t ms = g_r32(rom + 0x0Cu), ma = g_r32(rom + 0x20u), xa = g_r32(rom + 0x28u);
    if (ms == 0u || ms > OE_BROM1_MAX_STEPS || g_r32(rom + 0x18u) != 8u ||
        g_r32(rom + 0x1Cu) != rom_len || (g_r32(rom + 0x24u) | g_r32(rom + 0x2Cu)) != 0u ||
        ma < OE_BROM1_MIN_ARENA || ((ma | xa) & 65535u) != 0u || xa < ma) {
        return OE_BIOS_E_BOUNDS;
    }
    uint32_t rz = 0u;
    for (uint32_t i = 0xE0u; i < 256u; i += 4u) rz |= g_r32(rom + i);
    if (rz != 0u) return OE_BIOS_E_VERSION;
    if (g_crc_m(rom, 256u, 0x34u) != g_r32(rom + 0x34u)) return OE_BIOS_E_CRC;
    for (uint32_t i = 0u; i < 8u; i++) {
        const uint8_t *ep = rom + 0x80u + i * 8u;
        uint32_t off = g_r32(ep), len = g_r32(ep + 4u);
        if (off < 256u || (off & 63u) != 0u || off > rom_len || len > rom_len - off) {
            return OE_BIOS_E_BOUNDS;
        }
        for (uint32_t j = i + 1u; len != 0u && j < 8u; j++) {
            const uint8_t *jp = rom + 0x80u + j * 8u;
            uint32_t b0 = g_r32(jp), bl = g_r32(jp + 4u);
            if (bl != 0u && off < b0 + bl && b0 < off + len) return OE_BIOS_E_BOUNDS;
        }
    }
    uint32_t tlen = g_r32(rom + 0x84u), iko = g_r32(rom + 0x30u);
    if (tlen == 0u || (tlen & 7u) != 0u || tlen > OE_BROM1_MAX_INSNS * 8u ||
        (iko != 0u && iko + 32u > g_r32(rom + 0xACu))) return OE_BIOS_E_TBVM;

    uint8_t hc[32], hr[32];
    if (oe_brom1_compute_digests(rom, rom_len, hc, hr) != 0 ||
        !oe_crypto_ct_eq(hc, rom + 0x40u, 32u) || !oe_crypto_ct_eq(hr, rom + 0x60u, 32u)) {
        return OE_BIOS_E_DIGEST;
    }
    if (out_hdr != NULL) g_cpy(out_hdr, rom, 256u);
    return OE_BIOS_OK;
}

typedef struct {
    uint64_t              host_caps;
    uint8_t              *slab;
    const uint8_t        *rom;
    const brom1_hdr_t    *bhdr;
    const boe1_parsed_t  *boe;
    const uint8_t        *seed32;
    const oe_boot_opts_t *opts;
    oe_boot_report_t     *rep;
    const uint8_t        *cert;
    uint32_t              slab_cap;
    uint32_t              rom_len;
    int32_t               fail_rc;
    uint8_t               stage_now;
    uint8_t               rsv[3];
    uint8_t               scratch[104];
} gen_st_t;

static __attribute__((noinline)) int32_t g_fail(gen_st_t *st, int32_t rc) {
    st->fail_rc = rc;
    return TBVM1_E_HOOK_FAIL;
}

static __attribute__((noinline)) int32_t g_sec_copy(gen_st_t *st, uint32_t slot,
                                                    uint32_t dst_off, uint32_t max_n,
                                                    uint32_t *out_n) {
    uint32_t o = st->bhdr->sec_tbl[slot].off, l = st->bhdr->sec_tbl[slot].len;
    uint32_t n = (l >= 4u) ? g_r32(st->rom + o) : (max_n + 1u);
    if (n > max_n || (slot == OE_BROM_SEC_NSMF && n == 0u) || 4u + n * 32u > l) {
        return -1;
    }
    g_cpy(st->slab + dst_off, st->rom + o + 4u, n * 32u);
    *out_n = n;
    return 0;
}

static __attribute__((noinline)) int32_t g_b2(gen_st_t *st) {
    oe_boot_report_t *rep = st->rep;
    const brom1_hdr_t *bh = st->bhdr;
    bsw1_core_t wits[4];
    g_set(wits, 0u, sizeof(wits));
    if ((bh->profile_flags & OE_BROM_PF_REQ_ISSUER_SIG) != 0u) {
        uint32_t kl = bh->sec_tbl[5].len, ik = bh->issuer_key_off;
        const uint8_t *kp = st->rom + bh->sec_tbl[5].off;
        bool ok = false;
        if (st->boe->has_esig != 0u && kl >= 64u) {
            uint32_t n = (ik != 0u && ik + 32u <= kl) ? 1u : g_r16(kp + 32u);
            const uint8_t *ks = (ik != 0u) ? (kp + ik) : (kp + 64u);
            for (uint32_t i = 0u; !ok && (ik != 0u || 64u + n * 32u <= kl) && i < n; i++) {
                ok = oe_crypto_ct_eq(st->boe->esig_pk, ks + i * 32u, 32u);
            }
        }
        if (!ok) {
            wits[0].magic = OE_MAGIC_BSW1; wits[0].code = BSV_E_HDR_BAD;
            wits[0].domain = OE_DOM_BIOS; wits[0].rule_id = 0x0402u;
            wits[0].digest_lo = g_r64(bh->h_core);
            g_wit(st->slab, st->slab_cap, &wits[0], rep);
            return g_fail(st, OE_BIOS_E_ESIG);
        }
        rep->latch_bits |= OE_LATCH_B7_SIG;
    }
    uint32_t clen = bh->sec_tbl[6].len, wcnt = 0u;
    int32_t brc = bsv_cert_check(bh->h_core, 32u, st->cert, clen, NULL, UINT64_MAX, wits, &wcnt);
    if (brc != BSV_OK) {
        if (wcnt == 0u) {
            wits[0].magic = OE_MAGIC_BSW1; wits[0].code = (uint16_t)brc;
            wits[0].domain = OE_DOM_VERIFY; wits[0].digest_lo = g_r64(bh->h_core); wcnt = 1u;
        }
        for (uint32_t i = 0u; i < wcnt && i < 4u; i++) g_wit(st->slab, st->slab_cap, &wits[i], rep);
        return g_fail(st, OE_BIOS_E_CERT);
    }
    uint64_t bound = 0u;
    uint32_t sc = (clen >= 64u) ? st->cert[7] : 0u;
    for (uint32_t i = 0u; i < sc && 64u + sc * 16u <= clen; i++) {
        const uint8_t *d = st->cert + 64u + i * 16u;
        if (d[0] != BSC1_SEC_CAP) continue;
        uint32_t off = g_r32(d + 4u), len = g_r32(d + 8u);
        if (off <= clen && len <= clen - off && len >= 8u) {
            uint32_t cc = g_r16(st->cert + off + 2u);
            for (uint32_t j = 0u; j < cc && 8u + cc * 56u <= len; j++) {
                const uint8_t *c = st->cert + off + 8u + j * 56u;
                uint64_t pid = g_r64(c + 8u);
                if (pid == 0u || pid == UINT64_MAX) bound |= g_r64(c + 16u);
            }
        }
    }
    rep->cert_caps = bound;
    oe_blake3_hash(st->cert, clen, st->scratch);
    g_w64(st->scratch + 32u, bound); g_w32(st->scratch + 40u, bh->checker_id);
    g_seal(st->slab, st->slab_cap, rep, 2u, st->scratch, 44u, 40u);
    return TBVM1_OK;
}

static __attribute__((noinline)) int32_t g_b1(gen_st_t *st) {
    oe_boot_report_t *rep = st->rep;
    const brom1_hdr_t *bh = st->bhdr;
    if (bh->entropy_policy == OE_ENT_STRICT_HW && st->opts->entropy_avail == 0u) {
        return g_fail(st, OE_BIOS_E_ENTROPY);
    }
    if (bh->entropy_policy == OE_ENT_DET_SEED_ONLY) rep->taint_flags |= OE_TAINT_DET_SEED;
    uint8_t *buf = st->scratch, ed[32], sk[64];
    const uint8_t *salt = (bh->sec_tbl[5].len >= 32u) ? (st->rom + bh->sec_tbl[5].off) : rep->pcr[7];
    uint8_t m = rep->boot_mode;
    static const char k_all[48] =
        "oe/gk\0oe/fk\0oe/rk\0oe/gd\0oe/rr\0oe/fd\0oe/rd\0oe/xk";
    static const uint8_t kc_off[4] = { 0u, 0u, 6u, 12u };
    static const uint8_t kd_off[4] = { 18u, 24u, 30u, 36u };
    size_t il = 96u;
    if (m == OE_BOOT_CLONE_FORK) {
        g_cpy(buf, (st->boe->has_exhd != 0u) ? st->boe->exhd.parent_root : st->boe->h_root, 32u);
        g_w64(buf + 32u, rep->fork_epoch); g_cpy(buf + 40u, st->seed32, 32u);
        g_cpy(buf + 72u, bh->h_rom, 32u); il = 104u;
    } else {
        g_cpy(buf, salt, 32u); g_cpy(buf + 32u, (m == OE_BOOT_REPLAY) ? bh->h_rom : bh->h_core, 32u);
        g_cpy(buf + 64u, st->seed32, 32u);
    }
    oe_blake3_derive_key(k_all + kc_off[m], 5u, buf, il, ed, 32u);
    if (m == OE_BOOT_WARM_RESUME) {
        g_cpy(buf, (st->opts->has_parent_drbg != 0u) ? st->opts->parent_drbg : salt, 32u);
        g_cpy(buf + 32u, st->seed32, 32u); g_w64(buf + 64u, rep->fork_epoch); il = 72u;
    }
    oe_blake3_derive_key(k_all + kd_off[m], 5u, buf, il, rep->drbg_state, 32u);
    oe_ed25519_keygen(ed, rep->root_id, sk);
    oe_blake3_derive_key(k_all + 42u, 5u, ed, 32u, rep->x25519_pk, 32u);
    oe_crypto_wipe(ed, 32u); oe_crypto_wipe(sk, 64u); oe_crypto_wipe(buf, 104u);

    rep->enclave16 = (st->boe->has_exhd != 0u && st->boe->exhd.enclave16 != 0u)
                     ? st->boe->exhd.enclave16
                     : ((bh->sec_tbl[4].len >= 2u) ? g_r16(st->rom + bh->sec_tbl[4].off) : 0u);
    oe_derive_cga_v6(rep->root_id, rep->enclave16, rep->ipv6_ula);
    g_cpy(buf, rep->root_id, 32u); g_cpy(buf + 32u, rep->x25519_pk, 32u);
    g_cpy(buf + 64u, rep->ipv6_ula, 16u);
    g_seal(st->slab, st->slab_cap, rep, 1u, buf, 80u, 32u);
    return TBVM1_OK;
}

static int32_t g_hook(tbvm1_ctx_t *ctx, const tbvm1_insn_t *insn, uint32_t *lbit) {
    gen_st_t *st = (gen_st_t *)ctx->hook_user;
    oe_boot_report_t *rep = st->rep;
    const brom1_hdr_t *bh = st->bhdr;
    uint8_t *buf = st->scratch;
    if (insn->op != TBVM1_OP_BOOT_LATCH) return TBVM1_E_BAD_OP;
    uint32_t sub = (uint32_t)insn->imm;
    if (sub == TBVM1_BOOT_SIG_VERIFY) { *lbit = OE_LATCH_B7_SIG; return TBVM1_OK; }
    static const uint8_t req[8] = { 0u, 1u, 2u, 0u, 4u, 4u, 8u, 16u };
    if (sub > 7u || (rep->latch_bits & req[sub]) != req[sub]) {
        return g_fail(st, (sub > 7u) ? OE_BIOS_E_TBVM : OE_BIOS_E_LATCH);
    }
    *lbit = (sub == 4u) ? 0u : (1u << (sub <= 2u ? sub : sub - 2u));

    if (sub == 0u) {
        st->stage_now = 0u;
#if defined(__wasm32__)
        uint32_t tc = (rep->t_clk_ns != 0u) ? rep->t_clk_ns : 100000u;
#else
        uint32_t tc = (rep->t_clk_ns != 0u) ? rep->t_clk_ns : 1000u;
#endif
        rep->t_clk_ns = tc;
        rep->clu_wcet_ns = (((bh->tbvm_max_steps * 1280u + 1023u) >> 10) + tc + 50000u);
        g_cpy(buf, bh->h_rom, 32u); g_cpy(buf + 32u, bh->h_core, 32u); g_w64(buf + 64u, st->slab_cap);
        g_seal(st->slab, st->slab_cap, rep, 0u, buf, 72u, 32u);
    } else if (sub == 1u) { st->stage_now = 1u; return g_b1(st); }
    else if (sub == 2u) { st->stage_now = 2u; return g_b2(st); }
    else if (sub == 4u) {
        st->stage_now = 3u;
        if (g_sec_copy(st, 2u, OE_S0_VBUS_OFF, OE_S0_VBUS_MAX_DEVS, &rep->vbus_count) != 0) {
            return g_fail(st, OE_BIOS_E_VBUS);
        }
        for (uint32_t i = 0u; i < rep->vbus_count; i++) {
            const uint8_t *d = st->slab + OE_S0_VBUS_OFF + i * 32u;
            uint32_t q8 = g_r32(d + 8u), mo = q8 << 3;
            if ((q8 >> 29) != 0u || mo > st->slab_cap || g_r32(d + 12u) > st->slab_cap - mo) {
                return g_fail(st, OE_BIOS_E_VBUS);
            }
        }
    } else if (sub == 5u) {
        st->stage_now = 3u;
        const uint8_t *cp = st->rom + bh->sec_tbl[1].off;
        uint32_t cl = bh->sec_tbl[1].len;
        if (cl < 16u || cl > OE_SLAB_PAGE_BYTES || g_r32(cp) != OE_MAGIC_CLU1) {
            return g_fail(st, OE_BIOS_E_CLU);
        }
        g_cpy(st->slab + OE_S0_CLU_OFF, cp, cl);
        rep->clu_loaded_count = g_r16(cp + 6u);
        oe_blake3_hash(st->rom + bh->sec_tbl[2].off, bh->sec_tbl[2].len, buf);
        oe_blake3_hash(cp, cl, buf + 32u);
        g_seal(st->slab, st->slab_cap, rep, 3u, buf, 64u, 40u);
    } else if (sub == 6u) {
        st->stage_now = 4u;
        uint64_t ce = st->host_caps & bh->requested_cap_mask & rep->cert_caps;
        if ((bh->profile_flags & OE_BROM_PF_AIRGAP) != 0u) ce &= ~(OE_CAP_NET_OVERLAY | BSC1_R_NET_TX | BSC1_R_NET_RX);
        if (rep->boot_mode == OE_BOOT_CLONE_FORK) ce &= ~(OE_CAP_UNIQUE_LEASE | BSC1_R_UNIQUE_LEASE);
        if (rep->boot_mode == OE_BOOT_REPLAY) ce &= ~(OE_CAP_NET_OVERLAY | OE_CAP_SYNTH | BSC1_R_NET_TX | BSC1_R_NET_RX);
        rep->eff_caps = ce;
        uint8_t *nt = st->slab + OE_S0_NS_TABLE_OFF;
        if (g_sec_copy(st, 3u, OE_S0_NS_TABLE_OFF, OE_S0_NS_MAX_MOUNTS, &rep->ns_mount_count) != 0) {
            return g_fail(st, OE_BIOS_E_NS);
        }
        for (uint32_t i = 0u; i < rep->ns_mount_count; i++) {
            const uint8_t *p = nt + i * 32u + 8u;
            if (p[0] != '/') return g_fail(st, OE_BIOS_E_NS);
            for (uint32_t k = 1u; k < 24u && p[k] != 0u; k++) {
                if ((p[k] == '/' && p[k - 1u] == '/') || (p[k] == '.' && p[k - 1u] == '.')) {
                    return g_fail(st, OE_BIOS_E_NS);
                }
            }
        }
        oe_blake3_hash(nt, rep->ns_mount_count * 32u, buf);
        g_cpy(rep->ns_root, buf, 32u); g_w64(buf + 32u, ce);
        g_seal(st->slab, st->slab_cap, rep, 4u, buf, 40u, 40u);
    } else {
        st->stage_now = 5u;
        const uint8_t *pp = st->rom + bh->sec_tbl[4].off;
        uint32_t pl = bh->sec_tbl[4].len;
        uint8_t *ns = st->slab + OE_S0_NET_OFF;
        g_set(ns, 0u, 48u);
        if (rep->boot_mode != OE_BOOT_REPLAY && (rep->eff_caps & OE_CAP_NET_OVERLAY) != 0u &&
            pl >= 64u && (pp[2] & 1u) == 0u) {
            uint64_t r = g_r64(pp + 32u), b = g_r64(pp + 40u);
            uint64_t R = g_r64(pp + 48u), T = g_r64(pp + 56u);
            uint64_t ba = 0u, da = 0u;
            if (R == 0u || r > R || b > BSC1_FDA_MAX_BURST || R > BSC1_FDA_MAX_RATE || T > BSC1_FDA_MAX_LAT ||
                !g_div_ceil(r, T, OE_BNC_D0, &ba) || ba > UINT64_MAX - b ||
                !g_div_ceil(b, OE_BNC_D0, R, &da) || da > UINT64_MAX - T) {
                return g_fail(st, OE_BIOS_E_NET);
            }
            uint32_t e = rep->enclave16;
            rep->bnc_backlog_b = b + ba; rep->bnc_delay_ns = T + da;
            rep->nat64_ipv4 = (pp[9] != 0u)
                ? ((e <= 0x3FFFu) ? ((100u << 24) | ((64u + (e >> 8)) << 16) | ((e & 0xFFu) << 8) | 1u)
                                  : ((100u << 24) | (127u << 16) | e)) : 0u;
            g_cpy(ns, rep->ipv6_ula, 16u); g_w32(ns + 16u, rep->nat64_ipv4);
            g_w64(ns + 24u, rep->bnc_delay_ns); g_w64(ns + 32u, rep->bnc_backlog_b);
            g_w64(ns + 40u, OE_BNC_D0);
        }
        g_seal(st->slab, st->slab_cap, rep, 5u, ns, 40u, 40u);
    }
    return TBVM1_OK;
}

static __attribute__((noinline)) int32_t g_b0_slab(uint8_t *slab, uint32_t cap) {
    oe_machine_t *mach = oe_slab_machine(slab);
    if (((uintptr_t)slab & 63u) != 0u || cap < OE_S0_MIN_SLAB_BYTES ||
        mach->magic != OE_MAGIC_OES1 || mach->abi_ver != OE_SLAB_ABI_VER ||
        mach->hash_alg_id != OE_HASH_BLAKE3_256 || mach->header_crc32c != g_crc_m(slab, 512u, 12u)) {
        return OE_BIOS_E_SLAB;
    }
    if (mach->ev_ring_off.q8 == 0u) {
        oe_ring_hdr_t *rh = (oe_ring_hdr_t *)(void *)(slab + OE_SLAB_OFF_EV_RING_HDR);
        g_set(rh, 0u, 64u);
        rh->magic = OE_MAGIC_RNG1; rh->ring_kind = OE_RING_KIND_OEEV64;
        rh->flags = OE_RING_F_SPSC; rh->mask = OE_SLAB_RING_MASK;
        rh->slot_bytes = 64u; rh->slots_off.q8 = OE_SLAB_OFF_EV_SLOTS >> 3;
        mach->ev_ring_off.q8 = OE_SLAB_OFF_EV_RING_HDR >> 3;
    }
    return OE_BIOS_OK;
}

static void g_b6_commit(uint8_t *slab, uint32_t slab_cap, oe_boot_report_t *out_rep,
                        uint8_t mode, uint8_t *p) {
    oe_machine_t *mach = oe_slab_machine(slab);
    uint8_t *nt = slab + OE_S0_NS_TABLE_OFF;
    uint32_t kept = 0u, orig = out_rep->ns_mount_count;
    for (uint32_t i = 0u; i < orig; i++) {
        if ((nt[i * 32u + 2u] & OE_NSMF_F_BOOT_ONLY) == 0u) {
            if (kept != i) g_cpy(nt + kept * 32u, nt + i * 32u, 32u);
            kept++;
        }
    }
    g_set(nt + kept * 32u, 0u, (orig - kept) * 32u);
    out_rep->ns_mount_count = kept; out_rep->bios_unmounted = (kept < orig) ? 1u : 0u;
    oe_blake3_hash(nt, kept * 32u, out_rep->ns_root);

    g_cpy(p, out_rep->ns_root, 32u); p[32] = (uint8_t)(out_rep->latch_bits | OE_LATCH_B6_SEAL);
    g_w64(p + 33u, out_rep->eff_caps); g_w64(p + 41u, out_rep->escrow_quota);
    g_w64(p + 49u, out_rep->fork_epoch); g_w64(p + 57u, out_rep->lease_epoch);
    g_seal(slab, slab_cap, out_rep, 6u, p, 65u, 0u);

    g_w32(p, out_rep->host_class); g_w32(p + 4u, out_rep->t_clk_ns);
    p[8] = mode; p[9] = (uint8_t)out_rep->shadow_net_degraded;
    g_w16(p + 10u, out_rep->taint_flags); g_w32(p + 12u, 0u);
    g_seal(slab, slab_cap, out_rep, 7u, p, 16u, 0u);
    g_b3("PCR-CHAIN-V1", 12u, out_rep->pcr[0], 256u, NULL, 0u, out_rep->pcr_chain);

    out_rep->latch_bits |= OE_LATCH_B6_SEAL;
    out_rep->failed_stage = 0xFFu; out_rep->status = OE_BIOS_OK; out_rep->boot_count = 1u;
    mach->boot_mode = mode; mach->latch_bits = out_rep->latch_bits;
    mach->fork_epoch = out_rep->fork_epoch; mach->lease_epoch = out_rep->lease_epoch;
    mach->t_clk_ns = out_rep->t_clk_ns; mach->clu_wcet_ns = out_rep->clu_wcet_ns;
    mach->synth_escrow_rem = out_rep->escrow_quota;
    mach->flags |= (uint16_t)(OE_SLAB_F_SEALED |
        ((mode == OE_BOOT_REPLAY) ? (OE_SLAB_F_REPLAY_TAINT | OE_SLAB_F_NO_EGRESS) : 0u));
    g_cpy(mach->pk, out_rep->root_id, 32u); g_cpy(mach->cga_ip6, out_rep->ipv6_ula, 16u);
    g_cpy(mach->pcr, out_rep->pcr, sizeof(mach->pcr));
    mach->header_crc32c = g_crc_m(slab, 512u, 12u);

    g_cpy(p, out_rep->pcr_chain, 32u); p[32] = out_rep->latch_bits; p[33] = mode;
    g_w16(p + 34u, out_rep->taint_flags); g_w32(p + 36u, 1u);
    g_ev(slab, slab_cap, OE_BEV_B6_SEAL_OK, OE_EV_F_DET, 6u, p, 40u, out_rep);
}

int32_t oe_genesis_boot_ex(uint8_t *slab, uint32_t slab_cap,
                           const uint8_t *boe_img, uint32_t boe_len,
                           const uint8_t seed32[32], uint64_t host_caps,
                           uint32_t t_clk_ns, const oe_boot_opts_t *opts_opt,
                           oe_boot_report_t *out_rep) {
    if (slab == NULL || boe_img == NULL || seed32 == NULL || out_rep == NULL) return OE_BIOS_E_ARG;
    g_set(out_rep, 0u, sizeof(*out_rep));
    out_rep->magic = OE_MAGIC_BOOT_REP; out_rep->t_clk_ns = t_clk_ns; out_rep->bnc_d0 = OE_BNC_D0;

    oe_boot_opts_t opts;
    if (opts_opt != NULL) g_cpy(&opts, opts_opt, sizeof(opts));
    else { g_set(&opts, 0u, sizeof(opts)); opts.entropy_avail = 1u; opts.handoff_commit_ok = 1u; }
#if defined(__wasm32__)
    out_rep->host_class = (opts.host_class != 0u) ? opts.host_class : OE_HOST_WASM32_BROWSER;
#else
    out_rep->host_class = (opts.host_class != 0u) ? opts.host_class : OE_HOST_NATIVE_X86_64;
#endif
    if (opts.untrusted_boe != 0u) out_rep->taint_flags |= OE_TAINT_UNTRUSTED_BOE;

    int32_t rc = g_b0_slab(slab, slab_cap);
    if (rc != 0) return (out_rep->status = rc);

    boe1_parsed_t boe;
    if ((rc = boe1_verify(boe_img, boe_len, &boe)) != OE_BIOS_OK) return (out_rep->status = rc);
    const uint8_t *rom = NULL;
    uint32_t rom_len = 0u;
    if (boe1_find_section(&boe, OE_TAG_BRM1, boe_img, &rom, &rom_len) != 0 || rom == NULL) {
        return (out_rep->status = OE_BIOS_E_BOUNDS);
    }
    brom1_hdr_t bhdr;
    if ((rc = oe_brom1_verify(rom, rom_len, &bhdr)) != 0) return (out_rep->status = rc);
    out_rep->rom_caps = bhdr.requested_cap_mask;
    g_cpy(out_rep->h_core, bhdr.h_core, 64u);

    uint8_t mode = OE_BOOT_COLD;
    uint64_t eq = OE_S0_GENESIS_ESCROW;
    if (boe.has_exhd != 0u) {
        mode = boe.exhd.boot_mode;
        if (boe.exhd.escrow_quota != 0u) eq = boe.exhd.escrow_quota;
        out_rep->fork_epoch  = boe.exhd.fork_epoch;
        out_rep->lease_epoch = boe.exhd.lease_epoch;
    }
    if (mode > OE_BOOT_REPLAY) return (out_rep->status = OE_BIOS_E_MODE);
    out_rep->boot_mode = mode;
    out_rep->escrow_quota = eq;
    if (mode == OE_BOOT_WARM_RESUME) {
        if ((bhdr.profile_flags & OE_BROM_PF_ALLOW_WARM) == 0u) return (out_rep->status = OE_BIOS_E_MODE);
        if (out_rep->fork_epoch < opts.min_fork_epoch || out_rep->fork_epoch < bhdr.boot_epoch_floor) {
            return (out_rep->status = OE_BIOS_E_ROLLBACK);
        }
        out_rep->lease_epoch++;
        if (opts.handoff_commit_ok == 0u) { out_rep->shadow_net_degraded = 1u; out_rep->taint_flags |= OE_TAINT_SHADOW_NET; }
    } else if (mode == OE_BOOT_CLONE_FORK) {
        if ((bhdr.profile_flags & OE_BROM_PF_ALLOW_FORK) == 0u) return (out_rep->status = OE_BIOS_E_MODE);
        out_rep->fork_epoch++; out_rep->taint_flags |= (OE_TAINT_CLONE_FORK | OE_TAINT_SHADOW_NET);
    } else if (mode == OE_BOOT_REPLAY) {
        out_rep->taint_flags |= (OE_TAINT_REPLAY | OE_TAINT_NO_SEC_EGRESS); out_rep->escrow_quota = 0u;
    }

    uint8_t req_l = (uint8_t)(0x3Fu | (((bhdr.profile_flags & OE_BROM_PF_REQ_ISSUER_SIG) != 0u) ? OE_LATCH_B7_SIG : 0u));
    out_rep->req_latch = (uint8_t)(req_l | OE_LATCH_B6_SEAL);

    const uint8_t *tb = rom + bhdr.sec_tbl[0].off;
    uint32_t tcnt = bhdr.sec_tbl[0].len >> 3;
    if (((uintptr_t)tb & 3u) != 0u) return (out_rep->status = OE_BIOS_E_ALIGN);
    const tbvm1_insn_t *prog = (const tbvm1_insn_t *)(const void *)tb;

    bsw1_core_t wit; g_set(&wit, 0u, 48u);
    if (tbvm1_verify_ex(prog, tcnt, TBVM1_DOM_BOOT, bhdr.tbvm_max_steps,
                        OE_CLU_DOM_BOOT_BIT, TBVM1_CLU_F_DET, BSC1_F_DET_STRICT,
                        NULL, 0u, &wit) != BSV_OK) {
        g_wit(slab, slab_cap, &wit, out_rep);
        return (out_rep->status = OE_BIOS_E_TBVM);
    }

    gen_st_t st; g_set(&st, 0u, sizeof(st));
    st.host_caps = host_caps; st.slab = slab; st.rom = rom; st.bhdr = &bhdr;
    st.boe = &boe; st.seed32 = seed32; st.opts = &opts; st.rep = out_rep;
    st.cert = rom + bhdr.sec_tbl[6].off; st.slab_cap = slab_cap; st.rom_len = rom_len;

    tbvm1_ctx_t ctx; g_set(&ctx, 0u, sizeof(ctx));
    ctx.clu_mask = OE_CLU_DOM_BOOT_BIT | OE_CLU_DOM_USER_BIT;
    ctx.mem = slab; ctx.mem_len = slab_cap; ctx.gas_rem = bhdr.tbvm_max_steps;
    ctx.replay_mode = (mode == OE_BOOT_REPLAY) ? 1u : 0u;
    ctx.det_strict = 1u; ctx.prog_flags = TBVM1_CLU_F_DET;
    ctx.hook = g_hook; ctx.hook_user = &st;

    int32_t erc = tbvm1_exec(&ctx, prog, tcnt);
    out_rep->tbvm_steps = ctx.steps;
    if (erc != TBVM1_OK || (out_rep->latch_bits & req_l) != req_l) {
        g_set(slab + OE_S0_NS_TABLE_OFF, 0u, OE_S0_NS_MAX_MOUNTS * 32u);
        out_rep->ns_mount_count = 0u;
        out_rep->failed_stage = (erc != TBVM1_OK) ? st.stage_now : 6u;
        return (out_rep->status = (erc != TBVM1_OK)
                ? ((st.fail_rc != 0) ? st.fail_rc : OE_BIOS_E_TBVM) : OE_BIOS_E_LATCH);
    }

    ctx.clu_mask &= ~OE_CLU_DOM_BOOT_BIT; ctx.boot_latched_dead = 1u;
    out_rep->dom_boot_cleared = 1u;
    g_b6_commit(slab, slab_cap, out_rep, mode, st.scratch);
    return OE_BIOS_OK;
}

int32_t oe_genesis_boot(uint8_t *slab, uint32_t slab_cap,
                        const uint8_t *boe_img, uint32_t boe_len,
                        const uint8_t seed32[32], uint64_t host_caps,
                        uint32_t t_clk_ns, oe_boot_report_t *out_rep) {
    return oe_genesis_boot_ex(slab, slab_cap, boe_img, boe_len, seed32,
                              host_caps, t_clk_ns, NULL, out_rep);
}

uint32_t oe_bios_ev_ring_read(const uint8_t *slab, uint32_t slab_cap,
                              oe_ev64_t *out_evs, uint32_t max_evs) {
    if (slab == NULL || out_evs == NULL || max_evs == 0u ||
        slab_cap < OE_SLAB_OFF_EV_SLOTS + OE_SLAB_PAGE_BYTES) return 0u;
    const oe_machine_t *m = oe_slab_cmachine(slab);
    uint32_t ho = m->ev_ring_off.q8 << 3;
    if (m->magic != OE_MAGIC_OES1 || ho > slab_cap - 64u) return 0u;
    const oe_ring_hdr_t *rh = (const oe_ring_hdr_t *)(const void *)(slab + ho);
    uint32_t so = rh->slots_off.q8 << 3, ns = rh->mask + 1u;
    if (rh->magic != OE_MAGIC_RNG1 || rh->slot_bytes != 64u ||
        so > slab_cap || (ns << 6) > slab_cap - so) return 0u;
    uint32_t av = rh->head - rh->tail, n = (av > ns ? ns : av);
    if (n > max_evs) n = max_evs;
    for (uint32_t i = 0u; i < n; i++) g_cpy(&out_evs[i], slab + so + ((rh->tail + i) & rh->mask) * 64u, 64u);
    return n;
}
