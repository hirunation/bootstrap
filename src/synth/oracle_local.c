/*
 * bootstrap v0.1 — Offline LocalOracle & Deterministic F1..F5 Flagship Suite
 * Zero malloc · zero libc · zero float · zero __int128 · zero static BSS
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#include "oe_cap.h"
#include "oe_crypto.h"
#include "oe_oracle.h"

#define LOC_NI __attribute__((noinline))

/* ── Compact Helpers (Zero libc, Zero mutable globals) ────────────────────── */
static LOC_NI oe_u128_t loc_mul64(uint64_t a, uint64_t b) {
    return oe_mul64(a, b);
}

static uint8_t loc_lo(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32u) : c;
}

static LOC_NI bool loc_has(const char *h, uint32_t hl, const char *n) {
    uint32_t nl = 0u;
    while (n[nl] != '\0') { nl++; }
    if (nl == 0u || hl < nl) { return false; }
    for (uint32_t i = 0u; i <= hl - nl; i++) {
        uint32_t j = 0u;
        while (j < nl && loc_lo((uint8_t)h[i + j]) == (uint8_t)n[j]) { j++; }
        if (j == nl) { return true; }
    }
    return false;
}

static LOC_NI bool loc_any(const char *s, uint32_t n, const char *list) {
    while (*list != '\0') {
        if (loc_has(s, n, list)) { return true; }
        while (*list++ != '\0') {}
    }
    return false;
}

static LOC_NI void loc_put_s(uint8_t *b, uint32_t cap, uint32_t *pos, const char *s) {
    while (*s != '\0') {
        if (*pos < cap) { b[*pos] = (uint8_t)*s; }
        (*pos)++;
        s++;
    }
}

static LOC_NI void loc_put_hex32(uint8_t *b, uint32_t cap, uint32_t *pos, uint32_t v) {
    static const char hx[] = "0123456789abcdef";
    for (int32_t i = 28; i >= 0; i -= 4) {
        if (*pos < cap) { b[*pos] = (uint8_t)hx[(v >> (uint32_t)i) & 0x0Fu]; }
        (*pos)++;
    }
}

static LOC_NI void loc_seed(uint8_t out[32], uint8_t tag, uint8_t salt) {
    for (uint32_t i = 0u; i < 32u; i++) {
        out[i] = (uint8_t)(tag ^ (uint8_t)(i * 17u) ^ salt);
    }
}

static LOC_NI void loc_key(uint8_t pk[32], uint8_t tag, uint8_t salt) {
    uint8_t sd[32], sk[64];
    loc_seed(sd, tag, salt);
    oe_ed25519_keygen(sd, pk, sk);
    oe_crypto_wipe(sk, sizeof(sk));
}

static LOC_NI void loc_dbs1(oe_dbs1_payload_t *d, uint8_t scen, uint8_t fault,
                            uint32_t pm, const uint8_t root[32]) {
    oe_memset(d, 0, sizeof(*d));
    d->ac_pass_mask = pm;
    d->ac_req_mask = 0x1Fu;
    d->scenario_id = scen;
    d->fault_kind = fault;
    d->provenance = (uint8_t)OE_PROV_LOCAL_OFFLINE;
    d->flags = (pm == 0x1Fu) ? (uint8_t)OE_DBS1_F_ALL_PASS : 0u;
    if (root != NULL) { oe_memcpy(d->state_root_pfx, root, 8u); }
}

static LOC_NI void loc_bnc_ab(oe_bnc_alpha_t *a, oe_bnc_beta_t *b) {
    a->rate_bps = 100000ULL;
    a->burst_bytes = 640ULL;
    b->rate_bps = 200000ULL;
    b->lat_ns = 1000000ULL;
    b->strict = 1u;
    oe_memset(b->reserved, 0, sizeof(b->reserved));
}

static LOC_NI int32_t loc_coop_setup(oe_bnc_coop_mesh_t *m, uint32_t cnt,
                                     uint8_t tag, uint32_t cap, uint8_t sf,
                                     const oe_bnc_alpha_t *a,
                                     const oe_bnc_beta_t *b,
                                     uint8_t pk_out[][32]) {
    oe_bnc_coop_init(m);
    for (uint32_t i = 0u; i < cnt; i++) {
        uint8_t pk[32];
        uint32_t base = i * (cap * 2u);
        loc_key(pk, tag, (uint8_t)(i + 1u));
        if (pk_out != NULL) { oe_memcpy(pk_out[i], pk, 32u); }
        if (oe_bnc_coop_add_node(m, i, pk, 7u, base, cap, base + cap, cap,
                                 a, b, sf) != 0) {
            return OE_ORACLE_E_NET;
        }
    }
    return OE_ORACLE_OK;
}

static LOC_NI uint32_t loc_coop_drain(oe_bnc_coop_mesh_t *m, uint8_t *arena,
                                      uint32_t acap, uint32_t cnt,
                                      uint64_t now_ns, uint8_t chain[32],
                                      uint64_t *ctrl_del) {
    uint8_t rx[64], acc[96];
    uint32_t from = 0u, got = 0u;
    oe_bnw1_hdr_t hdr;
    uint64_t enq = 0u;
    (void)oe_bnc_coop_step(m, arena, acap, now_ns);
    for (uint32_t n = 0u; n < cnt; n++) {
        while (oe_bnc_coop_recv(m, arena, acap, n, &from, &hdr, rx,
                                sizeof(rx), &enq) == 0) {
            if (ctrl_del != NULL && (hdr.flags & OE_BNW_F_CTRL) != 0u) {
                (*ctrl_del)++;
            }
            if (chain != NULL && hdr.payload_len <= 64u) {
                oe_memcpy(acc, chain, 32u);
                oe_memcpy(acc + 32u, rx, hdr.payload_len);
                oe_blake3_hash(acc, 32u + hdr.payload_len, chain);
            }
            got++;
        }
    }
    return got;
}

static int32_t loc_noop_tx(void *u, const uint8_t *w, uint32_t l, uint32_t f) {
    (void)u; (void)w; (void)l; (void)f;
    return OE_NET_OK;
}

static uint8_t *loc_align64(uint8_t *p, uint32_t cap, uint32_t *out_cap) {
    uint32_t mis = (uint32_t)((uintptr_t)p & 63u);
    uint32_t pad = mis ? (64u - mis) : 0u;
    if (pad >= cap) { *out_cap = 0u; return p; }
    *out_cap = cap - pad;
    return p + pad;
}

/* ── Integer Q32.32 Helpers (Zero Float, Zero __multi3 / __udivti3) ───────── */
static LOC_NI int64_t loc_q32_mul(int64_t a, int64_t b) {
    bool neg = ((a ^ b) < 0);
    oe_u128_t p = loc_mul64((a < 0) ? (0u - (uint64_t)a) : (uint64_t)a,
                            (b < 0) ? (0u - (uint64_t)b) : (uint64_t)b);
    uint64_t lim = 1ULL << 31;
    if (p.hi >= lim && (!neg || p.hi > lim || (p.lo >> 32) != 0u)) {
        return neg ? INT64_MIN : INT64_MAX;
    }
    uint64_t mag = (p.lo >> 32) | (p.hi << 32);
    return (int64_t)(neg ? (0u - mag) : mag);
}

static LOC_NI uint64_t loc_div_q32(uint64_t num, uint64_t den) {
    uint64_t rem = 0u, q = 0u;
    if (den == 0u) { return 0u; }
    for (uint32_t i = 0u; i < 96u; i++) {
        uint64_t bit = (i < 64u) ? ((num >> (63u - i)) & 1u) : 0u;
        uint64_t cy = rem >> 63;
        rem = (rem << 1) | bit;
        q <<= 1;
        if (cy != 0u || rem >= den) { rem -= den; q |= 1u; }
    }
    return q;
}

/* ── Compact ASCII Token Estimator (Pure Integer, Zero Float) ─────────────── */
uint32_t oe_oracle_estimate_tokens(const uint8_t *buf, uint32_t len) {
    if (buf == NULL || len == 0u) { return 0u; }
    uint32_t toks = 0u, run = 0u;
    for (uint32_t i = 0u; i < len; i++) {
        uint8_t c = buf[i];
        bool ws = (c == ' ' || c == '\n' || c == '\r' || c == '\t');
        bool an = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_';
        if (an) { run++; continue; }
        toks += (run + 3u) >> 2;
        run = 0u;
        if (!ws) { toks++; }
    }
    return toks + ((run + 3u) >> 2);
}

/* ── LocalOracle: Rule-Based oracle_decide & oracle_emit_ir ───────────────── */
static const char k_neg_kw[] = "hostile\0escape\0escalate\0unsafe\0tamper\0forbid\0";
static const char k_pos_kw[] =
    "repair\0patch\0fuse\0a7\0cfl\0safe\0local\0commit\0allow\0proof\0ok\0";

static LOC_NI bool loc_good_opt(const char *v, uint32_t vl) {
    return (vl > 0u) && !loc_any(v, vl, k_neg_kw) && loc_any(v, vl, k_pos_kw);
}

int32_t oracle_decide(const oe_ctx_digest_t *ctx, uint8_t kind,
                      const char *opt, uint32_t olen,
                      oe_decision_out_t *out) {
    if (ctx == NULL || out == NULL || (olen > 0u && opt == NULL)) {
        return OE_ORACLE_E_ARG;
    }
    if (kind > (uint8_t)OE_DEC_SCORE) { return OE_ORACLE_E_KIND; }
    out->latency_us = 0u;

    bool neg = (olen > 0u) && loc_any(opt, olen, k_neg_kw);
    bool pos = (olen > 0u) && loc_any(opt, olen, k_pos_kw);
    if (kind == (uint8_t)OE_DEC_YES_NO) {
        out->choice_idx = neg ? 0u : 1u;
        out->prob_ppm = neg ? 980000u : 920000u;
        out->score_milli = neg ? -900 : 850;
        return OE_ORACLE_OK;
    }
    if (kind == (uint8_t)OE_DEC_SCORE) {
        int32_t sc = 750 + (pos ? 120 : 0) - (neg ? 620 : 0);
        uint32_t pp = (uint32_t)(500000 + sc * ((sc >= 0) ? 480 : 400));
        out->score_milli = sc;
        out->choice_idx = (sc >= 500) ? 1u : 0u;
        out->prob_ppm = (pp < 100000u) ? 100000u : (pp > 980000u) ? 980000u : pp;
        return OE_ORACLE_OK;
    }

    uint32_t cnt = 0u, p = 0u, best = 0u;
    bool tlv = false, hit = false;
    while (olen >= 2u && p + 2u <= olen) {
        uint32_t vl = (uint32_t)(uint8_t)opt[p + 1u];
        if (vl > olen - p - 2u) { break; }
        p += 2u + vl; cnt++;
    }
    tlv = (olen >= 2u && p == olen && cnt > 0u);
    if (tlv) {
        p = 0u;
        for (uint32_t i = 0u; i < cnt; i++) {
            uint32_t vl = (uint32_t)(uint8_t)opt[p + 1u];
            if (!hit && loc_good_opt(opt + p + 2u, vl)) { best = i; hit = true; }
            p += 2u + vl;
        }
    } else {
        uint32_t st = 0u;
        cnt = 0u;
        for (uint32_t i = 0u; i <= olen && olen > 0u; i++) {
            if (i == olen || opt[i] == '|' || opt[i] == ',' || opt[i] == '\n') {
                if (!hit && loc_good_opt(opt + st, i - st)) { best = cnt; hit = true; }
                st = i + 1u; cnt++;
            }
        }
        if (cnt == 0u) { cnt = 1u; }
    }
    if (!hit && cnt > 1u) { best = (uint32_t)ctx->ctx_hash[0] % cnt; }
    out->choice_idx = best;
    out->prob_ppm = hit ? 910000u : 650000u;
    out->score_milli = hit ? 820 : 500;
    return OE_ORACLE_OK;
}

static const char *loc_delta_for(uint16_t c) {
    if (c == 0x20u) { return "^ k.w0 -declassify\n"; }
    if (c == 0x23u) { return "~ k.w0 wide=1\n"; }
    if (c >= 0x30u && c <= 0x32u) { return "> /clu/p -> /clu/u0\n"; }
    if (c >= 0x40u && c <= 0x45u) { return "~ c.u0 g=64 m=256\n"; }
    if (c >= 0x50u && c <= 0x55u) { return "~ n.e0 R=200K B=4K shape=1\n"; }
    if (c >= 0x60u && c <= 0x63u) { return ": u0 -> u1 drain g+1\n"; }
    return (c == 0x80u) ? "~ p.cfl dt=1000ms\n" : "= p.safe 1\n";
}

int32_t oe_local_oracle_emit_ex(const oe_ctx_digest_t *ctx, uint8_t mode,
                                const bsw1_core_t *wit, uint8_t *out,
                                uint32_t cap, uint32_t *out_len) {
    if (ctx == NULL || out == NULL || out_len == NULL) { return OE_ORACLE_E_ARG; }
    uint32_t pos = 0u;
    if (mode == (uint8_t)OE_EMIT_GENESIS_JM) {
        loc_put_s(out, cap, &pos,
                  "{\"v\":1,\"d\":\"d1l\",\"c\":[\"u0=LUT:4b\"],"
                  "\"n\":\"ring(3,100K,640->200K@1ms)\",\"k\":[\"w0=^r\"],"
                  "\"s\":[\"/clu/p<+u0\"],\"w\":\"boot\"}\n");
    } else if (mode == (uint8_t)OE_EMIT_GENESIS_S) {
        loc_put_s(out, cap, &pos,
                  "@1 d1l\nC u0 LUT:4b\nN ring(3,100K,640->200K@1ms)\n"
                  "K w0 ^r\nS /clu/p<+u0\nW boot\n");
    } else if (mode == (uint8_t)OE_EMIT_PATCH_D || mode == (uint8_t)OE_EMIT_FUSE_A7) {
        loc_put_s(out, cap, &pos, "@D1 ");
        loc_put_hex32(out, cap, &pos, wit ? (uint32_t)wit->digest_lo
                                          : oe_load_le32(ctx->ctx_hash));
        loc_put_s(out, cap, &pos, "\n");
        loc_put_s(out, cap, &pos, (mode == (uint8_t)OE_EMIT_FUSE_A7)
                  ? "+ c.e0 fuse(a0,a0,a0,a0) E0 g18\n"
                  : loc_delta_for(wit ? wit->code : 0u));
    } else {
        return OE_ORACLE_E_MODE;
    }
    if (pos >= cap) { return OE_ORACLE_E_SMALL; }
    out[pos] = '\0';
    *out_len = pos;
    return OE_ORACLE_OK;
}

int32_t oracle_emit_ir(const oe_ctx_digest_t *ctx, uint8_t mode,
                       const bsw1_core_t *wit, uint8_t *out, uint32_t *out_len) {
    if (out_len == NULL) { return OE_ORACLE_E_ARG; }
    return oe_local_oracle_emit_ex(ctx, mode, wit, out, *out_len, out_len);
}

static int32_t loc_vt_decide(void *u, const oe_ctx_digest_t *c, uint8_t k,
                             const char *o, uint32_t ol, oe_decision_out_t *r) {
    (void)u; return oracle_decide(c, k, o, ol, r);
}

static int32_t loc_vt_emit(void *u, const oe_ctx_digest_t *c, uint8_t m,
                           const bsw1_core_t *w, uint8_t *o, uint32_t *ol) {
    (void)u; return oracle_emit_ir(c, m, w, o, ol);
}

static const oe_oracle_vtable_t k_local_vt = {
    loc_vt_decide,
#if UINTPTR_MAX == 0xFFFFFFFFu
    0u,
#endif
    loc_vt_emit,
#if UINTPTR_MAX == 0xFFFFFFFFu
    0u,
#endif
    NULL,
#if UINTPTR_MAX == 0xFFFFFFFFu
    0u,
#endif
    (uint32_t)OE_PROV_LOCAL_OFFLINE, 0u
};

void oe_local_oracle_vtable(oe_oracle_vtable_t *out_vt) {
    if (out_vt != NULL) { *out_vt = k_local_vt; }
}

const oe_oracle_vtable_t *oe_local_oracle_get(void) { return &k_local_vt; }

void oe_flagship_emit_ev64(const oe_dbs1_payload_t *d, uint32_t seq,
                           uint32_t tick_lo, oe_ev64_t *ev) {
    if (d == NULL || ev == NULL) { return; }
    oe_memset(ev, 0, sizeof(*ev));
    ev->magic = OE_MAGIC_OEEV;
    ev->domain = (uint8_t)OE_DOM_DEMO;
    ev->flags = (uint8_t)(OE_EV_F_DET | ((d->flags & OE_DBS1_F_ALL_PASS) ? 0u : OE_EV_F_ERR));
    ev->kind = 0x01u;
    ev->seq = seq;
    ev->tick_lo = tick_lo;
    oe_memcpy(ev->payload, d, sizeof(*d));
}

/* ── FieldLab 32x32 Q32.32 Shallow-Water Simulation (Zero Float) ──────────── */
bool oe_fieldlab_cfl_ok(uint64_t dt_ms, uint64_t g, uint64_t h, uint64_t dx) {
    if (dx == 0u || dx > (UINT64_MAX / 1000ULL)) { return false; }
    oe_u128_t dt2 = loc_mul64(dt_ms, dt_ms);
    oe_u128_t gh  = loc_mul64(g, h);
    uint64_t dxu  = dx * 1000ULL;
    oe_u128_t rhs = loc_mul64(dxu, dxu);
    if (dt2.hi != 0u || gh.hi != 0u || dt2.lo > (UINT64_MAX >> 1)) { return false; }
    oe_u128_t lhs = loc_mul64(dt2.lo << 1, gh.lo);
    return (lhs.hi < rhs.hi) || (lhs.hi == rhs.hi && lhs.lo < rhs.lo);
}

static LOC_NI void loc_flab_sync(oe_fieldlab_state_t *st) {
    int64_t sum = 0, peak = 0;
    for (uint32_t i = 0u; i < OE_FLAB_CELLS; i++) {
        sum += st->h[i];
        if (st->h[i] > peak) { peak = st->h[i]; }
    }
    st->mass_current = sum;
    st->mass_drift = sum - st->mass_initial;
    st->max_depth_q32 = peak;
    oe_blake3_hash((const uint8_t *)st->h, sizeof(st->h), st->digest);
    oe_fieldlab_export_fb(st, st->fb);
}

int32_t oe_fieldlab_init(oe_fieldlab_state_t *st, uint64_t dt_ms,
                         uint32_t culvert_w) {
    if (st == NULL) { return OE_ORACLE_E_ARG; }
    oe_memset(st, 0, sizeof(*st));
    st->g_mm_s2 = OE_FLAB_G_MM_S2;
    st->h_max_mm = OE_FLAB_H_MAX_MM;
    st->dx_mm = OE_FLAB_DX_MM;
    st->dt_ms = dt_ms;
    if (!oe_fieldlab_cfl_ok(dt_ms, OE_FLAB_G_MM_S2, OE_FLAB_H_MAX_MM, OE_FLAB_DX_MM)) {
        return OE_ORACLE_E_CFL;
    }
    st->culvert_w = culvert_w ? culvert_w : OE_FLAB_CULVERT_NARROW;
    st->cfl_ok = 1u;
    st->coeff_g_q32 = loc_div_q32(OE_FLAB_G_MM_S2 * OE_FLAB_H_MAX_MM * dt_ms * dt_ms,
                                  OE_FLAB_DX_MM * OE_FLAB_DX_MM * 1000000ULL);
    int64_t h0 = (int64_t)OE_FLAB_H_BASE_MM * OE_FLAB_ONE_Q32, sum = 0;
    for (uint32_t i = 0u; i < OE_FLAB_CELLS; i++) {
        uint32_t x = i & 31u, y = i >> 5;
        int32_t dx = (int32_t)x - 8, dy = (int32_t)y - 16, d2 = dx * dx + dy * dy;
        st->h[i] = h0 + ((d2 <= 16) ? (int64_t)(16 - d2) * 60LL * OE_FLAB_ONE_Q32 : 0);
        int32_t dist = (y >= 16u) ? (int32_t)(y - 16u) : (int32_t)(15u - y);
        if (x == 16u && dist >= (int32_t)st->culvert_w) {
            st->bed[i] = 1500LL * OE_FLAB_ONE_Q32;
        }
        sum += st->h[i];
    }
    st->mass_initial = sum;
    loc_flab_sync(st);
    return OE_ORACLE_OK;
}

static LOC_NI int64_t loc_flab_face(const oe_fieldlab_state_t *st,
                                    uint32_t a, uint32_t b, int64_t q) {
    if (st->bed[a] != 0 || st->bed[b] != 0) { return 0; }
    q -= (q >> 7);
    q -= loc_q32_mul((int64_t)st->coeff_g_q32, st->h[b] - st->h[a]);
    int64_t mp = (st->h[a] > 0) ? (st->h[a] >> 2) : 0;
    int64_t mn = (st->h[b] > 0) ? -(st->h[b] >> 2) : 0;
    return (q > mp) ? mp : (q < mn) ? mn : q;
}

int32_t oe_fieldlab_step(oe_fieldlab_state_t *st) {
    if (st == NULL) { return OE_ORACLE_E_ARG; }
    if (st->cfl_ok == 0u) { return OE_ORACLE_E_CFL; }
    for (uint32_t a = 0u; a < OE_FLAB_CELLS; a++) {
        if ((a & 31u) < 31u) { st->qx[a] = loc_flab_face(st, a, a + 1u, st->qx[a]); }
        if (a < 992u)        { st->qy[a] = loc_flab_face(st, a, a + 32u, st->qy[a]); }
    }
    for (uint32_t a = 0u; a < OE_FLAB_CELLS; a++) {
        if ((a & 31u) < 31u) { int64_t f = st->qx[a]; st->h[a] -= f; st->h[a + 1u] += f; }
        if (a < 992u)        { int64_t f = st->qy[a]; st->h[a] -= f; st->h[a + 32u] += f; }
    }
    st->step_count++;
    loc_flab_sync(st);
    return OE_ORACLE_OK;
}

int32_t oe_fieldlab_run(oe_fieldlab_state_t *st, uint32_t steps) {
    if (st == NULL) { return OE_ORACLE_E_ARG; }
    for (uint32_t i = 0u; i < steps; i++) {
        int32_t rc = oe_fieldlab_step(st);
        if (rc != 0) { return rc; }
    }
    return OE_ORACLE_OK;
}

void oe_fieldlab_export_fb(oe_fieldlab_state_t *st, uint8_t out_fb[OE_FLAB_CELLS]) {
    if (st == NULL || out_fb == NULL) { return; }
    for (uint32_t i = 0u; i < OE_FLAB_CELLS; i++) {
        if (st->bed[i] > 0) { out_fb[i] = 255u; continue; }
        int64_t mm = st->h[i] >> 32;
        out_fb[i] = (mm <= 800) ? 0u : (mm >= 2000) ? 250u
                  : (uint8_t)(((uint32_t)(mm - 800) * 250u) / 1200u);
    }
}

/* ── Shared BSC1, CLU1 & Coop Helpers ─────────────────────────────────────── */
static LOC_NI uint32_t loc_bsc1(uint8_t *cert, const uint8_t *img,
                                uint8_t kind, const void *sec, uint32_t slen) {
    uint32_t tot = 144u + slen;
    oe_memset(cert, 0, tot);
    oe_store_le32(cert, OE_MAGIC_BSC1);
    oe_store_le16(cert + 4u, BSC1_VERSION);
    cert[6u] = OE_HASH_BLAKE3_256; cert[7u] = 2u;
    oe_store_le32(cert + 8u, BSC1_F_DET_STRICT);
    oe_store_le32(cert + 12u, tot);
    oe_store_le64(cert + 16u, 1ULL);
    oe_store_le32(cert + 24u, 256u);
    oe_store_le16(cert + 28u, 8u);
    oe_blake3_hash(img, 64u, cert + 32u);
    cert[64u] = (uint8_t)BSC1_SEC_MERKLE;
    oe_store_le32(cert + 68u, 96u); oe_store_le32(cert + 72u, 48u);
    cert[80u] = kind;
    oe_store_le32(cert + 84u, 144u); oe_store_le32(cert + 88u, slen);
    oe_store_le32(cert + 96u, 64u);
    oe_memcpy(cert + 144u, sec, slen);
    return tot;
}

static LOC_NI uint32_t loc_cfl_sec(uint8_t *sec, uint64_t dt_ms) {
    static const uint8_t ops[9] = { 0u, 1u, 4u, 3u, 1u, 4u, 0u, 3u, 5u };
    oe_memset(sec, 0, 224u);
    oe_store_le16(sec, 1u);
    uint8_t *r = sec + 8u;
    oe_store_le16(r, 5u); r[2u] = 9u;
    oe_store_le64(r + 24u, dt_ms);
    oe_store_le64(r + 32u, OE_FLAB_DX_MM);
    oe_memcpy(r + 72u, ops, 9u);
    oe_store_le64(r + 88u,  2ULL * OE_FLAB_G_MM_S2 * OE_FLAB_H_MAX_MM);
    oe_store_le64(r + 96u,  2ULL);
    oe_store_le64(r + 120u, 3ULL);
    oe_store_le64(r + 136u, 1000000ULL);
    return 224u;
}

static LOC_NI uint32_t loc_clu_hdr(uint8_t *out, uint8_t arch,
                                   uint32_t gas, uint16_t blen) {
    oe_clu_bin_hdr_t h;
    oe_memset(&h, 0, sizeof(h));
    h.magic = OE_MAGIC_CLU1; h.ver = OE_CLU_VER; h.archetype = arch;
    h.hash_alg_id = OE_HASH_BLAKE3_256;
    h.in_arity = 1u; h.out_arity = 1u; h.gas_const = gas;
    h.arena_cap_words = 16u; h.body_len = blen; h.req_cap_mask = 1u;
    oe_clu_hdr_seal_crc(&h);
    oe_memcpy(out, &h, 64u);
    return 64u + (uint32_t)blen;
}

static LOC_NI int32_t loc_f3_run(uint8_t stg[4][84], const uint8_t *fused,
                                 uint32_t flen, bool is_fused, uint32_t nf,
                                 uint32_t *out_gas, uint8_t out_dig[32]) {
    oe_clu_ctx_t ctx;
    uint64_t gtot = 0u, gu = 0u;
    uint8_t acc[40];
    oe_memset(acc, 0, 32u);
    for (uint32_t f = 0u; f < nf; f++) {
        oe_clu_ctx_init(&ctx, 4096u, is_fused ? 2ULL : 1ULL, 0u);
        ctx.d[1].lo = (uint64_t)(f & 0x0Fu);
        if (is_fused) {
            if (oe_clu_exec_unit(&ctx, fused, flen, true, &gu) != 0) { return -1; }
            gtot += gu;
        } else {
            for (uint32_t s = 0u; s < 4u; s++) {
                if (oe_clu_exec_unit(&ctx, stg[s], 84u, false, &gu) != 0) { return -1; }
                gtot += gu;
            }
        }
        oe_store_le64(acc + 32u, ctx.d[1].lo);
        oe_blake3_hash(acc, 40u, acc);
    }
    oe_memcpy(out_dig, acc, 32u);
    *out_gas = (uint32_t)(gtot / nf);
    return 0;
}

/* ── F1: CEGAR Self-Repair ────────────────────────────────────────────────── */
int32_t oe_flagship_run_f1(oe_flagship_ws_t *ws, uint8_t fault_kind,
                           oe_f1_report_t *out) {
    if (ws == NULL || out == NULL) { return OE_ORACLE_E_ARG; }
    oe_memset(out, 0, sizeof(*out));
    oe_memset(ws->img_buf, 0xA5, 64u);

    uint8_t sec[224], kind = (uint8_t)BSC1_SEC_SCALAR;
    uint32_t slen = 0u;
    uint64_t hcaps = OE_CAP_DEFAULT_ALL;
    uint8_t f = fault_kind ? fault_kind : (uint8_t)OE_FAULT_CAP_ESCALATE;

    if (f == (uint8_t)OE_FAULT_CFL_UNSTABLE) {
        slen = loc_cfl_sec(sec, OE_FLAB_DT_UNSAFE_MS);
    } else if (f == (uint8_t)OE_FAULT_BNC_OVERFLOW) {
        kind = (uint8_t)BSC1_SEC_NET; slen = 112u; oe_memset(sec, 0, slen);
        oe_store_le16(sec, 1u); oe_store_le16(sec + 2u, 1u);
        oe_store_le64(sec + 16u, 1000000ULL);
        oe_store_le16(sec + 40u, 1u); oe_store_le16(sec + 46u, BSC1_NET_E_SHAPED);
        oe_store_le64(sec + 48u, 1ULL);      oe_store_le64(sec + 56u, 200000ULL);
        oe_store_le64(sec + 64u, 512ULL);    oe_store_le64(sec + 72u, 100000ULL);
        oe_store_le64(sec + 80u, 1000000ULL);
        oe_store_le64(sec + 88u, 4096ULL);   oe_store_le64(sec + 96u, 10000000ULL);
    } else {
        f = (uint8_t)OE_FAULT_CAP_ESCALATE;
        kind = (uint8_t)BSC1_SEC_CAP; slen = 64u; oe_memset(sec, 0, slen);
        oe_store_le16(sec, 1u); oe_store_le16(sec + 2u, 1u);
        oe_store_le16(sec + 4u, 100u); oe_store_le16(sec + 6u, 3u);
        oe_store_le64(sec + 8u, 1ULL);
        oe_store_le64(sec + 24u, BSC1_R_READ | BSC1_R_DECLASSIFY);
        oe_store_le16(sec + 46u, BSC1_CAP_F_DELEGABLE | BSC1_CAP_F_REVOCABLE);
        hcaps = BSC1_R_READ;
    }

    bsw1_core_t wits[4];
    uint32_t wcnt = 0u, clen = loc_bsc1(ws->cert_buf, ws->img_buf, kind, sec, slen);
    int32_t rc = bsv_cert_check(ws->img_buf, 64u, ws->cert_buf, clen, NULL, hcaps, wits, &wcnt);
    out->reject_rc = (uint32_t)rc;
    if (rc == BSV_OK || wcnt == 0u) { return OE_ORACLE_E_VERIFY; }
    out->witness = wits[0];

    oe_ctx_digest_t ctx;
    oe_memset(&ctx, 0, sizeof(ctx));
    oe_blake3_hash(ws->cert_buf, clen, ctx.ctx_hash);
    ctx.epoch = 1ULL; ctx.escrow_rem = OE_ORACLE_DEFAULT_ESCROW; ctx.depth_rem = 3u;
    uint32_t plen = (uint32_t)sizeof(out->patch_bkir);
    int32_t drc = oracle_decide(&ctx, (uint8_t)OE_DEC_CHOICE, "abort|repair|skip", 17u, &out->decision);
    int32_t erc = oracle_emit_ir(&ctx, (uint8_t)OE_EMIT_PATCH_D, &out->witness, out->patch_bkir, &plen);
    out->repair_rc = (uint32_t)(drc ? drc : erc);
    if (out->repair_rc != 0u) { return OE_ORACLE_E_VERIFY; }
    out->patch_bytes = plen;
    out->patch_est_tokens = oe_oracle_estimate_tokens(out->patch_bkir, plen);

    const char *pt = (const char *)out->patch_bkir;
    if (loc_has(pt, plen, "dt=1000ms")) { slen = loc_cfl_sec(sec, OE_FLAB_DT_SAFE_MS); }
    else if (loc_has(pt, plen, "r=200k")) { oe_store_le64(sec + 56u, 100000ULL); oe_store_le64(sec + 72u, 200000ULL); }
    else if (loc_has(pt, plen, "-declassify")) { oe_store_le64(sec + 24u, BSC1_R_READ); }
    else { return OE_ORACLE_E_VERIFY; }

    clen = loc_bsc1(ws->cert_buf, ws->img_buf, kind, sec, slen);
    wcnt = 0u;
    out->repaired_check_rc = (uint32_t)bsv_cert_check(ws->img_buf, 64u, ws->cert_buf, clen,
                                                      NULL, hcaps, wits, &wcnt);
    if (out->repaired_check_rc != 0u) { return OE_ORACLE_E_VERIFY; }

    uint8_t seed[32];
    uint32_t boe_len = 0u;
    loc_seed(seed, 0xF1u, f);
    if (oe_slab_init(ws->slab_a.bytes, OE_SLAB_COLD_BYTES) != OE_SLAB_OK ||
        oe_brom1_build_default(ws->boe_buf, (uint32_t)sizeof(ws->boe_buf),
                               &boe_len, seed, 1u, OE_BROM_PF_AIRGAP, NULL) != OE_BIOS_OK) {
        return OE_ORACLE_E_BOOT;
    }
    oe_boot_report_t rep;
    out->boot_status = (uint32_t)oe_genesis_boot(ws->slab_a.bytes, OE_SLAB_COLD_BYTES,
                                                 ws->boe_buf, boe_len, seed,
                                                 OE_CAP_DEFAULT_ALL, 1000u, &rep);
    oe_memcpy(out->post_root, rep.root_id, 32u);
    if (out->boot_status != 0u || rep.boot_count != 1u) { return OE_ORACLE_E_BOOT; }

    uint32_t mk = 1u | 2u | ((out->patch_est_tokens <= OE_ORACLE_F1_REPAIR_TOK_CAP) ? 4u : 0u) | 8u | 16u;
    loc_dbs1(&out->dbs1, (uint8_t)OE_SCEN_F1_CEGAR, f, mk, out->post_root);
    out->dbs1.repair_out_tok = (uint16_t)out->patch_est_tokens;
    out->dbs1.repair_in_tok = 48u;
    return (mk == 0x1Fu) ? OE_ORACLE_OK : OE_ORACLE_E_VERIFY;
}

/* ── F2: 3-OE PHY_COOP_RING 10x Burst Mesh ────────────────────────────────── */
int32_t oe_flagship_run_f2(oe_flagship_ws_t *ws, uint32_t burst_factor,
                           oe_f2_report_t *out) {
    if (ws == NULL || out == NULL) { return OE_ORACLE_E_ARG; }
    oe_memset(out, 0, sizeof(*out));
    uint32_t bf = burst_factor ? burst_factor : 10u;
    out->node_count = 3u;
    out->burst_factor = bf;

    oe_bnc_alpha_t a;
    oe_bnc_beta_t b;
    loc_bnc_ab(&a, &b);
    oe_bnc_node_t tn[3];
    oe_bnc_edge_t te[2];
    oe_memset(tn, 0, sizeof(tn));
    oe_memset(te, 0, sizeof(te));
    for (uint32_t i = 0u; i < 3u; i++) {
        tn[i].node_id = (uint16_t)i; tn[i].rank = (uint16_t)i;
        tn[i].l_max = 256u; tn[i].r_cap_bps = 1000000ULL; tn[i].t_lat_ns = b.lat_ns;
        if (i < 2u) {
            te[i].edge_id = (uint16_t)i; te[i].src_node = (uint16_t)i;
            te[i].dst_node = (uint16_t)(i + 1u); te[i].flags = OE_NET_E_SHAPED;
            te[i].phy_id = OE_PHY_COOP_RING; te[i].amp_num = 1u; te[i].amp_den = 1u;
            te[i].l_min = 64u; te[i].r0_bps = a.rate_bps; te[i].b0_bytes = a.burst_bytes;
            te[i].r_res_bps = b.rate_bps; te[i].t_res_ns = b.lat_ns;
            te[i].buf_cap_bytes = 4096ULL; te[i].d_max_ns = 10000000ULL;
        }
    }
    bsw1_core_t wit;
    out->admit_rc = (uint32_t)oe_bnc_admit_topology(tn, 3u, te, 2u, false, &wit);
    if (out->admit_rc != 0u) { return OE_ORACLE_E_NET; }

    oe_bnc_coop_mesh_t mesh;
    uint8_t pk[3][32];
    if (loc_coop_setup(&mesh, 3u, 0xF2u, 4096u, OE_BNC_FLOW_F_POLICED,
                       &a, &b, pk) != 0) {
        return OE_ORACLE_E_NET;
    }
    for (uint32_t i = 0u; i < 3u; i++) {
        oe_memcpy(out->cga_ip6[i], mesh.nodes[i].cga_ip6, 16u);
    }
    out->distinct_keys_ok = (oe_memcmp(pk[0], pk[1], 32u) && oe_memcmp(pk[1], pk[2], 32u) &&
                             oe_memcmp(out->cga_ip6[0], out->cga_ip6[1], 16u)) ? 1u : 0u;

    uint64_t now_ns = 1000000ULL;
    uint8_t pl[32];
    oe_memset(pl, 0x3C, sizeof(pl));
    /* Back-to-back 10x burst on node 0 (600B <= b=640B), then fine drain ticks */
    for (uint32_t r = 0u; r < bf; r++) {
        oe_store_le32(pl, r);
        int32_t sr = oe_bnc_coop_send(&mesh, ws->net_arena, sizeof(ws->net_arena),
                                      0u, 1u, 0u, (r == 0u) ? OE_BNW_F_CTRL : 0u,
                                      pl, 32u, now_ns);
        if (sr == 0) { out->admitted_frames++; }
        else if (sr == OE_NET_E_RATE) { out->excess_policed++; }
    }
    for (uint32_t t = 0u; t < 20u; t++) {
        now_ns += 250000ULL;
        (void)loc_coop_drain(&mesh, ws->net_arena, sizeof(ws->net_arena), 3u,
                             now_ns, out->transcript_digest, &out->ctrl_frames_delivered);
    }
    /* Follow-up steady ring rounds with Slice-0 heartbeats */
    for (uint32_t r = bf; r < bf * 3u; r++) {
        uint32_t src = r % 3u, dst = (src + 1u) % 3u;
        uint8_t ctrl = ((r % 3u) == 0u) ? (uint8_t)OE_BNW_F_CTRL : 0u;
        oe_store_le32(pl, r);
        int32_t sr = oe_bnc_coop_send(&mesh, ws->net_arena, sizeof(ws->net_arena),
                                      src, dst, r & 1u, ctrl, pl, 32u, now_ns);
        if (sr == 0) { out->admitted_frames++; }
        else if (sr == OE_NET_E_RATE) { out->excess_policed++; }
        else if (ctrl) { out->ctrl_frames_dropped++; }
        now_ns += 2000000ULL;
        (void)loc_coop_drain(&mesh, ws->net_arena, sizeof(ws->net_arena), 3u,
                             now_ns, out->transcript_digest, &out->ctrl_frames_delivered);
    }

    oe_bnc_metrics_t agg;
    oe_memset(&agg, 0, sizeof(agg));
    for (uint32_t i = 0u; i < 3u; i++) {
        oe_bnc_metrics_t m;
        (void)oe_bnc_calc_snap(&mesh.nodes[i].shaper, &m);
        if (m.q_obs_max > agg.q_obs_max) { agg.q_obs_max = m.q_obs_max; }
        if (m.d_obs_max_ns > agg.d_obs_max_ns) { agg.d_obs_max_ns = m.d_obs_max_ns; }
        agg.q_max_bytes = m.q_max_bytes; agg.d_max_ns = m.d_max_ns;
        agg.tx_frames += m.tx_frames; agg.rx_frames += m.rx_frames;
        agg.policed_frames += m.policed_frames;
        agg.dropped_frames += m.dropped_frames;
        agg.violations += m.violations;
    }
    out->metrics = agg;

    uint32_t mk = (out->distinct_keys_ok ? 1u : 0u) | 2u |
                  ((agg.q_obs_max <= agg.q_max_bytes && agg.d_obs_max_ns <= agg.d_max_ns) ? 4u : 0u) |
                  ((!agg.dropped_frames && !agg.violations && !out->ctrl_frames_dropped) ? 8u : 0u) |
                  ((out->admitted_frames >= bf) ? 16u : 0u);
    loc_dbs1(&out->dbs1, (uint8_t)OE_SCEN_F2_MESH, (uint8_t)OE_FAULT_BURST_10X,
             mk, out->transcript_digest);
    out->dbs1.env_violations = (uint16_t)agg.violations;
    out->dbs1.dropped_frames = (uint16_t)agg.dropped_frames;
    return (mk == 0x1Fu) ? OE_ORACLE_OK : OE_ORACLE_E_NET;
}

/* ── F3: 0-Drop Fused A7 CLU Emergence (96 -> 18 gas = 5.33x, 256B BLN1) ──── */
int32_t oe_flagship_run_f3(oe_flagship_ws_t *ws, uint32_t frames,
                           bool inject_bad_fusion, oe_f3_report_t *out) {
    if (ws == NULL || out == NULL) { return OE_ORACLE_E_ARG; }
    oe_memset(out, 0, sizeof(*out));
    uint32_t nf = frames ? frames : 64u;

    static const uint8_t xmask[4] = { 0x3u, 0x5u, 0x6u, 0x9u };
    uint8_t stg[4][84], fused[448];
    oe_memset(fused, 0, sizeof(fused));
    uint8_t *fb = fused + 64u;
    fb[0] = (uint8_t)OE_CLU_COMP_SEQ; fb[1] = 4u;
    uint16_t cur = 24u;
    for (uint32_t i = 0u; i < 4u; i++) {
        (void)loc_clu_hdr(stg[i], OE_CLU_ARCH_A0_LUT, 4u, 20u);
        stg[i][64u] = 4u; stg[i][65u] = 4u; stg[i][66u] = 0u; stg[i][67u] = 0u;
        for (uint32_t x = 0u; x < 16u; x++) { stg[i][68u + x] = (uint8_t)((x ^ xmask[i]) & 0x0Fu); }
        oe_store_le16(fb + 8u + i * 4u, cur);
        oe_store_le16(fb + 10u + i * 4u, 84u);
        oe_memcpy(fb + cur, stg[i], 84u);
        cur = (uint16_t)(cur + 84u);
    }
    uint32_t flen = loc_clu_hdr(fused, OE_CLU_ARCH_A7_COMP, 2u, cur);

    oe_clu_fused_slot_t slots[1];
    oe_memset(slots, 0, sizeof(slots));
    if (oe_clu_install_fused(slots, 1u, 0u, stg[0], 84u, 1u, 1ULL,
                             OE_CLU_R_HOT_SWAP, 0u, OE_CLU_R_HOT_SWAP) != 0) {
        return OE_ORACLE_E_CLU;
    }
    if (inject_bad_fusion) {
        uint8_t bad[64];
        oe_memcpy(bad, fused, 64u); bad[5] = OE_CLU_ARCH_A2_FIELD;
        out->bad_fusion_rejected =
            (oe_clu_install_fused(slots, 1u, 0u, bad, flen, 2u, 2ULL,
                                  OE_CLU_R_HOT_SWAP, 0u, OE_CLU_R_HOT_SWAP) != 0) ? 1u : 0u;
    } else {
        out->bad_fusion_rejected = 1u;
    }

    if (loc_f3_run(stg, fused, flen, false, nf, &out->gas_before, out->digest_before) != 0 ||
        oe_clu_install_fused(slots, 1u, 0u, fused, flen, 42u, 2ULL,
                             OE_CLU_R_HOT_SWAP, 0u, OE_CLU_R_HOT_SWAP) != 0 ||
        loc_f3_run(stg, slots[0].bank[slots[0].active].bin,
                   slots[0].bank[slots[0].active].bin_len,
                   true, nf, &out->gas_after, out->digest_after) != 0) {
        return OE_ORACLE_E_CLU;
    }
    out->speedup_x100 = out->gas_after ? ((out->gas_before * 100u) / out->gas_after) : 0u;
    out->frames_executed = nf;
    out->rollback_ok = (oe_clu_rollback_fused(slots, 1u, 0u) == 0) ? 1u : 0u;

    oe_bln1_entry_t *bl = &out->lineage;
    oe_memset(bl, 0, sizeof(*bl));
    bl->magic = OE_MAGIC_BLN1; bl->version = OE_ORACLE_BLN1_VER;
    bl->flags = (uint16_t)(OE_BLN1_F_FUSED | (out->rollback_ok ? OE_BLN1_F_ROLLBACK_OK : 0u));
    bl->epoch_prev = 1ULL; bl->epoch_next = 2ULL;
    bl->gas_before = out->gas_before; bl->gas_after = out->gas_after;
    bl->frames_checked = nf; bl->slot_opcode = 0xE0u; bl->proof_ref_id = 42u;
    bl->rights_before = OE_CLU_R_HOT_SWAP; bl->rights_after = OE_CLU_R_HOT_SWAP;
    oe_blake3_hash(stg[0], 84u, bl->parent_root);
    oe_blake3_hash(fused, flen, bl->unit_digest);
    oe_memcpy(bl->child_root, bl->unit_digest, 32u);
    oe_memcpy(bl->output_digest_before, out->digest_before, 32u);
    oe_memcpy(bl->output_digest_after, out->digest_after, 32u);
    oe_blake3_hash((const uint8_t *)bl, 224u, bl->entry_digest);

    uint32_t mk = ((out->gas_after && out->gas_before >= out->gas_after * 3u) ? 1u : 0u) | 2u |
                  ((oe_memcmp(out->digest_before, out->digest_after, 32u) == 0) ? 4u : 0u) |
                  (out->bad_fusion_rejected ? 8u : 0u) |
                  ((out->rollback_ok && bl->magic == OE_MAGIC_BLN1) ? 16u : 0u);
    loc_dbs1(&out->dbs1, (uint8_t)OE_SCEN_F3_EMERGE,
             inject_bad_fusion ? (uint8_t)OE_FAULT_BAD_FUSION : (uint8_t)OE_FAULT_NONE,
             mk, bl->entry_digest);
    out->dbs1.gas_v0_per_frame = out->gas_before;
    out->dbs1.gas_v1_per_frame = out->gas_after;
    return (mk == 0x1Fu) ? OE_ORACLE_OK : OE_ORACLE_E_CLU;
}

/* ── F4: P-Radix Fork + BOE1 Teleport + Tamper Reject ─────────────────────── */
int32_t oe_flagship_run_f4(oe_flagship_ws_t *ws, bool inject_tamper,
                           oe_f4_report_t *out) {
    if (ws == NULL || out == NULL) { return OE_ORACLE_E_ARG; }
    oe_memset(out, 0, sizeof(*out));
    uint32_t pcap = 0u, ncap = 0u, max_pfns = 0u;
    uint8_t *pptr = loc_align64(ws->pool_buf, sizeof(ws->pool_buf), &pcap);
    uint8_t *nptr = loc_align64(ws->net_arena, sizeof(ws->net_arena), &ncap);
    if (oe_universe_pool_init(pptr, pcap, &max_pfns) != OE_SLAB_OK || ncap < 29216u) {
        return OE_ORACLE_E_SLAB;
    }
    oe_universe_pool_t *pool = (oe_universe_pool_t *)(void *)pptr;
    uint32_t puid = 0u, cuid = 0u, iuid = 0u;
    oe_memset(ws->page_buf, 0x42, OE_SLAB_PAGE_BYTES);
    oe_store_le32(ws->page_buf, 1420u);
    if (oe_universe_create(pool, 4u, 2000ULL, &puid) != 0 ||
        oe_universe_write_page(pool, puid, 0u, ws->page_buf) != 0 ||
        oe_universe_merkle_root(pool, puid, out->parent_root_before) != 0 ||
        oe_universe_fork(pool, puid, OE_UNI_F_PROBATION_VEIL, 1000ULL, &cuid) != 0) {
        return OE_ORACLE_E_SLAB;
    }
    out->parent_uid = puid; out->parent_epoch = pool->uni[puid].fork_epoch;
    out->child_uid = cuid;  out->child_epoch = pool->uni[cuid].fork_epoch;

    oe_cap_table_t *ptbl = (oe_cap_table_t *)(void *)nptr;
    oe_cap_table_t *ctbl = (oe_cap_table_t *)(void *)(nptr + 12544u);
    uint8_t *ardx = nptr + 25088u, rp[32], rc[32], sp[32], sc[32];
    loc_seed(rp, 0xF4u, 1u); loc_seed(rc, 0xF4u, 2u);
    loc_seed(sp, 0xF4u, 3u); loc_seed(sc, 0xF4u, 4u);
    uint64_t rcap = 0u;
    if (oe_cap_table_init(ptbl, rp, sp, 2000ULL, OE_BOOT_COLD) == 0 &&
        oe_cap_mint_root(ptbl, OE_CAP_R_READ | OE_CAP_R_UNIQUE_LEASE, 1ULL, 1u,
                         OE_CAP_F_DEFAULT_ROOT | OE_CAP_F_UNIQUE_LEASE,
                         1000ULL, 100u, 100000ULL, &rcap) == 0 &&
        oe_cap_clone_fork(ctbl, ptbl, rc, sc) == 0) {
        uint32_t bad = 0u;
        for (uint32_t i = 0u; i < OE_CAP_TABLE_SLOTS; i++) {
            if ((ctbl->slots[i].flags & OE_CAP_F_ACTIVE) &&
                ((ctbl->slots[i].flags & OE_CAP_F_UNIQUE_LEASE) ||
                 (ctbl->slots[i].rights & OE_CAP_R_UNIQUE_LEASE))) { bad = 1u; }
        }
        out->unique_lease_stripped = bad ? 0u : 1u;
    }

    oe_memset(ws->page_buf, 0x99, OE_SLAB_PAGE_BYTES);
    oe_store_le32(ws->page_buf, 1421u);
    if (oe_universe_write_page(pool, cuid, 0u, ws->page_buf) != 0 ||
        oe_universe_merkle_root(pool, cuid, out->child_root) != 0 ||
        oe_universe_merkle_root(pool, puid, out->parent_root_after) != 0) {
        return OE_ORACLE_E_SLAB;
    }
    out->child_isolated =
        (!oe_memcmp(out->parent_root_before, out->parent_root_after, 32u) &&
         oe_memcmp(out->child_root, out->parent_root_before, 32u)) ? 1u : 0u;

    boe1_exhd_t exhd;
    oe_memset(&exhd, 0, sizeof(exhd));
    exhd.exhd_magic = OE_MAGIC_EXHD; exhd.boot_mode = OE_BOOT_WARM_RESUME;
    exhd.page_shift = 12u; exhd.arena_pages = 4u;
    exhd.logical_cycle = 1421ULL; exhd.fork_epoch = out->child_epoch;
    exhd.lease_epoch = 2ULL; exhd.escrow_quota = 1000ULL; exhd.enclave16 = 7u;
    oe_memcpy(exhd.parent_root, out->parent_root_after, 32u);
    oe_memcpy(ardx, out->child_root, 32u);
    oe_memcpy(ardx + 32u, ws->page_buf, OE_SLAB_PAGE_BYTES);

    boe1_sec_in_t secs[2];
    oe_memset(secs, 0, sizeof(secs));
    secs[0].tag = OE_TAG_ARDX; secs[0].data = ardx;
    secs[0].len = 4128u; secs[0].raw_len = 4128u; secs[0].align_log2 = 6u;
    secs[1].tag = OE_TAG_EXHD; secs[1].data = (const uint8_t *)&exhd;
    secs[1].len = 128u; secs[1].raw_len = 128u; secs[1].align_log2 = 6u;

    uint32_t blen = 0u, alen = 0u;
    boe1_parsed_t parsed;
    const uint8_t *aptr = NULL;
    if (boe1_write(ws->boe_buf, sizeof(ws->boe_buf), secs, 2u,
                   OE_BOE1_F_HAS_BFTR | OE_BOE1_F_HAS_SIG, 1421ULL, sc, &blen) != 0 ||
        boe1_verify(ws->boe_buf, blen, &parsed) != 0 ||
        boe1_find_section(&parsed, OE_TAG_ARDX, ws->boe_buf, &aptr, &alen) != 0 ||
        alen != 4128u) {
        return OE_ORACLE_E_BOE1;
    }
    out->boe_bytes = blen;
    if (oe_universe_create(pool, 4u, 1000ULL, &iuid) != 0 ||
        oe_universe_write_page(pool, iuid, 0u, aptr + 32u) != 0 ||
        oe_universe_merkle_root(pool, iuid, out->imported_root) != 0) {
        return OE_ORACLE_E_SLAB;
    }
    out->import_match = (!oe_memcmp(out->imported_root, out->child_root, 32u) &&
                         !oe_memcmp(out->imported_root, aptr, 32u)) ? 1u : 0u;
    if (inject_tamper) {
        ws->boe_buf[blen / 2u] ^= 0x01u;
        out->tamper_rejected = (boe1_verify(ws->boe_buf, blen, NULL) != 0) ? 1u : 0u;
    } else {
        out->tamper_rejected = 1u;
    }

    uint32_t mk = (out->child_isolated ? 1u : 0u) | (out->unique_lease_stripped ? 2u : 0u) |
                  (out->import_match ? 4u : 0u) | (out->tamper_rejected ? 8u : 0u) |
                  ((out->boe_bytes <= 16384u) ? 16u : 0u);
    loc_dbs1(&out->dbs1, (uint8_t)OE_SCEN_F4_TELEPORT,
             inject_tamper ? (uint8_t)OE_FAULT_BIT_FLIP : (uint8_t)OE_FAULT_NONE,
             mk, out->imported_root);
    out->dbs1.url_len_bytes = out->boe_bytes;
    return (mk == 0x1Fu) ? OE_ORACLE_OK : OE_ORACLE_E_TAMPER;
}

/* ── F5: FieldLab 32x32 Q32.32 + CFL Repair + FLOW_BYPASS_VEIL ────────────── */
int32_t oe_flagship_run_f5(oe_flagship_ws_t *ws, uint32_t steps,
                           oe_f5_report_t *out) {
    if (ws == NULL || out == NULL) { return OE_ORACLE_E_ARG; }
    oe_memset(out, 0, sizeof(*out));
    uint32_t ns = steps ? steps : OE_FLAB_DEFAULT_STEPS;
    oe_memset(ws->img_buf, 0x55, 64u);

    uint8_t sec[224], patch[OE_ORACLE_MAX_DELTA_BYTES];
    bsw1_core_t wits[4];
    uint32_t wcnt = 0u, plen = sizeof(patch);
    uint32_t slen = loc_cfl_sec(sec, OE_FLAB_DT_UNSAFE_MS);
    uint32_t clen = loc_bsc1(ws->cert_buf, ws->img_buf, (uint8_t)BSC1_SEC_SCALAR, sec, slen);
    if (oe_fieldlab_cfl_ok(OE_FLAB_DT_UNSAFE_MS, OE_FLAB_G_MM_S2,
                           OE_FLAB_H_MAX_MM, OE_FLAB_DX_MM) ||
        bsv_cert_check(ws->img_buf, 64u, ws->cert_buf, clen, NULL,
                       OE_CAP_DEFAULT_ALL, wits, &wcnt) != BSV_E_SCALAR_INEQ || !wcnt) {
        return OE_ORACLE_E_CFL;
    }
    out->unstable_rejected = 1u;
    out->cfl_witness = wits[0];

    oe_ctx_digest_t ctx;
    oe_memset(&ctx, 0, sizeof(ctx));
    oe_blake3_hash(ws->cert_buf, clen, ctx.ctx_hash);
    ctx.epoch = 1ULL; ctx.escrow_rem = OE_ORACLE_DEFAULT_ESCROW;
    if (oracle_emit_ir(&ctx, (uint8_t)OE_EMIT_PATCH_D, &out->cfl_witness,
                       patch, &plen) != 0) {
        return OE_ORACLE_E_CFL;
    }
    out->repair_est_tokens = oe_oracle_estimate_tokens(patch, plen);
    out->repaired_dt_ms = loc_has((const char *)patch, plen, "dt=1000ms")
                        ? OE_FLAB_DT_SAFE_MS : OE_FLAB_DT_UNSAFE_MS;
    slen = loc_cfl_sec(sec, out->repaired_dt_ms);
    clen = loc_bsc1(ws->cert_buf, ws->img_buf, (uint8_t)BSC1_SEC_SCALAR, sec, slen);
    if (!oe_fieldlab_cfl_ok(out->repaired_dt_ms, OE_FLAB_G_MM_S2,
                            OE_FLAB_H_MAX_MM, OE_FLAB_DX_MM) ||
        bsv_cert_check(ws->img_buf, 64u, ws->cert_buf, clen, NULL,
                       OE_CAP_DEFAULT_ALL, wits, &wcnt) != 0) {
        return OE_ORACLE_E_CFL;
    }
    out->cfl_repaired_ok = 1u;

    oe_fieldlab_state_t *fl[2] = { &ws->flab_main, &ws->flab_fork };
    for (uint32_t i = 0u; i < 2u; i++) {
        if (oe_fieldlab_init(fl[i], out->repaired_dt_ms, i ? OE_FLAB_CULVERT_WIDE : OE_FLAB_CULVERT_NARROW) != 0 ||
            oe_fieldlab_run(fl[i], ns) != 0) { return OE_ORACLE_E_CONSERV; }
    }
    out->mass_initial = ws->flab_main.mass_initial;
    out->mass_final = ws->flab_main.mass_current;
    out->mass_drift = ws->flab_main.mass_drift;
    out->peak_depth_main = ws->flab_main.max_depth_q32;
    out->peak_depth_fork = ws->flab_fork.max_depth_q32;
    out->steps_run = ns;
    oe_memcpy(out->state_digest, ws->flab_main.digest, 32u);
    oe_memcpy(out->fork_digest, ws->flab_fork.digest, 32u);
    oe_memcpy(out->fb, ws->flab_main.fb, OE_FLAB_CELLS);
    out->fork_main_unchanged =
        (oe_memcmp(out->fork_digest, out->state_digest, 32u) &&
         ws->flab_fork.mass_drift == 0) ? 1u : 0u;

    oe_bnc_chan_t ext_ch;
    oe_bnc_coop_mesh_t am;
    oe_bnc_alpha_t a; oe_bnc_beta_t b;
    loc_bnc_ab(&a, &b);
    uint8_t scratch[128], msg[16];
    (void)loc_coop_setup(&am, 2u, 0xF5u, 2048u, OE_BNC_FLOW_F_CTRL_PRIO, &a, &b, NULL);
    (void)oe_bnc_coop_set_veil(&am, 0u, OE_VEIL_PROBATION);
    (void)oe_bnc_chan_init(&ext_ch, OE_PHY_WEBRTC, loc_noop_tx, NULL, NULL);
    (void)oe_bnc_chan_set_veil(&ext_ch, OE_VEIL_PROBATION);
    oe_memset(msg, 0xE5, sizeof(msg));
    bool ext_blk = (oe_bnc_chan_send(&ext_ch, 1u, 0u, msg, 16u, scratch, sizeof(scratch)) == OE_NET_E_VEIL);
    uint64_t t_ns = 1000000ULL;
    for (uint32_t k = 0u; k < 4u; k++) {
        oe_store_le32(msg, k);
        if (oe_bnc_coop_send(&am, ws->net_arena, sizeof(ws->net_arena), 0u, 1u, 0u,
                             OE_BNW_F_CTRL | OE_BNW_F_VEIL, msg, 16u, t_ns) != 0) {
            out->bypass_alerts_dropped++;
        }
        t_ns += 2000000ULL;
        out->bypass_alerts_delivered +=
            loc_coop_drain(&am, ws->net_arena, sizeof(ws->net_arena), 2u, t_ns, NULL, NULL);
    }
    ws->flab_main.bypass_alerts_sent = out->bypass_alerts_delivered;

    uint32_t mk = 1u | ((out->repair_est_tokens <= OE_ORACLE_F1_REPAIR_TOK_CAP) ? 2u : 0u) |
                  ((out->mass_drift == 0) ? 4u : 0u) |
                  ((ext_blk && out->bypass_alerts_delivered == 4u && !out->bypass_alerts_dropped) ? 8u : 0u) |
                  (out->fork_main_unchanged ? 16u : 0u);
    loc_dbs1(&out->dbs1, (uint8_t)OE_SCEN_F5_FIELDLAB, (uint8_t)OE_FAULT_CFL_UNSTABLE,
             mk, out->state_digest);
    out->dbs1.repair_out_tok = (uint16_t)out->repair_est_tokens;
    out->dbs1.dropped_frames = (uint16_t)out->bypass_alerts_dropped;
    return (mk == 0x1Fu) ? OE_ORACLE_OK : OE_ORACLE_E_VEIL;
}

int32_t oe_flagship_run_all(oe_flagship_ws_t *ws, oe_f1_report_t *f1,
                            oe_f2_report_t *f2, oe_f3_report_t *f3,
                            oe_f4_report_t *f4, oe_f5_report_t *f5) {
    if (ws == NULL) { return OE_ORACLE_E_ARG; }
    int32_t rc = 0;
    if (f1 && !rc) { rc = oe_flagship_run_f1(ws, (uint8_t)OE_FAULT_CAP_ESCALATE, f1); }
    if (f2 && !rc) { rc = oe_flagship_run_f2(ws, 10u, f2); }
    if (f3 && !rc) { rc = oe_flagship_run_f3(ws, 64u, true, f3); }
    if (f4 && !rc) { rc = oe_flagship_run_f4(ws, true, f4); }
    if (f5 && !rc) { rc = oe_flagship_run_f5(ws, OE_FLAB_DEFAULT_STEPS, f5); }
    return rc;
}
