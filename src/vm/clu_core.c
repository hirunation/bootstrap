/*
 * bootstrap v0.1 — CLU-128 Custom Logic Unit Core (Polylogic Fabric)
 * Resident CLU-Core archetypes: A0 LUT · A1 DAG · A5 DSP/Q32.32 · A7 COMP
 * Traps: 0x10 SYS_9PX_STEP · 0xFF TRAP_SYNTH_UNIT
 * Anti-ABA: authoritative u64 epoch + gen16 retirement at 0xFFFE (0x23u/0xFFFF)
 * Zero libc · zero malloc · zero float · zero __int128 · zero raw pointers
 */
#include "oe_clu.h"

#define CLU_NI __attribute__((noinline))

/* ── Compact Freestanding Helpers (Zero libc / Zero Libcalls) ─────────────── */
static CLU_NI void clu_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n--) { *p++ = 0u; }
}

static uint16_t clu_ld16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static CLU_NI uint32_t clu_ld32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static CLU_NI uint64_t clu_ld64(const uint8_t *p) {
    return (uint64_t)clu_ld32(p) | ((uint64_t)clu_ld32(p + 4) << 32);
}

static CLU_NI uint32_t clu_crc(uint32_t crc, const uint8_t *p, size_t n, bool mh) {
    for (size_t i = 0u; i < n; i++) {
        crc ^= (mh && i >= 28u && i < 32u) ? 0u : (uint32_t)p[i];
        for (uint32_t b = 0u; b < 8u; b++) {
            crc = (crc >> 1) ^ (OE_CRC32C_POLY & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

uint32_t oe_clu_crc32c(uint32_t init, const uint8_t *buf, size_t len) {
    return clu_crc(~init, buf, len, false);
}

void oe_clu_hdr_seal_crc(oe_clu_bin_hdr_t *hdr) {
    if (hdr) { hdr->header_crc32c = clu_crc(~0u, (const uint8_t *)hdr, 64u, true); }
}

/* ── Shared 64b/32b ALU, Exact Q32.32, CFL Guard & WCET (Zero Float) ──────── */
static CLU_NI void clu_mul64(uint64_t a, uint64_t b, oe_u128_t *out) {
    *out = oe_mul64(a, b);
}

static CLU_NI uint64_t clu_alu(uint32_t op, uint64_t a, uint64_t b,
                               uint32_t sh, uint32_t wb) {
    sh &= (wb - 1u);
    switch (op) {
    case 0u:  return a + b;                                         /* ADD  */
    case 1u:  return a - b;                                         /* SUB  */
    case 2u:  return a ^ b;                                         /* XOR  */
    case 3u:  return a & b;                                         /* AND  */
    case 4u:  return a | b;                                         /* OR   */
    case 5u:  return ~a;                                            /* NOT  */
    case 6u:  return sh ? ((a << sh) | (a >> (wb - sh))) : a;       /* ROTL */
    case 7u:  return sh ? ((a >> sh) | (a << (wb - sh))) : a;       /* ROTR */
    case 8u:  return a << sh;                                       /* SHL  */
    case 9u:  return a >> sh;                                       /* SHR  */
    case 10u: return a * b;                                         /* MUL  */
    default:  return ~(a & b);                                      /* NAND */
    }
}

static CLU_NI int64_t clu_sadd(int64_t a, int64_t b, bool sub) {
    uint64_t ua = (uint64_t)a, ub = (uint64_t)b, r = sub ? (ua - ub) : (ua + ub);
    uint64_t ov = sub ? ((ua ^ ub) & (ua ^ r)) : ((~(ua ^ ub)) & (ua ^ r));
    return (ov >> 63) ? ((a < 0) ? INT64_MIN : INT64_MAX) : (int64_t)r;
}

CLU_NI int64_t oe_clu_q32_mul(int64_t a, int64_t b) {
    bool neg = ((a ^ b) < 0);
    oe_u128_t p;
    clu_mul64((a < 0) ? (0u - (uint64_t)a) : (uint64_t)a,
              (b < 0) ? (0u - (uint64_t)b) : (uint64_t)b, &p);
    uint64_t lim = 1ULL << 31;
    if (p.hi >= lim && (!neg || p.hi > lim || (p.lo >> 32))) {
        return neg ? INT64_MIN : INT64_MAX;
    }
    uint64_t mag = (p.lo >> 32) | (p.hi << 32);
    return (int64_t)(neg ? (0u - mag) : mag);
}

CLU_NI bool oe_clu_cfl_check_q32(uint64_t dt_q, uint64_t g_q,
                                 uint64_t h_q, uint64_t dx_q) {
    oe_u128_t dt2, gh, rhs, lhs;
    clu_mul64(dt_q, dt_q, &dt2);
    clu_mul64(g_q, h_q, &gh);
    clu_mul64(dx_q, dx_q, &rhs);
    if (dt2.hi || gh.hi || dt2.lo > (UINT64_MAX >> 1)) { return false; }
    clu_mul64(dt2.lo << 1, gh.lo, &lhs);
    return (lhs.hi < rhs.hi) || (lhs.hi == rhs.hi && lhs.lo < rhs.lo);
}

uint64_t oe_clu_wcet_ns(uint64_t gas_max, uint64_t c_cal_x1024,
                        uint64_t t_clk_ns, uint64_t jit_margin_ns) {
    oe_u128_t p;
    clu_mul64(gas_max, c_cal_x1024, &p);
    uint64_t lo = p.lo + 1023u, hi = p.hi + (uint64_t)(lo < p.lo);
    if (hi >> 10) { return UINT64_MAX; }
    uint64_t c = (lo >> 10) | (hi << 54);
    if (c > UINT64_MAX - t_clk_ns) { return UINT64_MAX; }
    c += t_clk_ns;
    return (c > UINT64_MAX - jit_margin_ns) ? UINT64_MAX : (c + jit_margin_ns);
}

/* ── LE Byte-Safe Tagged Word Accessors (1-Byte Loads on Hot Path) ────────── */
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
static inline uint8_t clu_wep(const oe_u128_t *w)  { return ((const uint8_t *)w)[12]; }
static inline uint8_t clu_wt(const oe_u128_t *w)   { return ((const uint8_t *)w)[13]; }
static inline uint8_t clu_wdom(const oe_u128_t *w) { return ((const uint8_t *)w)[14]; }
static inline uint8_t clu_wtag(const oe_u128_t *w) { return (uint8_t)(((const uint8_t *)w)[15] & 0xFu); }
static inline uint8_t clu_wfl(const oe_u128_t *w)  { return (uint8_t)(((const uint8_t *)w)[15] >> 4); }
static inline void clu_set_wt(oe_u128_t *w, uint32_t t) { ((uint8_t *)w)[13] = (uint8_t)t; }
#else
static inline uint8_t clu_wep(const oe_u128_t *w)  { return (uint8_t)(w->hi >> 32); }
static inline uint8_t clu_wt(const oe_u128_t *w)   { return (uint8_t)(w->hi >> 40); }
static inline uint8_t clu_wdom(const oe_u128_t *w) { return (uint8_t)(w->hi >> 48); }
static inline uint8_t clu_wtag(const oe_u128_t *w) { return (uint8_t)((w->hi >> 56) & 0xFu); }
static inline uint8_t clu_wfl(const oe_u128_t *w)  { return (uint8_t)(w->hi >> 60); }
static inline void clu_set_wt(oe_u128_t *w, uint32_t t) {
    w->hi = (w->hi & ~(0xFFULL << 40)) | ((uint64_t)(t & 0xFFu) << 40);
}
#endif

static inline uint32_t clu_top(uint32_t fl, uint32_t tg, uint32_t dm,
                               uint32_t tt, uint32_t ep) {
    return (fl << 28) | (tg << 24) | (dm << 16) | ((tt & 0xFFu) << 8) | ep;
}

static CLU_NI void clu_set_w(oe_u128_t *d, uint32_t top, uint32_t aux, uint64_t pay) {
    d->lo = pay;
    d->hi = ((uint64_t)top << 32) | aux;
}

static CLU_NI void clu_d_put(oe_clu_ctx_t *ctx, uint32_t r, uint32_t tg,
                             uint32_t tt, uint64_t pay) {
    if (r >= 1u && r < 23u) { clu_set_w(&ctx->d[r], (tg << 24) | ((tt & 0xFFu) << 8), 0u, pay); }
}

static CLU_NI int32_t clu_fault(oe_clu_ctx_t *ctx, int32_t rc) {
    uint32_t c = (uint32_t)(-rc);
    ctx->trap_code = c;
    clu_set_w(&ctx->d[23], clu_top(0u, c ? 0u : 1u, 0u, (uint32_t)ctx->taint_ctx, 0u),
              (c << 16) | ((uint32_t)ctx->pc & 0xFFFFu), c);
    return rc;
}

static CLU_NI oe_u128_t *clu_reg(oe_clu_ctx_t *ctx, uint32_t r) {
    return (r < 24u) ? &ctx->d[r] : &ctx->c[r - 24u];
}

void oe_clu_ctx_init(oe_clu_ctx_t *ctx, uint64_t gas_budget,
                     uint64_t epoch_pin, uint64_t flags) {
    if (!ctx) { return; }
    clu_zero(ctx, sizeof(*ctx));
    for (uint32_t i = 0u; i < 32u; i++) { clu_reg(ctx, i)->hi = 1ULL << 56; }
    ctx->gas_rem = gas_budget;
    ctx->epoch_pin = epoch_pin;
    ctx->flags = flags;
}

/* ── Shared Tier-0 Opcode Bank Bitmasks (0x00..0x1F, Zero DATA Section) ────── */
static CLU_NI int32_t clu_chk_op(uint32_t in) {
    uint32_t op = in >> 24;
    if (op >= 32u || !((0x342F1FFFu >> op) & 1u)) { return OE_CLU_E_BAD_OP; }
    uint32_t b = 1u << op;
    if (op == 1u && ((oe_clu_rd(in) < 24u) != (oe_clu_r1(in) < 24u))) {
        return OE_CLU_E_TAG_VIOLATION;
    }
    for (uint32_t i = 0u; i < 3u; i++) {
        uint32_t r = (in >> (19u - i * 5u)) & 0x1Fu;
        uint32_t md = !i ? 0x240C1F7Cu : i == 1u ? 0x000C1F70u : 0x00021770u;
        uint32_t mc = !i ? 0x00220000u : i == 1u ? 0x00020000u : 0x000C0000u;
        if (((md & b) && r >= 24u) || ((mc & b) && r < 24u)) { return OE_CLU_E_TAG_VIOLATION; }
    }
    return 0;
}

static inline bool clu_dag_u(uint32_t op) { return op >= 5u && op <= 9u; }

/* ── Unified Verifier (A0 LUT, A1 DAG, A5 DSP, A7 COMP) ───────────────────── */
static CLU_NI int32_t clu_verify_any(const uint8_t *bin, uint32_t bin_len,
                                     bool allow_a7, uint32_t *out_g,
                                     uint32_t *out_ug) {
    if (!bin || bin_len < 64u || clu_ld32(bin) != OE_MAGIC_CLU1 ||
        bin[4] != 1u || bin[6] != 2u) { return OE_CLU_E_HDR_BAD; }
    uint32_t arch = bin[5];
    if (!oe_clu_arch_is_core((uint8_t)arch) || (!allow_a7 && arch == 7u)) {
        return OE_CLU_E_BAD_ARCH;
    }
    if (clu_ld32(bin + 28) != clu_crc(~0u, bin, 64u, true)) { return OE_CLU_E_CRC; }
    uint32_t blen = clu_ld16(bin + 22), hgas = clu_ld32(bin + 12);
    if (clu_ld16(bin + 8) > 22u || clu_ld16(bin + 10) > 22u ||
        blen > OE_CLU_MAX_BODY_BYTES || blen > bin_len - 64u) { return OE_CLU_E_OOB; }
    const uint8_t *b = bin + 64u;
    uint32_t ovh = OE_CLU_GAS_UDT_DISPATCH + OE_CLU_GAS_UDT_MARSHAL;
    uint32_t gas = 0u, ugas = 0u;
    if (blen < 4u) { return OE_CLU_E_HDR_BAD; }
    if (arch == 0u) {
        uint32_t ni = b[0], m = b[1], anf = b[2];
        if ((ni - 1u) >= 8u || (m - 1u) >= 64u || anf > 1u || b[3]) {
            return OE_CLU_E_HDR_BAD;
        }
        uint32_t ent = 1u << ni, rows = anf ? m : ent, bits = anf ? ent : m;
        if (!anf && (bin[7] & 1u)) { return OE_CLU_E_CT_VIOLATION; }
        if (blen < 4u + rows * ((bits + 7u) >> 3)) { return OE_CLU_E_OOB; }
        gas = anf ? (4u + m) : 4u;
    } else if (arch == 1u) {
        uint32_t ni = b[0], no = b[1], nn = b[2], lim0 = ni + nn;
        if (ni > 16u || (no - 1u) >= 8u || (nn - 1u) >= 64u || b[3] > 1u) {
            return OE_CLU_E_HDR_BAD;
        }
        if (blen < 4u + nn * 4u + no) { return OE_CLU_E_OOB; }
        const uint8_t *nd = b + 4u;
        for (uint32_t i = 0u; i < nn; i++, nd += 4) {
            uint32_t lim = ni + i, op = nd[0];
            if (op > 12u) { return OE_CLU_E_BAD_OP; }
            if (nd[1] >= lim || (!clu_dag_u(op) && nd[2] >= lim) ||
                (op == 12u && nd[3] >= lim)) { return OE_CLU_E_LOOP_UNRANKED; }
        }
        for (uint32_t k = 0u; k < no; k++) {
            if (nd[k] >= lim0) { return OE_CLU_E_OOB; }
        }
        gas = nn;
    } else if (arch == 5u) {
        if (blen < 48u) { return OE_CLU_E_HDR_BAD; }
        uint32_t d = b[1], w = b[4], h = b[5], n = w * h;
        if (b[0] || (d - 1u) > 1u || b[2] > 3u ||
            (b[3] - 1u) >= d * 2u || (w - 1u) >= 64u || (h - 1u) >= 64u ||
            (d == 1u && h != 1u) || clu_ld16(b + 6)) { return OE_CLU_E_HDR_BAD; }
        if (n > OE_CLU_MAX_DSP_CELLS) { return OE_CLU_E_OOB; }
        int64_t kq = (int64_t)clu_ld64(b + 40);
        if (kq < 0 || kq > (d == 1u ? 0x80000000LL : 0x40000000LL) ||
            ((b[2] & 2u) && !oe_clu_cfl_check_q32(clu_ld64(b + 8), clu_ld64(b + 16),
                                                  clu_ld64(b + 24), clu_ld64(b + 32)))) {
            return OE_CLU_E_CFL_UNSTABLE;
        }
        gas = n;
    } else {
        if (blen < 8u) { return OE_CLU_E_HDR_BAD; }
        uint32_t comb = b[0], nch = b[1], pk = clu_ld16(b + 2);
        bool km = (comb >= 2u);
        if (comb > 3u || (nch - 1u) >= 8u ||
            (km && (nch != 1u || (pk - 1u) >= 64u))) { return OE_CLU_E_HDR_BAD; }
        uint32_t tend = 8u + nch * 4u, sw = 0u, su = 0u;
        if ((comb == 3u && pk > 22u) || blen < tend) { return OE_CLU_E_OOB; }
        for (uint32_t i = 0u; i < nch; i++) {
            uint32_t off = clu_ld16(b + 8u + i * 4u), len = clu_ld16(b + 10u + i * 4u), cg = 0u;
            if (off < tend || off > blen || len < 64u || len > blen - off) { return OE_CLU_E_OOB; }
            int32_t rc = clu_verify_any(b + off, len, false, &cg, NULL);
            if (rc) { return rc; }
            if (cg > 0x000FFFFFu) { return OE_CLU_E_GAS; }
            sw += cg;
            su += ovh + cg;
        }
        if (km) { sw *= pk; su *= pk; }
        gas = OE_CLU_GAS_FUSED_DISPATCH + sw;
        ugas = su;
    }
    if (arch != 7u) {
        if (hgas > gas) { gas = hgas; }
        ugas = ovh + gas;
    }
    if (out_g) { *out_g = gas; }
    if (out_ug) { *out_ug = ugas; }
    return 0;
}

int32_t oe_clu_verify(const uint8_t *bin, uint32_t bin_len,
                      uint32_t *out_gas, uint32_t *out_unfused_gas) {
    return clu_verify_any(bin, bin_len, true, out_gas, out_unfused_gas);
}

/* ── Archetype Evaluators ─────────────────────────────────────────────────── */
static CLU_NI void clu_dsp_edge(const int64_t *ih, int64_t *oh,
                                uint32_t a, uint32_t b, int64_t kq) {
    int64_t f = oe_clu_q32_mul(kq, clu_sadd(ih[b], ih[a], true));
    oh[a] = clu_sadd(oh[a], f, false);
    oh[b] = clu_sadd(oh[b], f, true);
}

static CLU_NI void clu_dsp_eval(const uint8_t *b, const int64_t *ih, int64_t *oh) {
    uint32_t w = b[4], h = b[5], n = w * h;
    int64_t kq = (int64_t)clu_ld64(b + 40);
    for (uint32_t i = 0u; i < n; i++) { oh[i] = ih[i]; }
    for (uint32_t y = 0u; y < h; y++) {
        for (uint32_t x = 0u; x < w; x++) {
            uint32_t a = y * w + x;
            if (x + 1u < w) { clu_dsp_edge(ih, oh, a, a + 1u, kq); }
            if (b[1] == 2u && y + 1u < h) { clu_dsp_edge(ih, oh, a, a + w, kq); }
        }
    }
}

int32_t oe_clu_dsp_step_q32(const uint8_t *bin, uint32_t bin_len,
                            const int64_t *in_h, int64_t *out_h,
                            uint32_t cell_count, uint64_t *out_gas) {
    if (!bin || !in_h || !out_h || in_h == out_h) { return OE_CLU_E_ARG; }
    uint32_t g = 0u;
    int32_t rc = clu_verify_any(bin, bin_len, false, &g, NULL);
    if (rc) { return rc; }
    if (bin[5] != 5u) { return OE_CLU_E_BAD_ARCH; }
    uint32_t n = (uint32_t)bin[68] * bin[69];
    if (cell_count < n) { return OE_CLU_E_OOB; }
    clu_dsp_eval(bin + 64u, in_h, out_h);
    if (out_gas) { *out_gas = n; }
    return 0;
}

static CLU_NI int32_t clu_exec_leaf(oe_clu_ctx_t *ctx, const uint8_t *bin, uint32_t base) {
    const uint8_t *b = bin + 64u;
    uint32_t arch = bin[5];
    if (arch == 0u) {
        uint32_t ent = 1u << b[0], m = b[1], eb = (m + 7u) >> 3, ab = (ent + 7u) >> 3;
        uint32_t x = ((base < 23u) ? (uint32_t)ctx->d[base].lo : 0u) & (ent - 1u);
        uint32_t tt = (uint32_t)ctx->taint_ctx | ((base < 23u) ? clu_wt(&ctx->d[base]) : 0u);
        uint64_t res = 0u;
        if (!b[2]) {
            for (uint32_t i = 0u; i < eb; i++) { res |= (uint64_t)b[4u + x * eb + i] << (i * 8u); }
            if (m < 64u) { res &= (1ULL << m) - 1u; }
        } else {
            for (uint32_t bit = 0u; bit < m; bit++) {
                uint32_t acc = 0u;
                for (uint32_t k = 0u; k < ent; k++) {
                    acc ^= ((uint32_t)(b[4u + bit * ab + (k >> 3)] >> (k & 7u)) & 1u) &
                           (0u - (uint32_t)((x & k) == k));
                }
                res |= (uint64_t)(acc & 1u) << bit;
            }
        }
        clu_d_put(ctx, base, 2u, tt, res);
        return 0;
    }
    if (arch == 1u) {
        uint32_t ni = b[0], no = b[1], nn = b[2], wb = b[3] ? 32u : 64u;
        uint64_t wm = b[3] ? 0xFFFFFFFFULL : UINT64_MAX, val[80];
        uint8_t tt[80];
        for (uint32_t i = 0u; i < ni; i++) {
            uint32_t r = base + i;
            bool ok = (r < 23u);
            val[i] = ok ? (ctx->d[r].lo & wm) : 0u;
            tt[i] = (uint8_t)(ctx->taint_ctx | (ok ? clu_wt(&ctx->d[r]) : 0u));
        }
        const uint8_t *nd = b + 4u;
        for (uint32_t i = 0u; i < nn; i++, nd += 4) {
            uint32_t op = nd[0];
            bool un = clu_dag_u(op);
            uint64_t va = val[nd[1]], vb = un ? 0u : val[nd[2]], o;
            uint8_t ot = (uint8_t)(tt[nd[1]] | (un ? 0u : tt[nd[2]]));
            if (op < 12u) {
                o = clu_alu(op, va, vb, nd[3], wb);
            } else {
                uint64_t mk = 0u - (uint64_t)(val[nd[3]] != 0u);
                o = (va & mk) | (vb & ~mk);
                ot |= tt[nd[3]];
            }
            val[ni + i] = o & wm;
            tt[ni + i] = ot;
        }
        for (uint32_t k = 0u; k < no; k++) {
            uint32_t oi = nd[k];
            clu_d_put(ctx, base + k, 3u, tt[oi], val[oi]);
        }
        return 0;
    }
    uint32_t n = (uint32_t)b[4] * b[5];
    if (n > 16u || base + n > 23u) { return OE_CLU_E_OOB; }
    int64_t ih[16], oh[16];
    uint32_t tj = (uint32_t)ctx->taint_ctx;
    for (uint32_t i = 0u; i < 16u; i++) {
        ih[i] = (i < n) ? (int64_t)ctx->d[base + i].lo : 0;
        if (i < n) { tj |= clu_wt(&ctx->d[base + i]); }
    }
    clu_dsp_eval(b, ih, oh);
    for (uint32_t i = 0u; i < n; i++) { clu_d_put(ctx, base + i, 5u, tj, (uint64_t)oh[i]); }
    return 0;
}

int32_t oe_clu_exec_unit(oe_clu_ctx_t *ctx, const uint8_t *bin,
                         uint32_t bin_len, bool fused_mode,
                         uint64_t *out_gas_used) {
    if (!ctx || !bin) { return OE_CLU_E_ARG; }
    uint32_t ug = 0u, unfg = 0u;
    int32_t rc = clu_verify_any(bin, bin_len, true, &ug, &unfg);
    if (rc) { return clu_fault(ctx, rc); }
    uint32_t ch = fused_mode ? ug : unfg;
    if (ch > ctx->gas_rem) { return clu_fault(ctx, OE_CLU_E_GAS); }
    if (bin[5] != 7u) {
        rc = clu_exec_leaf(ctx, bin, 1u);
    } else {
        const uint8_t *b = bin + 64u;
        uint32_t comb = b[0], reg = 1u, steps = (comb >= 2u) ? clu_ld16(b + 2) : b[1];
        for (uint32_t i = 0u; i < steps && !rc; i++) {
            const uint8_t *cb = b + clu_ld16(b + 8u + ((comb >= 2u) ? 0u : i * 4u));
            uint32_t tgt = (comb == 3u) ? (1u + i) : reg, sp = 0u;
            if (comb == 1u) {
                uint32_t ia = clu_ld16(cb + 8), oa = clu_ld16(cb + 10);
                sp = (oa > ia) ? oa : (ia ? ia : 1u);
                if (reg + sp > 23u) { return OE_CLU_E_OOB; }
            }
            rc = clu_exec_leaf(ctx, cb, tgt);
            reg += sp;
        }
    }
    if (rc) { return rc; }
    ctx->gas_rem -= ch;
    if (out_gas_used) { *out_gas_used = ch; }
    return 0;
}

/* ── Double-Banked Immutable Fused Superops (0xE0..0xEF, QSP Swap) ────────── */
int32_t oe_clu_install_fused(oe_clu_fused_slot_t *slots, uint32_t slot_count,
                             uint32_t slot_idx, const uint8_t *fused_bin,
                             uint32_t fused_len, uint32_t proof_ref_id,
                             uint64_t new_epoch64, uint64_t new_rights_bound,
                             uint64_t grant_rights, uint64_t caller_rights) {
    if (!slots || !fused_bin || slot_idx >= slot_count || slot_count > 16u) {
        return OE_CLU_E_ARG;
    }
    if (!(caller_rights & OE_CLU_R_HOT_SWAP)) { return OE_CLU_E_CAP_DENIED; }
    if (!proof_ref_id) { return OE_CLU_E_UNVERIFIED; }
    oe_clu_fused_slot_t *fs = &slots[slot_idx];
    uint8_t ci = fs->active & 1u, ni = (uint8_t)(ci ^ 1u);
    const oe_clu_slot_view_t *cur = &fs->bank[ci];
    bool live = (cur->state == 3u);
    if (!new_epoch64 || (live && new_epoch64 <= cur->epoch64)) { return OE_CLU_E_STALE_EPOCH; }
    if (live && !oe_caps_monotonic(cur->rights_bound, new_rights_bound, grant_rights, grant_rights != 0u)) {
        return OE_CLU_E_CAP_DENIED;
    }
    uint32_t fg = 0u, ug = 0u;
    int32_t rc = clu_verify_any(fused_bin, fused_len, true, &fg, &ug);
    if (rc) { return rc; }
    oe_clu_slot_view_t *nx = &fs->bank[ni];
    nx->epoch64 = new_epoch64;
    nx->rights_bound = new_rights_bound;
    nx->bin = fused_bin;
#if UINTPTR_MAX == 0xFFFFFFFFu
    nx->pad_ptr = 0u;
#endif
    nx->bin_len = fused_len;
    nx->proof_ref_id = proof_ref_id;
    nx->unfused_gas = ug;
    nx->fused_gas = fg;
    nx->state = 3u;
    nx->arch = fused_bin[5];
    fs->active = ni;
    return 0;
}

int32_t oe_clu_rollback_fused(oe_clu_fused_slot_t *slots, uint32_t slot_count,
                              uint32_t slot_idx) {
    if (!slots || slot_idx >= slot_count || slot_count > 16u) { return OE_CLU_E_ARG; }
    oe_clu_fused_slot_t *fs = &slots[slot_idx];
    uint8_t prev = (uint8_t)((fs->active & 1u) ^ 1u);
    if (fs->bank[prev].state != 3u || !fs->bank[prev].proof_ref_id) { return OE_CLU_E_SLOT_EMPTY; }
    fs->active = prev;
    return 0;
}

/* ── Bytecode Verifier & Interpreter ──────────────────────────────────────── */
int32_t oe_clu_verify_prog(const oe_clu_prog_t *prog, uint32_t *out_min_gas) {
    if (!prog || !prog->insns || !prog->count || prog->count > OE_CLU_MAX_PROG_INSNS) {
        return OE_CLU_E_ARG;
    }
    uint32_t gsum = 0u;
    for (uint32_t pc = 0u; pc < prog->count; pc++) {
        uint32_t in = prog->insns[pc], op = in >> 24, add = 1u;
        if (op == 0xFFu) { add = 32u; }
        else if (op >= 0xE0u && op < 0xF0u) { add = 2u; }
        else if (op >= 0x20u && op < 0xE0u) { add = 20u; }
        else if (op == 0x1Fu && oe_clu_mode(in) == 0x10u) { add = 4u; }
        else {
            int32_t rc = clu_chk_op(in);
            if (rc) { return rc; }
            if (op == 0x1Au) {
                uint32_t off = oe_clu_imm14(in);
                if (!off) { return OE_CLU_E_LOOP_UNRANKED; }
                if (off >= prog->count - pc) { return OE_CLU_E_OOB; }
            }
            if (op == 0x10u) { add = 4u; }
        }
        gsum += add;
    }
    if (prog->gas_budget && gsum > prog->gas_budget) { return OE_CLU_E_GAS; }
    if (out_min_gas) { *out_min_gas = gsum; }
    return 0;
}

static CLU_NI int32_t clu_do_trap(oe_clu_ctx_t *ctx, oe_clu_rt_t *rt,
                                  uint32_t in, bool synth) {
    uint32_t cost = synth ? 32u : 4u, argc = oe_clu_r2(in) & 7u;
    uint32_t tj = (uint32_t)ctx->taint_ctx;
    int32_t err = 0;
    if (synth) {
        for (uint32_t i = 0u; i < argc; i++) { tj |= clu_wt(&ctx->d[1u + i]); }
        err = (ctx->flags & 3u) ? OE_CLU_E_SYNTH_REPLAY
            : !(ctx->flags & OE_CLU_CF_HAS_CAP_SYNTH) ? OE_CLU_E_CAP_DENIED
            : tj ? OE_CLU_E_TAINT_LEAK : 0;
    }
    if (!err && ctx->gas_rem < cost) { err = OE_CLU_E_GAS; }
    if (err) { return clu_fault(ctx, err); }
    ctx->gas_rem -= cost;
    uint32_t opc = (uint32_t)ctx->pc++;
    if (!rt) { return synth ? OE_CLU_TRAP_SYNTH : OE_CLU_TRAP_9PX_STEP; }
    if (!synth) {
        if (!rt->on_9px_step) { return OE_CLU_TRAP_9PX_STEP; }
        uint64_t st = 0u, gu = 0u;
        int32_t rc = rt->on_9px_step(rt->user, ctx, &st, &gu);
        if (gu > ctx->gas_rem) { return clu_fault(ctx, OE_CLU_E_GAS); }
        ctx->gas_rem -= gu;
        tj |= clu_wt(&ctx->c[0]) | clu_wt(&ctx->c[1]) | clu_wt(&ctx->d[1]);
        clu_d_put(ctx, 1u, 3u, tj, st);
        clu_d_put(ctx, 2u, 3u, tj, gu);
        return rc;
    }
    oe_clu_synth_req_t *rq = &rt->last_synth;
    rq->epoch64 = ctx->epoch_pin;
    rq->gas_escrow = ctx->gas_rem;
    rq->ctx_flags = ctx->flags;
    rq->spec_id = oe_clu_imm14(in);
    rq->origin_pc = opc;
    rq->arg_count = (uint16_t)argc;
    rq->taint = 0u;
    rq->rsv0 = 0u;
    rq->rsv1 = 0u;
    return rt->on_synth_trap ? rt->on_synth_trap(rt->user, ctx, rq) : OE_CLU_TRAP_SYNTH;
}

static CLU_NI int32_t clu_do_slot(oe_clu_ctx_t *ctx, const oe_clu_rt_t *rt, uint32_t op) {
    if (!rt) { return OE_CLU_E_SLOT_EMPTY; }
    bool fused = (op >= 0xE0u);
    uint32_t i = op - (fused ? 0xE0u : 0x20u);
    const oe_clu_slot_view_t *sv;
    if (!fused) {
        if (!rt->udt || i >= rt->udt_count) { return OE_CLU_E_SLOT_EMPTY; }
        sv = &rt->udt[i];
    } else {
        if (!rt->fused || i >= rt->fused_count) { return OE_CLU_E_SLOT_EMPTY; }
        const oe_clu_fused_slot_t *fs = &rt->fused[i];
        uint8_t p = fs->active & 1u, a = (uint8_t)(p ^ 1u);
        if (fs->bank[a].state == 3u && fs->bank[a].epoch64 == ctx->epoch_pin) { p = a; }
        sv = &fs->bank[p];
    }
    if (sv->state != 3u || !sv->bin) { return OE_CLU_E_SLOT_EMPTY; }
    if (!sv->proof_ref_id) { return OE_CLU_E_UNVERIFIED; }
    int32_t rc = oe_clu_exec_unit(ctx, sv->bin, sv->bin_len, fused, NULL);
    if (!rc) { ctx->pc++; }
    return rc;
}

int32_t oe_clu_step(oe_clu_ctx_t *ctx, const oe_clu_prog_t *prog, oe_clu_rt_t *rt) {
    if (!ctx || !prog || !prog->insns || !prog->count ||
        prog->count > OE_CLU_MAX_PROG_INSNS) { return OE_CLU_E_ARG; }
    if (ctx->pc >= prog->count) { return clu_fault(ctx, OE_CLU_E_OOB); }
    uint32_t in = prog->insns[ctx->pc], op = in >> 24, md = oe_clu_mode(in);
    if (op == 0xFFu || op == 0x10u || (op == 0x1Fu && md == 0x10u)) {
        return clu_do_trap(ctx, rt, in, op == 0xFFu);
    }
    if (op >= 0x20u && op < 0xF0u) { return clu_do_slot(ctx, rt, op); }
    int32_t chk = clu_chk_op(in);
    if (chk) { return chk; }
    if (!ctx->gas_rem) { return clu_fault(ctx, OE_CLU_E_GAS); }
    ctx->gas_rem--;
    uint32_t rd = oe_clu_rd(in), r1 = oe_clu_r1(in), r2 = oe_clu_r2(in);
    uint32_t imm = oe_clu_imm14(in);
    uint64_t npc = ctx->pc + 1u;
    oe_u128_t *pa = clu_reg(ctx, r1), *pb = clu_reg(ctx, r2), *pd = clu_reg(ctx, rd);
    uint32_t tctx = (uint32_t)ctx->taint_ctx;
    uint32_t ta = clu_wt(pa), tca = tctx | ta;
    uint32_t tj = tca | clu_wt(pb), tga = clu_wtag(pa), fla = clu_wfl(pa), doma = clu_wdom(pa);
    uint64_t va = pa->lo, vb = pb->lo;
    bool d_wr = (rd >= 1u && rd < 23u), emit = false;
    uint32_t ot = 3u, o_t = tj;
    uint64_t ov = 0u;
    switch (op) {
    case 0x00u: break;
    case 0x1Cu: ctx->pc = npc; return OE_CLU_HALT;
    case 0x07u: return clu_fault(ctx, -(int32_t)imm);
    case 0x01u:
        if (rd != 0u && rd != 23u) { *pd = *pa; }
        if ((fla & OE_CLU_WF_LINEAR) && rd != r1 && r1 != 0u && r1 != 23u) {
            clu_set_w(pa, 1u << 24, 0u, 0u);
        }
        break;
    case 0x02u:
        if (d_wr) { clu_set_w(pd, clu_top(1u, 3u, 0u, tctx, 0u), 0u, imm); }
        break;
    case 0x03u:
        emit = true; o_t = tca;
        ov = (pa->hi >> 40) & 0xFFFFFFu;
        break;
    case 0x04u: {
        const oe_u128_t *cw = &ctx->d[md];
        uint32_t ts = tj | clu_wt(cw);
        if (clu_wtag(cw) == 7u && cw->lo >= 2u) { emit = true; ot = 0u; o_t = ts; ov = cw->lo; }
        else if (d_wr) {
            uint64_t m = 0u - (cw->lo & 1u);
            pd->lo = (va & m) | (vb & ~m);
            pd->hi = (pa->hi & m) | (pb->hi & ~m);
            clu_set_wt(pd, ts);
        }
        break;
    }
    case 0x05u:
        if (fla & OE_CLU_WF_SEALED) { return OE_CLU_E_SEALED; }
        if (tga >= 0xBu && tga != 0xEu) { return OE_CLU_E_TAG_VIOLATION; }
        clu_d_put(ctx, r2, 3u, tca, va >> 32);
        emit = true; o_t = tca; ov = (uint32_t)va;
        break;
    case 0x06u:
        emit = true; ot = 0xAu; ov = (uint32_t)va | (vb << 32);
        break;
    case 0x08u:
        emit = true; ot = 2u;
        ov = clu_alu((0x243Bu >> ((md & 3u) * 4u)) & 0xFu, va, vb, 0u, 64u);
        break;
    case 0x09u:
    case 0x0Au: {
        bool sub = (op == 0x0Au);
        emit = true;
        ot = (md == 1u) ? 4u : (md == 2u || (!sub && md == 4u)) ? 5u : 3u;
        ov = (md == 1u || md == 2u) ? (uint64_t)clu_sadd((int64_t)va, (int64_t)vb, sub)
           : (!sub && md == 4u) ? (uint64_t)oe_clu_q32_mul((int64_t)va, (int64_t)vb)
           : clu_alu(sub ? 1u : 0u, va, vb, 0u, 64u);
        break;
    }
    case 0x0Bu:
        emit = true; ot = 2u; o_t = tca;
        ov = clu_alu((0x7698u >> ((md & 3u) * 4u)) & 0xFu, va, 0u, r2, 64u);
        break;
    case 0x0Cu: {
        bool eq = (va == vb);
        bool lt = (md & 1u) ? ((int64_t)va < (int64_t)vb) : (va < vb);
        emit = true; ot = 7u;
        ov = (uint64_t)((md < 2u) ? (eq ^ (bool)(md & 1u)) : (lt || ((md >= 4u) && eq)));
        break;
    }
    case 0x11u:
        if (tga != 0xBu) { return OE_CLU_E_TAG_VIOLATION; }
        clu_set_w(pd, clu_top(fla, 0xBu, doma, tj, clu_wep(pa)), (uint32_t)pa->hi, va & vb);
        break;
    case 0x12u:
    case 0x13u: {
        bool un = (op == 0x13u);
        uint32_t ep = (uint32_t)ctx->epoch_pin;
        if (clu_wtag(pb) != 0xBu || (un && doma != clu_wdom(pb))) { return OE_CLU_E_CAP_DENIED; }
        if (un && !(fla & OE_CLU_WF_SEALED)) { return OE_CLU_E_TAG_VIOLATION; }
        if (un && (clu_wep(pa) != (uint8_t)(ep & 0x7Fu) || (uint32_t)pa->hi != ep)) {
            return clu_fault(ctx, OE_CLU_E_STALE_EPOCH);
        }
        if (d_wr) {
            uint32_t nf = un ? (fla & ~OE_CLU_WF_SEALED) : (fla | OE_CLU_WF_SEALED);
            clu_set_w(pd, clu_top(nf, tga, un ? doma : clu_wdom(pb), tca,
                      un ? 0u : (ep & 0x7Fu)), un ? 0u : ep, va);
        }
        break;
    }
    case 0x15u:
        clu_set_w(pd, 1u << 24, 0u, 0u);
        break;
    case 0x1Au:
        if (!imm) { return OE_CLU_E_LOOP_UNRANKED; }
        if (imm >= prog->count - (uint32_t)ctx->pc) { return OE_CLU_E_OOB; }
        if (clu_wtag(pd) == 7u && pd->lo >= 2u) { return OE_CLU_E_TAG_VIOLATION; }
        if (pd->lo & 1u) { npc = ctx->pc + imm; }
        break;
    default:
        emit = true; o_t = tctx; ov = ctx->gas_rem;
        if (ctx->gas_rem < imm) { clu_d_put(ctx, rd, ot, o_t, ov); return clu_fault(ctx, OE_CLU_E_GAS); }
        break;
    }
    if (emit) { clu_d_put(ctx, rd, ot, o_t, ov); }
    ctx->pc = npc;
    return 0;
}

int32_t oe_clu_run(oe_clu_ctx_t *ctx, const oe_clu_prog_t *prog,
                   oe_clu_rt_t *rt, uint32_t max_steps) {
    if (!ctx || !prog || !max_steps) { return OE_CLU_E_ARG; }
    for (uint32_t s = 0u; s < max_steps; s++) {
        if (ctx->pc >= prog->count) { return 0; }
        int32_t rc = oe_clu_step(ctx, prog, rt);
        if (rc == OE_CLU_HALT) { return 0; }
        if (rc) { return rc; }
    }
    return OE_CLU_E_GAS;
}

/* ── Anti-ABA Arena Table (Retires Permanently at 0xFFFE -> 0x23u / 0xFFFF) ─ */
static CLU_NI void clu_pack_ref(oe_u128_t *out, uint32_t sid, uint32_t gl,
                                uint32_t len, uint32_t dom, uint64_t ep) {
    clu_set_w(out, clu_top(0u, OE_CLU_TAG_REF, dom, 0u, (uint32_t)(ep & 0x7Fu)),
              (gl << 16) | sid, (uint64_t)len << 32);
}

int32_t oe_clu_retire_arena(oe_clu_arena_slot_t *slots, uint32_t count,
                            uint32_t slot_id, oe_u128_t *out_wide_sentinel) {
    if (!slots || slot_id >= count || slot_id > 0xFFFFu) { return OE_CLU_E_ARG; }
    oe_clu_arena_slot_t *s = &slots[slot_id];
    s->flags = (uint16_t)((s->flags & (uint16_t)~OE_CLU_AF_ACTIVE) | 6u);
    s->gen16 = OE_GEN16_RETIRE;
    if (s->gen64 < UINT64_MAX) { s->gen64++; }
    if (out_wide_sentinel) {
        clu_pack_ref(out_wide_sentinel, slot_id, OE_GEN16_WIDE_TAG,
                     s->len, s->owner_dom, s->owner_epoch64);
    }
    return (int32_t)BSV_E_GEN_EXHAUST;
}

int32_t oe_clu_arena_alloc_slot(oe_clu_arena_slot_t *slots, uint32_t count,
                                uint32_t slot_id, oe_off_t base_off,
                                uint32_t len, uint32_t owner_dom,
                                uint64_t owner_epoch64, oe_u128_t *out_ref) {
    if (!slots || !out_ref || slot_id >= count || slot_id > 0xFFFFu) { return OE_CLU_E_ARG; }
    oe_clu_arena_slot_t *s = &slots[slot_id];
    if ((s->flags & OE_CLU_AF_RETIRED) || (uint32_t)s->gen16 + 1u >= OE_GEN16_RETIRE ||
        s->gen64 == UINT64_MAX) {
        return oe_clu_retire_arena(slots, count, slot_id, out_ref);
    }
    s->gen16 = (uint16_t)(s->gen16 + 1u);
    s->gen64++;
    s->base_off = base_off;
    s->len = len;
    s->owner_dom = owner_dom;
    s->owner_epoch64 = owner_epoch64;
    s->flags = OE_CLU_AF_ACTIVE;
    clu_pack_ref(out_ref, slot_id, s->gen16, len, owner_dom, owner_epoch64);
    return 0;
}

int32_t oe_clu_arena_free_slot(oe_clu_arena_slot_t *slots, uint32_t count,
                               uint32_t slot_id, uint16_t gen_lo) {
    if (!slots || slot_id >= count) { return OE_CLU_E_ARG; }
    oe_clu_arena_slot_t *s = &slots[slot_id];
    if (s->flags & OE_CLU_AF_RETIRED) { return (int32_t)BSV_E_GEN_EXHAUST; }
    if (!(s->flags & OE_CLU_AF_ACTIVE) || s->gen16 != gen_lo) { return OE_CLU_E_STALE_GEN; }
    s->flags &= (uint16_t)~OE_CLU_AF_ACTIVE;
    return ((uint32_t)s->gen16 + 1u >= OE_GEN16_RETIRE)
               ? oe_clu_retire_arena(slots, count, slot_id, NULL) : 0;
}

int32_t oe_clu_ref_check(const oe_clu_arena_slot_t *slots, uint32_t count,
                         oe_u128_t ref_word, uint64_t req_epoch64,
                         uint32_t off, uint32_t len, uint64_t *out_byte_off) {
    if (!slots) { return OE_CLU_E_ARG; }
    if (clu_wtag(&ref_word) != OE_CLU_TAG_REF) { return OE_CLU_E_TAG_VIOLATION; }
    uint32_t gl = oe_clu_ref_gen_lo(ref_word), sid = oe_clu_ref_arena(ref_word);
    if (gl == OE_GEN16_WIDE_TAG) { return OE_CLU_E_WIDE_REF; }
    if (sid >= count) { return OE_CLU_E_OOB; }
    const oe_clu_arena_slot_t *s = &slots[sid];
    if (s->flags & OE_CLU_AF_RETIRED) { return (int32_t)BSV_E_GEN_EXHAUST; }
    if (!(s->flags & OE_CLU_AF_ACTIVE) || !gl || gl >= OE_GEN16_RETIRE || s->gen16 != gl) {
        return OE_CLU_E_STALE_GEN;
    }
    if (s->owner_epoch64 != req_epoch64) { return OE_CLU_E_STALE_EPOCH; }
    uint32_t ro = oe_clu_ref_off(ref_word), rl = oe_clu_ref_len(ref_word);
    if (ro > s->len || rl > s->len - ro || off > rl || len > rl - off) { return OE_CLU_E_OOB; }
    if (out_byte_off) { *out_byte_off = ((uint64_t)s->base_off.q8 << 3) + ro + off; }
    return 0;
}
