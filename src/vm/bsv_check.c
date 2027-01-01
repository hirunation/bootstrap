/*
 * bootstrap v0.1 — Freestanding Proof Certificate Checker (BSC1 -> BSW1)
 * Aligned bit-for-bit with Bootstrap.Checker.checkCert (Lean 4) and oe_vm.h.
 * Zero libc · zero malloc · zero float · zero __int128 · zero __udivti3
 */
#include "oe_crypto.h"
#include "oe_vm.h"

/* ── Compact Little-Endian & Fixed-Width Helpers ──────────────────────────── */
static inline uint16_t r16(const uint8_t *p) {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint16_t v; __builtin_memcpy(&v, p, 2u); return v;
#else
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
#endif
}

static inline uint32_t r32(const uint8_t *p) {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint32_t v; __builtin_memcpy(&v, p, 4u); return v;
#else
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
#endif
}

static inline uint64_t r64(const uint8_t *p) {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint64_t v; __builtin_memcpy(&v, p, 8u); return v;
#else
    return (uint64_t)r32(p) | ((uint64_t)r32(p + 4) << 32);
#endif
}

static __attribute__((noinline)) bool eq_ct(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint8_t d = 0u;
    for (uint32_t i = 0u; i < n; i++) { d |= (uint8_t)(a[i] ^ b[i]); }
    return !d;
}

static __attribute__((noinline)) bool is_z(const uint8_t *p, uint32_t n) {
    uint8_t a = 0u;
    for (uint32_t i = 0u; i < n; i++) { a |= p[i]; }
    return !a;
}

static __attribute__((noinline)) uint64_t mul64(uint64_t a, uint64_t b, uint64_t *hi) {
    uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    *hi = a1 * b1 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return (mid << 32) | (uint32_t)p00;
}

static __attribute__((noinline)) uint64_t div_ceil(uint64_t lo, uint64_t hi,
                                                   uint64_t den, bool *ov) {
    uint64_t rem = 0u;
    for (uint32_t i = 0u; i < 128u; i++) {
        uint64_t cy = rem >> 63;
        rem = (rem << 1) | (hi >> 63);
        hi = (hi << 1) | (lo >> 63);
        lo <<= 1;
        if (cy || rem >= den) { rem -= den; lo |= 1u; }
    }
    if (rem) { lo++; hi += !lo; }
    if (hi && ov) { *ov = true; }
    return lo;
}

static __attribute__((noinline)) bool u256_add(uint64_t d[4], const uint64_t b[4]) {
    uint64_t c = 0u;
    for (uint32_t i = 0u; i < 4u; i++) {
        uint64_t s0 = d[i] + b[i], s1 = s0 + c;
        c = (uint64_t)(s0 < d[i]) | (uint64_t)(s1 < s0);
        d[i] = s1;
    }
    return c != 0u;
}

static __attribute__((noinline)) bool u256_mul(uint64_t d[4], const uint64_t a[4],
                                               const uint64_t b[4]) {
    uint64_t r[4] = { 0u, 0u, 0u, 0u };
    for (uint32_t i = 0u; i < 4u; i++) {
        uint64_t cy = 0u;
        for (uint32_t j = 0u; j < 4u; j++) {
            uint64_t ph, pl = mul64(a[i], b[j], &ph);
            if (i + j >= 4u) { if (pl | ph | cy) { return true; } continue; }
            uint64_t s0 = r[i + j] + pl, s1 = s0 + cy;
            uint64_t c0 = (uint64_t)(s0 < r[i + j]), c1 = (uint64_t)(s1 < s0);
            r[i + j] = s1;
            uint64_t hi = ph + c0 + c1;
            if (hi < ph || (c0 & c1 & (uint64_t)(ph == UINT64_MAX))) { return true; }
            cy = hi;
        }
        if (cy) { return true; }
    }
    __builtin_memcpy(d, r, 32u);
    return false;
}

/* ── Unified Checker Context & Witness Emitters ───────────────────────────── */
#define N_LIM  0x100u
#define N_ACT  0x200u
#define N_LP1  0x300u

typedef struct {
    uint64_t       dig_lo;
    uint64_t       host_caps;
    uint64_t       epoch;
    const uint8_t *cert;
    const uint8_t *img;
    const uint8_t *old_root;
    const uint8_t *cbase;
    bsw1_core_t   *out;
    uint32_t      *cnt;
    uint32_t       cert_len;
    uint32_t       img_len;
    uint32_t       flags;
    uint32_t       max_gas;
    uint32_t       ccnt;
    uint32_t       first_code;
    uint32_t       cur_obj;
    uint16_t       dom_count;
    uint8_t        cur_dom;
    uint8_t        has_caps;
} bsv_ctx_t;

static __attribute__((noinline)) void f_raw(bsv_ctx_t *x, uint8_t code,
                                            uint64_t act, uint64_t lim, uint64_t need) {
    if (!x->first_code) { x->first_code = code; }
    if (x->out && x->cnt && *x->cnt < 4u) {
        x->out[(*x->cnt)++] = (bsw1_core_t){
            OE_MAGIC_BSW1, code, x->cur_dom, 0u, x->cur_obj, code,
            act, lim, need, x->dig_lo
        };
    }
}

static __attribute__((noinline)) void f64(bsv_ctx_t *x, uint32_t cm, uint64_t a, uint64_t l) {
    uint32_t m = cm >> 8;
    f_raw(x, (uint8_t)cm, a, l, m == 1u ? l : m == 2u ? a : m == 3u ? l + 1u : 0u);
}

static __attribute__((noinline)) void f32(bsv_ctx_t *x, uint32_t cm, uint32_t a, uint32_t l) {
    f64(x, cm, a, l);
}

static __attribute__((noinline)) bool sec8(bsv_ctx_t *x, const uint8_t *s, uint32_t len,
                                           uint32_t max_c, uint32_t stride, uint32_t *out_c) {
    if (len < 8u) { f32(x, 0x10u | N_LIM, len, 8u); return false; }
    uint32_t cnt = r16(s), exp = 8u + cnt * stride;
    if (cnt > max_c || r16(s + 2) || r32(s + 4) || (stride && len != exp)) {
        f32(x, 0x10u, stride ? len : cnt, stride ? exp : max_c); return false;
    }
    *out_c = cnt; return true;
}

static __attribute__((noinline)) const uint8_t *find_cap(const uint8_t *b, uint32_t n, uint64_t cid) {
    for (uint32_t i = 0u; i < n; i++, b += 56u) { if (r64(b) == cid) { return b; } }
    return NULL;
}

static __attribute__((noinline)) bool cap_ok(bsv_ctx_t *x, uint64_t cid, uint16_t dom,
                                             uint64_t req, uint8_t err, uint64_t lim) {
    if (!x->has_caps) { return true; }
    const uint8_t *c = find_cap(x->cbase, x->ccnt, cid);
    if (!c || (dom != 0xFFFFu && r16(c + 32) != dom) ||
        (r64(c + 16) & req) != req || (r16(c + 38) & 8u)) {
        f64(x, err | (dom == 0xFFFFu ? N_LIM : 0u), cid, lim);
        return false;
    }
    return true;
}

static __attribute__((noinline)) bool chk_old(bsv_ctx_t *x, const uint8_t *pr) {
    x->cur_dom = 0x0Eu;
    if (!x->old_root) { f32(x, 0x60u | N_LIM, 0u, 1u); return false; }
    if (!eq_ct(pr, x->old_root, 32u)) { f64(x, 0x60u, r64(pr), r64(x->old_root)); return false; }
    return true;
}

/* ── Section Checkers ─────────────────────────────────────────────────────── */
static __attribute__((noinline)) void chk_merkle(bsv_ctx_t *x, uint32_t off, uint32_t len) {
    const uint8_t *s = x->cert + off;
    if (len < 48u || ((len - 48u) & 31u)) { f32(x, 0x10u | N_LIM, len, 48u); return; }
    uint32_t mi = r32(s), lc = r32(s + 4);
    if (s[40] || !is_z(s + 41, 7u) || lc > 64u || len != 48u + lc * 32u) {
        f32(x, 0x10u, len, 48u + lc * 32u); return;
    }
    if (x->flags & 1u) { if (!chk_old(x, s + 8)) { return; } x->cur_dom = 2u; }
    else if (!is_z(s + 8, 32u)) { f64(x, 0x10u, r64(s + 8), 0u); return; }
    if ((x->img || !x->img_len) && mi != x->img_len) { f32(x, 0x11u | N_LIM, x->img_len, mi); return; }
    if (!lc && !x->img && x->img_len) { return; }
    uint8_t h[32];
    static const uint8_t z = 0u;
    oe_blake3_hash(lc ? (s + 48) : (x->img ? x->img : &z),
                   lc ? (size_t)(lc * 32u) : x->img_len, h);
    if (!eq_ct(h, x->cert + 32, 32u)) { f64(x, 0x11u, r64(h), r64(x->cert + 32)); }
}

static __attribute__((noinline)) void chk_cap(bsv_ctx_t *x, uint32_t off, uint32_t len) {
    const uint8_t *s = x->cert + off;
    if (len < 8u) { f32(x, 0x10u | N_LIM, len, 8u); return; }
    uint32_t rc = r16(s), cnt = r16(s + 2), pe = r16(s + 4), md = r16(s + 6);
    if (md > 3u) { f32(x, 0x22u | N_LIM, md, 3u); return; }
    if (cnt > 64u || len != 8u + cnt * 56u) { f32(x, 0x10u, len, 8u + cnt * 56u); return; }
    const uint8_t *base = s + 8;
    uint32_t rs = 0u, rsum = 0u;
    uint64_t prev = 0u;
    for (uint32_t i = 0u; i < cnt; i++) {
        x->cur_obj = i;
        const uint8_t *c = base + i * 56u;
        uint64_t cid = r64(c), pid = r64(c + 8), rts = r64(c + 16);
        uint16_t odom = r16(c + 32), dep = r16(c + 34), gen = r16(c + 36);
        uint16_t fl = r16(c + 38), esc = r16(c + 40), sd = r16(c + 42);
        if (!cid) { f32(x, 0x21u | N_LIM, 0u, 1u); return; }
        if (i && cid <= prev) { f64(x, 0x12u | N_LP1, cid, prev); return; }
        prev = cid;
        if (gen >= 0xFFFEu) { f32(x, 0x23u, gen, 0xFFFEu); return; }
        if (odom >= x->dom_count || r16(c + 44) > r16(c + 46)) { f32(x, 0x20u, odom, x->dom_count); return; }
        if (sd > 3u || sd > md) { f32(x, 0x22u | N_LIM, sd, md); return; }
        if ((x->flags & 16u) && (fl & 4u)) { f32(x, 0x20u, fl, 0u); return; }
        if (!pid) {
            if (dep) { f32(x, 0x21u, dep, 0u); return; }
            if (rts & ~x->host_caps) { f_raw(x, 0x20u, rts, x->host_caps, rts & x->host_caps); return; }
            rs++; rsum += esc;
            if (rsum > pe) { f32(x, 0x22u | N_LIM, rsum, pe); return; }
            continue;
        }
        const uint8_t *p = pid < cid ? find_cap(base, i, pid) : NULL;
        if (!p) { f64(x, 0x21u, pid, cid); return; }
        uint16_t pdep = r16(p + 34), pfl = r16(p + 38), psd = r16(p + 42);
        if (dep != pdep + 1u || dep > 16u) { f32(x, 0x21u | N_LIM, dep, pdep + 1u); return; }
        uint64_t prts = r64(p + 16);
        if (!(pfl & 1u) || (rts & ~prts) || (r64(c + 48) & ~r64(p + 48)) ||
            r64(c + 24) > r64(p + 24) || r16(c + 44) < r16(p + 44) ||
            r16(c + 46) > r16(p + 46) || ((pfl & 2u) && !(fl & 2u))) {
            f_raw(x, 0x20u, rts, prts, rts & prts); return;
        }
        if (sd < psd) { f32(x, 0x22u | N_LIM, sd, psd); return; }
        uint32_t ns = 0u, pes = r16(p + 40);
        for (uint32_t j = 0u; j <= i; j++) {
            if (r64(base + j * 56u + 8u) == pid) { ns += r16(base + j * 56u + 40u); }
        }
        if (ns > pes) { f32(x, 0x22u | N_LIM, ns, pes); return; }
    }
    x->cur_obj = 0u;
    if (rs != rc) { f32(x, 0x21u | N_LIM, rs, rc); return; }
    x->cbase = base; x->ccnt = cnt; x->has_caps = 1u;
}

static __attribute__((noinline)) void chk_ns(bsv_ctx_t *x, uint32_t off, uint32_t len) {
    uint32_t cnt = 0u;
    if (!sec8(x, x->cert + off, len, 64u, 56u, &cnt)) { return; }
    const uint8_t *base = x->cert + off + 8u;
    for (uint32_t i = 0u; i < cnt; i++) {
        x->cur_obj = i;
        const uint8_t *e = base + i * 56u, *pt = e + 16;
        uint32_t pl = e[14];
        bool ok = r16(e + 8) < x->dom_count && e[12] <= 3u && !e[15] &&
                  pl >= 1u && pl <= 32u && pt[0] == '/' && is_z(pt + pl, 32u - pl);
        for (uint32_t k = 1u, sg = 1u; ok && pl > 1u && k <= pl; k++) {
            uint8_t ch = k == pl ? (uint8_t)'/' : pt[k];
            if (k != pl && (ch < 0x20u || ch > 0x7Eu || ch == '\\')) { ok = false; }
            else if (ch == '/') {
                uint32_t sl = k - sg;
                if (!sl || (sl == 1u && pt[sg] == '.') ||
                    (sl == 2u && pt[sg] == '.' && pt[sg + 1u] == '.')) { ok = false; }
                sg = k + 1u;
            }
        }
        if (!ok) { f32(x, 0x30u, pl, 32u); return; }
        if (i) {
            const uint8_t *pv = e - 56;
            uint16_t pd = r16(pv + 8), dm = r16(e + 8), pp = r16(pv + 10), pr = r16(e + 10);
            int32_t cp = 0;
            for (uint32_t k = 0u; k < 32u && !cp; k++) { cp = (int32_t)pv[16u + k] - pt[k]; }
            int32_t ck = pd != dm ? (int32_t)pd - dm : cp ? cp : (int32_t)pp - pr;
            if (ck > 0) { f32(x, 0x12u, dm, pd); return; }
            if (!ck) { f32(x, 0x31u | N_LP1, pr, pp); return; }
            if ((pv[13] & 1u) && pd == dm && !cp) { f32(x, 0x31u, pr, pp); return; }
        }
        if (!(e[13] & 2u) || !r64(e + 48)) { f64(x, 0x32u | N_LIM, r64(e + 48), 1u); return; }
        if (!cap_ok(x, r64(e), r16(e + 8), 8u, 0x30u, 1u)) { return; }
    }
}

static __attribute__((noinline)) void chk_clu(bsv_ctx_t *x, uint32_t off, uint32_t len) {
    uint32_t pc = 0u;
    if (!sec8(x, x->cert + off, len, 32u, 0u, &pc)) { return; }
    uint32_t pos = off + 8u, end = off + len, pu = 0u;
    for (uint32_t i = 0u; i < pc; i++) {
        x->cur_obj = i;
        if (pos + 40u > end) { f32(x, 0x10u | N_LIM, end - pos, 40u); return; }
        const uint8_t *p = x->cert + pos; pos += 40u;
        uint16_t uid = r16(p), pf = r16(p + 6), ic = r16(p + 16), lc = r16(p + 18);
        uint32_t gas = r32(p + 8), al = r32(p + 12);
        x->cur_obj = uid;
        if (r16(p + 2) >= x->dom_count || p[4] > 2u || p[5] > 8u || !ic || ic > 64u ||
            lc > 8u || r32(p + 20) || r64(p + 32) || (pf & (uint16_t)~0x0Fu)) {
            f32(x, 0x10u, ic, 64u); return;
        }
        if (i && uid <= pu) { f32(x, 0x12u | N_LP1, uid, pu); return; }
        pu = uid;
        uint32_t bsz = (uint32_t)ic * 8u + (uint32_t)lc * 16u;
        if (bsz > end - pos) { f32(x, 0x10u | N_LIM, end - pos, bsz); return; }
        tbvm1_insn_t insns[64];
        bsc1_loop_rank_t loops[8];
        __builtin_memcpy(insns, x->cert + pos, (size_t)ic * 8u);
        pos += (uint32_t)ic * 8u;
        if (lc) { __builtin_memcpy(loops, x->cert + pos, (size_t)lc * 16u); }
        pos += (uint32_t)lc * 16u;
        if (gas > x->max_gas) { f32(x, 0x40u | N_LIM, gas, x->max_gas); return; }
        bsw1_core_t tw;
        if (tbvm1_verify_ex(insns, ic, p[4], gas, r64(p + 24), pf, x->flags,
                            lc ? loops : NULL, lc, &tw)) {
            f_raw(x, (uint8_t)tw.code, tw.actual, tw.limit, tw.need); return;
        }
        for (uint32_t k = 0u; k < ic; k++) {
            if (insns[k].op == 12u || insns[k].op == 13u) {
                int32_t im = insns[k].imm;
                if (im < 0 || (uint32_t)im > al || 8u > al - (uint32_t)im) {
                    f32(x, 0x41u | N_LIM, im >= 0 ? (uint32_t)im + 8u : 0u, al); return;
                }
            }
        }
    }
    x->cur_obj = 0u;
    if (pos != end) { f32(x, 0x10u | N_LIM, pos - off, len); }
}

static __attribute__((noinline)) bool bnc_le(bsv_ctx_t *x, uint64_t a, uint64_t b,
                                             uint64_t c, uint64_t d, uint64_t add,
                                             uint64_t lim, uint8_t code) {
    uint64_t ah, rh, al = mul64(a, b, &ah), rl = mul64(c, d, &rh);
    if (ah > rh || (ah == rh && al > rl)) {
        f64(x, code | N_ACT, add + div_ceil(al, ah, d, NULL), lim); return false;
    }
    return true;
}

static __attribute__((noinline)) void chk_net(bsv_ctx_t *x, uint32_t off, uint32_t len) {
    const uint8_t *s = x->cert + off;
    if (len < 8u) { f32(x, 0x10u | N_LIM, len, 8u); return; }
    uint32_t nc = r16(s), ec = r16(s + 2), elen = 8u + nc * 32u + ec * 72u;
    if (r32(s + 4) || nc > 32u || ec > 64u || len != elen) { f32(x, 0x10u, len, elen); return; }
    const uint8_t *nb = s + 8u, *eb = nb + nc * 32u;
    for (uint32_t i = 0u; i < nc; i++) {
        const uint8_t *np = nb + i * 32u;
        uint16_t nid = r16(np);
        uint64_t rc = r64(np + 8);
        x->cur_obj = nid;
        if (i && nid <= r16(np - 32)) { f32(x, 0x12u | N_LP1, nid, r16(np - 32)); return; }
        if (!rc || rc > BSC1_FDA_MAX_RATE || r64(np + 16) > BSC1_FDA_MAX_LAT) {
            f64(x, 0x50u, rc, BSC1_FDA_MAX_RATE); return;
        }
    }
    for (uint32_t i = 0u; i < ec; i++) {
        const uint8_t *e = eb + i * 72u;
        uint16_t eid = r16(e), sn = r16(e + 2), dn = r16(e + 4), fl = r16(e + 6);
        uint64_t r0 = r64(e + 16), b0 = r64(e + 24), rr = r64(e + 32);
        uint64_t tr = r64(e + 40), bc = r64(e + 48), dm = r64(e + 56);
        uint32_t lm = r32(e + 64), ex = (fl & 2u) ? ((fl & 4u) ? 44u : 20u) : 0u;
        x->cur_obj = eid;
        if (i && eid <= r16(e - 72)) { f32(x, 0x12u | N_LP1, eid, r16(e - 72)); return; }
        if (!rr || rr > BSC1_FDA_MAX_RATE || tr > BSC1_FDA_MAX_LAT ||
            r0 > BSC1_FDA_MAX_RATE || b0 > BSC1_FDA_MAX_BURST) {
            f64(x, 0x50u | N_LIM, r0, rr); return;
        }
        if (ex && lm < 20u) { f32(x, 0x50u | N_LIM, lm, 20u); return; }
        bool ov = false;
        uint64_t eff[2] = { r0, b0 };
        for (uint32_t t = 0u; ex && t < 2u; t++) {
            uint64_t h0, l0 = mul64(eff[t], (uint64_t)lm + ex, &h0);
            eff[t] = div_ceil(l0, h0, lm, &ov);
        }
        if (ov || eff[0] > BSC1_FDA_MAX_RATE || eff[1] > BSC1_FDA_MAX_BURST || eff[0] > rr) {
            f64(x, 0x50u | N_ACT, eff[0], rr); return;
        }
        const uint8_t *snp = NULL, *dnp = NULL;
        for (uint32_t j = 0u; j < nc; j++) {
            const uint8_t *np = nb + j * 32u;
            if (r16(np) == sn) { snp = np; }
            if (r16(np) == dn) { dnp = np; }
        }
        if (!snp || !dnp) { f32(x, 0x10u, sn, dn); return; }
        uint16_t sr = r16(snp + 2), dr = r16(dnp + 2);
        if (sr >= dr && !(fl & 1u)) { f_raw(x, 0x53u, sr, dr, sr + 1u); return; }
        uint64_t cid = r64(e + 8);
        if (!cid) { f32(x, 0x54u | N_LIM, 0u, 1u); return; }
        if (!cap_ok(x, cid, 0xFFFFu, 64u, 0x54u, 64u)) { return; }
        uint64_t rcap = r64(dnp + 8), psum = 0u;
        for (uint32_t j = 0u; j <= i; j++) {
            const uint8_t *ej = eb + j * 72u;
            if (r16(ej + 4) == dn) {
                uint64_t rj = r64(ej + 32);
                if (psum > UINT64_MAX - rj || psum + rj > rcap) {
                    f64(x, 0x55u | N_LIM, psum <= UINT64_MAX - rj ? psum + rj : UINT64_MAX, rcap); return;
                }
                psum += rj;
            }
        }
        if (!bnc_le(x, eff[0], tr, eff[1] <= bc ? bc - eff[1] : 0u, OE_BNC_D0, eff[1], bc, 0x51u)) { return; }
        uint64_t tw = tr + r32(e + 68);
        if (!bnc_le(x, eff[1], OE_BNC_D0, tw <= dm ? dm - tw : 0u, rr, tw, dm, 0x52u)) { return; }
    }
}

static __attribute__((noinline)) void chk_emerge(bsv_ctx_t *x, uint32_t off, uint32_t len) {
    if (len != 96u) { f32(x, 0x10u | N_LIM, len, 96u); return; }
    const uint8_t *s = x->cert + off;
    uint64_t pep = r64(s + 64), bold = r64(s + 80), bcap = r64(s + 88);
    uint16_t gen = r16(s + 72), fl = r16(s + 74);
    if ((x->flags & 1u) && !chk_old(x, s)) { return; }
    if (fl & 2u) { f32(x, 0x60u, fl, 0u); return; }
    if (pep == UINT64_MAX || x->epoch != pep + 1u) { f64(x, 0x62u | N_LIM, x->epoch, pep + 1u); return; }
    if (gen >= 0xFFFEu) { f32(x, 0x23u, gen, 0xFFFEu); return; }
    if ((fl & 1u) && !((x->flags & 8u) && (fl & 4u))) { f32(x, 0x61u | N_LIM, fl, 4u); return; }
    if (bold > bcap) { f64(x, 0x63u | N_ACT, bold, bcap); }
}

static __attribute__((noinline)) void chk_scalar(bsv_ctx_t *x, uint32_t off, uint32_t len) {
    uint32_t cnt = 0u;
    if (!sec8(x, x->cert + off, len, 16u, 216u, &cnt)) { return; }
    for (uint32_t r = 0u; r < cnt; r++) {
        const uint8_t *rec = x->cert + off + 8u + r * 216u;
        uint32_t n = rec[2], sp = 0u;
        bool ok = false;
        uint64_t st[8][4];
        for (uint32_t i = 0u; i < n && n <= 16u; i++) {
            uint8_t op = rec[72u + i];
            uint64_t im = r64(rec + 88u + i * 8u);
            if (op <= 1u) {
                if (sp >= 8u || (op && im >= 8u)) { break; }
                uint64_t *d = st[sp++];
                d[0] = op ? r64(rec + 8u + (uint32_t)im * 8u) : im;
                d[1] = d[2] = d[3] = 0u;
            } else if (op == 2u) {
                if (sp < 2u || u256_add(st[sp - 2u], st[sp - 1u])) { break; }
                sp--;
            } else if (op <= 4u) {
                uint32_t sq = op == 4u;
                if (sp < 2u - sq || u256_mul(st[sp - 2u + sq], st[sp - 2u + sq], st[sp - 1u])) { break; }
                sp -= 1u - sq;
            } else if (op <= 7u) {
                if (i + 1u == n && sp == 2u) {
                    int32_t c = 0;
                    for (int32_t k = 3; k >= 0 && !c; k--) {
                        c = st[0][k] < st[1][k] ? -1 : st[0][k] > st[1][k];
                    }
                    ok = op == 5u ? c <= 0 : op == 6u ? c < 0 : c == 0;
                }
                break;
            } else { break; }
        }
        if (!ok) { x->cur_obj = r16(rec); f32(x, 0x80u | N_LIM, n, 1u); return; }
    }
}

/* ── Top-Level Entrypoint: bsv_cert_check ─────────────────────────────────── */
int32_t bsv_cert_check(const uint8_t *img, uint32_t img_len,
                       const uint8_t *cert, uint32_t cert_len,
                       const uint8_t *old_root32, uint64_t host_caps,
                       bsw1_core_t out_wit[4], uint32_t *out_wit_cnt) {
    uint32_t dcnt = 0u, *cp = out_wit_cnt ? out_wit_cnt : &dcnt;
    *cp = 0u;
    bsv_ctx_t x = { 0 };
    x.host_caps = host_caps; x.cert = cert; x.img = img; x.old_root = old_root32;
    x.out = out_wit; x.cnt = cp; x.cert_len = cert_len; x.img_len = img_len; x.cur_dom = 2u;
    if (cert && cert_len >= 40u) { x.dig_lo = r64(cert + 32); }
    if (!cert || cert_len < 64u) { f32(&x, 0x10u | N_LIM, cert_len, 64u); return 0x10; }

    uint32_t magic = r32(cert), flags = r32(cert + 8), tlen = r32(cert + 12);
    uint8_t scnt = cert[7];
    uint32_t dbase = 64u + (uint32_t)scnt * 16u;
    x.epoch = r64(cert + 16); x.flags = flags;
    x.max_gas = r32(cert + 24); x.dom_count = r16(cert + 28);
    if (magic != OE_MAGIC_BSC1 || r16(cert + 4) != 1u || cert[6] != 2u ||
        scnt < 1u || scnt > 7u || (flags & ~0x1Fu) ||
        tlen != cert_len || tlen > 65536u || tlen < dbase ||
        x.dom_count < 1u || x.dom_count > 256u || r16(cert + 30)) {
        f32(&x, 0x10u | N_LIM, magic, OE_MAGIC_BSC1); return 0x10;
    }

    uint32_t eoff = dbase;
    for (uint32_t i = 0u, pk = 0u; i < scnt; i++) {
        const uint8_t *se = cert + 64u + i * 16u;
        uint8_t k = se[0];
        uint32_t so = r32(se + 4), sl = r32(se + 8);
        x.cur_obj = i;
        if (k < 1u || k > 7u || se[1] || r16(se + 2) || r32(se + 12)) {
            f_raw(&x, 0x10u, k, 7u, 1u); return 0x10;
        }
        if (i && k <= pk) { f32(&x, 0x12u | N_LP1, k, pk); return 0x12; }
        pk = k;
        if (((so | sl) & 7u) || so != eoff || so > cert_len || sl > cert_len - so) {
            f32(&x, 0x10u | N_LIM, so, eoff); return 0x10;
        }
        eoff += sl;
    }
    x.cur_obj = 0u;
    if (eoff != cert_len) { f32(&x, 0x10u | N_LIM, eoff, cert_len); return 0x10; }

    static void (*const fn[7])(bsv_ctx_t *, uint32_t, uint32_t) = {
        chk_merkle, chk_cap, chk_ns, chk_clu, chk_net, chk_emerge, chk_scalar
    };
    static const uint8_t dm[7] = { 2u, 5u, 7u, 3u, 6u, 0x0Eu, 2u };
    for (uint32_t i = 0u; i < scnt; i++) {
        const uint8_t *se = cert + 64u + i * 16u;
        x.cur_dom = dm[se[0] - 1u]; x.cur_obj = 0u;
        fn[se[0] - 1u](&x, r32(se + 4), r32(se + 8));
    }
    return (int32_t)x.first_code;
}

/* ── Packed !V: Witness DSL Formatter (Zero Pointer Table) ────────────────── */
static const uint8_t k_bsv_codes[29] = {
    0x00u, 0x10u, 0x11u, 0x12u, 0x20u, 0x21u, 0x22u, 0x23u,
    0x30u, 0x31u, 0x32u, 0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u,
    0x50u, 0x51u, 0x52u, 0x53u, 0x54u, 0x55u, 0x60u, 0x61u, 0x62u, 0x63u,
    0x70u, 0x80u
};

static const char k_bsv_names[] =
    "OK\0HDR_BAD\0MERKLE_MISMATCH\0UNSORTED_CANON\0"
    "CAP_ESCALATE\0CAP_DEPTH_CYCLE\0CAP_ESCROW_LEAK\0GEN_EXHAUST\0"
    "NS_ESCAPE_PATH\0NS_SHADOW_COLLIDE\0NS_MISSING_PROOF\0"
    "CLU_GAS_OVER\0CLU_MEM_OOB\0CLU_LOOP_UNRANKED\0CLU_NONDET_OP\0"
    "CLU_TAG_FORGE\0CLU_TAINT_LEAK\0"
    "NET_UNSTABLE\0NET_BACKLOG_OVER\0NET_DELAY_OVER\0"
    "NET_CYCLE_UNSHAP\0NET_CAP_MISSING\0NET_PGPS_OVER\0"
    "SWAP_FRAME_MUT\0SWAP_BOUNDARY_ESC\0SWAP_EPOCH_STALE\0SWAP_BACKLOG_DROP\0"
    "PROBE_FAIL\0SCALAR_INEQ\0UNKNOWN";

static void b_put(char *buf, uint32_t cap, uint32_t *pos, char ch) {
    if (buf != NULL && *pos + 1u < cap) { buf[*pos] = ch; }
    *pos += 1u;
}

static void b_puts(char *buf, uint32_t cap, uint32_t *pos, const char *s) {
    while (*s != '\0') { b_put(buf, cap, pos, *s++); }
}

static void b_putu(char *buf, uint32_t cap, uint32_t *pos, uint64_t v) {
    char t[20];
    uint32_t n = 0u;
    do { t[n++] = (char)('0' + (uint32_t)(v % 10u)); v /= 10u; } while (v != 0u);
    while (n > 0u) { b_put(buf, cap, pos, t[--n]); }
}

uint32_t bsw1_format_dsl(const bsw1_core_t *w, char *buf, uint32_t cap) {
    if (w == NULL) {
        if (buf != NULL && cap > 0u) { buf[0] = '\0'; }
        return 0u;
    }
    uint32_t idx = 29u, pos = 0u;
    for (uint32_t i = 0u; i < 29u; i++) {
        if ((uint16_t)k_bsv_codes[i] == w->code) { idx = i; break; }
    }
    const char *nm = k_bsv_names;
    while (idx-- > 0u) { while (*nm++ != '\0') {} }
    b_puts(buf, cap, &pos, "!V:");
    b_puts(buf, cap, &pos, nm);
    b_puts(buf, cap, &pos, " dom=");  b_putu(buf, cap, &pos, w->domain);
    b_puts(buf, cap, &pos, " obj=");  b_putu(buf, cap, &pos, w->obj_id);
    b_puts(buf, cap, &pos, " act=");  b_putu(buf, cap, &pos, w->actual);
    b_puts(buf, cap, &pos, " lim=");  b_putu(buf, cap, &pos, w->limit);
    b_puts(buf, cap, &pos, " need="); b_putu(buf, cap, &pos, w->need);
    b_puts(buf, cap, &pos, " h=");
    static const char hx[] = "0123456789abcdef";
    for (int32_t i = 15; i >= 0; i--) {
        b_put(buf, cap, &pos, hx[(w->digest_lo >> (uint32_t)(i * 4)) & 0xFu]);
    }
    if (buf != NULL && cap > 0u) { buf[(pos < cap) ? pos : (cap - 1u)] = '\0'; }
    return pos;
}
