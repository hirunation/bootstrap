/*
 * bootstrap v0.1 — BK-IR/J+M, BK-IR/S & BK-IR/D Compact Kernel Compiler (bkc)
 * Emits canonical BROM1 + BSC1 (+ A7 CLU1 & META BK-IR/S) deterministically.
 * Freestanding ISO C17 · zero malloc · zero libc · zero float · zero __int128
 */
#include "oe_bkc.h"
#include "oe_crypto.h"

#define NI __attribute__((noinline))
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define BK_LE 1
#else
#define BK_LE 0
#endif

static NI void bset(void *d, uint8_t v, size_t n) { uint8_t *p = (uint8_t *)d; while (n--) { *p++ = v; } }
static NI void bcpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    while (n--) { *dp++ = *sp++; }
}
static inline uint16_t r16(const uint8_t *p) {
#if BK_LE
    uint16_t v; __builtin_memcpy(&v, p, 2u); return v;
#else
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
#endif
}
static inline uint32_t r32(const uint8_t *p) {
#if BK_LE
    uint32_t v; __builtin_memcpy(&v, p, 4u); return v;
#else
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
#endif
}
static inline uint64_t r64(const uint8_t *p) {
#if BK_LE
    uint64_t v; __builtin_memcpy(&v, p, 8u); return v;
#else
    return (uint64_t)r32(p) | ((uint64_t)r32(p + 4u) << 32);
#endif
}
static inline void w16(uint8_t *p, uint16_t v) {
#if BK_LE
    __builtin_memcpy(p, &v, 2u);
#else
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
#endif
}
static inline void w32(uint8_t *p, uint32_t v) {
#if BK_LE
    __builtin_memcpy(p, &v, 4u);
#else
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
#endif
}
static inline void w64(uint8_t *p, uint64_t v) {
#if BK_LE
    __builtin_memcpy(p, &v, 8u);
#else
    w32(p, (uint32_t)v); w32(p + 4u, (uint32_t)(v >> 32));
#endif
}
static NI uint32_t bsl(const char *s) { uint32_t n = 0u; while (s[n]) { n++; } return n; }
static NI bool bhas(const uint8_t *s, uint32_t l, const char *q) {
    uint32_t n = bsl(q);
    for (uint32_t i = 0u; n && i + n <= l; i++) {
        uint32_t k = 0u;
        while (k < n && s[i + k] == (uint8_t)q[k]) { k++; }
        if (k == n) { return true; }
    }
    return false;
}
static NI int32_t bkw(const uint8_t *s, uint32_t l, const char *t, bool ex) {
    for (int32_t i = 0; *t; i++) {
        uint32_t n = bsl(t);
        if ((ex ? (l == n) : true) && bhas(s, l, t)) { return i; }
        t += n + 1u;
    }
    return -1;
}
static NI const char *bnth(const char *t, uint32_t i) { while (i--) { t += bsl(t) + 1u; } return t; }
static bool bws(uint8_t c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
static bool bdig(uint8_t c) { return (uint32_t)(c - '0') < 10u; }
static bool bidc(uint8_t c) { return (uint32_t)((c | 32u) - 'a') < 26u || bdig(c) || c == '_' || c == '-'; }
static NI int32_t bhx(uint8_t c) {
    if (bdig(c)) { return (int32_t)(c - '0'); }
    uint8_t l = (uint8_t)(c | 32u);
    return ((uint32_t)(l - 'a') < 6u) ? (int32_t)(l - 'a' + 10) : -1;
}
static NI bool bmul(uint64_t a, uint64_t b, uint64_t *o) { oe_u128_t p = oe_mul64(a, b); *o = p.lo; return !p.hi; }
static NI uint64_t bdiv(uint64_t n, uint32_t d, uint32_t *ro) {
    uint64_t q = 0u, r = 0u;
    for (int32_t i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> (uint32_t)i) & 1u);
        if (r >= d) { r -= d; q |= 1ULL << (uint32_t)i; }
    }
    if (ro) { *ro = (uint32_t)r; }
    return q;
}
static NI void bsk(const uint8_t *s, uint32_t l, uint32_t *p) { while (*p < l && bws(s[*p])) { (*p)++; } }
static NI bool beat(const uint8_t *s, uint32_t l, uint32_t *p, uint8_t c) {
    bsk(s, l, p); if (*p >= l || s[*p] != c) { return false; } (*p)++; return true;
}
static NI int32_t bfail(oe_bkc_ctx_t *x, const uint8_t *b, uint32_t off, uint32_t code) {
    uint16_t ln = 1u, cl = 1u;
    for (uint32_t i = 0u; b && i < off; i++) { if (b[i] == '\n') { ln++; cl = 1u; } else { cl++; } }
    x->err = (oe_bkc_err_t){ code, off, ln, cl, 0u, 0u };
    return (int32_t)code;
}
static NI int32_t bfind(const void *a, uint32_t st, uint32_t n, const uint8_t *s, uint32_t l) {
    if (!l || l > 8u) { return -1; }
    const uint8_t *p = (const uint8_t *)a;
    for (uint32_t i = 0u; i < n; i++, p += st) {
        uint32_t k = 0u;
        while (k < 8u && p[k] == (k < l ? s[k] : 0u)) { k++; }
        if (k == 8u) { return (int32_t)i; }
    }
    return -1;
}
static NI uint32_t bid(const uint8_t *s, uint32_t l, uint32_t *p) {
    bsk(s, l, p); uint32_t st = *p;
    while (*p < l && bidc(s[*p])) { (*p)++; }
    return *p - st;
}
static NI bool bu64(const uint8_t *s, uint32_t l, uint32_t *p, uint64_t *o) {
    if (*p >= l || !bdig(s[*p])) { return false; }
    uint64_t v = 0u;
    while (*p < l && bdig(s[*p])) {
        uint32_t d = (uint32_t)(s[(*p)++] - '0');
        if (v > (UINT64_MAX - d) / 10u) { return false; }
        v = v * 10u + d;
    }
    *o = v; return true;
}
/* mode: 0=rate(B/s), 1=bytes(IEC), 2=time(ns) */
static NI bool bmet(const uint8_t *s, uint32_t l, uint32_t *p, uint32_t md, uint64_t *o) {
    uint64_t v = 0u, m = 1u, raw = 0u; bool bs = false;
    if (!bu64(s, l, p, &v)) { return false; }
    if (*p < l) {
        uint8_t c = s[*p];
        if (md == 2u) {
            if (c == 'n' || c == 'u') { m = (c == 'u') ? 1000u : 1u; (*p)++; }
            else if (c == 'm' && *p + 1u < l && s[*p + 1u] == 's') { m = 1000000u; *p += 2u; }
            if (*p < l && s[*p] == 's') { if (m == 1u && c != 'n') { m = 1000000000u; } (*p)++; }
        } else {
            uint64_t km = md ? 1024u : 1000u;
            if (c == 'K') { m = km; (*p)++; }
            else if (c == 'M') { m = km * km; (*p)++; }
            else if (!md && c == 'G') { m = 1000000000u; (*p)++; }
            if (*p < l && s[*p] == 'B') { bs = true; (*p)++; }
        }
    }
    if (!bmul(v, m, &raw)) { return false; }
    *o = (!md && !bs && raw) ? ((raw + 7u) >> 3) : raw;
    return true;
}

/* ── Spec Init & Shared Statement Handlers ────────────────────────────────── */
void oe_bkc_init(oe_bkc_ctx_t *x) {
    if (!x) { return; }
    bset(x, 0u, sizeof(*x));
    x->magic = OE_BKC_MAGIC; x->ver = 1u; x->enclave16 = 1u;
    x->epoch = 1u; x->max_gas_root = OE_BROM1_MAX_STEPS;
    x->host_caps = OE_CAP_DEFAULT_ALL | 0x400003FFULL;
    x->net = (oe_bkc_net_t){ 65536u, 1024u, 1000000u, 2000000u, 65536u, 10000000u, 1500u, 100000u, 64u, 0u, 2u, 5u, 0u };
    x->cfl = (oe_bkc_cfl_t){ 10u, 1u, 1u, 3u, 981u, 100u, 12u, 1u, 4u, 0u, {0,0,0} };
    x->goal_flags = 11u;
}
static NI bool bcfl(oe_bkc_cfl_t *c, const uint8_t *s, uint32_t l) {
    uint32_t p = 0u; bool hit = false;
    while (p < l) {
        if (s[p] == ' ' || s[p] == ',' || s[p] == ';') { p++; continue; }
        uint32_t ks = p;
        while (p < l && s[p] != '=' && s[p] != ':' && s[p] != ' ' && s[p] != ',' && !bdig(s[p])) { p++; }
        int32_t ki = bkw(s + ks, p - ks, "dx\0dt\0g\0h\0hmax\0", true);
        if (p < l && (s[p] == '=' || s[p] == ':')) { p++; }
        if (ki >= 0) {
            uint64_t n = 0u, d = 1u;
            if (!bu64(s, l, &p, &n) || !n || n > UINT32_MAX) { return false; }
            if (p < l && s[p] == '/') { p++; if (!bu64(s, l, &p, &d) || !d || d > UINT32_MAX) { return false; } }
            static const uint8_t ko[5] = { 0, 8, 16, 24, 24 };
            w32((uint8_t *)c + ko[ki], (uint32_t)n); w32((uint8_t *)c + ko[ki] + 4u, (uint32_t)d); hit = true;
        } else { while (p < l && s[p] != ' ' && s[p] != ',') { p++; } }
    }
    if (hit) { c->enabled = 1u; }
    return true;
}
static NI int32_t bs_clu(oe_bkc_ctx_t *x, const uint8_t *raw, uint32_t off, const uint8_t *s, uint32_t l) {
    uint32_t p = 0u, il = bid(s, l, &p), is = p - il, ec = OE_BKC_E_SYNTAX;
    if (!il || il > 8u) { return bfail(x, raw, off + is, ec); }
    int32_t i = bfind(x->clus, 24u, x->clu_count, s + is, il);
    if (i < 0) {
        if (x->clu_count >= OE_BKC_MAX_CLU) { return bfail(x, raw, off + is, OE_BKC_E_LIMIT); }
        i = (int32_t)x->clu_count++;
        x->clus[i] = (oe_bkc_clu_t){ {0}, 1u, (uint8_t)(0x20u + (uint32_t)i), 0u, 0u, 64u, 256u, 0u };
        bcpy(x->clus[i].id, s + is, il);
    }
    oe_bkc_clu_t *u = &x->clus[i];
    if (p < l && (s[p] == '=' || s[p] == ' ')) { p++; }
    const uint8_t *r = s + p; uint32_t rl = l - p;
    if (!rl) { return bfail(x, raw, off + p, ec); }
    int32_t ak = bkw(r, rl, "LUT\0DSP\0sw\0COMP\0fuse\0", false);
    if (ak >= 0) {
        u->arch = (uint8_t)(!ak ? 0u : ak <= 2 ? 5u : 7u);
        if (ak >= 3) { u->flags |= 1u; u->slot = 0xE0u; u->unfused_gas = 42u; x->has_fused = 1u; }
    }
    for (uint32_t k = 0u; k < rl; k++) {
        if ((!k || r[k - 1u] == ' ') && (r[k] == 'g' || r[k] == 'm') && k + 1u < rl) {
            uint32_t q = k + 1u + (uint32_t)(r[k + 1u] == '=' || r[k + 1u] == ':');
            uint64_t v = 0u; bool m = (r[k] == 'm');
            if (bmet(r, rl, &q, m ? 1u : 2u, &v)) {
                if (v > (m ? UINT32_MAX : 1000000ULL)) { return bfail(x, raw, off + p + k, OE_BKC_E_OVERFLOW); }
                if (m) { u->mem = (uint32_t)v; } else { u->gas = (uint32_t)v; }
            }
        } else if (k + 6u <= rl && bhas(r + k, 4u, "slot")) {
            int32_t h0 = bhx(r[k + 4u]), h1 = bhx(r[k + 5u]);
            if (h0 >= 0 && h1 >= 0 && (u->slot = (uint8_t)((h0 << 4) | h1)) >= 0xE0u && u->slot <= 0xEFu) {
                u->arch = 7u; u->flags |= 1u; x->has_fused = 1u;
            }
        }
    }
    return 0;
}
static NI int32_t bs_net(oe_bkc_ctx_t *x, const uint8_t *raw, uint32_t off, const uint8_t *s, uint32_t l) {
    uint32_t p = 0u; bsk(s, l, &p); uint32_t ts = p;
    while (p < l && s[p] != '(') { p++; }
    int32_t ti = p < l ? bkw(s + ts, p - ts, "chain\0ring\0star\0mesh\0", true) : -1;
    if (ti < 0) { return bfail(x, raw, off + ts, p >= l ? OE_BKC_E_SYNTAX : OE_BKC_E_UNSUPPORTED); }
    p++; uint64_t nc = 0u, cv[4] = { 0 };
    if (!bu64(s, l, &p, &nc) || nc < 2u || nc > OE_BKC_MAX_NODES) { return bfail(x, raw, off + p, OE_BKC_E_LIMIT); }
    static const uint8_t md[4] = { 0, 1, 0, 2 }, dl[4] = { ',', ',', '-', '@' };
    for (uint32_t i = 0u; i < 4u; i++) {
        if (p >= l || s[p++] != dl[i] || (i == 2u && (p >= l || s[p++] != '>')) ||
            !bmet(s, l, &p, md[i], &cv[i])) { return bfail(x, raw, off + p, OE_BKC_E_NET); }
    }
    if (p >= l || s[p++] != ')') { return bfail(x, raw, off + p, OE_BKC_E_NET); }
    x->net.topo = (uint8_t)ti; x->net.node_count = (uint8_t)nc;
    if (ti) { x->profile_flags |= 2u; }
    bcpy(&x->net.r_bps, cv, 32u);
    x->net.flags |= (uint8_t)(5u | (bhas(s + p, l - p, "+over(") ? 2u : 0u));
    return 0;
}
static NI int32_t bs_cap(oe_bkc_ctx_t *x, const uint8_t *raw, uint32_t off, const uint8_t *s, uint32_t l) {
    uint32_t p = 0u, il = bid(s, l, &p), is = p - il;
    if (!il || il > 8u) { return bfail(x, raw, off + is, OE_BKC_E_SYNTAX); }
    if (p < l && (s[p] == '=' || s[p] == ' ')) { p++; }
    int32_t i = bfind(x->caps, 24u, x->cap_count, s + is, il);
    if (i < 0) {
        if (x->cap_count >= OE_BKC_MAX_CAPS) { return bfail(x, raw, off + is, OE_BKC_E_LIMIT); }
        i = (int32_t)x->cap_count++;
        x->caps[i] = (oe_bkc_cap_t){ {0}, 0xFFu, 2u, 0u, 65536u, 0u };
        bcpy(x->caps[i].id, s + is, il);
    }
    static const uint32_t rm[9] = { 0, 0x440, 0x440, 0xC0, 0x40, 0x80, 4, 0x100, 0x40000000 };
    uint64_t r = 0x19u; bool ag = false;
    while (p < l) {
        if (s[p] == ',' || s[p] == ' ' || s[p] == '^') { p++; continue; }
        uint32_t ts = p; while (p < l && s[p] != ',') { p++; }
        int32_t ki = bkw(s + ts, p - ts, "net:none\0net:raw\0declassify\0net:tx+rx\0net:tx\0net:rx\0clu:\0key:sign\0hot_swap\0mem:\0", false);
        if (!ki) { r &= ~0xC0ULL; ag = true; }
        else if (ki >= 1 && ki <= 8) { r |= rm[ki]; }
        else if (ki == 9) {
            uint32_t mp = 4u; uint64_t mb = 0u;
            if (!bmet(s + ts, p - ts, &mp, 1u, &mb) || mb > UINT32_MAX) { return bfail(x, raw, off + ts, OE_BKC_E_OVERFLOW); }
            x->caps[i].mem_limit = (uint32_t)mb;
        }
    }
    x->caps[i].rights = r;
    if (ag && il == 2u && bhas(s + is, 2u, "ag")) { x->profile_flags |= 1u; }
    return 0;
}
static NI int32_t bs_ns(oe_bkc_ctx_t *x, const uint8_t *raw, uint32_t off, const uint8_t *s, uint32_t l) {
    uint32_t p = 0u;
    while (p < l) {
        bsk(s, l, &p); uint32_t st = p; while (p < l && s[p] != ';') { p++; }
        uint32_t en = p; while (en > st && bws(s[en - 1u])) { en--; }
        if (p < l) { p++; }
        if (en <= st) { continue; }
        const uint8_t *sg = s + st; uint32_t sl = en - st, pe = 0u;
        while (pe < sl && sg[pe] != '<' && sg[pe] != '+' && sg[pe] != ':' && sg[pe] != '-' && sg[pe] != '|') { pe++; }
        if (!pe || pe >= OE_BKC_NS_PATH_LEN || sg[0] != '/') { return bfail(x, raw, off + st, OE_BKC_E_SYNTAX); }
        for (uint32_t i = 0u; i < pe; i++) {
            uint8_t c = sg[i];
            if (c < 0x20u || c > 0x7Eu || c == '\\' || (i && c == '/' && sg[i - 1u] == '/') ||
                (c == '.' && i && sg[i - 1u] == '.' && (i == 1u || sg[i - 2u] == '/') && (i + 1u == pe || sg[i + 1u] == '/'))) {
                return bfail(x, raw, off + st + i, OE_BKC_E_SYNTAX);
            }
        }
        if (bhas(sg, sl, "/net/ext:-*")) { x->profile_flags |= 1u; x->goal_flags |= 4u; }
        if (bhas(sg, sl, "cfl|=")) { x->cfl.enabled = 1u; x->cfl.factor = bhas(sg, sl, "2*dt") ? 2u : 4u; x->goal_flags |= 16u; }
        if (x->ns_count < OE_BKC_MAX_NS) {
            oe_bkc_ns_t *m = &x->ns[x->ns_count++];
            bset(m, 0u, 32u); bcpy(m->path, sg, pe); m->path_len = (uint8_t)pe; m->cap_idx = 0xFFu; m->flags = 2u;
        }
    }
    return 0;
}
static NI int32_t bs_goal(oe_bkc_ctx_t *x, const uint8_t *raw, uint32_t off, const uint8_t *s, uint32_t l) {
    uint32_t p = 0u;
    while (p < l) {
        bsk(s, l, &p); uint32_t st = p; while (p < l && s[p] != ' ') { p++; }
        const uint8_t *t = s + st; uint32_t tl = p - st;
        int32_t gi = tl ? bkw(t, tl, "no_esc\0tot_clu\0airgap\0no_float\0bisim(\0", false) : -1;
        if (gi >= 0) { x->goal_flags |= gi == 4 ? 128u : (1u << (uint32_t)gi); if (gi == 2) { x->profile_flags |= 1u; } }
        else if (tl > 3u && (t[0] == 'D' || (t[0] == 'B' && t[1] == '<'))) {
            uint32_t q = 0u; uint64_t v = 0u;
            while (q < tl && t[q] != '=') { q++; }
            if (++q < tl) {
                if (!bmet(t, tl, &q, t[0] == 'D' ? 2u : 1u, &v) || !v) { return bfail(x, raw, off + st, OE_BKC_E_NET); }
                if (t[0] == 'D') { x->net.d_max_ns = v; x->goal_flags |= 32u; } else { x->net.buf_cap = v; x->goal_flags |= 64u; }
            }
        }
    }
    return 0;
}
static NI int32_t bs_delta(oe_bkc_ctx_t *x, const uint8_t *raw, uint32_t off, const uint8_t *s, uint32_t l) {
    uint32_t p = 0u; bsk(s, l, &p); if (p >= l) { return 0; }
    uint8_t op = s[p++]; bsk(s, l, &p);
    if (op == '~' && p + 2u <= l && s[p + 1u] == '.') {
        uint8_t sec = s[p]; p += 2u; uint32_t is = p;
        while (p < l && s[p] != ' ') { p++; }
        if (sec == 'm') { x->cfl.enabled = 1u; return bcfl(&x->cfl, s + p, l - p) ? 0 : bfail(x, raw, off + p, OE_BKC_E_CFL); }
        int32_t ci = sec == 'c' ? bfind(x->clus, 24u, x->clu_count, s + is, p - is) : 0;
        if ((sec != 'c' && sec != 'n') || ci < 0) { return bfail(x, raw, off + is, sec == 'c' ? OE_BKC_E_DANGLING : OE_BKC_E_SYNTAX); }
        static const uint8_t fk[8] = { 'R','r','b','B','T','D','g','m' }, fm[8] = { 0,0,1,1,2,2,2,1 }, no[6] = { 16,0,8,32,24,40 };
        while (p < l) {
            uint8_t k = s[p++]; if (k == ' ' || k == ',') { continue; }
            if (p < l && (s[p] == '=' || s[p] == ':')) { p++; }
            int32_t fi = -1; uint64_t v = 0u;
            for (int32_t i = sec == 'n' ? 0 : 6; i < (sec == 'n' ? 6 : 8); i++) { if (fk[i] == k) { fi = i; } }
            if (fi < 0 || !bmet(s, l, &p, fm[fi], &v) || (!fi && !v)) { return bfail(x, raw, off + p, fi < 0 ? OE_BKC_E_SYNTAX : OE_BKC_E_NET); }
            if (fi < 6) {
                w64((uint8_t *)&x->net + no[fi], v);
                if (!fi && p < l && s[p] == '@') { p++; if (!bmet(s, l, &p, 2u, &v)) { return bfail(x, raw, off + p, OE_BKC_E_NET); } x->net.T_ns = v; }
            } else {
                if (v > (fi == 6 ? 1000000ULL : UINT32_MAX)) { return bfail(x, raw, off + p, OE_BKC_E_LIMIT); }
                w32((uint8_t *)&x->clus[ci] + (fi == 6 ? 12u : 16u), (uint32_t)v);
            }
        }
        return 0;
    }
    if (op == '^' && p + 2u <= l && s[p] == 'k' && s[p + 1u] == '.') {
        p += 2u; uint32_t il = bid(s, l, &p);
        int32_t ki = bfind(x->caps, 24u, x->cap_count, s + p - il, il);
        if (ki < 0) { return bfail(x, raw, off + p - il, OE_BKC_E_DANGLING); }
        if (!beat(s, l, &p, '-')) { return bfail(x, raw, off + p, OE_BKC_E_CAP_ESCALATE); }
        static const uint32_t dm[7] = { 0x400, 0x400, 0x40, 0x80, 2, 0x100, 0x40000000 };
        int32_t di = bkw(s + p, l - p, "net:raw\0declassify\0net:tx\0net:rx\0write\0grant\0hot_swap\0", false);
        if (di < 0) { return bfail(x, raw, off + p, OE_BKC_E_SYNTAX); }
        x->caps[ki].rights &= ~(uint64_t)dm[di]; return 0;
    }
    if ((op == '+' || op == '=') && p + 2u <= l && s[p + 1u] == '.') {
        if (op == '+' && s[p] == 'c') { return bs_clu(x, raw, off + p + 2u, s + p + 2u, l - p - 2u); }
        if (s[p] == 'p') { p += 2u; while (p < l && s[p] != ' ') { p++; } return bs_goal(x, raw, off + p, s + p, l - p); }
    }
    if (op == ':' && bhas(s + p, l - p, "->")) {
        if (!x->has_emerge) { if (x->epoch == UINT64_MAX) { return bfail(x, raw, off, OE_BKC_E_OVERFLOW); } x->prev_epoch = x->epoch++; x->has_emerge = 1u; }
        x->has_fused = 1u; return 0;
    }
    if (op == '>') { return bs_ns(x, raw, off + p, s + p, l - p); }
    if (op == '-' && p + 2u <= l && (s[p] == 'c' || s[p] == 'k') && s[p + 1u] == '.') { return 0; }
    return bfail(x, raw, off + (p ? p - 1u : 0u), OE_BKC_E_SYNTAX);
}

/* ── Strict ASCII, BK-IR/S & BK-IR/J+M Parsers ────────────────────────────── */
static NI int32_t bchk_asc(oe_bkc_ctx_t *x, const uint8_t *b, uint32_t l) {
    if (!l || l > OE_BKC_MAX_INPUT) { return bfail(x, b, l ? OE_BKC_MAX_INPUT : 0u, l ? OE_BKC_E_OVERSIZE : OE_BKC_E_SYNTAX); }
    if (l >= 3u && b[0] == 0xEFu && b[1] == 0xBBu && b[2] == 0xBFu) { return bfail(x, b, 0u, OE_BKC_E_SYNTAX); }
    for (uint32_t i = 0u; i < l; i++) { if ((b[i] < 32u && !bws(b[i])) || b[i] > 126u) { return bfail(x, b, i, OE_BKC_E_SYNTAX); } }
    return 0;
}
static NI int32_t bchk_bh(oe_bkc_ctx_t *x, const uint8_t *raw, const uint8_t *s, uint32_t vs, uint32_t hl, uint8_t *oh, uint32_t *ol) {
    if (hl < 4u || hl > 16u) { return bfail(x, raw, vs, OE_BKC_E_SYNTAX); }
    for (uint32_t i = 0u; i < hl; i++) { if (bhx(s[i]) < 0) { return bfail(x, raw, vs + i, OE_BKC_E_SYNTAX); } if (oh) { oh[i] = s[i]; } }
    if (ol) { *ol = hl; } return 0;
}
static NI int32_t bdict(oe_bkc_ctx_t *x, const uint8_t *raw, uint32_t off, const uint8_t *s, uint32_t dl) {
    int32_t di = bkw(s, dl, "d1l\0d1f\0", true);
    if (di < 0) { return bfail(x, raw, off, OE_BKC_E_DICT); }
    x->dict_id = (uint8_t)di; return 0;
}
static NI int32_t bjstr(oe_bkc_ctx_t *x, const uint8_t *b, uint32_t l, uint32_t *p, uint8_t *o, uint32_t cap, uint32_t *os) {
    if (!beat(b, l, p, '"')) { (void)bfail(x, b, *p, OE_BKC_E_SYNTAX); return -1; }
    *os = *p; uint32_t n = 0u;
    while (*p < l && b[*p] != '"') {
        uint8_t c = b[(*p)++];
        if (c == '\\') {
            uint8_t e = *p < l ? b[(*p)++] : 0u;
            c = (e == '"' || e == '\\' || e == '/') ? e : e == 'n' ? '\n' : e == 'r' ? '\r' : e == 't' ? '\t' : 0u;
            if (!c) { (void)bfail(x, b, *p - 1u, OE_BKC_E_SYNTAX); return -1; }
        }
        if (n >= cap) { (void)bfail(x, b, *p, OE_BKC_E_LIMIT); return -1; }
        o[n++] = c;
    }
    if (*p >= l || b[(*p)++] != '"') { (void)bfail(x, b, *p, OE_BKC_E_SYNTAX); return -1; }
    return (int32_t)n;
}
static NI int32_t bdisp(oe_bkc_ctx_t *x, uint8_t t, const uint8_t *raw, uint32_t off, const uint8_t *b, uint32_t bl) {
    t |= 32u;
    if (t == 'm') {
        if (!bl) { return bfail(x, raw, off, OE_BKC_E_SYNTAX); }
        if (bhas(b, bl, "swe2d") || bhas(b, bl, "dt=") || (bhas(b, bl, "dt") && bhas(b, bl, "dx"))) {
            x->cfl.enabled = 1u; x->cfl.factor = 4u; x->goal_flags |= 16u; x->profile_flags |= 4u;
            if (!bcfl(&x->cfl, b, bl)) { return bfail(x, raw, off, OE_BKC_E_CFL); }
        }
        return 0;
    }
    if (t == 'c') { return bs_clu(x, raw, off, b, bl); }
    if (t == 'n') { return bs_net(x, raw, off, b, bl); }
    if (t == 'k') { return bs_cap(x, raw, off, b, bl); }
    if (t == 's') { return bs_ns(x, raw, off, b, bl); }
    if (t == 'p') { return bs_goal(x, raw, off, b, bl); }
    return t == 'w' ? 0 : bfail(x, raw, off, OE_BKC_E_SYNTAX);
}
static NI int32_t bparse_s(oe_bkc_ctx_t *x, const uint8_t *b, uint32_t l, bool d, uint8_t *oh, uint32_t *ol) {
    uint32_t p = 0u, dc = 0u; bool hdr = false;
    while (p < l) {
        uint32_t ls = p; while (p < l && b[p] != '\n') { p++; }
        uint32_t le = p; if (p < l) { p++; }
        if (le > ls && b[le - 1u] == '\r') { le--; }
        if (le == ls) { continue; }
        const uint8_t *ln = b + ls; uint32_t lz = le - ls;
        int32_t rc = !hdr
            ? (!d && lz >= 6u && bhas(ln, 3u, "@1 ") ? bdict(x, b, ls + 3u, ln + 3u, lz - 3u)
              : d && lz >= 8u && bhas(ln, 4u, "@D1 ") ? bchk_bh(x, b, ln + 4u, ls + 4u, lz - 4u, oh, ol)
              : bfail(x, b, ls, OE_BKC_E_SYNTAX))
            : (d ? bs_delta(x, b, ls, ln, lz)
              : lz >= 3u && ln[1] == ' ' ? bdisp(x, ln[0], b, ls + 2u, ln + 2u, lz - 2u)
              : bfail(x, b, ls, OE_BKC_E_SYNTAX));
        if (rc) { return rc; }
        if (!hdr) { hdr = true; } else if (d && ++dc > OE_BKC_MAX_DELTAS) { return bfail(x, b, ls, OE_BKC_E_LIMIT); }
    }
    return (!hdr || (d && !dc)) ? bfail(x, b, 0u, OE_BKC_E_SYNTAX) : 0;
}
static NI int32_t bparse_j(oe_bkc_ctx_t *x, const uint8_t *b, uint32_t l, bool d, uint8_t *oh, uint32_t *ol) {
    uint32_t p = 0u, vs = 0u, ec = OE_BKC_E_SYNTAX; uint8_t vb[192]; uint16_t seen = 0u; bool f = true;
    if (!beat(b, l, &p, '{')) { goto fail; }
    while (!beat(b, l, &p, '}')) {
        if (!f && !beat(b, l, &p, ',')) { goto fail; }
        f = false; bsk(b, l, &p); uint32_t ks = p;
        if (p + 3u > l || b[p] != '"' || b[p + 2u] != '"') { p = ks; goto fail; }
        uint8_t k = b[p + 1u]; p += 3u;
        if (!beat(b, l, &p, ':')) { goto fail; }
        bsk(b, l, &p);
        int32_t ki = -1;
        for (int32_t i = 0; i < 10; i++) { if ((uint8_t)"vdmcnkspwb"[i] == k) { ki = i; } }
        if (ki < 0 || (d && ki != 0 && ki != 1 && ki != 9) || (!d && ki == 9)) { p = ks; goto fail; }
        uint16_t bit = (uint16_t)(1u << (uint32_t)ki);
        if (seen & bit) { p = ks; ec = OE_BKC_E_AMBIGUOUS; goto fail; }
        seen |= bit;
        if (!ki) {
            uint64_t ver = 0u;
            if (!bu64(b, l, &p, &ver)) { goto fail; }
            if (ver != 1u) { ec = OE_BKC_E_VERSION; goto fail; }
        } else if (ki == 9 || (!d && (ki == 1 || ki == 4 || ki == 8))) {
            int32_t vl = bjstr(x, b, l, &p, vb, sizeof(vb), &vs);
            if (vl < 0) { return (int32_t)x->err.code; }
            int32_t rc = ki == 1 ? bdict(x, b, vs, vb, (uint32_t)vl)
                       : ki == 9 ? bchk_bh(x, b, vb, vs, (uint32_t)vl, oh, ol)
                       : ki == 4 ? bs_net(x, b, vs, vb, (uint32_t)vl)
                       : vl ? 0 : bfail(x, b, vs, ec);
            if (rc) { return rc; }
        } else {
            if (!beat(b, l, &p, '[')) { goto fail; }
            uint32_t cnt = 0u; bool af = true;
            while (!beat(b, l, &p, ']')) {
                if (!af && !beat(b, l, &p, ',')) { goto fail; }
                af = false;
                int32_t el = bjstr(x, b, l, &p, vb, sizeof(vb), &vs);
                if (el < 0) { return (int32_t)x->err.code; }
                if (++cnt > OE_BKC_MAX_DELTAS) { p = vs; ec = OE_BKC_E_LIMIT; goto fail; }
                int32_t rc = d ? bs_delta(x, b, vs, vb, (uint32_t)el) : bdisp(x, k, b, vs, vb, (uint32_t)el);
                if (rc) { return rc; }
            }
            if (d && !cnt) { goto fail; }
        }
    }
    bsk(b, l, &p);
    if (p == l && (seen & (d ? 0x0203u : 0x017Bu)) == (d ? 0x0203u : 0x017Bu)) { return 0; }
fail:
    return bfail(x, b, p, ec);
}
int32_t oe_bkc_parse(oe_bkc_ctx_t *x, const uint8_t *ir, uint32_t l, uint8_t hint) {
    if (!x || !ir) { return (int32_t)OE_BKC_E_ARG; }
    oe_bkc_init(x);
    int32_t rc = bchk_asc(x, ir, l); if (rc) { return rc; }
    uint32_t p = 0u; bsk(ir, l, &p); uint8_t f = hint;
    if (!f) { f = (p < l && ir[p] == '{') ? (bhas(ir, l, "\"b\"") ? 4u : 1u) : (p + 2u < l && bhas(ir + p, 2u, "@D")) ? 3u : 2u; }
    x->mode = f;
    rc = (f == 1u || f == 4u) ? bparse_j(x, ir, l, f == 4u, NULL, NULL)
       : (f == 2u || f == 3u) ? bparse_s(x, ir, l, f == 3u, NULL, NULL) : bfail(x, ir, 0u, OE_BKC_E_ARG);
    if (!rc) { oe_blake3_hash(ir, l, x->h_ast); }
    return rc;
}

/* ── Compact BK-IR/S Encoder + 1-Pass S -> J+M Wrapper ────────────────────── */
typedef struct { uint8_t *b; uint32_t cap; uint32_t pos; } bwr_t;
static NI void bwc(bwr_t *w, uint8_t c) { if (w->pos < w->cap) { w->b[w->pos] = c; } w->pos++; }
static NI void bwo(bwr_t *w, const char *s) { while (*s) { bwc(w, (uint8_t)*s++); } }
static NI void bwu(bwr_t *w, uint64_t v) {
    char t[20]; uint32_t n = 0u, r = 0u;
    do { v = bdiv(v, 10u, &r); t[n++] = (char)('0' + r); } while (v);
    while (n) { bwc(w, (uint8_t)t[--n]); }
}
static NI void bwun(bwr_t *w, uint64_t v, uint32_t k) {
    static const uint32_t d[3][2] = { {125000u,125u}, {1048576u,1024u}, {1000000u,1000u} };
    const char *u = k == 2u ? "ms\0u\0n\0" : "M\0K\0B\0";
    for (uint32_t i = 0u; i < 2u; i++) {
        uint32_t r = 0u; uint64_t q = v ? bdiv(v, d[k][i], &r) : 0u;
        if (v && !r) { bwu(w, q); bwo(w, u); return; }
        u += bsl(u) + 1u;
    }
    bwu(w, v); bwo(w, u);
}
static NI void bwid(bwr_t *w, const uint8_t id[8]) { for (uint32_t i = 0u; i < 8u && id[i]; i++) { bwc(w, id[i]); } }

int32_t oe_bkc_encode_summary(const oe_bkc_ctx_t *x, uint8_t fmt, uint8_t *out, uint32_t cap, uint32_t *olen) {
    if (!x || !out || !olen) { return (int32_t)OE_BKC_E_ARG; }
    uint8_t sb[512]; bool jm = (fmt == OE_BKC_FMT_JM);
    bwr_t w = { jm ? sb : out, jm ? 512u : cap, 0u };
    bwo(&w, x->dict_id ? "@1 d1f\n" : "@1 d1l\n");
    if (x->cfl.enabled) {
        bwo(&w, "M sw DSP:swe2d dx"); bwu(&w, x->cfl.dx_num);
        bwo(&w, " dt"); bwu(&w, x->cfl.dt_num); bwc(&w, '/'); bwu(&w, x->cfl.dt_den);
        bwo(&w, " g");  bwu(&w, x->cfl.g_num);  bwc(&w, '/'); bwu(&w, x->cfl.g_den);
        bwo(&w, " h");  bwu(&w, x->cfl.h_num);  bwc(&w, '\n');
    }
    for (uint32_t i = 0u; i < x->clu_count; i++) {
        bwo(&w, "C "); bwid(&w, x->clus[i].id); bwc(&w, ' ');
        bwo(&w, bnth("LUT:t8\0DAG:op\0FIELD:f\0REWRITE:r\0REL:t\0DSP:q32\0REV:r\0COMP:fuse", x->clus[i].arch & 7u));
        bwo(&w, " g"); bwu(&w, x->clus[i].gas); bwo(&w, " m"); bwun(&w, x->clus[i].mem, 1u); bwc(&w, '\n');
    }
    bwo(&w, "N "); bwo(&w, bnth("chain\0ring\0star\0mesh", x->net.topo & 3u));
    bwc(&w, '('); bwu(&w, x->net.node_count); bwc(&w, ',');
    bwun(&w, x->net.r_bps, 0u); bwc(&w, ','); bwun(&w, x->net.b_bytes, 1u);
    bwo(&w, "->"); bwun(&w, x->net.R_bps, 0u); bwc(&w, '@'); bwun(&w, x->net.T_ns, 2u); bwo(&w, ")\n");
    for (uint32_t i = 0u; i < x->cap_count; i++) {
        uint64_t r = x->caps[i].rights;
        bwo(&w, "K "); bwid(&w, x->caps[i].id); bwc(&w, ' ');
        bwo(&w, (r & 0x400u) ? "^net:raw" : (r & 0xC0u) == 0xC0u ? "^net:tx+rx" : (r & 0x40u) ? "^net:tx" : (r & 0x80u) ? "^net:rx" : "^net:none");
        if (r & 4u) { bwo(&w, ",^clu:u0"); }
        bwc(&w, '\n');
    }
    bwo(&w, (x->profile_flags & 1u) ? "S /net/ext:-*\nP D<=" : "S /proof/s|=bnc_ok\nP D<=");
    bwun(&w, x->net.d_max_ns, 2u); bwo(&w, " B<="); bwun(&w, x->net.buf_cap, 1u); bwo(&w, "\nW boot(0)|SEAL\n");
    if (!jm) { if (w.pos > w.cap) { return (int32_t)OE_BKC_E_OUT_SMALL; } *olen = w.pos; return 0; }
    if (w.pos > 512u) { return (int32_t)OE_BKC_E_OUT_SMALL; }
    bwr_t j = { out, cap, 0u }; uint32_t p = 0u; uint8_t prev = 0u;
    bwo(&j, x->dict_id ? "{\"v\":1,\"d\":\"d1f\"" : "{\"v\":1,\"d\":\"d1l\"");
    while (p < w.pos && sb[p] != '\n') { p++; }
    while (p < w.pos) {
        if (sb[p] == '\n') { p++; continue; }
        uint8_t tg = (uint8_t)(sb[p] | 32u); p += 2u; uint32_t ls = p;
        while (p < w.pos && sb[p] != '\n') { p++; }
        bool arr = (tg != 'n' && tg != 'w');
        if (arr && prev == tg) { bwc(&j, ','); }
        else { if (prev && prev != 'n' && prev != 'w') { bwc(&j, ']'); } bwo(&j, ",\""); bwc(&j, tg); bwo(&j, arr ? "\":[" : "\":"); }
        bwc(&j, '"'); bool eq = (tg != 'm' && tg != 'c' && tg != 'k');
        for (uint32_t k = ls; k < p; k++) { uint8_t c = sb[k]; if (!eq && c == ' ') { c = '='; eq = true; } bwc(&j, c); }
        bwc(&j, '"'); prev = tg;
    }
    if (prev && prev != 'n' && prev != 'w') { bwc(&j, ']'); }
    bwc(&j, '}'); if (j.pos > j.cap) { return (int32_t)OE_BKC_E_OUT_SMALL; }
    *olen = j.pos; return 0;
}

/* ── Verified CLU1 Builders & Canonical BROM1 + BSC1 Emitter ──────────────── */
static NI void bclu_seal(uint8_t *h, uint8_t ar, uint16_t bl, uint32_t g) {
    bset(h, 0u, 64u); w32(h, OE_MAGIC_CLU1); h[4] = 1u; h[5] = ar; h[6] = 2u;
    h[7] = (uint8_t)(ar != 7u); w16(h + 8u, 2u); w16(h + 10u, 1u);
    w32(h + 12u, g); w16(h + 22u, bl);
    oe_blake3_hash(h + 64u, bl, h + 32u); w32(h + 28u, oe_crc32c(0u, h, 64u));
}
static NI void ba1(uint8_t o[76], uint8_t op) {
    static const uint8_t t[12] = { 2,1,1,1, 0,0,1,0, 2,0,0,0 };
    bcpy(o + 64u, t, 12u); o[68] = op; bclu_seal(o, 1u, 12u, 1u);
}
int32_t oe_bkc_build_a7_fused(uint8_t *out, uint32_t cap, uint32_t *olen, uint32_t *fg, uint32_t *ug) {
    if (!out || !olen) { return (int32_t)OE_BKC_E_ARG; }
    if (cap < 232u) { return (int32_t)OE_BKC_E_OUT_SMALL; }
    static const uint8_t th[16] = { 0,2,0,0,0,0,0,0, 16,0,76,0, 92,0,76,0 };
    bcpy(out + 64u, th, 16u); ba1(out + 80u, 2u); ba1(out + 156u, 0u); bclu_seal(out, 7u, 168u, 4u);
    *olen = 232u; if (fg) { *fg = 4u; } if (ug) { *ug = 42u; } return 0;
}

static const char k_ns_roots[] = "/bios\0/clu\0/ctl\0/key\0/mem\0/net\0/ns\0/proc\0/proof\0/snap\0/synth";
static const uint8_t k_tbvm[72] = {
    0x11,0,0,0,0,0,0,0, 0x11,0,0,0,1,0,0,0, 0x11,0,0,0,2,0,0,0,
    0x11,0,0,0,4,0,0,0, 0x11,0,0,0,5,0,0,0, 0x11,0,0,0,6,0,0,0,
    0x11,0,0,0,7,0,0,0, 0x02,1,0,0,0,0,0,0, 0x16,0,0,0,0,0,0,0
};

static NI void bfault(oe_bkc_ctx_t *x) {
    uint32_t f = x->fault_kind; if (!f) { return; }
    if (f == 1u) { x->cfl.enabled = 1u; x->cfl.dt_den = 2u; }
    if (f == 3u || f == 5u) { x->net.R_bps = x->net.r_bps > 1u ? (x->net.r_bps >> 1) : 1u; }
    if (f == 2u || f == 5u) {
        if (!x->cap_count) { x->cap_count = 1u; x->caps[0] = (oe_bkc_cap_t){ {'w','0',0,0,0,0,0,0}, 0xFFu, 2u, 0u, 65536u, 5u }; }
        x->caps[0].rights |= 0x400u;
    }
    if (f == 4u || f == 5u) {
        if (!x->clu_count) { x->clu_count = 1u; x->clus[0] = (oe_bkc_clu_t){ {'u','0',0,0,0,0,0,0}, 1u, 0x20u, 0u, 0u, 64u, 256u, 0u }; }
        x->clus[0].gas = x->max_gas_root + 500u;
    }
    x->fault_kind = 0u;
}
static NI void bprog(uint8_t *d, uint16_t uid, uint8_t dom, uint8_t ar, uint32_t g, uint64_t msk, const uint8_t *in, uint32_t il) {
    w16(d, uid); d[4] = dom; d[5] = ar; w16(d + 6u, 1u); w32(d + 8u, g);
    w32(d + 12u, 65536u); w16(d + 16u, (uint16_t)(il >> 3)); w64(d + 24u, msk); bcpy(d + 40u, in, il);
}
static NI int32_t bbsc1(const oe_bkc_ctx_t *x, uint8_t *o, uint32_t cap, uint32_t *ol, const uint8_t hc[32]) {
    bool ag = (x->profile_flags & 1u) != 0u;
    uint32_t nc = ag ? 0u : x->net.node_count;
    uint32_t ec = ag ? 0u : (x->net.topo == 1u ? nc : x->net.topo == 3u ? nc * (nc - 1u) : nc - 1u);
    if (ec > OE_BKC_MAX_EDGES) { ec = OE_BKC_MAX_EDGES; }
    uint32_t ln[7] = { 48u, 8u + (1u + x->cap_count) * 56u, 624u, 120u + (uint32_t)x->clu_count * 48u,
                       ag ? 8u : (8u + nc * 32u + ec * 72u), x->has_emerge ? 96u : 0u, x->cfl.enabled ? 224u : 0u };
    uint32_t sc = 0u, tot = 0u, of[7] = { 0 };
    for (uint32_t i = 0u; i < 7u; i++) { if (ln[i]) { sc++; tot += ln[i]; } }
    tot += 64u + sc * 16u;
    if (tot > cap || tot > BSC1_MAX_CERT_BYTES) { return (int32_t)OE_BKC_E_OUT_SMALL; }
    bset(o, 0u, tot);
    w32(o, OE_MAGIC_BSC1); w16(o + 4u, 1u); o[6] = 2u; o[7] = (uint8_t)sc; w32(o + 8u, 2u);
    w32(o + 12u, tot); w64(o + 16u, x->epoch); w32(o + 24u, x->max_gas_root); w16(o + 28u, 1u);
    oe_blake3_hash(hc, 32u, o + 32u);
    for (uint32_t i = 0u, cur = 64u + sc * 16u, di = 0u; i < 7u; i++) {
        if (!ln[i]) { continue; }
        of[i] = cur; o[64u + di * 16u] = (uint8_t)(i + 1u);
        w32(o + 68u + di * 16u, cur); w32(o + 72u + di * 16u, ln[i]); cur += ln[i]; di++;
    }
    w32(o + of[0], 32u);
    uint8_t *c0 = o + of[1]; w16(c0, 1u); w16(c0 + 2u, (uint16_t)(1u + x->cap_count));
    w16(c0 + 4u, OE_S0_GENESIS_ESCROW); w16(c0 + 6u, 3u);
    uint64_t msk = ag ? ~0xC0ULL : ~0ULL;
    for (uint32_t i = 0u; i <= x->cap_count; i++) {
        uint8_t *ce = c0 + 8u + i * 56u;
        w64(ce, i + 1u); w64(ce + 8u, i ? 1u : 0u);
        w64(ce + 16u, (i ? x->caps[i - 1u].rights : (x->host_caps & ~0x400ULL)) & msk);
        w64(ce + 24u, 0xFFFFFFFFULL); w16(ce + 34u, i ? 1u : 0u);
        w16(ce + 38u, (uint16_t)(i ? 2u : (ag ? 1u : 5u)));
        w16(ce + 40u, i ? 128u : OE_S0_GENESIS_ESCROW); w16(ce + 46u, 0xFFFFu);
        w64(ce + 48u, (i ? 0u : OE_CLU_DOM_BOOT_BIT) | OE_CLU_DOM_REFINE_BIT | OE_CLU_DOM_USER_BIT);
    }
    w16(o + of[2], 11u); const char *ns = k_ns_roots; uint64_t plo = r64(hc) | 1ULL;
    for (uint32_t i = 0u; i < 11u; i++) {
        uint32_t pl = bsl(ns); uint8_t *e = o + of[2] + 8u + i * 56u;
        w64(e, 1u); e[13] = (uint8_t)(2u | ((i == 2u || i == 3u || i == 8u) ? 1u : 0u));
        e[14] = (uint8_t)pl; bcpy(e + 16u, ns, pl); w64(e + 48u, plo); ns += pl + 1u;
    }
    w16(o + of[3], (uint16_t)(1u + x->clu_count));
    uint32_t cp = of[3] + 8u;
    bprog(o + cp, 1u, 0u, 0u, 256u, OE_CLU_DOM_BOOT_BIT, k_tbvm, 72u); cp += 112u;
    for (uint32_t i = 0u; i < x->clu_count; i++, cp += 48u) {
        bprog(o + cp, (uint16_t)(2u + i), 2u, x->clus[i].arch, x->clus[i].gas, OE_CLU_DOM_USER_BIT, k_tbvm + 64u, 8u);
    }
    if (!ag) {
        uint8_t *sn0 = o + of[4]; w16(sn0, (uint16_t)nc); w16(sn0 + 2u, (uint16_t)ec);
        uint64_t rs = x->net.R_bps; oe_u128_t mc = oe_mul64(rs > 10000000u ? rs : 10000000u, nc);
        uint64_t rc = (!mc.hi && mc.lo <= BSC1_FDA_MAX_RATE) ? mc.lo : BSC1_FDA_MAX_RATE;
        for (uint32_t i = 0u; i < nc; i++) {
            uint8_t *np = sn0 + 8u + i * 32u;
            w16(np, (uint16_t)(i + 1u)); w16(np + 2u, (uint16_t)i); w32(np + 4u, x->net.mtu);
            w64(np + 8u, rc); w64(np + 16u, x->net.T_ns);
        }
        uint16_t efl = (uint16_t)(1u | ((x->net.flags & 4u) ? 2u : 0u));
        for (uint32_t i = 0u; i < ec; i++) {
            uint32_t s = i + 1u, d = i + 2u, rem = 0u;
            if (x->net.topo == 1u) { d = ((i + 1u) % nc) + 1u; }
            else if (x->net.topo == 2u) { s = i + 2u; d = 1u; }
            else if (x->net.topo == 3u) { s = (uint32_t)bdiv(i, nc - 1u, &rem) + 1u; d = rem + 1u + (uint32_t)(rem + 1u >= s); }
            uint8_t *ed = sn0 + 8u + nc * 32u + i * 72u;
            w16(ed, (uint16_t)(i + 1u)); w16(ed + 2u, (uint16_t)s); w16(ed + 4u, (uint16_t)d);
            w16(ed + 6u, efl); w64(ed + 8u, 1u); bcpy(ed + 16u, &x->net.r_bps, 48u);
            w32(ed + 64u, x->net.l_min >= 20u ? x->net.l_min : 64u); w32(ed + 68u, x->net.clu_wcet_ns);
        }
    }
    if (x->has_emerge) {
        uint8_t *em = o + of[5]; bcpy(em, x->prev_root, 32u); em[32] = 8u;
        w64(em + 64u, x->prev_epoch); w16(em + 72u, 1u); w32(em + 76u, 1u); w64(em + 88u, x->net.buf_cap);
    }
    if (x->cfl.enabled) {
        uint8_t *rcp = o + of[6] + 8u; w16(o + of[6], 1u); uint64_t p0 = 0u, p5 = 0u, tmp = 0u;
        if (!bmul(x->cfl.factor, x->cfl.dx_den, &tmp) || !bmul(tmp, x->cfl.dx_den, &tmp) ||
            !bmul(tmp, x->cfl.h_num, &p0) || !bmul(x->cfl.g_den, x->cfl.h_den, &p5)) { return (int32_t)OE_BKC_E_OVERFLOW; }
        uint64_t ps[6] = { p0, x->cfl.dt_num, x->cfl.g_num, x->cfl.dx_num, x->cfl.dt_den, p5 };
        w16(rcp, 1u); rcp[2] = 14u; bcpy(rcp + 8u, ps, 48u);
        static const uint8_t oi[14] = { 0x01,0x11,0x04,0x03,0x21,0x03,0x31,0x04,0x41,0x04,0x03,0x51,0x03,0x05 };
        for (uint32_t i = 0u; i < 14u; i++) { rcp[72u + i] = oi[i] & 15u; rcp[88u + i * 8u] = oi[i] >> 4; }
    }
    *ol = tot; return 0;
}
static NI void bcrc(uint8_t *r) { w32(r + 0x34u, 0u); w32(r + 0x34u, oe_crc32c(0u, r, 256u)); }

int32_t oe_bkc_emit_brom(oe_bkc_ctx_t *x, uint8_t *out, uint32_t cap, uint32_t *olen, bsw1_core_t *wit) {
    if (!x || !out || !olen) { return (int32_t)OE_BKC_E_ARG; }
    if (cap < OE_BKC_MIN_BROM_BYTES) { return (int32_t)OE_BKC_E_OUT_SMALL; }
    if (wit) { bset(wit, 0u, 48u); }
    bfault(x);
    bool ag = (x->profile_flags & 1u) != 0u;
    static const uint32_t bt[7] = { OE_BROM1_SIGMA0_VER, 1, 1, 1, 1, 1000000, 65536 };
    bset(out, 0u, 256u); w32(out, OE_MAGIC_BROM1); w16(out + 4u, 1u); out[6] = out[7] = 2u;
    w32(out + 8u, x->profile_flags | 0x30u); w32(out + 12u, OE_BROM1_MAX_STEPS);
    w64(out + 16u, ag ? (OE_CAP_DEFAULT_ALL & ~OE_CAP_NET_OVERLAY) : OE_CAP_DEFAULT_ALL);
    w32(out + 24u, 8u); w64(out + 32u, OE_BROM1_MIN_ARENA);
    w64(out + 40u, 64u * 1024u * 1024u); bcpy(out + 0xC0u, bt, 28u);

    uint32_t cur = 256u, clu_l = 76u;
    bcpy(out + cur, k_tbvm, 72u); w32(out + 0x80u, cur); w32(out + 0x84u, 72u); cur += 128u;
    if (x->has_fused) { int32_t rc = oe_bkc_build_a7_fused(out + cur, cap - cur, &clu_l, NULL, NULL); if (rc) { return rc; } }
    else { ba1(out + cur, 2u); }
    w32(out + 0x88u, cur); w32(out + 0x8Cu, clu_l); cur = (cur + clu_l + 63u) & ~63u;
    if (cur + 1024u > cap) { return (int32_t)OE_BKC_E_OUT_SMALL; }

    bset(out + cur, 0u, 260u); w32(out + cur, 8u);
    const char *nm = "tty0\0clu0\0ent0\0clk0\0blk0\0net0\0synth0\0proof0";
    for (uint32_t i = 0u; i < 8u; i++) {
        uint8_t *d = out + cur + 4u + i * 32u; uint32_t nl = bsl(nm);
        d[0] = d[4] = d[5] = (uint8_t)i; d[2] = (uint8_t)(i + 1u); d[3] = (uint8_t)(i <= 3u || i == 7u);
        w32(d + 8u, (OE_S0_VBUS_OFF + i * 256u) >> 3); w32(d + 12u, 256u); bcpy(d + 16u, nm, nl); nm += nl + 1u;
    }
    w32(out + 0x90u, cur); w32(out + 0x94u, 260u); cur += 320u;

    bset(out + cur, 0u, 356u); w32(out + cur, 11u); nm = k_ns_roots;
    for (uint32_t i = 0u; i < 11u; i++) {
        uint8_t *m = out + cur + 4u + i * 32u; uint32_t nl = bsl(nm);
        m[0] = (uint8_t)i; m[3] = 0xFFu; m[4] = (uint8_t)(i + 1u);
        m[2] = (uint8_t)((!i ? 3u : 0u) | ((i == 2u || i == 3u || i == 8u) ? 4u : 0u) | (i == 8u ? 2u : 0u));
        bcpy(m + 8u, nm, nl); nm += nl + 1u;
    }
    w32(out + 0x98u, cur); w32(out + 0x9Cu, 356u); cur += 384u;

    uint8_t *np = out + cur; bset(np, 0u, 128u); uint16_t e = x->enclave16;
    w16(np, e); np[2] = (uint8_t)(ag ? 1u : 2u); np[9] = (uint8_t)!ag;
    w32(np + 12u, ag ? 0u : (e <= 0x3FFFu ? ((100u << 24) | ((64u + ((uint32_t)e >> 8)) << 16) | (((uint32_t)e & 255u) << 8) | 1u) : ((100u << 24) | (127u << 16) | e)));
    np[16] = 0xFDu; np[18] = 0xB0u; np[19] = 0x07u; np[22] = (uint8_t)(e >> 8); np[23] = (uint8_t)e;
    bcpy(np + 32u, &x->net.r_bps, 32u);
    w32(out + 0xA0u, cur); w32(out + 0xA4u, 64u); cur += 64u;
    bcpy(out + cur, "bootstrap-genesis-v1", 20u); w32(out + 0xA8u, cur); w32(out + 0xACu, 64u); cur += 64u;

    uint32_t coff = cur, clen = 0u, clen2 = 0u, mlen = 0u, irl = 0u;
    uint8_t hc[32] = { 0 }, hr[32], ib[512];
    int32_t rc = bbsc1(x, out + coff, cap - coff, &clen, hc); if (rc) { return rc; }
    uint32_t moff = (coff + clen + 63u) & ~63u;
    if (moff + 64u > cap) { return (int32_t)OE_BKC_E_OUT_SMALL; }
    bset(out + coff + clen, 0u, moff - (coff + clen));
    (void)boe1_meta_append(out + moff, cap - moff, &mlen, OE_META_TITLE, (const uint8_t *)"bkc", 3u);
    if (!oe_bkc_encode_summary(x, 2u, ib, 512u, &irl) && irl <= 480u) {
        (void)boe1_meta_append(out + moff, cap - moff, &mlen, OE_BKC_META_KEY_IR, ib, (uint16_t)irl);
    }
    uint32_t rlen = (moff + mlen + 63u) & ~63u;
    if (rlen > cap || rlen > OE_BKC_MAX_BROM_BYTES) { return (int32_t)OE_BKC_E_OUT_SMALL; }
    bset(out + moff + mlen, 0u, rlen - (moff + mlen));
    w32(out + 0xB0u, coff); w32(out + 0xB4u, clen); w32(out + 0xB8u, moff); w32(out + 0xBCu, mlen);
    w32(out + 0x1Cu, rlen); bcrc(out);
    if (oe_brom1_compute_digests(out, rlen, hc, hr)) { return (int32_t)OE_BKC_E_BAD_BROM; }
    rc = bbsc1(x, out + coff, cap - coff, &clen2, hc);
    if (rc || clen2 != clen) { return rc ? rc : (int32_t)OE_BKC_E_BAD_BROM; }
    if (oe_brom1_compute_digests(out, rlen, hc, hr)) { return (int32_t)OE_BKC_E_BAD_BROM; }
    bcpy(out + 0x40u, hc, 32u); bcpy(out + 0x60u, hr, 32u); bcrc(out); *olen = rlen;

    bsw1_core_t ws[4]; uint32_t wc = 0u;
    int32_t brc = bsv_cert_check(hc, 32u, out + coff, clen, NULL, UINT64_MAX, ws, &wc);
    if (brc != BSV_OK) {
        if (wit) { *wit = wc ? ws[0] : (bsw1_core_t){ OE_MAGIC_BSW1, (uint16_t)brc, 2u, 0,0,0,0,0,0,0 }; }
        x->err.code = OE_BKC_E_CERT_FAIL; x->err.bsv_code = (uint16_t)brc;
        return (int32_t)OE_BKC_E_CERT_FAIL;
    }
    x->err.code = 0u; x->err.bsv_code = 0u; return 0;
}

/* ── Top-Level Compile, Delta Patch, BOE1 Wrap, Decompile & Token Est ─────── */
int32_t oe_bkc_compile_faulted(const uint8_t *ir, uint32_t l, uint32_t fk, uint8_t *o, uint32_t cap,
                               uint32_t *ol, oe_bkc_err_t *oe, bsw1_core_t *w) {
    if (!ir || !o || !ol) { return (int32_t)OE_BKC_E_ARG; }
    oe_bkc_ctx_t x; int32_t rc = oe_bkc_parse(&x, ir, l, 0u);
    if (!rc) { x.fault_kind = fk; rc = oe_bkc_emit_brom(&x, o, cap, ol, w); }
    if (oe) { *oe = x.err; } return rc;
}
int32_t oe_bkc_compile(const uint8_t *ir, uint32_t l, uint8_t *o, uint32_t cap, uint32_t *ol, oe_bkc_err_t *oe, bsw1_core_t *w) {
    return oe_bkc_compile_faulted(ir, l, 0u, o, cap, ol, oe, w);
}
static NI bool bpfx(const uint8_t *h, uint32_t hl, const uint8_t *b, bool be) {
    for (uint32_t i = 0u; i < hl; i++) {
        uint8_t nb = be ? (uint8_t)((r64(b) >> ((15u - i) * 4u)) & 15u) : (uint8_t)((b[i >> 1] >> ((i & 1u) ? 0u : 4u)) & 15u);
        if ((uint8_t)bhx(h[i]) != nb) { return false; }
    }
    return true;
}
static NI int32_t bload(oe_bkc_ctx_t *x, const uint8_t *br, uint32_t bl, brom1_hdr_t *bh) {
    if (oe_brom1_verify(br, bl, bh)) { return (int32_t)OE_BKC_E_BAD_BROM; }
    const uint8_t *ir = NULL; uint16_t irl = 0u;
    if (bh->sec_tbl[7].len >= 3u && !boe1_meta_get(br + bh->sec_tbl[7].off, bh->sec_tbl[7].len, OE_BKC_META_KEY_IR, &ir, &irl) && ir && irl) {
        if (oe_bkc_parse(x, ir, irl, 2u)) { return (int32_t)OE_BKC_E_BAD_BROM; }
    } else {
        oe_bkc_init(x);
        if (bh->sec_tbl[4].len >= 64u) { x->enclave16 = r16(br + bh->sec_tbl[4].off); bcpy(&x->net.r_bps, br + bh->sec_tbl[4].off + 32u, 32u); }
    }
    x->profile_flags = bh->profile_flags;
    if (bh->sec_tbl[6].len >= 64u && r32(br + bh->sec_tbl[6].off) == OE_MAGIC_BSC1) {
        x->epoch = r64(br + bh->sec_tbl[6].off + 16u); x->max_gas_root = r32(br + bh->sec_tbl[6].off + 24u);
    }
    bcpy(x->prev_root, bh->h_core, 32u); x->prev_epoch = x->epoch; return 0;
}
int32_t oe_bkc_apply_delta_ex(const uint8_t *bb, uint32_t bl, const uint8_t *db, uint32_t dl,
                              uint8_t *o, uint32_t cap, uint32_t *ol, oe_bkc_err_t *oe, bsw1_core_t *w) {
    if (!bb || !db || !o || !ol) { return (int32_t)OE_BKC_E_ARG; }
    oe_bkc_ctx_t x; brom1_hdr_t bh; uint8_t h[16]; uint32_t hl = 0u, p = 0u;
    int32_t rc = bload(&x, bb, bl, &bh);
    if (!rc) { rc = bchk_asc(&x, db, dl); }
    if (!rc) { bsk(db, dl, &p); rc = (p < dl && db[p] == '{') ? bparse_j(&x, db, dl, true, h, &hl) : bparse_s(&x, db, dl, true, h, &hl); }
    if (!rc) {
        uint8_t ir[32]; oe_blake3_hash(bh.h_core, 32u, ir);
        if (!bpfx(h, hl, ir, true) && !bpfx(h, hl, bh.h_core, false) && !bpfx(h, hl, bh.h_rom, false) && !bpfx(h, hl, x.h_ast, false)) {
            rc = bfail(&x, db, 0u, OE_BKC_E_BASE_MISMATCH);
        } else { x.fault_kind = 0u; rc = oe_bkc_emit_brom(&x, o, cap, ol, w); }
    } else if (!x.err.code) { x.err.code = (uint32_t)rc; }
    if (oe) { *oe = x.err; } return rc;
}
int32_t oe_bkc_apply_delta(const uint8_t *bb, uint32_t bl, const uint8_t *db, uint32_t dl,
                           uint8_t *o, uint32_t cap, uint32_t *ol, bsw1_core_t *w) {
    return oe_bkc_apply_delta_ex(bb, bl, db, dl, o, cap, ol, NULL, w);
}
int32_t oe_bkc_wrap_boe1(const uint8_t *br, uint32_t bl, const uint8_t *ir, uint32_t il,
                         const boe1_exhd_t *ex, const uint8_t ss[32], uint8_t *o, uint32_t cap, uint32_t *ol) {
    if (!br || !o || !ol) { return (int32_t)OE_BKC_E_ARG; }
    brom1_hdr_t bh; if (oe_brom1_verify(br, bl, &bh)) { return (int32_t)OE_BKC_E_BAD_BROM; }
    boe1_sec_in_t sc[3]; uint16_t n = 0u;
    sc[n++] = (boe1_sec_in_t){ br, OE_TAG_BRM1, bl, bl, 20u, 0u, 6u };
    if (ir && il) { sc[n++] = (boe1_sec_in_t){ ir, OE_TAG_BKIR, il, il, 8u, 0u, 6u }; }
    if (ex) { sc[n++] = (boe1_sec_in_t){ (const uint8_t *)ex, OE_TAG_EXHD, 128u, 128u, 0u, 0u, 6u }; }
    return boe1_write(o, cap, sc, n, (bh.profile_flags & 1u) ? 16u : 0u, 0u, ss, ol) ? (int32_t)OE_BKC_E_OUT_SMALL : 0;
}
int32_t oe_bkc_decompile(const uint8_t *br, uint32_t bl, uint8_t *o, uint32_t cap, uint32_t *ol) {
    if (!br || !o || !ol) { return (int32_t)OE_BKC_E_ARG; }
    oe_bkc_ctx_t x; brom1_hdr_t bh; int32_t rc = bload(&x, br, bl, &bh);
    return rc ? rc : oe_bkc_encode_summary(&x, 2u, o, cap, ol);
}
uint32_t oe_bkc_estimate_tokens(const uint8_t *b, uint32_t l) {
    if (!b || !l) { return 0u; }
    uint32_t t = 0u, r = 0u;
    for (uint32_t i = 0u; i < l; i++) {
        if (bidc(b[i])) { r++; continue; }
        if (r) { t += (r + 3u) >> 2; r = 0u; }
        if (!bws(b[i])) { t++; }
    }
    return t + ((r + 3u) >> 2);
}
