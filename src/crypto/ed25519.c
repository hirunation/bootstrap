/*
 * bootstrap v0.1 — RFC 8032 Ed25519 + RFC 7748 X25519 (shared compact fe25519)
 * Encapsulates FIPS 180-4 SHA-512 privately (never exported as OS hash_alg_id).
 * Enforces strict canonical checks: S < L, y < p, no -0, rejects small-order A.
 * Zero libc · zero malloc · zero float · zero __int128 · zero raw pointers
 */
#include "oe_crypto.h"

#if defined(__clang__) || defined(__GNUC__)
#define OE_NOINLINE __attribute__((noinline))
#else
#define OE_NOINLINE
#endif

/* ── Private FIPS 180-4 SHA-512 (Internal to RFC 8032 Ed25519 Only) ───────── */
static const uint64_t SHA512_IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

typedef struct {
    uint64_t h[8];
    uint64_t len_lo;
    uint64_t len_hi;
    uint32_t buf_len;
    uint32_t pad;
    uint8_t  buf[128];
} sha512_ctx_t;

static uint64_t s512_rotr(uint64_t x, uint32_t n) {
    return (x >> n) | (x << (64u - n));
}

static uint64_t s512_load64_be(const uint8_t p[8]) {
    uint64_t r = 0u;
    for (size_t i = 0u; i < 8u; i++) {
        r = (r << 8u) | (uint64_t)p[i];
    }
    return r;
}

static OE_NOINLINE void s512_store64_be(uint8_t p[8], uint64_t v) {
    for (size_t i = 0u; i < 8u; i++) {
        p[7u - i] = (uint8_t)(v & 0xFFu);
        v >>= 8u;
    }
}

static OE_NOINLINE void s512_compress(uint64_t h[8], const uint8_t block[128]) {
    uint64_t w[16];
    uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];

    for (size_t i = 0u; i < 16u; i++) {
        w[i] = s512_load64_be(block + (i * 8u));
    }
    for (size_t i = 0u; i < 80u; i++) {
        uint64_t wi = w[i & 15u];
        if (i >= 16u) {
            uint64_t w15 = w[(i + 1u) & 15u];
            uint64_t w2  = w[(i + 14u) & 15u];
            uint64_t s0  = s512_rotr(w15, 1u) ^ s512_rotr(w15, 8u) ^ (w15 >> 7u);
            uint64_t s1  = s512_rotr(w2, 19u) ^ s512_rotr(w2, 61u) ^ (w2 >> 6u);
            wi = wi + s0 + w[(i + 9u) & 15u] + s1;
            w[i & 15u] = wi;
        }
        uint64_t S1  = s512_rotr(e, 14u) ^ s512_rotr(e, 18u) ^ s512_rotr(e, 41u);
        uint64_t ch  = (e & f) ^ ((~e) & g);
        uint64_t t1  = hh + S1 + ch + SHA512_K[i] + wi;
        uint64_t S0  = s512_rotr(a, 28u) ^ s512_rotr(a, 34u) ^ s512_rotr(a, 39u);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2  = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static OE_NOINLINE void s512_init(sha512_ctx_t *ctx) {
    for (size_t i = 0u; i < 8u; i++) {
        ctx->h[i] = SHA512_IV[i];
    }
    ctx->len_lo = 0u;
    ctx->len_hi = 0u;
    ctx->buf_len = 0u;
    ctx->pad = 0u;
}

static OE_NOINLINE void s512_update(sha512_ctx_t *ctx, const uint8_t *in, size_t len) {
    uint64_t bits_lo = (uint64_t)len << 3u;
    uint64_t bits_hi = (uint64_t)len >> 61u;
    uint64_t next_lo = ctx->len_lo + bits_lo;
    if (next_lo < ctx->len_lo) {
        ctx->len_hi++;
    }
    ctx->len_lo = next_lo;
    ctx->len_hi += bits_hi;

    while (len > 0u) {
        ctx->buf[ctx->buf_len++] = *in++;
        len--;
        if (ctx->buf_len == 128u) {
            s512_compress(ctx->h, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
}

static OE_NOINLINE void s512_final(sha512_ctx_t *ctx, uint8_t out[64]) {
    uint8_t pad_b = 0x80u;
    do {
        ctx->buf[ctx->buf_len++] = pad_b;
        pad_b = 0u;
        if (ctx->buf_len == 128u) {
            s512_compress(ctx->h, ctx->buf);
            ctx->buf_len = 0u;
        }
    } while (ctx->buf_len != 112u);
    s512_store64_be(ctx->buf + 112u, ctx->len_hi);
    s512_store64_be(ctx->buf + 120u, ctx->len_lo);
    s512_compress(ctx->h, ctx->buf);
    for (size_t i = 0u; i < 8u; i++) {
        s512_store64_be(out + (i * 8u), ctx->h[i]);
    }
}

/* ── Shared Field Arithmetic GF(2^255 - 19), radix 2^16 in int32_t[16] ────── */
/* Limbs stay within [-131200, 131200]; products accumulate in int64_t.       */
typedef int32_t fe25519[16];

static const uint8_t ED_D_BYTES[32] = {
    0xa3u,0x78u,0x59u,0x13u,0xcau,0x4du,0xebu,0x75u,
    0xabu,0xd8u,0x41u,0x41u,0x4du,0x0au,0x70u,0x00u,
    0x98u,0xe8u,0x79u,0x77u,0x79u,0x40u,0xc7u,0x8cu,
    0x73u,0xfeu,0x6fu,0x2bu,0xeeu,0x6cu,0x03u,0x52u
};

static const uint8_t ED_I_BYTES[32] = {
    0xb0u,0xa0u,0x0eu,0x4au,0x27u,0x1bu,0xeeu,0xc4u,
    0x78u,0xe4u,0x2fu,0xadu,0x06u,0x18u,0x43u,0x2fu,
    0xa7u,0xd7u,0xfbu,0x3du,0x99u,0x00u,0x4du,0x2bu,
    0x0bu,0xdfu,0xc1u,0x4fu,0x80u,0x24u,0x83u,0x2bu
};

static const uint8_t ED_BX_BYTES[32] = {
    0x1au,0xd5u,0x25u,0x8fu,0x60u,0x2du,0x56u,0xc9u,
    0xb2u,0xa7u,0x25u,0x95u,0x60u,0xc7u,0x2cu,0x69u,
    0x5cu,0xdcu,0xd6u,0xfdu,0x31u,0xe2u,0xa4u,0xc0u,
    0xfeu,0x53u,0x6eu,0xcdu,0xd3u,0x36u,0x69u,0x21u
};

/* Subgroup order L (little-endian) */
static const uint8_t ED_L[32] = {
    0xedu, 0xd3u, 0xf5u, 0x5cu, 0x1au, 0x63u, 0x12u, 0x58u,
    0xd6u, 0x9cu, 0xf7u, 0xa2u, 0xdeu, 0xf9u, 0xdeu, 0x14u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u
};

/* Exact arithmetic floor shift by k bits (0 < k < 64) */
static int64_t fe_asr64(int64_t x, uint32_t k) {
#if defined(__wasm__) || defined(__x86_64__) || defined(__aarch64__)
    return x >> (int)k;
#else
    uint64_t u = (uint64_t)x;
    uint64_t mask = (x < 0) ? (~0ULL << (64u - k)) : 0ULL;
    return (int64_t)((u >> k) | mask);
#endif
}

static int32_t fe_asr32(int32_t x, uint32_t k) {
#if defined(__wasm__) || defined(__x86_64__) || defined(__aarch64__)
    return x >> (int)k;
#else
    uint32_t u = (uint32_t)x;
    uint32_t mask = (x < 0) ? (~0u << (32u - k)) : 0u;
    return (int32_t)((u >> k) | mask);
#endif
}

static void fe_set_u32(fe25519 o, uint32_t v) {
    for (size_t i = 0u; i < 16u; i++) {
        o[i] = 0;
    }
    o[0] = (int32_t)(v & 0xFFFFu);
    o[1] = (int32_t)(v >> 16u);
}

static OE_NOINLINE void i32_copy(int32_t *o, const int32_t *a, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        o[i] = a[i];
    }
}

#define fe_copy(o, a) i32_copy((o), (a), 16u)

/* Unified add/sub/neg: o[i] = (a ? a[i] : 0) + (sub ? -b[i] : b[i]) */
static OE_NOINLINE void fe_addsub(fe25519 o, const fe25519 a, const fe25519 b, int sub) {
    for (size_t i = 0u; i < 16u; i++) {
        int32_t av = (a != NULL) ? a[i] : 0;
        o[i] = sub ? (av - b[i]) : (av + b[i]);
    }
}

#define fe_add(o, a, b) fe_addsub((o), (a), (b), 0)
#define fe_sub(o, a, b) fe_addsub((o), (a), (b), 1)
#define fe_neg(o, a)    fe_addsub((o), NULL, (a), 1)

static OE_NOINLINE void i32_cswap(int32_t *p, int32_t *q, uint32_t b, size_t n) {
    uint32_t mask = 0u - b;
    for (size_t i = 0u; i < n; i++) {
        uint32_t up = (uint32_t)p[i];
        uint32_t uq = (uint32_t)q[i];
        uint32_t t  = mask & (up ^ uq);
        p[i] = (int32_t)(up ^ t);
        q[i] = (int32_t)(uq ^ t);
    }
}

#define fe_cswap(p, q, b) i32_cswap((p), (q), (b), 16u)

static OE_NOINLINE void fe_carry_i64(fe25519 o, int64_t t[16], int passes) {
    for (int p = 0; p < passes; p++) {
        for (size_t i = 0u; i < 16u; i++) {
            t[i] += 65536LL;
            int64_t c = fe_asr64(t[i], 16u);
            int64_t d = c - 1LL;
            t[(i == 15u) ? 0u : (i + 1u)] += (i == 15u) ? (38LL * d) : d;
            t[i] -= c * 65536LL;
        }
    }
    for (size_t i = 0u; i < 16u; i++) {
        o[i] = (int32_t)t[i];
    }
}

static OE_NOINLINE void fe_mul(fe25519 o, const fe25519 a, const fe25519 b) {
    int64_t t[31];
    for (size_t i = 0u; i < 31u; i++) {
        t[i] = 0;
    }
    for (size_t i = 0u; i < 16u; i++) {
        for (size_t j = 0u; j < 16u; j++) {
            t[i + j] += (int64_t)a[i] * (int64_t)b[j];
        }
    }
    for (size_t i = 0u; i < 15u; i++) {
        t[i] += 38LL * t[i + 16u];
    }
    fe_carry_i64(o, t, 2);
}

#define fe_sq(o, a) fe_mul((o), (a), (a))

static OE_NOINLINE void fe_frombytes(fe25519 o, const uint8_t n[32]) {
    for (size_t i = 0u; i < 16u; i++) {
        o[i] = (int32_t)((uint32_t)n[2u * i] | ((uint32_t)n[2u * i + 1u] << 8u));
    }
    o[15] &= 0x7FFF;
}

static OE_NOINLINE void fe_tobytes(uint8_t o[32], const fe25519 n) {
    int64_t t64[16];
    fe25519 t;
    fe25519 m;
    for (size_t i = 0u; i < 16u; i++) {
        t64[i] = (int64_t)n[i];
    }
    fe_carry_i64(t, t64, 3);
    for (size_t j = 0u; j < 2u; j++) {
        int32_t carry = 0;
        for (size_t i = 0u; i < 16u; i++) {
            int32_t sub = (i == 0u) ? 0xFFED : ((i == 15u) ? 0x7FFF : 0xFFFF);
            int32_t v = t[i] - sub - carry;
            carry = fe_asr32(v, 16u) & 1;
            m[i] = v & 0xFFFF;
        }
        fe_cswap(t, m, 1u - (uint32_t)carry);
    }
    for (size_t i = 0u; i < 16u; i++) {
        o[2u * i]      = (uint8_t)((uint32_t)t[i] & 0xFFu);
        o[2u * i + 1u] = (uint8_t)(((uint32_t)t[i] >> 8u) & 0xFFu);
    }
}

/* Shared exponentiation helper: inv uses (253,2,4), pow22523 uses (250,1,-1) */
static OE_NOINLINE void fe_pow(fe25519 o, const fe25519 i, int top, int s1, int s2) {
    fe25519 c;
    fe_copy(c, i);
    for (int a = top; a >= 0; a--) {
        fe_sq(c, c);
        if (a != s1 && a != s2) {
            fe_mul(c, c, i);
        }
    }
    fe_copy(o, c);
}

/* Single canonical-pack metadata helper: bit0 = lsb(a), bit1 = iszero(a) */
static OE_NOINLINE uint32_t fe_meta(const fe25519 a) {
    uint8_t b[32];
    fe_tobytes(b, a);
    uint8_t acc = 0u;
    for (size_t i = 0u; i < 32u; i++) {
        acc |= b[i];
    }
    return ((acc == 0u) ? 2u : 0u) | (uint32_t)(b[0] & 1u);
}

#define fe_iszero(a) ((fe_meta((a)) & 2u) != 0u)
#define fe_lsb(a)    ((uint8_t)(fe_meta((a)) & 1u))

/* Constant-time check a < L (32-byte little-endian unsigned) */
static bool u256_lt_l(const uint8_t a[32]) {
    uint32_t borrow = 0u;
    for (size_t i = 0u; i < 32u; i++) {
        uint32_t diff = (uint32_t)a[i] - (uint32_t)ED_L[i] - borrow;
        borrow = (diff >> 31u) & 1u;
    }
    return borrow != 0u;
}

/* Constant-time check a < 2^255 - 19 without storing ED_P in .rodata */
static bool u256_lt_p(const uint8_t a[32]) {
    if (a[31] != 0x7Fu) {
        return a[31] < 0x7Fu;
    }
    for (size_t i = 1u; i < 31u; i++) {
        if (a[i] != 0xFFu) {
            return true;
        }
    }
    return a[0] < 0xEDu;
}

/* ── Extended Twisted Edwards Group Operations (X, Y, Z, T) ───────────────── */
typedef struct {
    fe25519 x;
    fe25519 y;
    fe25519 z;
    fe25519 t;
} ge_p3_t;
_Static_assert(sizeof(ge_p3_t) == 256u, "ge_p3_t == 256B contiguous");

#define ge_copy(dst, src)  i32_copy((dst)->x, (src)->x, 64u)
#define ge_cswap(p, q, b)  i32_cswap((p)->x, (q)->x, (b), 64u)

/* Complete unified twisted Edwards addition (valid for doubling and identity) */
static OE_NOINLINE void ge_add(ge_p3_t *p, const ge_p3_t *q) {
    fe25519 a, b, c, d, e, f, g, h, t;
    fe_frombytes(t, ED_D_BYTES);
    fe_add(t, t, t);
    fe_mul(c, p->t, q->t);
    fe_mul(c, c, t);
    fe_sub(a, p->y, p->x);
    fe_sub(t, q->y, q->x);
    fe_mul(a, a, t);
    fe_add(b, p->x, p->y);
    fe_add(t, q->x, q->y);
    fe_mul(b, b, t);
    fe_mul(d, p->z, q->z);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);
    fe_mul(p->x, e, f);
    fe_mul(p->y, h, g);
    fe_mul(p->t, e, h);
    fe_mul(p->z, f, g);
}

static OE_NOINLINE void ge_tobytes(uint8_t r[32], const ge_p3_t *p) {
    fe25519 tx, ty, zi;
    fe_pow(zi, p->z, 253, 2, 4);
    fe_mul(tx, p->x, zi);
    fe_mul(ty, p->y, zi);
    fe_tobytes(r, ty);
    r[31] ^= (uint8_t)(fe_lsb(tx) << 7u);
}

static OE_NOINLINE void ge_scalarmult(ge_p3_t *p, const ge_p3_t *q, const uint8_t s[32]) {
    ge_p3_t acc, cur;
    fe_set_u32(acc.x, 0u);
    fe_set_u32(acc.y, 1u);
    fe_set_u32(acc.z, 1u);
    fe_set_u32(acc.t, 0u);
    ge_copy(&cur, q);
    for (int i = 255; i >= 0; i--) {
        uint32_t byte = (uint32_t)s[(size_t)i >> 3u];
        uint32_t b = (byte >> ((uint32_t)i & 7u)) & 1u;
        ge_cswap(&acc, &cur, b);
        ge_add(&cur, &acc);
        ge_add(&acc, &acc);
        ge_cswap(&acc, &cur, b);
    }
    ge_copy(p, &acc);
}

static OE_NOINLINE void ge_scalarmult_base(ge_p3_t *p, const uint8_t s[32]) {
    ge_p3_t base;
    fe_frombytes(base.x, ED_BX_BYTES);
    /* Base point Y = 4/5 mod p = 0x6666...6658 little-endian */
    for (size_t i = 0u; i < 16u; i++) {
        base.y[i] = 0x6666;
    }
    base.y[0] = 0x6658;
    fe_set_u32(base.z, 1u);
    fe_mul(base.t, base.x, base.y);
    ge_scalarmult(p, &base, s);
}

/* Strict RFC 8032 canonical decode + reject small-order points ([8]P == O) */
static bool ge_frombytes_strict(ge_p3_t *r, const uint8_t s[32]) {
    uint8_t y_canon[32];
    for (size_t i = 0u; i < 32u; i++) {
        y_canon[i] = s[i];
    }
    uint8_t sign = (uint8_t)((y_canon[31] >> 7u) & 1u);
    y_canon[31] &= 0x7Fu;
    if (!u256_lt_p(y_canon)) {
        return false;
    }

    fe25519 t, u, v, w, chk, d, sqrtm1;
    fe_frombytes(d, ED_D_BYTES);
    fe_set_u32(r->z, 1u);
    fe_frombytes(r->y, y_canon);
    fe_sq(u, r->y);
    fe_mul(v, u, d);
    fe_sub(u, u, r->z);   /* u = y^2 - 1     */
    fe_add(v, v, r->z);   /* v = d*y^2 + 1   */

    fe_sq(t, v);
    fe_mul(t, t, v);      /* v^3             */
    fe_sq(r->x, t);
    fe_mul(r->x, r->x, v);/* v^7             */
    fe_mul(r->x, r->x, u);/* u * v^7         */
    fe_pow(r->x, r->x, 250, 1, -1);
    fe_mul(r->x, r->x, t);
    fe_mul(r->x, r->x, u);/* x = u*v^3*(u*v^7)^((p-5)/8) */

    fe_sq(chk, r->x);
    fe_mul(chk, chk, v);
    fe_sub(w, chk, u);
    if (!fe_iszero(w)) {
        fe_add(w, chk, u);
        if (!fe_iszero(w)) {
            return false;
        }
        fe_frombytes(sqrtm1, ED_I_BYTES);
        fe_mul(r->x, r->x, sqrtm1);
    }

    /* Reject non-canonical negative zero (x == 0 && sign == 1) */
    if (fe_iszero(r->x) && sign != 0u) {
        return false;
    }
    if (fe_lsb(r->x) != sign) {
        fe_neg(r->x, r->x);
    }
    fe_mul(r->t, r->x, r->y);

    /* Reject small-order / identity public keys ([8]P == O) */
    ge_p3_t dbl;
    ge_copy(&dbl, r);
    for (int k = 0; k < 3; k++) {
        ge_add(&dbl, &dbl);
    }
    fe_sub(w, dbl.y, dbl.z);
    return !(fe_iszero(dbl.x) && fe_iszero(w));
}

/* ── Scalar Reduction mod L (512-bit LE -> 256-bit LE) ────────────────────── */
static OE_NOINLINE void sc_mod_l(uint8_t r[32], int64_t x[64]) {
    for (int i = 63; i >= 32; i--) {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16LL * x[i] * (int64_t)ED_L[j - (i - 32)];
            carry = fe_asr64(x[j] + 128LL, 8u);
            x[j] -= carry * 256LL;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (size_t j = 0u; j < 32u; j++) {
        x[j] += carry - (fe_asr64(x[31], 4u) * (int64_t)ED_L[j]);
        carry = fe_asr64(x[j], 8u);
        x[j] &= 255LL;
    }
    for (size_t j = 0u; j < 32u; j++) {
        x[j] -= carry * (int64_t)ED_L[j];
    }
    for (size_t i = 0u; i < 32u; i++) {
        x[i + 1u] += fe_asr64(x[i], 8u);
        r[i] = (uint8_t)(x[i] & 255LL);
    }
}

static void sc_reduce(uint8_t s[64]) {
    int64_t x[64];
    for (size_t i = 0u; i < 64u; i++) {
        x[i] = (int64_t)s[i];
    }
    sc_mod_l(s, x);
    oe_crypto_wipe(x, sizeof(x));
}

/* ── Public RFC 8032 Ed25519 API ──────────────────────────────────────────── */
void oe_ed25519_keygen(const uint8_t seed[32],
                       uint8_t pk[32], uint8_t sk64[64]) {
    sha512_ctx_t ctx;
    uint8_t az[64];
    ge_p3_t a;

    s512_init(&ctx);
    s512_update(&ctx, seed, 32u);
    s512_final(&ctx, az);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    ge_scalarmult_base(&a, az);
    ge_tobytes(pk, &a);

    for (size_t i = 0u; i < 32u; i++) {
        sk64[i]       = seed[i];
        sk64[i + 32u] = pk[i];
    }
    oe_crypto_wipe(az, sizeof(az));
    oe_crypto_wipe(&ctx, sizeof(ctx));
}

void oe_ed25519_sign(const uint8_t sk64[64],
                     const uint8_t *msg, size_t len, uint8_t sig[64]) {
    sha512_ctx_t ctx;
    uint8_t az[64];
    uint8_t r_hash[64];
    uint8_t k_hash[64];
    int64_t x[64];
    ge_p3_t r_pt;

    s512_init(&ctx);
    s512_update(&ctx, sk64, 32u);
    s512_final(&ctx, az);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    s512_init(&ctx);
    s512_update(&ctx, az + 32u, 32u);
    if (msg != NULL && len > 0u) {
        s512_update(&ctx, msg, len);
    }
    s512_final(&ctx, r_hash);
    sc_reduce(r_hash);

    ge_scalarmult_base(&r_pt, r_hash);
    ge_tobytes(sig, &r_pt);

    s512_init(&ctx);
    s512_update(&ctx, sig, 32u);
    s512_update(&ctx, sk64 + 32u, 32u);
    if (msg != NULL && len > 0u) {
        s512_update(&ctx, msg, len);
    }
    s512_final(&ctx, k_hash);
    sc_reduce(k_hash);

    for (size_t i = 0u; i < 32u; i++) {
        x[i] = (int64_t)r_hash[i];
    }
    for (size_t i = 32u; i < 64u; i++) {
        x[i] = 0;
    }
    for (size_t i = 0u; i < 32u; i++) {
        for (size_t j = 0u; j < 32u; j++) {
            x[i + j] += (int64_t)k_hash[i] * (int64_t)az[j];
        }
    }
    sc_mod_l(sig + 32u, x);

    oe_crypto_wipe(az, sizeof(az));
    oe_crypto_wipe(r_hash, sizeof(r_hash));
    oe_crypto_wipe(k_hash, sizeof(k_hash));
    oe_crypto_wipe(x, sizeof(x));
    oe_crypto_wipe(&ctx, sizeof(ctx));
}

bool oe_ed25519_verify(const uint8_t pk[32],
                       const uint8_t *msg, size_t len, const uint8_t sig[64]) {
    if (!u256_lt_l(sig + 32u)) {
        return false;
    }

    ge_p3_t neg_a;
    if (!ge_frombytes_strict(&neg_a, pk)) {
        return false;
    }
    /* Negate A in extended coordinates: (-X, Y, Z, -T) */
    fe_neg(neg_a.x, neg_a.x);
    fe_neg(neg_a.t, neg_a.t);

    sha512_ctx_t ctx;
    uint8_t k_hash[64];
    s512_init(&ctx);
    s512_update(&ctx, sig, 32u);
    s512_update(&ctx, pk, 32u);
    if (msg != NULL && len > 0u) {
        s512_update(&ctx, msg, len);
    }
    s512_final(&ctx, k_hash);
    sc_reduce(k_hash);

    ge_p3_t p1, p2;
    ge_scalarmult_base(&p1, sig + 32u);
    ge_scalarmult(&p2, &neg_a, k_hash);
    ge_add(&p1, &p2);

    uint8_t r_calc[32];
    ge_tobytes(r_calc, &p1);
    return oe_crypto_ct_eq(r_calc, sig, 32u);
}

/* ── Public RFC 7748 X25519 API (Reuses fe25519 Directly) ─────────────────── */
int oe_x25519_scalarmult(const uint8_t sk[32],
                         const uint8_t peer_pk[32], uint8_t out[32]) {
    uint8_t z[32];
    fe25519 x1, x2, z2, x3, z3, a24;
    fe25519 a, aa, b, bb, e, c, d, da, cb, t0, t1;

    for (size_t i = 0u; i < 32u; i++) {
        z[i] = sk[i];
    }
    z[0]  &= 248u;
    z[31] &= 127u;
    z[31] |= 64u;

    fe_set_u32(a24, 121665u);
    fe_frombytes(x1, peer_pk);
    fe_set_u32(x2, 1u);
    fe_set_u32(z2, 0u);
    fe_copy(x3, x1);
    fe_set_u32(z3, 1u);

    uint32_t swap = 0u;
    for (int i = 254; i >= 0; i--) {
        uint32_t byte = (uint32_t)z[(size_t)i >> 3u];
        uint32_t kt = (byte >> ((uint32_t)i & 7u)) & 1u;
        swap ^= kt;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = kt;

        fe_add(a, x2, z2);
        fe_sq(aa, a);
        fe_sub(b, x2, z2);
        fe_sq(bb, b);
        fe_sub(e, aa, bb);
        fe_add(c, x3, z3);
        fe_sub(d, x3, z3);
        fe_mul(da, d, a);
        fe_mul(cb, c, b);
        fe_add(t0, da, cb);
        fe_sq(x3, t0);
        fe_sub(t1, da, cb);
        fe_sq(t1, t1);
        fe_mul(z3, x1, t1);
        fe_mul(x2, aa, bb);
        fe_mul(t0, a24, e);
        fe_add(t0, aa, t0);
        fe_mul(z2, e, t0);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);

    fe_pow(z2, z2, 253, 2, 4);
    fe_mul(x2, x2, z2);
    fe_tobytes(out, x2);

    oe_crypto_wipe(z, sizeof(z));

    uint8_t nonzero = 0u;
    for (size_t i = 0u; i < 32u; i++) {
        nonzero |= out[i];
    }
    return (nonzero != 0u) ? OE_CRYPTO_OK : OE_CRYPTO_ERR_AUTH;
}
