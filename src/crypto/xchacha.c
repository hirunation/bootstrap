/*
 * bootstrap v0.1 — RFC 8439 ChaCha20-Poly1305 & XChaCha20-Poly1305 (HChaCha20)
 * Plus oe_crypto_selftest() covering official RFC/spec vectors.
 * Zero libc · zero malloc · zero float · zero __int128 · zero raw pointers
 */
#include "oe_crypto.h"

static uint32_t xc_load32_le(const uint8_t p[4]) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8u)
         | ((uint32_t)p[2] << 16u)
         | ((uint32_t)p[3] << 24u);
}

static void xc_store32_le(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void xc_store64_le(uint8_t p[8], uint64_t v) {
    xc_store32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    xc_store32_le(p + 4u, (uint32_t)(v >> 32u));
}

static uint32_t xc_rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}

static void xc_qr(uint32_t s[16], size_t a, size_t b, size_t c, size_t d) {
    s[a] += s[b]; s[d] = xc_rotl32(s[d] ^ s[a], 16u);
    s[c] += s[d]; s[b] = xc_rotl32(s[b] ^ s[c], 12u);
    s[a] += s[b]; s[d] = xc_rotl32(s[d] ^ s[a], 8u);
    s[c] += s[d]; s[b] = xc_rotl32(s[b] ^ s[c], 7u);
}

static void chacha20_rounds(uint32_t s[16]) {
    for (size_t i = 0u; i < 10u; i++) {
        xc_qr(s, 0u, 4u, 8u,  12u);
        xc_qr(s, 1u, 5u, 9u,  13u);
        xc_qr(s, 2u, 6u, 10u, 14u);
        xc_qr(s, 3u, 7u, 11u, 15u);
        xc_qr(s, 0u, 5u, 10u, 15u);
        xc_qr(s, 1u, 6u, 11u, 12u);
        xc_qr(s, 2u, 7u, 8u,  13u);
        xc_qr(s, 3u, 4u, 9u,  14u);
    }
}

static void chacha20_init_state(uint32_t s[16], const uint8_t key[32],
                                uint32_t counter, const uint8_t nonce12[12]) {
    s[0] = 0x61707865u;
    s[1] = 0x3320646eu;
    s[2] = 0x79622d32u;
    s[3] = 0x6b206574u;
    for (size_t i = 0u; i < 8u; i++) {
        s[4u + i] = xc_load32_le(key + (i * 4u));
    }
    s[12] = counter;
    s[13] = xc_load32_le(nonce12);
    s[14] = xc_load32_le(nonce12 + 4u);
    s[15] = xc_load32_le(nonce12 + 8u);
}

static void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce12[12], uint8_t out[64]) {
    uint32_t init[16];
    uint32_t work[16];
    chacha20_init_state(init, key, counter, nonce12);
    for (size_t i = 0u; i < 16u; i++) {
        work[i] = init[i];
    }
    chacha20_rounds(work);
    for (size_t i = 0u; i < 16u; i++) {
        xc_store32_le(out + (i * 4u), work[i] + init[i]);
    }
    oe_crypto_wipe(init, sizeof(init));
    oe_crypto_wipe(work, sizeof(work));
}

static void hchacha20(const uint8_t key[32], const uint8_t nonce16[16],
                      uint8_t out_key[32]) {
    uint32_t s[16];
    s[0] = 0x61707865u;
    s[1] = 0x3320646eu;
    s[2] = 0x79622d32u;
    s[3] = 0x6b206574u;
    for (size_t i = 0u; i < 8u; i++) {
        s[4u + i] = xc_load32_le(key + (i * 4u));
    }
    for (size_t i = 0u; i < 4u; i++) {
        s[12u + i] = xc_load32_le(nonce16 + (i * 4u));
    }
    chacha20_rounds(s);
    for (size_t i = 0u; i < 4u; i++) {
        xc_store32_le(out_key + (i * 4u), s[i]);
        xc_store32_le(out_key + 16u + (i * 4u), s[12u + i]);
    }
    oe_crypto_wipe(s, sizeof(s));
}

static void chacha20_xor(const uint8_t key[32], const uint8_t nonce12[12],
                         uint32_t counter, const uint8_t *in, size_t len,
                         uint8_t *out) {
    uint8_t block[64];
    size_t pos = 0u;
    while (pos < len) {
        size_t take = len - pos;
        if (take > 64u) {
            take = 64u;
        }
        chacha20_block(key, counter, nonce12, block);
        for (size_t i = 0u; i < take; i++) {
            out[pos + i] = (uint8_t)(in[pos + i] ^ block[i]);
        }
        pos += take;
        counter++;
    }
    oe_crypto_wipe(block, sizeof(block));
}

/* ── Constant-Time Poly1305 (radix 2^26, zero __int128) ───────────────────── */
typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint32_t buf_len;
    uint8_t  buf[16];
} poly1305_ctx_t;

static void p1305_init(poly1305_ctx_t *st, const uint8_t key[32]) {
    st->r[0] = (xc_load32_le(key +  0u))       & 0x3FFFFFFu;
    st->r[1] = (xc_load32_le(key +  3u) >> 2u) & 0x3FFFF03u;
    st->r[2] = (xc_load32_le(key +  6u) >> 4u) & 0x3FFC0FFu;
    st->r[3] = (xc_load32_le(key +  9u) >> 6u) & 0x3F03FFFu;
    st->r[4] = (xc_load32_le(key + 12u) >> 8u) & 0x00FFFFFu;

    for (size_t i = 0u; i < 5u; i++) {
        st->h[i] = 0u;
    }
    for (size_t i = 0u; i < 4u; i++) {
        st->pad[i] = xc_load32_le(key + 16u + (i * 4u));
    }
    st->buf_len = 0u;
}

static void p1305_block(poly1305_ctx_t *st, const uint8_t m[16], uint32_t hibit) {
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;

    uint32_t h0 = st->h[0] + ((xc_load32_le(m +  0u))       & 0x3FFFFFFu);
    uint32_t h1 = st->h[1] + ((xc_load32_le(m +  3u) >> 2u) & 0x3FFFFFFu);
    uint32_t h2 = st->h[2] + ((xc_load32_le(m +  6u) >> 4u) & 0x3FFFFFFu);
    uint32_t h3 = st->h[3] + ((xc_load32_le(m +  9u) >> 6u) & 0x3FFFFFFu);
    uint32_t h4 = st->h[4] + ((xc_load32_le(m + 12u) >> 8u) | hibit);

    uint64_t d0 = ((uint64_t)h0 * r0) + ((uint64_t)h1 * s4) + ((uint64_t)h2 * s3)
                + ((uint64_t)h3 * s2) + ((uint64_t)h4 * s1);
    uint64_t d1 = ((uint64_t)h0 * r1) + ((uint64_t)h1 * r0) + ((uint64_t)h2 * s4)
                + ((uint64_t)h3 * s3) + ((uint64_t)h4 * s2);
    uint64_t d2 = ((uint64_t)h0 * r2) + ((uint64_t)h1 * r1) + ((uint64_t)h2 * r0)
                + ((uint64_t)h3 * s4) + ((uint64_t)h4 * s3);
    uint64_t d3 = ((uint64_t)h0 * r3) + ((uint64_t)h1 * r2) + ((uint64_t)h2 * r1)
                + ((uint64_t)h3 * r0) + ((uint64_t)h4 * s4);
    uint64_t d4 = ((uint64_t)h0 * r4) + ((uint64_t)h1 * r3) + ((uint64_t)h2 * r2)
                + ((uint64_t)h3 * r1) + ((uint64_t)h4 * r0);

    uint64_t c;
    c = d0 >> 26u; h0 = (uint32_t)d0 & 0x3FFFFFFu; d1 += c;
    c = d1 >> 26u; h1 = (uint32_t)d1 & 0x3FFFFFFu; d2 += c;
    c = d2 >> 26u; h2 = (uint32_t)d2 & 0x3FFFFFFu; d3 += c;
    c = d3 >> 26u; h3 = (uint32_t)d3 & 0x3FFFFFFu; d4 += c;
    c = d4 >> 26u; h4 = (uint32_t)d4 & 0x3FFFFFFu; h0 += (uint32_t)(c * 5u);
    uint32_t c0 = h0 >> 26u; h0 &= 0x3FFFFFFu; h1 += c0;

    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void p1305_update(poly1305_ctx_t *st, const uint8_t *in, size_t len) {
    while (len > 0u) {
        size_t take = 16u - (size_t)st->buf_len;
        if (take > len) {
            take = len;
        }
        for (size_t i = 0u; i < take; i++) {
            st->buf[st->buf_len + i] = in[i];
        }
        st->buf_len += (uint32_t)take;
        in += take;
        len -= take;
        if (st->buf_len == 16u) {
            p1305_block(st, st->buf, 1u << 24u);
            st->buf_len = 0u;
        }
    }
}

static void p1305_pad16(poly1305_ctx_t *st, size_t len) {
    size_t rem = len & 15u;
    if (rem != 0u) {
        uint8_t zeros[16] = { 0 };
        p1305_update(st, zeros, 16u - rem);
    }
}

static void p1305_final(poly1305_ctx_t *st, uint8_t mac[16]) {
    if (st->buf_len > 0u) {
        st->buf[st->buf_len++] = 1u;
        while (st->buf_len < 16u) {
            st->buf[st->buf_len++] = 0u;
        }
        p1305_block(st, st->buf, 0u);
    }

    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;
    c = h1 >> 26u; h1 &= 0x3FFFFFFu; h2 += c;
    c = h2 >> 26u; h2 &= 0x3FFFFFFu; h3 += c;
    c = h3 >> 26u; h3 &= 0x3FFFFFFu; h4 += c;
    c = h4 >> 26u; h4 &= 0x3FFFFFFu; h0 += c * 5u;
    c = h0 >> 26u; h0 &= 0x3FFFFFFu; h1 += c;

    uint32_t g0 = h0 + 5u; c = g0 >> 26u; g0 &= 0x3FFFFFFu;
    uint32_t g1 = h1 + c;  c = g1 >> 26u; g1 &= 0x3FFFFFFu;
    uint32_t g2 = h2 + c;  c = g2 >> 26u; g2 &= 0x3FFFFFFu;
    uint32_t g3 = h3 + c;  c = g3 >> 26u; g3 &= 0x3FFFFFFu;
    uint32_t g4 = h4 + c - (1u << 26u);

    uint32_t mask = (g4 >> 31u) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0)       | (h1 << 26u);
    h1 = (h1 >> 6u) | (h2 << 20u);
    h2 = (h2 >> 12u)| (h3 << 14u);
    h3 = (h3 >> 18u)| (h4 << 8u);

    uint64_t f;
    f = (uint64_t)h0 + st->pad[0];           h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f>>32u); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f>>32u); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f>>32u); h3 = (uint32_t)f;

    xc_store32_le(mac +  0u, h0);
    xc_store32_le(mac +  4u, h1);
    xc_store32_le(mac +  8u, h2);
    xc_store32_le(mac + 12u, h3);
    oe_crypto_wipe(st, sizeof(*st));
}

static void aead_compute_tag(const uint8_t poly_key[32],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct, size_t ct_len,
                             uint8_t tag[16]) {
    poly1305_ctx_t st;
    uint8_t lens[16];
    p1305_init(&st, poly_key);
    if (aad != NULL && aad_len > 0u) {
        p1305_update(&st, aad, aad_len);
        p1305_pad16(&st, aad_len);
    }
    if (ct != NULL && ct_len > 0u) {
        p1305_update(&st, ct, ct_len);
        p1305_pad16(&st, ct_len);
    }
    xc_store64_le(lens, (uint64_t)aad_len);
    xc_store64_le(lens + 8u, (uint64_t)ct_len);
    p1305_update(&st, lens, 16u);
    p1305_final(&st, tag);
}

/* ── Public RFC 8439 ChaCha20-Poly1305 & XChaCha20-Poly1305 API ──────────── */
void oe_chacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce12[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[16]) {
    uint8_t poly_block[64];
    chacha20_block(key, 0u, nonce12, poly_block);
    if (pt != NULL && pt_len > 0u) {
        chacha20_xor(key, nonce12, 1u, pt, pt_len, ct);
    }
    aead_compute_tag(poly_block, aad, aad_len, ct, pt_len, tag);
    oe_crypto_wipe(poly_block, sizeof(poly_block));
}

int oe_chacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce12[12],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *ct, size_t ct_len,
                              const uint8_t tag[16], uint8_t *pt) {
    uint8_t poly_block[64];
    uint8_t expected[16];
    chacha20_block(key, 0u, nonce12, poly_block);
    aead_compute_tag(poly_block, aad, aad_len, ct, ct_len, expected);
    oe_crypto_wipe(poly_block, sizeof(poly_block));

    bool ok = oe_crypto_ct_eq(expected, tag, 16u);
    oe_crypto_wipe(expected, sizeof(expected));
    if (!ok) {
        if (pt != NULL && ct_len > 0u) {
            oe_crypto_wipe(pt, ct_len);
        }
        return OE_CRYPTO_ERR_AUTH;
    }
    if (ct != NULL && ct_len > 0u) {
        chacha20_xor(key, nonce12, 1u, ct, ct_len, pt);
    }
    return OE_CRYPTO_OK;
}

void oe_xchacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce24[24],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *pt, size_t pt_len,
                                uint8_t *ct, uint8_t tag[16]) {
    uint8_t subkey[32];
    uint8_t nonce12[12];
    hchacha20(key, nonce24, subkey);
    nonce12[0] = 0u; nonce12[1] = 0u; nonce12[2] = 0u; nonce12[3] = 0u;
    for (size_t i = 0u; i < 8u; i++) {
        nonce12[4u + i] = nonce24[16u + i];
    }
    oe_chacha20_poly1305_seal(subkey, nonce12, aad, aad_len, pt, pt_len, ct, tag);
    oe_crypto_wipe(subkey, sizeof(subkey));
}

int oe_xchacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce24[24],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[16], uint8_t *pt) {
    uint8_t subkey[32];
    uint8_t nonce12[12];
    hchacha20(key, nonce24, subkey);
    nonce12[0] = 0u; nonce12[1] = 0u; nonce12[2] = 0u; nonce12[3] = 0u;
    for (size_t i = 0u; i < 8u; i++) {
        nonce12[4u + i] = nonce24[16u + i];
    }
    int rc = oe_chacha20_poly1305_open(subkey, nonce12, aad, aad_len, ct, ct_len, tag, pt);
    oe_crypto_wipe(subkey, sizeof(subkey));
    return rc;
}

/* ── Official RFC / Spec Self-Test Suite ──────────────────────────────────── */
int oe_crypto_selftest(void) {
    /* 1. Castagnoli CRC32C check value ("123456789" == 0xE3069283u) */
    static const uint8_t crc_msg[9] = { '1','2','3','4','5','6','7','8','9' };
    if (oe_crc32c(0u, crc_msg, 0u) != 0x00000000u) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    if (oe_crc32c(0u, crc_msg, 9u) != 0xE3069283u) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    uint32_t inc = oe_crc32c(0u, crc_msg, 4u);
    inc = oe_crc32c(inc, crc_msg + 4u, 5u);
    if (inc != 0xE3069283u) {
        return OE_CRYPTO_ERR_SELFTEST;
    }

    /* 2. BLAKE3 official empty-input vector */
    static const uint8_t b3_empty_exp[32] = {
        0xafu,0x13u,0x49u,0xb9u,0xf5u,0xf9u,0xa1u,0xa6u,
        0xa0u,0x40u,0x4du,0xeau,0x36u,0xdcu,0xc9u,0x49u,
        0x9bu,0xcbu,0x25u,0xc9u,0xadu,0xc1u,0x12u,0xb7u,
        0xccu,0x9au,0x93u,0xcau,0xe4u,0x1fu,0x32u,0x62u
    };
    uint8_t digest[32];
    oe_blake3_hash(NULL, 0u, digest);
    if (!oe_crypto_ct_eq(digest, b3_empty_exp, 32u)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }

    /* BLAKE3 official 2-chunk (1025-byte, pattern i % 251) vector */
    static const uint8_t b3_1025_exp[32] = {
        0xd0u,0x02u,0x78u,0xaeu,0x47u,0xebu,0x27u,0xb3u,
        0x4fu,0xaeu,0xcfu,0x67u,0xb4u,0xfeu,0x26u,0x3fu,
        0x82u,0xd5u,0x41u,0x29u,0x16u,0xc1u,0xffu,0xd9u,
        0x7cu,0x8cu,0xb7u,0xfbu,0x81u,0x4bu,0x84u,0x44u
    };
    {
        oe_blake3_hasher_t h;
        uint8_t byte_pat[64];
        oe_blake3_init(&h);
        for (size_t i = 0u; i < 1025u; i++) {
            byte_pat[i & 63u] = (uint8_t)(i % 251u);
            if ((i & 63u) == 63u) {
                oe_blake3_update(&h, byte_pat, 64u);
            }
        }
        oe_blake3_update(&h, byte_pat, 1u);
        oe_blake3_finalize(&h, digest, 32u);
        if (!oe_crypto_ct_eq(digest, b3_1025_exp, 32u)) {
            return OE_CRYPTO_ERR_SELFTEST;
        }
    }

    /* BLAKE3 derive_key multi-block XOF consistency check */
    {
        uint8_t k64[64];
        uint8_t k32[32];
        static const char ctx[] = "bootstrap/v1/selftest";
        oe_blake3_derive_key(ctx, sizeof(ctx) - 1u, crc_msg, 9u, k64, 64u);
        oe_blake3_derive_key(ctx, sizeof(ctx) - 1u, crc_msg, 9u, k32, 32u);
        if (!oe_crypto_ct_eq(k64, k32, 32u)) {
            return OE_CRYPTO_ERR_SELFTEST;
        }
        if (oe_crypto_ct_eq(k64, k64 + 32u, 32u)) {
            return OE_CRYPTO_ERR_SELFTEST;
        }
    }

    /* 3. RFC 8032 Ed25519 Test Vector 1 (empty message) */
    static const uint8_t ed_seed1[32] = {
        0x9du,0x61u,0xb1u,0x9du,0xefu,0xfdu,0x5au,0x60u,
        0xbau,0x84u,0x4au,0xf4u,0x92u,0xecu,0x2cu,0xc4u,
        0x44u,0x49u,0xc5u,0x69u,0x7bu,0x32u,0x69u,0x19u,
        0x70u,0x3bu,0xacu,0x03u,0x1cu,0xaeu,0x7fu,0x60u
    };
    static const uint8_t ed_pk1_exp[32] = {
        0xd7u,0x5au,0x98u,0x01u,0x82u,0xb1u,0x0au,0xb7u,
        0xd5u,0x4bu,0xfeu,0xd3u,0xc9u,0x64u,0x07u,0x3au,
        0x0eu,0xe1u,0x72u,0xf3u,0xdau,0xa6u,0x23u,0x25u,
        0xafu,0x02u,0x1au,0x68u,0xf7u,0x07u,0x51u,0x1au
    };
    static const uint8_t ed_sig1_exp[64] = {
        0xe5u,0x56u,0x43u,0x00u,0xc3u,0x60u,0xacu,0x72u,
        0x90u,0x86u,0xe2u,0xccu,0x80u,0x6eu,0x82u,0x8au,
        0x84u,0x87u,0x7fu,0x1eu,0xb8u,0xe5u,0xd9u,0x74u,
        0xd8u,0x73u,0xe0u,0x65u,0x22u,0x49u,0x01u,0x55u,
        0x5fu,0xb8u,0x82u,0x15u,0x90u,0xa3u,0x3bu,0xacu,
        0xc6u,0x1eu,0x39u,0x70u,0x1cu,0xf9u,0xb4u,0x6bu,
        0xd2u,0x5bu,0xf5u,0xf0u,0x59u,0x5bu,0xbeu,0x24u,
        0x65u,0x51u,0x41u,0x43u,0x8eu,0x7au,0x10u,0x0bu
    };
    uint8_t pk[32], sk64[64], sig[64];
    oe_ed25519_keygen(ed_seed1, pk, sk64);
    if (!oe_crypto_ct_eq(pk, ed_pk1_exp, 32u)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    oe_ed25519_sign(sk64, NULL, 0u, sig);
    if (!oe_crypto_ct_eq(sig, ed_sig1_exp, 64u)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    if (!oe_ed25519_verify(pk, NULL, 0u, sig)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    /* Negative checks: flipped bit and identity small-order pubkey rejected */
    sig[0] ^= 0x01u;
    if (oe_ed25519_verify(pk, NULL, 0u, sig)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    sig[0] ^= 0x01u;
    uint8_t id_pk[32] = { 1u };
    if (oe_ed25519_verify(id_pk, NULL, 0u, sig)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }

    /* 4. RFC 7748 §6.1 X25519 test vector */
    static const uint8_t x_alice_sk[32] = {
        0x77u,0x07u,0x6du,0x0au,0x73u,0x18u,0xa5u,0x7du,
        0x3cu,0x16u,0xc1u,0x72u,0x51u,0xb2u,0x66u,0x45u,
        0xdfu,0x4cu,0x2fu,0x87u,0xebu,0xc0u,0x99u,0x2au,
        0xb1u,0x77u,0xfbu,0xa5u,0x1du,0xb9u,0x2cu,0x2au
    };
    static const uint8_t x_bob_pk[32] = {
        0xdeu,0x9eu,0xdbu,0x7du,0x7bu,0x7du,0xc1u,0xb4u,
        0xd3u,0x5bu,0x61u,0xc2u,0xecu,0xe4u,0x35u,0x37u,
        0x3fu,0x83u,0x43u,0xc8u,0x5bu,0x78u,0x67u,0x4du,
        0xadu,0xfcu,0x7eu,0x14u,0x6fu,0x88u,0x2bu,0x4fu
    };
    static const uint8_t x_ss_exp[32] = {
        0x4au,0x5du,0x9du,0x5bu,0xa4u,0xceu,0x2du,0xe1u,
        0x72u,0x8eu,0x3bu,0xf4u,0x80u,0x35u,0x0fu,0x25u,
        0xe0u,0x7eu,0x21u,0xc9u,0x47u,0xd1u,0x9eu,0x33u,
        0x76u,0xf0u,0x9bu,0x3cu,0x1eu,0x16u,0x17u,0x42u
    };
    uint8_t ss[32], zero32[32] = { 0 };
    if (oe_x25519_scalarmult(x_alice_sk, x_bob_pk, ss) != OE_CRYPTO_OK) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    if (!oe_crypto_ct_eq(ss, x_ss_exp, 32u)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    if (oe_x25519_scalarmult(x_alice_sk, zero32, ss) != OE_CRYPTO_ERR_AUTH) {
        return OE_CRYPTO_ERR_SELFTEST;
    }

    /* 5. RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD vector */
    static const uint8_t cc_key[32] = {
        0x80u,0x81u,0x82u,0x83u,0x84u,0x85u,0x86u,0x87u,
        0x88u,0x89u,0x8au,0x8bu,0x8cu,0x8du,0x8eu,0x8fu,
        0x90u,0x91u,0x92u,0x93u,0x94u,0x95u,0x96u,0x97u,
        0x98u,0x99u,0x9au,0x9bu,0x9cu,0x9du,0x9eu,0x9fu
    };
    static const uint8_t cc_nonce12[12] = {
        0x07u,0x00u,0x00u,0x00u,0x40u,0x41u,0x42u,0x43u,
        0x44u,0x45u,0x46u,0x47u
    };
    static const uint8_t cc_aad[12] = {
        0x50u,0x51u,0x52u,0x53u,0xc0u,0xc1u,0xc2u,0xc3u,
        0xc4u,0xc5u,0xc6u,0xc7u
    };
    static const uint8_t cc_pt[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    static const uint8_t cc_tag_exp[16] = {
        0x1au,0xe1u,0x0bu,0x59u,0x4fu,0x09u,0xe2u,0x6au,
        0x7eu,0x90u,0x2eu,0xcbu,0xd0u,0x60u,0x06u,0x91u
    };
    uint8_t ct[114], dec[114], tag[16];
    oe_chacha20_poly1305_seal(cc_key, cc_nonce12, cc_aad, 12u,
                              cc_pt, 114u, ct, tag);
    if (!oe_crypto_ct_eq(tag, cc_tag_exp, 16u)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    if (oe_chacha20_poly1305_open(cc_key, cc_nonce12, cc_aad, 12u,
                                  ct, 114u, tag, dec) != OE_CRYPTO_OK) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    if (!oe_crypto_ct_eq(dec, cc_pt, 114u)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    tag[0] ^= 0x80u;
    if (oe_chacha20_poly1305_open(cc_key, cc_nonce12, cc_aad, 12u,
                                  ct, 114u, tag, dec) != OE_CRYPTO_ERR_AUTH) {
        return OE_CRYPTO_ERR_SELFTEST;
    }

    /* 6. XChaCha20-Poly1305 round-trip + draft-irtf-cfrg-xchacha §A.3.1 vector */
    static const uint8_t xc_nonce24[24] = {
        0x40u,0x41u,0x42u,0x43u,0x44u,0x45u,0x46u,0x47u,
        0x48u,0x49u,0x4au,0x4bu,0x4cu,0x4du,0x4eu,0x4fu,
        0x50u,0x51u,0x52u,0x53u,0x54u,0x55u,0x56u,0x57u
    };
    static const uint8_t xc_tag_exp[16] = {
        0xc0u,0x87u,0x59u,0x24u,0xc1u,0xc7u,0x98u,0x79u,
        0x47u,0xdeu,0xafu,0xd8u,0x78u,0x0au,0xcfu,0x49u
    };
    oe_xchacha20_poly1305_seal(cc_key, xc_nonce24, cc_aad, 12u,
                               cc_pt, 114u, ct, tag);
    if (!oe_crypto_ct_eq(tag, xc_tag_exp, 16u)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    if (oe_xchacha20_poly1305_open(cc_key, xc_nonce24, cc_aad, 12u,
                                   ct, 114u, tag, dec) != OE_CRYPTO_OK) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    if (!oe_crypto_ct_eq(dec, cc_pt, 114u)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }

    /* 7. CGA-v6 ULA prefix & sensitivity */
    uint8_t ip6_a[16], ip6_b[16];
    oe_derive_cga_v6(pk, 0x0042u, ip6_a);
    oe_derive_cga_v6(pk, 0x0043u, ip6_b);
    if (ip6_a[0] != 0xFDu || ip6_a[1] != 0x00u || ip6_a[2] != 0xB0u ||
        ip6_a[3] != 0x07u || ip6_a[4] != 0x00u || ip6_a[5] != 0x00u ||
        ip6_a[6] != 0x00u || ip6_a[7] != 0x42u) {
        return OE_CRYPTO_ERR_SELFTEST;
    }
    if (oe_crypto_ct_eq(ip6_a, ip6_b, 16u)) {
        return OE_CRYPTO_ERR_SELFTEST;
    }

    oe_crypto_wipe(sk64, sizeof(sk64));
    oe_crypto_wipe(ss, sizeof(ss));
    return OE_CRYPTO_OK;
}
